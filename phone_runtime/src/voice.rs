// core/src/voice.rs  (add `pub mod voice;` in lib.rs)
//
// Voice notes: up to 15 s of 8 kHz mono 16-bit PCM -> one compact blob that rides
// inside a single store-and-forward frame (type 8).
//   --features codec2:  Codec2 3200 bps  => 15 s = 6000 bytes   (the real target)
//   default build:      G.711 mu-law     => 15 s = 120000 bytes (too big; tests only, encode_note refuses)


pub const SAMPLE_RATE: usize = 8000;
pub const MAX_SECONDS: usize = 15;
pub const MAX_SAMPLES: usize = SAMPLE_RATE * MAX_SECONDS;
pub const MAX_NOTE_BYTES: usize = 8192; // hard cap for one voice-note blob

pub trait Vocoder: Send {
    fn samples_per_frame(&self) -> usize;
    fn bytes_per_frame(&self) -> usize;
    fn encode(&mut self, pcm: &[i16], out: &mut [u8]);
    fn decode(&mut self, data: &[u8], pcm: &mut [i16]);
}

// ---------------------------------------------------------------- mu-law (test fallback)

pub struct Mulaw;

fn lin2ulaw(s: i16) -> u8 {
    const BIAS: i32 = 0x84;
    const CLIP: i32 = 32635;
    let mut x = s as i32;
    let sign = if x < 0 {
        x = -x;
        0x80
    } else {
        0
    };
    if x > CLIP {
        x = CLIP;
    }
    x += BIAS;
    let mut exp = 7;
    let mut mask = 0x4000;
    while exp > 0 && (x & mask) == 0 {
        exp -= 1;
        mask >>= 1;
    }
    let mant = (x >> (exp + 3)) & 0x0F;
    (!(sign | (exp << 4) | mant)) as u8
}

fn ulaw2lin(u: u8) -> i16 {
    let u = (!u) as i32;
    let sign = u & 0x80;
    let exp = (u >> 4) & 7;
    let mant = u & 0x0F;
    let x = (((mant << 3) + 0x84) << exp) - 0x84;
    (if sign != 0 { -x } else { x }) as i16
}

impl Vocoder for Mulaw {
    fn samples_per_frame(&self) -> usize {
        160
    }
    fn bytes_per_frame(&self) -> usize {
        160
    }
    fn encode(&mut self, pcm: &[i16], out: &mut [u8]) {
        for (o, s) in out.iter_mut().zip(pcm) {
            *o = lin2ulaw(*s);
        }
    }
    fn decode(&mut self, data: &[u8], pcm: &mut [i16]) {
        for (p, b) in pcm.iter_mut().zip(data) {
            *p = ulaw2lin(*b);
        }
    }
}

// ---------------------------------------------------------------- Codec2 (optional)
// Written against the `codec2` crate's documented API:
//   Codec2::new(Codec2Mode::MODE_3200), samples_per_frame(), bits_per_frame(), encode(bits, speech), decode(speech, bits)
// If cargo reports a mismatch, this wrapper is the only place to adjust.
// To trade quality for size, change MODE_3200 (e.g. MODE_2400 => 4500 bytes per 15 s).

#[cfg(feature = "codec2")]
struct C2(codec2::Codec2);

#[cfg(feature = "codec2")]
impl Vocoder for C2 {
    fn samples_per_frame(&self) -> usize {
        self.0.samples_per_frame()
    }
    fn bytes_per_frame(&self) -> usize {
        (self.0.bits_per_frame() + 7) / 8
    }
    fn encode(&mut self, pcm: &[i16], out: &mut [u8]) {
        self.0.encode(out, pcm);
    }
    fn decode(&mut self, data: &[u8], pcm: &mut [i16]) {
        self.0.decode(pcm, data);
    }
}

#[cfg(feature = "codec2")]
pub fn new_vocoder() -> Box<dyn Vocoder> {
    Box::new(C2(codec2::Codec2::new(codec2::Codec2Mode::MODE_3200)))
}

#[cfg(not(feature = "codec2"))]
pub fn new_vocoder() -> Box<dyn Vocoder> {
    Box::new(Mulaw)
}

// ---------------------------------------------------------------- note helpers

/// Encode as many whole codec frames as `pcm` holds.
pub fn encode_chunk(v: &mut dyn Vocoder, pcm: &[i16]) -> Vec<u8> {
    let (spf, bpf) = (v.samples_per_frame(), v.bytes_per_frame());
    let frames = pcm.len() / spf;
    let mut out = vec![0u8; frames * bpf];
    for i in 0..frames {
        v.encode(&pcm[i * spf..(i + 1) * spf], &mut out[i * bpf..(i + 1) * bpf]);
    }
    out
}

/// Decode as many whole codec frames as `data` holds.
pub fn decode_chunk(v: &mut dyn Vocoder, data: &[u8]) -> Vec<i16> {
    let (spf, bpf) = (v.samples_per_frame(), v.bytes_per_frame());
    let frames = data.len() / bpf;
    let mut pcm = vec![0i16; frames * spf];
    for i in 0..frames {
        v.decode(&data[i * bpf..(i + 1) * bpf], &mut pcm[i * spf..(i + 1) * spf]);
    }
    pcm
}

/// PCM (truncated to 15 s) -> blob. None if empty or the blob would not fit one frame.
pub fn encode_note(pcm: &[i16]) -> Option<Vec<u8>> {
    let pcm = &pcm[..pcm.len().min(MAX_SAMPLES)];
    let mut v = new_vocoder();
    let out = encode_chunk(v.as_mut(), pcm);
    if out.is_empty() || out.len() > MAX_NOTE_BYTES {
        None
    } else {
        Some(out)
    }
}

/// Blob -> PCM. None if empty or oversized.
pub fn decode_note(data: &[u8]) -> Option<Vec<i16>> {
    if data.is_empty() || data.len() > MAX_NOTE_BYTES {
        return None;
    }
    let mut v = new_vocoder();
    Some(decode_chunk(v.as_mut(), data))
}

// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;

    fn sine(n: usize) -> Vec<i16> {
        (0..n).map(|i| ((i as f32 * 0.2).sin() * 8000.0) as i16).collect()
    }

    #[test]
    fn mulaw_roundtrip_is_close() {
        for s in [-32768i16, -20000, -1000, -50, -1, 0, 1, 50, 1000, 20000, 32767] {
            let back = ulaw2lin(lin2ulaw(s)) as i32;
            let err = (s as i32 - back).abs();
            assert!(err <= (s as i32).abs() / 16 + 140, "{s} -> {back}");
        }
    }

    #[test]
    fn short_clip_roundtrips() {
        let pcm = sine(1600); // 0.2 s
        let blob = encode_note(&pcm).expect("encodes");
        let out = decode_note(&blob).expect("decodes");
        assert_eq!(out.len(), pcm.len());
    }

    #[test]
    fn silence_stays_quiet() {
        let blob = encode_note(&vec![0i16; 1600]).unwrap();
        let out = decode_note(&blob).unwrap();
        assert!(out.iter().all(|s| s.abs() < 200));
    }

    #[test]
    fn empty_and_oversized_blobs_are_rejected() {
        assert!(encode_note(&[]).is_none());
        assert!(decode_note(&[]).is_none());
        assert!(decode_note(&vec![0u8; MAX_NOTE_BYTES + 1]).is_none());
    }

    #[test]
    fn clips_longer_than_15s_are_truncated() {
        let a = encode_note(&sine(MAX_SAMPLES)).map(|v| v.len());
        let b = encode_note(&sine(MAX_SAMPLES + 16000)).map(|v| v.len());
        assert_eq!(a, b);
    }

    // mu-law cannot fit 15 s into one frame; Codec2 must.
    #[cfg(not(feature = "codec2"))]
    #[test]
    fn mulaw_refuses_a_full_15s_note() {
        assert!(encode_note(&sine(MAX_SAMPLES)).is_none());
    }

    #[cfg(feature = "codec2")]
    #[test]
    fn codec2_fits_15s_in_one_frame() {
        let blob = encode_note(&sine(MAX_SAMPLES)).expect("15 s must fit");
        assert!(blob.len() <= MAX_NOTE_BYTES);
        let pcm = decode_note(&blob).unwrap();
        assert_eq!(pcm.len(), MAX_SAMPLES);
    }
}