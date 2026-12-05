use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::env;
use std::fs;
use std::io;
use std::os::unix::net::UnixDatagram;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

const RUST_IPC_SOCK: &str = "/run/venice-radio/rust_bus.sock";
const WEB_BIN_TMP: &str = "/usr/share/icecast2/web/.np.bin.tmp";
const WEB_BIN_OUT: &str = "/usr/share/icecast2/web/np.bin";
const MIN_HMAC_KEY_BYTES: usize = 32;

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NowPlayingBeacon {
    pub magic: [u8; 2],
    pub ver_type: u8,
    pub flags: u8,
    pub station_id: [u8; 2],
    pub catalog_rev: [u8; 2],
    pub content_hash: [u8; 8],
    pub issued_at: [u8; 4],
    pub expires_at: [u8; 4],
    pub label: [u8; 24],
    pub auth_tag: [u8; 16],
}

impl NowPlayingBeacon {
    /// Parse and authenticate a fixed-width beacon without casting untrusted
    /// network bytes to a Rust struct (which could create alignment/UB issues).
    pub fn from_bytes_verified(
        buf: &[u8; 64],
        shared_secret: &[u8],
    ) -> Result<Self, &'static str> {
        if &buf[0..2] != b"VT" || buf[2] != 0x11 {
            return Err("invalid magic or version");
        }
        if shared_secret.len() < MIN_HMAC_KEY_BYTES {
            return Err("HMAC key must be at least 32 bytes");
        }

        let mut mac =
            HmacSha256::new_from_slice(shared_secret).map_err(|_| "key error")?;
        mac.update(&buf[0..48]);
        let expected = mac.finalize().into_bytes();
        if expected[0..16].ct_eq(&buf[48..64]).unwrap_u8() != 1 {
            return Err("auth tag mismatch");
        }

        let expires_at = u32::from_be_bytes([buf[20], buf[21], buf[22], buf[23]]) as u64;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "clock error")?
            .as_secs();
        if now > expires_at {
            return Err("envelope expired");
        }

        Ok(Self {
            magic: [buf[0], buf[1]],
            ver_type: buf[2],
            flags: buf[3],
            station_id: [buf[4], buf[5]],
            catalog_rev: [buf[6], buf[7]],
            content_hash: buf[8..16].try_into().map_err(|_| "invalid content hash")?,
            issued_at: buf[16..20].try_into().map_err(|_| "invalid issue time")?,
            expires_at: buf[20..24].try_into().map_err(|_| "invalid expiry time")?,
            label: buf[24..48].try_into().map_err(|_| "invalid label")?,
            auth_tag: buf[48..64].try_into().map_err(|_| "invalid auth tag")?,
        })
    }

    pub fn label_str(&self) -> &str {
        let end = self.label.iter().position(|&b| b == 0).unwrap_or(24);
        std::str::from_utf8(&self.label[..end]).unwrap_or("Venice Tag Radio")
    }
}

/// Load a provisioned key from hex-encoded VENICE_BEACON_HMAC_KEY_HEX.
/// No development/default key is embedded in the binary.
fn load_shared_secret() -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let encoded = env::var("VENICE_BEACON_HMAC_KEY_HEX").map_err(|_| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "VENICE_BEACON_HMAC_KEY_HEX is required",
        )
    })?;
    decode_hex_key(&encoded)
}

fn decode_hex_key(encoded: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    if encoded.len() % 2 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "HMAC key hex must have even length",
        )
        .into());
    }

    let mut key = Vec::with_capacity(encoded.len() / 2);
    for pair in encoded.as_bytes().chunks_exact(2) {
        let text = std::str::from_utf8(pair)?;
        key.push(u8::from_str_radix(text, 16)?);
    }
    if key.len() < MIN_HMAC_KEY_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "HMAC key must decode to at least 32 bytes",
        )
        .into());
    }
    Ok(key)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let shared_secret = load_shared_secret()?;

    if Path::new(RUST_IPC_SOCK).exists() {
        fs::remove_file(RUST_IPC_SOCK)?;
    }
    let sock = UnixDatagram::bind(RUST_IPC_SOCK)?;
    let mut buf = [0u8; 64];

    loop {
        let (len, _) = sock.recv_from(&mut buf)?;
        if len != 64 {
            continue;
        }

        match NowPlayingBeacon::from_bytes_verified(&buf, &shared_secret) {
            Ok(beacon) => {
                let rev = u16::from_be_bytes(beacon.catalog_rev);
                let station = u16::from_be_bytes(beacon.station_id);
                println!(
                    "[RUST-BUS] Verified station=0x{:04X} rev={} label='{}'",
                    station,
                    rev,
                    beacon.label_str()
                );

                if fs::write(WEB_BIN_TMP, &buf).is_ok() {
                    let _ = fs::rename(WEB_BIN_TMP, WEB_BIN_OUT);
                }
            }
            Err(e) => eprintln!("[RUST-BUS] Dropped packet: {}", e),
        }
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    const TEST_KEY: [u8; 32] = [0x5A; 32];

    fn beacon_bytes(key: &[u8], expires_at: u32) -> [u8; 64] {
        let mut bytes = [0u8; 64];
        bytes[0..2].copy_from_slice(b"VT");
        bytes[2] = 0x11;
        bytes[4..6].copy_from_slice(&7u16.to_be_bytes());
        bytes[6..8].copy_from_slice(&9u16.to_be_bytes());
        bytes[16..20].copy_from_slice(&1u32.to_be_bytes());
        bytes[20..24].copy_from_slice(&expires_at.to_be_bytes());
        let label = b"Venice Test Radio";
        bytes[24..24 + label.len()].copy_from_slice(label);
        let mut mac = HmacSha256::new_from_slice(key).unwrap();
        mac.update(&bytes[0..48]);
        let tag = mac.finalize().into_bytes();
        bytes[48..64].copy_from_slice(&tag[..16]);
        bytes
    }

    fn future_expiry() -> u32 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32
            + 60
    }

    #[test]
    fn decodes_a_32_byte_hex_key() {
        let encoded = "5a".repeat(32);
        assert_eq!(decode_hex_key(&encoded).unwrap(), TEST_KEY);
    }

    #[test]
    fn rejects_short_odd_and_non_hex_keys() {
        assert!(decode_hex_key("5a").is_err());
        assert!(decode_hex_key("5").is_err());
        assert!(decode_hex_key(&"zz".repeat(32)).is_err());
    }

    #[test]
    fn accepts_valid_beacon_and_decodes_fields() {
        let bytes = beacon_bytes(&TEST_KEY, future_expiry());
        let beacon = NowPlayingBeacon::from_bytes_verified(&bytes, &TEST_KEY).unwrap();
        assert_eq!(beacon.magic, *b"VT");
        assert_eq!(beacon.station_id, 7u16.to_be_bytes());
        assert_eq!(beacon.catalog_rev, 9u16.to_be_bytes());
        assert_eq!(beacon.label_str(), "Venice Test Radio");
    }

    #[test]
    fn rejects_short_hmac_key() {
        let bytes = beacon_bytes(&TEST_KEY, future_expiry());
        assert_eq!(
            NowPlayingBeacon::from_bytes_verified(&bytes, &[1; 16]),
            Err("HMAC key must be at least 32 bytes")
        );
    }

    #[test]
    fn rejects_invalid_authentication_tag() {
        let mut bytes = beacon_bytes(&TEST_KEY, future_expiry());
        bytes[48] ^= 0x80;
        assert_eq!(
            NowPlayingBeacon::from_bytes_verified(&bytes, &TEST_KEY),
            Err("auth tag mismatch")
        );
    }

    #[test]
    fn rejects_expired_beacon() {
        let bytes = beacon_bytes(&TEST_KEY, 1);
        assert_eq!(
            NowPlayingBeacon::from_bytes_verified(&bytes, &TEST_KEY),
            Err("envelope expired")
        );
    }

    #[test]
    fn rejects_wrong_magic_and_version() {
        let mut bytes = beacon_bytes(&TEST_KEY, future_expiry());
        bytes[0] = b'X';
        assert_eq!(
            NowPlayingBeacon::from_bytes_verified(&bytes, &TEST_KEY),
            Err("invalid magic or version")
        );

        let mut bytes = beacon_bytes(&TEST_KEY, future_expiry());
        bytes[2] = 0x12;
        assert_eq!(
            NowPlayingBeacon::from_bytes_verified(&bytes, &TEST_KEY),
            Err("invalid magic or version")
        );
    }
}
