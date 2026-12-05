use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::fs;
use std::os::unix::net::UnixDatagram;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

const SHARED_SECRET: &[u8] = b"venice-tag-binary-secret-key";
const RUST_IPC_SOCK: &str = "/run/venice-radio/rust_bus.sock";
const WEB_BIN_TMP: &str = "/usr/share/icecast2/web/.np.bin.tmp";
const WEB_BIN_OUT: &str = "/usr/share/icecast2/web/np.bin";

#[repr(C, packed)]
#[derive(Clone, Copy)]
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
    pub fn from_bytes_verified(buf: &[u8; 64]) -> Result<&Self, &'static str> {
        if &buf[0..2] != b"VT" || buf[2] != 0x11 {
            return Err("invalid magic or version");
        }

        let mut mac = HmacSha256::new_from_slice(SHARED_SECRET).map_err(|_| "key error")?;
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

        let ptr = buf.as_ptr() as *const NowPlayingBeacon;
        Ok(unsafe { &*ptr })
    }

    pub fn label_str(&self) -> &str {
        let end = self.label.iter().position(|&b| b == 0).unwrap_or(24);
        std::str::from_utf8(&self.label[..end]).unwrap_or("Venice Tag Radio")
    }
}

fn main() -> std::io::Result<()> {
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

        match NowPlayingBeacon::from_bytes_verified(&buf) {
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
