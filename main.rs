use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::env;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::os::unix::net::UnixDatagram;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

const RUST_IPC_SOCK: &str = "/run/venice-radio/rust_bus.sock";
const WEB_BIN_TMP: &str = "/usr/share/icecast2/web/.np.bin.tmp";
const WEB_BIN_OUT: &str = "/usr/share/icecast2/web/np.bin";
const MIN_HMAC_KEY_BYTES: usize = 32;
const TELEMETRY_SOCK: &str = "/run/venice-radio/telemetry.sock";
const EVENTS_SOCK: &str = "/run/venice-radio/events.sock";
const EVENT_JOURNAL: &str = "/var/lib/venice-radio/events.jsonl";
type EventHub = Arc<Mutex<Vec<mpsc::Sender<String>>>>;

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


fn publish_event(hub: &EventHub, payload: String) {
    // Append before fan-out: an event is not acknowledged to live subscribers
    // until the local journal write has completed.
    if let Some(parent) = Path::new(EVENT_JOURNAL).parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(mut journal) = fs::OpenOptions::new().create(true).append(true).open(EVENT_JOURNAL) {
        let record = format!("{}\\n", payload);
        if journal.write_all(record.as_bytes()).is_err() {
            eprintln!("[RUST-BUS] WARNING: event journal append failed");
        } else if journal.sync_data().is_err() {
            eprintln!("[RUST-BUS] WARNING: event journal sync failed");
        }
    } else {
        eprintln!("[RUST-BUS] WARNING: event journal unavailable");
    }
    if let Ok(mut subscribers) = hub.lock() {
        subscribers.retain(|tx| tx.send(payload.clone()).is_ok());
    }
}

fn json_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 8);
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

fn write_response(stream: &mut UnixStream, status: &str, content_type: &str, body: &str) {
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body.as_bytes());
    let _ = stream.flush();
}

fn handle_http(mut stream: UnixStream, hub: EventHub) -> io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(20)))?;
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut request_line = String::new();
    reader.read_line(&mut request_line)?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");
    let mut content_length = 0usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse().unwrap_or(0);
            }
        }
    }

    if method == "GET" && path == "/events" {
        stream.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\nAccess-Control-Allow-Origin: *\r\nX-Accel-Buffering: no\r\n\r\n",
        )?;
        stream.flush()?;
        let (tx, rx) = mpsc::channel();
        if let Ok(mut subscribers) = hub.lock() {
            subscribers.push(tx);
        }
        loop {
            match rx.recv_timeout(Duration::from_secs(15)) {
                Ok(event) => {
                    if stream.write_all(format!("data: {event}\n\n").as_bytes()).is_err() {
                        break;
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if stream.write_all(b": keepalive\n\n").is_err() {
                        break;
                    }
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
            if stream.flush().is_err() {
                break;
            }
        }
        return Ok(());
    }

    if method == "GET" && path == "/health" {
        write_response(&mut stream, "200 OK", "application/json", r#"{"status":"ok","events":"sse"}"#);
        return Ok(());
    }

    // Only local services may submit AI captions. Public clients can read telemetry.
    if method == "POST" && path == "/commentary" {
        if content_length == 0 || content_length > 2000 {
            write_response(&mut stream, "413 Payload Too Large", "text/plain", "commentary must be 1-2000 bytes");
            return Ok(());
        }
        let mut body = vec![0u8; content_length];
        reader.read_exact(&mut body)?;
        let caption = String::from_utf8_lossy(&body).trim().to_owned();
        if caption.is_empty() {
            write_response(&mut stream, "400 Bad Request", "text/plain", "empty commentary");
            return Ok(());
        }
        let event = format!(r#"{{"type":"commentary","text":"{}"}}"#, json_escape(&caption));
        publish_event(&hub, event);
        write_response(&mut stream, "202 Accepted", "application/json", r#"{"accepted":true}"#);
        return Ok(());
    }

    write_response(&mut stream, "404 Not Found", "text/plain", "not found");
    Ok(())
}

fn start_event_server(hub: EventHub) -> io::Result<()> {
    if Path::new(EVENTS_SOCK).exists() {
        fs::remove_file(EVENTS_SOCK)?;
    }
    let listener = UnixListener::bind(EVENTS_SOCK)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(EVENTS_SOCK, fs::Permissions::from_mode(0o660))?;
    }
    thread::spawn(move || {
        println!("[RUST-BUS] SSE available through local Unix socket {EVENTS_SOCK}");
        for incoming in listener.incoming() {
            match incoming {
                Ok(stream) => {
                    let client_hub = Arc::clone(&hub);
                    thread::spawn(move || {
                        if let Err(err) = handle_http(stream, client_hub) {
                            eprintln!("[RUST-BUS] local HTTP client ended: {err}");
                        }
                    });
                }
                Err(err) => eprintln!("[RUST-BUS] local HTTP accept error: {err}"),
            }
        }
    });
    Ok(())
}

fn start_telemetry_socket(hub: EventHub) -> io::Result<()> {
    if Path::new(TELEMETRY_SOCK).exists() {
        fs::remove_file(TELEMETRY_SOCK)?;
    }
    let socket = UnixDatagram::bind(TELEMETRY_SOCK)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(TELEMETRY_SOCK, fs::Permissions::from_mode(0o660))?;
    }
    thread::spawn(move || {
        let mut buf = [0u8; 2048];
        loop {
            match socket.recv(&mut buf) {
                Ok(len) if len > 1 && buf[0] == b'{' && buf[len - 1] == b'}' => {
                    let payload = String::from_utf8_lossy(&buf[..len]).to_string();
                    if !payload.chars().any(|ch| ch.is_control()) {
                        publish_event(&hub, payload);
                    }
                }
                Ok(_) => eprintln!("[RUST-BUS] Dropped malformed telemetry datagram"),
                Err(err) => eprintln!("[RUST-BUS] Telemetry socket error: {err}"),
            }
        }
    });
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let shared_secret = load_shared_secret()?;
    fs::create_dir_all("/run/venice-radio")?;
    let events: EventHub = Arc::new(Mutex::new(Vec::new()));
    start_event_server(Arc::clone(&events))?;
    start_telemetry_socket(Arc::clone(&events))?;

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
                let label = json_escape(beacon.label_str());
                let hash_hex = beacon.content_hash.iter().map(|b| format!("{b:02x}")).collect::<String>();
                publish_event(&events, format!(
                    r#"{{"type":"beacon","station_id":{},"revision":{},"label":"{}","hash":"{}","verified":true,"rssi_dbm":null,"received_at":{}}}"#,
                    station, rev, label, hash_hex,
                    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
                ));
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
    fn json_escaping_prevents_line_injection() {
        assert_eq!(json_escape("line\nfeed\"quoted\"\\path"), "line\\nfeed\\\"quoted\\\"\\\\path");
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
