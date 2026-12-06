use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EventRecord {
    pub sequence: u64,
    pub event_id: String,
    pub event_type: String,
    pub payload_hash: String,
    pub created_at_unix_ms: u128,
    pub payload: Value,
}

struct State {
    journal: File,
    next_sequence: u64,
}

pub struct Outbox {
    journal_path: PathBuf,
    cursor_dir: PathBuf,
    state: Mutex<State>,
}

impl Outbox {
    pub fn open(journal_path: impl Into<PathBuf>) -> io::Result<Self> {
        let journal_path = journal_path.into();
        let parent = journal_path.parent().unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;
        let mut next_sequence = 1u64;
        if journal_path.exists() {
            let file = File::open(&journal_path)?;
            for line in BufReader::new(file).lines() {
                let line = line?;
                if line.trim().is_empty() { continue; }
                let record: EventRecord = serde_json::from_str(&line)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("invalid outbox journal record: {e}")))?;
                next_sequence = record.sequence.checked_add(1)
                    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "outbox sequence exhausted"))?;
            }
        }
        let journal = OpenOptions::new().create(true).append(true).open(&journal_path)?;
        let cursor_dir = parent.join("cursors");
        fs::create_dir_all(&cursor_dir)?;
        Ok(Self { journal_path, cursor_dir, state: Mutex::new(State { journal, next_sequence }) })
    }

    pub fn append(&self, payload: &str) -> io::Result<EventRecord> {
        let value: Value = serde_json::from_str(payload)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("event payload is not valid JSON: {e}")))?;
        let event_type = value.get("type").and_then(Value::as_str).unwrap_or("unknown").to_owned();
        let digest = Sha256::digest(payload.as_bytes());
        let payload_hash = digest.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let mut state = self.state.lock().map_err(|_| io::Error::other("outbox lock poisoned"))?;
        let sequence = state.next_sequence;
        let event_id = format!("vr-{sequence}-{:.16}", payload_hash);
        let record = EventRecord {
            sequence,
            event_id,
            event_type,
            payload_hash,
            created_at_unix_ms: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_millis(),
            payload: value,
        };
        let mut line = serde_json::to_vec(&record)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        line.push(b'\n');
        state.journal.write_all(&line)?;
        state.journal.sync_data()?;
        state.next_sequence = sequence.checked_add(1)
            .ok_or_else(|| io::Error::new(io::ErrorKind::Other, "outbox sequence exhausted"))?;
        Ok(record)
    }

    pub fn read_after(&self, sequence: u64, limit: usize) -> io::Result<Vec<EventRecord>> {
        let file = File::open(&self.journal_path)?;
        let mut records = Vec::new();
        for line in BufReader::new(file).lines() {
            let line = line?;
            if line.trim().is_empty() { continue; }
            let record: EventRecord = serde_json::from_str(&line)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            if record.sequence > sequence {
                records.push(record);
                if records.len() >= limit.max(1) { break; }
            }
        }
        Ok(records)
    }

    pub fn cursor(&self, adapter: &str) -> io::Result<u64> {
        let path = self.cursor_path(adapter)?;
        match fs::read_to_string(path) {
            Ok(value) => value.trim().parse::<u64>()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(0),
            Err(e) => Err(e),
        }
    }

    pub fn acknowledge(&self, adapter: &str, sequence: u64) -> io::Result<()> {
        let path = self.cursor_path(adapter)?;
        let current = self.cursor(adapter)?;
        if sequence < current {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "adapter cursor cannot move backwards"));
        }
        let latest = {
            let state = self.state.lock().map_err(|_| io::Error::other("outbox lock poisoned"))?;
            state.next_sequence.saturating_sub(1)
        };
        if sequence > latest {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "cannot acknowledge an event that has not been appended"));
        }
        let temp = path.with_extension("tmp");
        let mut file = File::create(&temp)?;
        writeln!(file, "{sequence}")?;
        file.sync_all()?;
        fs::rename(&temp, &path)?;
        if let Some(parent) = path.parent() {
            if let Ok(dir) = File::open(parent) { let _ = dir.sync_all(); }
        }
        Ok(())
    }

    fn cursor_path(&self, adapter: &str) -> io::Result<PathBuf> {
        if adapter.is_empty() || adapter.len() > 64 ||
            !adapter.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid adapter name"));
        }
        Ok(self.cursor_dir.join(format!("{adapter}.seq")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_dir(label: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "venice-outbox-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn appends_stable_records_and_recovers_sequence_after_restart() {
        let dir = test_dir("restart");
        let path = dir.join("events.jsonl");
        let first_id;
        {
            let outbox = Outbox::open(&path).unwrap();
            let first = outbox.append(r#"{"type":"beacon","station_id":7}"#).unwrap();
            assert_eq!(first.sequence, 1);
            assert_eq!(first.event_type, "beacon");
            first_id = first.event_id;
        }
        {
            let outbox = Outbox::open(&path).unwrap();
            let second = outbox.append(r#"{"type":"fm_gate","armed":false}"#).unwrap();
            assert_eq!(second.sequence, 2);
            assert_ne!(first_id, second.event_id);
            assert_eq!(outbox.read_after(1, 10).unwrap().len(), 1);
        }
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn adapter_cursors_are_independent_monotonic_and_durable() {
        let dir = test_dir("cursor");
        let path = dir.join("events.jsonl");
        {
            let outbox = Outbox::open(&path).unwrap();
            outbox.append(r#"{"type":"beacon"}"#).unwrap();
            outbox.append(r#"{"type":"spectrum"}"#).unwrap();
            outbox.acknowledge("matrix", 1).unwrap();
            outbox.acknowledge("briar", 2).unwrap();
            assert_eq!(outbox.cursor("matrix").unwrap(), 1);
            assert_eq!(outbox.cursor("briar").unwrap(), 2);
            assert!(outbox.acknowledge("matrix", 0).is_err());
            assert!(outbox.acknowledge("matrix", 3).is_err());
            assert!(outbox.acknowledge("../matrix", 1).is_err());
        }
        let outbox = Outbox::open(&path).unwrap();
        assert_eq!(outbox.cursor("matrix").unwrap(), 1);
        assert_eq!(outbox.cursor("briar").unwrap(), 2);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn rejects_invalid_payload_and_corrupt_journal() {
        let dir = test_dir("invalid");
        let path = dir.join("events.jsonl");
        let outbox = Outbox::open(&path).unwrap();
        assert!(outbox.append("not-json").is_err());
        drop(outbox);
        fs::write(&path, "corrupt\n").unwrap();
        assert!(Outbox::open(&path).is_err());
        let _ = fs::remove_dir_all(dir);
    }
}
