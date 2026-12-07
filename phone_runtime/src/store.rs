// core/src/store.rs
// Store-and-forward storage: one file per frame, no database.
//
// File name = <id hex>_<type>_<arrival number>_<expires>, so the whole index loads from a
// directory listing without opening any file. "Newest first" uses the arrival number, so no
// clock is needed. Writes go to a .tmp file and are renamed into place, so a crash never leaves
// a half-written frame. With no directory (tests) frames live in memory.

use crate::mesh::{now_secs, T_SOS, T_SOSB};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy)]
struct Meta {
    ftype: u8,
    seq: u32,
    expires: i64,
}

#[derive(Default)]
pub struct Store {
    dir: Option<PathBuf>,
    index: HashMap<u64, Meta>,
    mem: HashMap<u64, Vec<u8>>, // used only when there is no directory
    next_seq: u32,
}

fn parse_name(n: &str) -> Option<(u64, Meta)> {
    let mut it = n.split('_');
    let id = u64::from_str_radix(it.next()?, 16).ok()?;
    let ftype = it.next()?.parse().ok()?;
    let seq = it.next()?.parse().ok()?;
    let expires = it.next()?.parse().ok()?;
    if it.next().is_some() {
        return None;
    }
    Some((id, Meta { ftype, seq, expires }))
}

impl Store {
    /// Opens (or creates) the directory and indexes what is already there.
    /// Anything in it that is not a frame file, such as a leftover .tmp, is deleted.
    pub fn open(dir: &Path) -> Store {
        let _ = fs::create_dir_all(dir);
        let mut s = Store { dir: Some(dir.to_path_buf()), ..Default::default() };
        if let Ok(rd) = fs::read_dir(dir) {
            for e in rd.flatten() {
                match parse_name(&e.file_name().to_string_lossy()) {
                    Some((id, m)) => {
                        s.index.insert(id, m);
                    }
                    None => {
                        let _ = fs::remove_file(e.path());
                    }
                }
            }
        }
        s.next_seq = s.index.values().map(|m| m.seq).max().map_or(0, |m| m.wrapping_add(1));
        s.purge();
        s
    }

    fn path(&self, id: u64, m: &Meta) -> Option<PathBuf> {
        self.dir
            .as_ref()
            .map(|d| d.join(format!("{:016x}_{}_{}_{}", id, m.ftype, m.seq, m.expires)))
    }

    /// Keeps a frame for `keep_secs`. A frame that is already stored is left alone.
    pub fn put(&mut self, id: u64, ftype: u8, keep_secs: i64, frame: &[u8]) {
        if self.index.contains_key(&id) {
            return;
        }
        let m = Meta { ftype, seq: self.next_seq, expires: now_secs() + keep_secs };
        match self.path(id, &m) {
            Some(p) => {
                let tmp = p.with_extension("tmp");
                if fs::write(&tmp, frame).and_then(|_| fs::rename(&tmp, &p)).is_err() {
                    let _ = fs::remove_file(&tmp);
                    return;
                }
            }
            None => {
                self.mem.insert(id, frame.to_vec());
            }
        }
        self.index.insert(id, m);
        self.next_seq = self.next_seq.wrapping_add(1);
    }

    pub fn has(&self, id: u64) -> bool {
        self.index.contains_key(&id)
    }

    pub fn get(&self, id: u64) -> Option<Vec<u8>> {
        let m = self.index.get(&id)?;
        if m.expires <= now_secs() {
            return None;
        }
        match self.path(id, m) {
            Some(p) => fs::read(p).ok(),
            None => self.mem.get(&id).cloned(),
        }
    }

    /// Unexpired ids: SOS first, then most recently arrived first.
    pub fn ids(&self, limit: usize) -> Vec<u64> {
        let now = now_secs();
        let mut v: Vec<(u64, Meta)> = self
            .index
            .iter()
            .filter(|(_, m)| m.expires > now)
            .map(|(i, m)| (*i, *m))
            .collect();
        v.sort_by_key(|(_, m)| (std::cmp::Reverse(matches!(m.ftype, T_SOS | T_SOSB)), std::cmp::Reverse(m.seq)));
        v.into_iter().take(limit).map(|(i, _)| i).collect()
    }

    /// Deletes expired frames.
    pub fn purge(&mut self) {
        let now = now_secs();
        let dead: Vec<u64> = self
            .index
            .iter()
            .filter(|(_, m)| m.expires <= now)
            .map(|(i, _)| *i)
            .collect();
        for id in dead {
            if let Some(m) = self.index.remove(&id) {
                if let Some(p) = self.path(id, &m) {
                    let _ = fs::remove_file(p);
                }
                self.mem.remove(&id);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mesh::{rand_u64, T_MSG};

    fn tmp() -> PathBuf {
        std::env::temp_dir().join(format!("clown_store_{:x}", rand_u64()))
    }

    #[test]
    fn sos_first_then_most_recent() {
        let mut s = Store::default();
        s.put(1, T_MSG, 3600, b"a");
        s.put(2, T_MSG, 3600, b"b");
        s.put(3, T_SOS, 3600, b"c"); // arrived last, but SOS comes first anyway
        s.put(4, T_MSG, 3600, b"d");
        assert_eq!(s.ids(10), vec![3, 4, 2, 1]);
        assert_eq!(s.ids(1), vec![3]);
        assert_eq!(s.get(2).unwrap(), b"b");
    }

    #[test]
    fn plain_and_structured_sos_both_precede_newest_first_messages() {
        let mut s = Store::default();
        s.put(1, T_MSG, 3600, b"old");
        s.put(2, T_SOSB, 3600, b"structured");
        s.put(3, T_MSG, 3600, b"new");
        s.put(4, T_SOS, 3600, b"plain");
        assert_eq!(s.ids(10), vec![4, 2, 3, 1]);
    }

    #[test]
    fn one_file_per_frame_survives_reopen_and_keeps_arrival_order() {
        let dir = tmp();
        let mut s = Store::open(&dir);
        s.put(0xABCD, T_MSG, 3600, b"hello");
        s.put(0xABCD, T_MSG, 3600, b"ignored duplicate");
        s.put(0xBEEF, T_MSG, 3600, b"second");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
        drop(s);
        let mut s = Store::open(&dir);
        assert!(s.has(0xABCD));
        assert_eq!(s.get(0xABCD).unwrap(), b"hello");
        s.put(0xCAFE, T_MSG, 3600, b"third"); // numbering carries on after a restart
        assert_eq!(s.ids(10), vec![0xCAFE, 0xBEEF, 0xABCD]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn expired_frames_are_hidden_and_their_files_deleted() {
        let dir = tmp();
        let mut s = Store::open(&dir);
        s.put(1, T_MSG, -10, b"old"); // already expired
        s.put(2, T_MSG, 3600, b"new");
        assert_eq!(s.ids(10), vec![2]);
        assert!(s.get(1).is_none());
        s.purge();
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        let _ = fs::remove_dir_all(&dir);
    }
}
