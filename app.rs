// core/src/app.rs
// Identity, contacts, messages, SOS and delivery receipts, shared by Android and iPhone.
//
// Storage is plain-text append-only logs, no database. Lines are tab-separated with \\, \n and \t
// escaped, so a crash can only lose the last line. The logs are rewritten compactly at startup.
//   me             user id and name
//   origin         south-west corner of the service area, for SOS beacon positions ("lat,lon")
//   contacts.log   id <tab> name
//   messages.log   M lines (a message) and D lines (a delivery receipt for a message id)
//   sos.log        one SOS per line
//   voice/<id>.bin one voice-note blob per file

use crate::mesh::{
    build, now_ms, parse, rand_u64, FLAG_NAMED, LORA_SOS_SRC, T_ACK, T_MSG, T_SOS, T_SOSB, T_VNOTE, TTL,
};
use crate::voice::MAX_NOTE_BYTES;
use lora_link::beacon::{self, Beacon, Code, Flags, Kind, Origin, Packet};
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

const MAX_MSGS: usize = 3000;
const MAX_SOS: usize = 200;
const THREAD_VIEW: usize = 200; // messages sent to the UI per conversation
const MAX_TEXT: usize = 300;
const MAX_NAME: usize = 24;
const SOSB_KEY: u64 = 1 << 62; // structured SOS are keyed by their 24-bit event id, so every copy matches

pub struct Contact {
    pub id: u32,
    pub name: String,
}

pub struct Msg {
    pub id: u64,
    pub peer: u32,
    pub mine: bool,
    pub text: String,
    pub time: i64,
    pub delivered: bool,
    pub voice_ms: u16, // 0 = text message
}

/// What a structured SOS adds to a plain one.
#[derive(Clone)]
pub struct SosInfo {
    pub code: u8,  // 0 none, 1 trapped, 2 medical, 3 fire, 4 flood, 5 unsafe, 6 safe, 7 other
    pub flags: u8, // 4 medical, 2 can move, 1 group
    pub stale_min: u16,
    pub pos: Option<(f64, f64)>, // lat, lon; None until the service-area origin is set
}

pub struct Sos {
    pub id: u64,
    pub name: String,
    pub text: String,
    pub time: i64,
    pub hops: u8,
    pub mine: bool,
    pub info: Option<SosInfo>,
}

/// Everything the user (or the phone's location service) supplies for a structured SOS.
pub struct SosParams {
    pub lat: f64,
    pub lon: f64,
    pub accuracy_m: f64,
    pub age_min: u8, // how old the location fix is, in minutes
    pub code: u8,
    pub flags: u8,
    pub stale_min: u32, // how long the marker should stay up
}

#[derive(Default)]
pub struct App {
    dir: Option<PathBuf>,
    pub my_id: u32,
    pub name: String,
    pub(crate) contacts: Vec<Contact>,
    pub(crate) msgs: Vec<Msg>,
    pub(crate) sos: Vec<Sos>,
    pub changed: bool, // set whenever anything the UI shows has changed
    counter: u32,      // low 24 bits of the next message id; starts at a random number
    told: HashSet<u32>, // contacts who have acknowledged something, so they know our name
    origin: Option<Origin>,
}

// ---------------------------------------------------------------- small helpers

fn now() -> i64 {
    now_ms() as i64
}

fn clean(s: &str, max: usize) -> String {
    s.chars().filter(|c| *c != '\0').take(max).collect()
}

fn esc(s: &str) -> String {
    s.replace('\\', "\\\\").replace('\n', "\\n").replace('\t', "\\t").replace('\r', "\\r")
}

fn unesc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match it.next() {
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some('r') => out.push('\r'),
            Some(o) => out.push(o),
            None => {}
        }
    }
    out
}

fn jesc(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o
}

fn arr<I: Iterator<Item = String>>(items: I) -> String {
    format!("[{}]", items.collect::<Vec<_>>().join(","))
}

/// 0xA1B2C3D4 -> "A1B2-C3D4"
pub fn code_of(id: u32) -> String {
    let s = format!("{:08X}", id);
    format!("{}-{}", &s[..4], &s[4..])
}

pub fn parse_code(s: &str) -> Option<u32> {
    let h: String = s.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
    if h.len() == 8 {
        u32::from_str_radix(&h, 16).ok()
    } else {
        None
    }
}

// A payload starts with the sender's name and a NUL byte only when the NAMED flag is set.
fn split_name(flags: u8, p: &[u8]) -> (String, &[u8]) {
    if flags & FLAG_NAMED != 0 {
        if let Some(i) = p.iter().position(|b| *b == 0) {
            return (String::from_utf8_lossy(&p[..i]).into_owned(), &p[i + 1..]);
        }
    }
    (String::new(), p)
}

// Voice-note body: duration ms (u16 BE), then the codec blob.
fn split_voice(p: &[u8]) -> Option<(u16, &[u8])> {
    if p.len() < 3 {
        return None;
    }
    let blob = &p[2..];
    if blob.len() > MAX_NOTE_BYTES {
        return None;
    }
    Some((u16::from_be_bytes([p[0], p[1]]), blob))
}

fn code_from(i: u8) -> Code {
    match i {
        1 => Code::Trapped,
        2 => Code::Medical,
        3 => Code::Fire,
        4 => Code::Flood,
        5 => Code::Unsafe,
        6 => Code::Safe,
        7 => Code::Other,
        _ => Code::None,
    }
}

fn code_idx(c: Code) -> u8 {
    match c {
        Code::None => 0,
        Code::Trapped => 1,
        Code::Medical => 2,
        Code::Fire => 3,
        Code::Flood => 4,
        Code::Unsafe => 5,
        Code::Safe => 6,
        Code::Other => 7,
    }
}

fn flag_bits(f: Flags) -> u8 {
    ((f.medical as u8) << 2) | ((f.can_move as u8) << 1) | f.group as u8
}

fn m_line(m: &Msg) -> String {
    format!(
        "M\t{}\t{}\t{}\t{}\t{}\t{}\n",
        m.id, m.peer, m.mine as u8, m.time, m.voice_ms, esc(&m.text)
    )
}

fn sos_line(s: &Sos) -> String {
    let extra = match &s.info {
        Some(i) => {
            let (lat, lon) = match i.pos {
                Some((a, b)) => (a.to_string(), b.to_string()),
                None => ("-".to_string(), "-".to_string()),
            };
            format!("{}\t{}\t{}\t{}\t{}", i.code, i.flags, i.stale_min, lat, lon)
        }
        None => "-\t-\t-\t-\t-".to_string(),
    };
    format!(
        "{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
        s.id, s.time, s.hops, s.mine as u8, esc(&s.name), esc(&s.text), extra
    )
}

// ---------------------------------------------------------------- the app

impl App {
    /// Opens the data directory (creating it and a user id on first launch) and replays the logs.
    pub fn open(dir: &Path) -> App {
        let _ = fs::create_dir_all(dir.join("voice"));
        let mut a = App { dir: Some(dir.to_path_buf()), ..Default::default() };
        a.counter = (rand_u64() as u32) & 0xFF_FFFF;
        let me = fs::read_to_string(dir.join("me")).unwrap_or_default();
        let mut lines = me.lines();
        a.my_id = lines.next().and_then(|l| l.parse().ok()).unwrap_or(0);
        a.name = lines.next().map(unesc).unwrap_or_default();
        if a.my_id == 0 {
            a.my_id = (rand_u64() as u32).max(1);
            a.save_me();
        }
        if let Ok(s) = fs::read_to_string(dir.join("origin")) {
            if let Some((la, lo)) = s.trim().split_once(',') {
                if let (Ok(lat), Ok(lon)) = (la.parse(), lo.parse()) {
                    a.origin = Some(Origin { lat, lon });
                }
            }
        }
        a.load();
        a
    }

    fn save_me(&self) {
        if let Some(d) = &self.dir {
            let _ = fs::write(d.join("me"), format!("{}\n{}\n", self.my_id, esc(&self.name)));
        }
    }

    fn append(&self, file: &str, line: String) {
        if let Some(d) = &self.dir {
            if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(d.join(file)) {
                let _ = f.write_all(line.as_bytes());
            }
        }
    }

    fn voice_path(&self, id: u64) -> Option<PathBuf> {
        self.dir.as_ref().map(|d| d.join("voice").join(format!("{:016x}.bin", id)))
    }

    fn save_voice(&self, id: u64, blob: &[u8]) {
        if let Some(p) = self.voice_path(id) {
            let _ = fs::write(p, blob);
        }
    }

    pub fn load_voice(&self, id: u64) -> Option<Vec<u8>> {
        fs::read(self.voice_path(id)?).ok()
    }

    // ---- replay the logs, trim old history, then rewrite them compactly

    fn load(&mut self) {
        let Some(d) = self.dir.clone() else { return };
        let read = |f: &str| fs::read_to_string(d.join(f)).unwrap_or_default();

        for l in read("contacts.log").lines() {
            let mut f = l.splitn(2, '\t');
            if let (Some(id), Some(name)) = (f.next().and_then(|x| x.parse::<u32>().ok()), f.next()) {
                let name = unesc(name);
                if let Some(i) = self.contacts.iter().position(|c| c.id == id) {
                    self.contacts[i].name = name;
                } else {
                    self.contacts.push(Contact { id, name });
                }
            }
        }

        for l in read("messages.log").lines() {
            let f: Vec<&str> = l.splitn(7, '\t').collect();
            match f.as_slice() {
                ["M", id, peer, mine, time, vms, text] => {
                    if let (Ok(id), Ok(peer), Ok(time), Ok(voice_ms)) =
                        (id.parse(), peer.parse(), time.parse(), vms.parse())
                    {
                        self.msgs.push(Msg {
                            id,
                            peer,
                            mine: *mine == "1",
                            text: unesc(text),
                            time,
                            delivered: false,
                            voice_ms,
                        });
                    }
                }
                ["D", id] => {
                    if let Ok(id) = id.parse::<u64>() {
                        if let Some(m) = self.msgs.iter_mut().rev().find(|m| m.id == id) {
                            m.delivered = true;
                        }
                    }
                }
                _ => {}
            }
        }

        for l in read("sos.log").lines() {
            let f: Vec<&str> = l.split('\t').collect();
            if f.len() < 6 {
                continue;
            }
            let (Ok(id), Ok(time), Ok(hops)) = (f[0].parse::<u64>(), f[1].parse::<i64>(), f[2].parse::<u8>())
            else {
                continue;
            };
            if self.sos.iter().any(|s| s.id == id) {
                continue;
            }
            let info = (f.len() >= 11 && f[6] != "-").then(|| SosInfo {
                code: f[6].parse().unwrap_or(0),
                flags: f[7].parse().unwrap_or(0),
                stale_min: f[8].parse().unwrap_or(0),
                pos: match (f[9].parse::<f64>(), f[10].parse::<f64>()) {
                    (Ok(a), Ok(b)) => Some((a, b)),
                    _ => None,
                },
            });
            self.sos.insert(
                0,
                Sos { id, name: unesc(f[4]), text: unesc(f[5]), time, hops, mine: f[3] == "1", info },
            );
        }
        self.sos.truncate(MAX_SOS);

        if self.msgs.len() > MAX_MSGS {
            let cut = self.msgs.len() - MAX_MSGS;
            let old: Vec<u64> = self.msgs.drain(..cut).filter(|m| m.voice_ms > 0).map(|m| m.id).collect();
            for id in old {
                if let Some(p) = self.voice_path(id) {
                    let _ = fs::remove_file(p);
                }
            }
        }
        self.rewrite_all();
    }

    fn rewrite_all(&self) {
        let Some(d) = &self.dir else { return };
        let contacts: String = self.contacts.iter().map(|c| format!("{}\t{}\n", c.id, esc(&c.name))).collect();
        let msgs: String = self
            .msgs
            .iter()
            .map(|m| if m.delivered { m_line(m) + &format!("D\t{}\n", m.id) } else { m_line(m) })
            .collect();
        let sos: String = self.sos.iter().rev().map(sos_line).collect();
        let _ = fs::write(d.join("contacts.log"), contacts);
        let _ = fs::write(d.join("messages.log"), msgs);
        let _ = fs::write(d.join("sos.log"), sos);
    }

    // ---- state changes (each one is appended to its log)

    fn add_msg(&mut self, m: Msg) {
        self.append("messages.log", m_line(&m));
        self.msgs.push(m);
        self.changed = true;
    }

    fn add_sos(&mut self, s: Sos) {
        if self.sos.iter().any(|x| x.id == s.id) {
            return;
        }
        self.append("sos.log", sos_line(&s));
        self.sos.insert(0, s);
        self.sos.truncate(MAX_SOS);
        self.changed = true;
    }

    fn ensure_contact(&mut self, id: u32, name: &str) {
        if self.contacts.iter().any(|c| c.id == id) {
            return;
        }
        let name = if name.is_empty() { code_of(id) } else { name.to_string() };
        self.append("contacts.log", format!("{}\t{}\n", id, esc(&name)));
        self.contacts.push(Contact { id, name });
        self.changed = true;
    }

    fn mark_delivered(&mut self, id: u64) {
        let found = self
            .msgs
            .iter_mut()
            .rev()
            .find(|m| m.id == id && !m.delivered)
            .map(|m| m.delivered = true)
            .is_some();
        if found {
            self.append("messages.log", format!("D\t{}\n", id));
            self.changed = true;
        }
    }

    // ---- what the user can do

    pub fn set_name(&mut self, name: &str) {
        self.name = clean(name, MAX_NAME);
        self.save_me();
        self.changed = true;
    }

    /// Returns false for an id that can't be a contact (zero, or yourself).
    pub fn add_contact(&mut self, id: u32, name: &str) -> bool {
        if id == 0 || id == self.my_id {
            return false;
        }
        self.ensure_contact(id, &clean(name, MAX_NAME));
        true
    }

    /// The south-west corner of the service area, shared by every phone. Needed to send or
    /// show the positions in SOS beacons.
    pub fn set_origin(&mut self, lat: f64, lon: f64) -> bool {
        if !(-90.0..=90.0).contains(&lat) || !(-180.0..=180.0).contains(&lon) {
            return false;
        }
        self.origin = Some(Origin { lat, lon });
        if let Some(d) = &self.dir {
            let _ = fs::write(d.join("origin"), format!("{},{}", lat, lon));
        }
        self.changed = true;
        true
    }

    // A message id is the sender's user id plus a 24-bit counter that starts at a random number.
    fn next_id(&mut self) -> u64 {
        self.counter = (self.counter + 1) & 0xFF_FFFF;
        ((self.my_id as u64) << 24) | self.counter as u64
    }

    // The sender's name rides along only until this contact has acknowledged something from us.
    fn with_name(&self, peer: u32, body: &[u8]) -> (u8, Vec<u8>) {
        if self.name.is_empty() || self.told.contains(&peer) {
            return (0, body.to_vec());
        }
        let mut p = self.name.clone().into_bytes();
        p.push(0);
        p.extend_from_slice(body);
        (FLAG_NAMED, p)
    }

    /// Each of these returns the frame to hand to the mesh.
    pub fn send_text(&mut self, peer: u32, text: &str) -> Vec<u8> {
        let id = self.next_id();
        let text = clean(text, MAX_TEXT);
        let (flags, payload) = self.with_name(peer, text.as_bytes());
        let f = build(T_MSG, flags, TTL, id, peer, &payload);
        self.add_msg(Msg { id, peer, mine: true, text, time: now(), delivered: false, voice_ms: 0 });
        f
    }

    pub fn send_voice(&mut self, peer: u32, blob: &[u8], ms: u16) -> Vec<u8> {
        let id = self.next_id();
        self.save_voice(id, blob);
        let mut body = ms.to_be_bytes().to_vec();
        body.extend_from_slice(blob);
        let (flags, payload) = self.with_name(peer, &body);
        let f = build(T_VNOTE, flags, TTL, id, peer, &payload);
        self.add_msg(Msg {
            id,
            peer,
            mine: true,
            text: String::new(),
            time: now(),
            delivered: false,
            voice_ms: ms,
        });
        f
    }

    /// A plain text SOS.
    pub fn send_sos(&mut self, text: &str) -> Vec<u8> {
        let id = self.next_id();
        let text = clean(text, MAX_TEXT);
        let (flags, payload) = self.with_name(0, text.as_bytes());
        let f = build(T_SOS, flags, TTL, id, 0, &payload);
        let name = if self.name.is_empty() { code_of(self.my_id) } else { self.name.clone() };
        self.add_sos(Sos { id, name, text, time: now(), hops: 0, mine: true, info: None });
        f
    }

    /// A structured SOS: code, position and flags in a 10-byte beacon, plus an optional note.
    /// Only the beacon crosses LoRa. Returns None until the service-area origin is set, or if the
    /// position is outside the area.
    pub fn send_sos_beacon(&mut self, p: &SosParams, note: &str) -> Option<Vec<u8>> {
        let origin = self.origin?;
        let id = self.next_id();
        let event = (id & 0xFF_FFFF) as u32;
        let stale_idx = beacon::stale_bucket(p.stale_min);
        let b = Beacon {
            kind: Kind::Sos,
            code: code_from(p.code),
            id: event,
            lat: p.lat,
            lon: p.lon,
            stale_idx,
            accuracy_idx: beacon::accuracy_bucket(p.accuracy_m),
            flags: Flags { medical: p.flags & 4 != 0, can_move: p.flags & 2 != 0, group: p.flags & 1 != 0 },
            hop_budget: 3,
            age_min: p.age_min.min(31),
        };
        let bytes = b.encode(&origin).ok()?;
        let note = clean(note, MAX_TEXT);
        let (flags, rest) = self.with_name(0, note.as_bytes());
        let mut payload = bytes.to_vec();
        payload.extend_from_slice(&rest);
        let f = build(T_SOSB, flags, TTL, id, 0, &payload);
        let name = if self.name.is_empty() { code_of(self.my_id) } else { self.name.clone() };
        self.add_sos(Sos {
            id: SOSB_KEY | event as u64,
            name,
            text: note,
            time: now(),
            hops: 0,
            mine: true,
            info: Some(SosInfo {
                code: p.code & 7,
                flags: p.flags & 7,
                stale_min: beacon::STALE_MINUTES[stale_idx as usize],
                pos: Some((p.lat, p.lon)),
            }),
        });
        Some(f)
    }

    // ---- a new frame arrived from the mesh; returns frames to send back (delivery receipts)

    pub fn ingest(&mut self, f: &[u8]) -> Vec<Vec<u8>> {
        let Some(p) = parse(f) else { return vec![] };
        let mine = p.dst == self.my_id;
        match p.ftype {
            T_MSG if mine => {
                let (name, body) = split_name(p.flags, p.payload);
                self.ensure_contact(p.src, &name);
                let text = String::from_utf8_lossy(body).into_owned();
                self.add_msg(Msg {
                    id: p.id,
                    peer: p.src,
                    mine: false,
                    text,
                    time: now(),
                    delivered: false,
                    voice_ms: 0,
                });
                vec![self.ack(p.src, p.id)]
            }
            T_VNOTE if mine => {
                let (name, body) = split_name(p.flags, p.payload);
                let Some((ms, blob)) = split_voice(body) else { return vec![] };
                self.ensure_contact(p.src, &name);
                self.save_voice(p.id, blob);
                self.add_msg(Msg {
                    id: p.id,
                    peer: p.src,
                    mine: false,
                    text: String::new(),
                    time: now(),
                    delivered: false,
                    voice_ms: ms,
                });
                vec![self.ack(p.src, p.id)]
            }
            // A receipt is the 3-byte counter of the acknowledged message. One that came over LoRa
            // has no destination (dst 0): the 4-byte LoRa ack carries no addresses, so we match it
            // against our own messages by counter alone.
            T_ACK if p.payload.len() >= 3 && (mine || p.dst == 0) => {
                let counter =
                    ((p.payload[0] as u64) << 16) | ((p.payload[1] as u64) << 8) | p.payload[2] as u64;
                if mine {
                    self.told.insert(p.src);
                }
                self.mark_delivered(((self.my_id as u64) << 24) | counter);
                vec![]
            }
            T_SOS => {
                let (name, body) = split_name(p.flags, p.payload);
                let name = if name.is_empty() { code_of(p.src) } else { name };
                let text = String::from_utf8_lossy(body).into_owned();
                self.add_sos(Sos {
                    id: p.id,
                    name,
                    text,
                    time: now(),
                    hops: TTL.saturating_sub(p.ttl),
                    mine: false,
                    info: None,
                });
                vec![]
            }
            T_SOSB => {
                if p.payload.len() < beacon::BEACON_LEN {
                    return vec![];
                }
                let (b, rest) = p.payload.split_at(beacon::BEACON_LEN);
                let o = self.origin.unwrap_or(Origin { lat: 0.0, lon: 0.0 });
                let Ok(Packet::Beacon(bc)) = beacon::decode(b, &o) else { return vec![] };
                let (name, body) = split_name(p.flags, rest);
                let name = if !name.is_empty() {
                    name
                } else if p.src == LORA_SOS_SRC {
                    "LoRa beacon".to_string()
                } else {
                    code_of(p.src)
                };
                let info = SosInfo {
                    code: code_idx(bc.code),
                    flags: flag_bits(bc.flags),
                    stale_min: beacon::STALE_MINUTES[(bc.stale_idx & 7) as usize],
                    pos: self.origin.map(|_| (bc.lat, bc.lon)),
                };
                self.add_sos(Sos {
                    id: SOSB_KEY | bc.id as u64,
                    name,
                    text: String::from_utf8_lossy(body).into_owned(),
                    time: now(),
                    hops: TTL.saturating_sub(p.ttl),
                    mine: p.src == self.my_id,
                    info: Some(info),
                });
                vec![]
            }
            _ => vec![],
        }
    }

    fn ack(&mut self, to: u32, id: u64) -> Vec<u8> {
        let bytes = id.to_be_bytes();
        let new_id = self.next_id();
        build(T_ACK, 0, TTL, new_id, to, &bytes[5..])
    }

    // ---- JSON for the UI (written by hand: no serde, no extra dependency)

    pub fn me_json(&self) -> String {
        format!(
            "{{\"id\":{},\"code\":\"{}\",\"name\":\"{}\"}}",
            self.my_id,
            code_of(self.my_id),
            jesc(&self.name)
        )
    }

    pub fn contacts_json(&self) -> String {
        arr(self.contacts.iter().map(|c| {
            let last = self
                .msgs
                .iter()
                .rev()
                .find(|m| m.peer == c.id)
                .map(|m| if m.voice_ms > 0 { "Voice note" } else { m.text.as_str() })
                .unwrap_or("");
            format!(
                "{{\"id\":{},\"code\":\"{}\",\"name\":\"{}\",\"last\":\"{}\"}}",
                c.id,
                code_of(c.id),
                jesc(&c.name),
                jesc(last)
            )
        }))
    }

    pub fn thread_json(&self, peer: u32) -> String {
        let v: Vec<&Msg> = self.msgs.iter().filter(|m| m.peer == peer).collect();
        let start = v.len().saturating_sub(THREAD_VIEW);
        arr(v[start..].iter().map(|m| {
            format!(
                "{{\"id\":{},\"peer\":{},\"mine\":{},\"text\":\"{}\",\"time\":{},\"delivered\":{},\"voiceMs\":{}}}",
                m.id as i64, m.peer, m.mine, jesc(&m.text), m.time, m.delivered, m.voice_ms
            )
        }))
    }

    /// code is -1 for a plain SOS; lat and lon are null when unknown.
    pub fn sos_json(&self) -> String {
        arr(self.sos.iter().map(|s| {
            let (code, flags, stale, pos) = match &s.info {
                Some(i) => (i.code as i32, i.flags as u32, i.stale_min as u32, i.pos),
                None => (-1, 0, 0, None),
            };
            let (lat, lon) = match pos {
                Some((a, b)) => (format!("{:.6}", a), format!("{:.6}", b)),
                None => ("null".to_string(), "null".to_string()),
            };
            format!(
                "{{\"id\":{},\"name\":\"{}\",\"text\":\"{}\",\"time\":{},\"hops\":{},\"mine\":{},\"code\":{},\"flags\":{},\"stale\":{},\"lat\":{},\"lon\":{}}}",
                s.id as i64, jesc(&s.name), jesc(&s.text), s.time, s.hops, s.mine, code, flags, stale, lat, lon
            )
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mesh::LORA_ACK_SRC;

    const ORIGIN: Origin = Origin { lat: 45.30, lon: 12.20 };

    fn app(id: u32) -> App {
        App { my_id: id, ..Default::default() } // in memory, nothing on disk
    }

    fn tmp() -> PathBuf {
        std::env::temp_dir().join(format!("clown_app_{:x}", rand_u64()))
    }

    fn params(code: u8, flags: u8) -> SosParams {
        SosParams { lat: 45.4345, lon: 12.3387, accuracy_m: 12.0, age_min: 4, code, flags, stale_min: 30 }
    }

    #[test]
    fn text_gets_delivered_and_acked() {
        let (mut a, mut b) = (app(1), app(2));
        a.name = "Ann".into();
        let f = a.send_text(2, "hello\tthere\nworld");
        assert_eq!(f[1], TTL);
        let acks = b.ingest(&f);
        assert_eq!(acks.len(), 1);
        assert_eq!(acks[0].len(), 13 + 3); // a receipt is 16 bytes on the wire
        assert_eq!(b.msgs[0].text, "hello\tthere\nworld");
        assert_eq!(b.contacts[0].name, "Ann"); // an unknown sender becomes a contact
        assert!(b.contacts_json().contains("hello"));
        assert!(!a.msgs[0].delivered);
        a.ingest(&acks[0]);
        assert!(a.msgs[0].delivered);
    }

    #[test]
    fn the_name_is_sent_only_until_the_first_receipt() {
        let (mut a, mut b) = (app(1), app(2));
        a.name = "Ann".into();
        let first = a.send_text(2, "hi");
        let again = a.send_text(2, "hi again"); // no receipt yet, so the name rides along
        assert_eq!(again.len(), first.len() + "hi again".len() - "hi".len());
        let acks = b.ingest(&first);
        a.ingest(&acks[0]);
        let third = a.send_text(2, "hey");
        assert_eq!(third.len(), 13 + 3); // header + the text, no name
        b.ingest(&third);
        assert_eq!(b.contacts[0].name, "Ann"); // still knows who it is
        assert_eq!(b.msgs.last().unwrap().text, "hey");
    }

    #[test]
    fn messages_for_someone_else_are_ignored() {
        let (mut a, mut b) = (app(1), app(2));
        let f = a.send_text(3, "not for you");
        assert!(b.ingest(&f).is_empty());
        assert!(b.msgs.is_empty());
    }

    #[test]
    fn a_receipt_that_came_over_lora_has_no_addresses_and_still_marks_delivery() {
        let mut a = app(1);
        a.send_text(2, "hi");
        let counter = &a.msgs[0].id.to_be_bytes()[5..].to_vec();
        let ack = build(T_ACK, 0, TTL, ((LORA_ACK_SRC as u64) << 24) | 0x42, 0, counter);
        a.ingest(&ack);
        assert!(a.msgs[0].delivered);
    }

    #[test]
    fn a_plain_sos_is_listed_once_with_its_hop_count() {
        let (mut a, mut b) = (app(1), app(2));
        let mut f = a.send_sos("help");
        f[1] = TTL - 3; // pretend it came 3 hops
        b.ingest(&f);
        b.ingest(&f);
        assert_eq!(b.sos.len(), 1);
        assert_eq!(b.sos[0].hops, 3);
        assert_eq!(b.sos[0].text, "help");
        assert!(!b.sos[0].mine && a.sos[0].mine);
        assert!(b.sos[0].info.is_none());
    }

    #[test]
    fn a_structured_sos_carries_code_flags_and_position() {
        let (mut a, mut b) = (app(1), app(2));
        assert!(a.send_sos_beacon(&params(1, 5), "").is_none()); // no origin yet
        a.origin = Some(ORIGIN);
        b.origin = Some(ORIGIN);
        a.name = "Ann".into();
        let f = a.send_sos_beacon(&params(1, 5), "second floor").unwrap();
        b.ingest(&f);
        let s = &b.sos[0];
        assert_eq!((s.name.as_str(), s.text.as_str()), ("Ann", "second floor"));
        let i = s.info.as_ref().unwrap();
        assert_eq!((i.code, i.flags, i.stale_min), (1, 5, 30));
        let (lat, lon) = i.pos.unwrap();
        assert!((lat - 45.4345).abs() < 0.0001 && (lon - 12.3387).abs() < 0.0001);
        assert!(b.sos_json().contains("\"code\":1"));
        // The same event arriving a second time (say over LoRa as a bare beacon) is not listed twice.
        b.ingest(&build(T_SOSB, 0, TTL, 0x42, 0, &f[9..19]));
        assert_eq!(b.sos.len(), 1);
    }

    #[test]
    fn everything_survives_a_restart() {
        let dir = tmp();
        let mut a = App::open(&dir);
        let id = a.my_id;
        assert_ne!(id, 0);
        a.set_name("Ann");
        a.set_origin(45.30, 12.20);
        a.add_contact(7, "Bob\tthe\\builder");
        a.send_text(7, "line1\nline2");
        let mid = a.msgs[0].id;
        a.ingest(&build(T_ACK, 0, TTL, (7u64 << 24) | 1, id, &mid.to_be_bytes()[5..]));
        a.send_sos("help");
        a.send_sos_beacon(&params(2, 4), "bridge").unwrap();
        drop(a);

        let b = App::open(&dir);
        assert_eq!(b.my_id, id);
        assert_eq!(b.name, "Ann");
        assert_eq!(b.contacts[0].name, "Bob\tthe\\builder");
        assert_eq!(b.msgs[0].text, "line1\nline2");
        assert!(b.msgs[0].delivered);
        assert_eq!(b.sos.len(), 2);
        let i = b.sos[0].info.as_ref().unwrap(); // newest first: the structured one
        assert_eq!((i.code, i.flags), (2, 4));
        assert!(i.pos.is_some());
        assert!(b.origin.is_some());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn voice_note_is_saved_and_acked() {
        let (da, db) = (tmp(), tmp());
        let (mut a, mut b) = (App::open(&da), App::open(&db));
        let blob = vec![9u8; 300];
        let f = a.send_voice(b.my_id, &blob, 2300);
        assert_eq!(b.ingest(&f).len(), 1);
        assert_eq!(b.msgs[0].voice_ms, 2300);
        assert_eq!(b.load_voice(b.msgs[0].id).unwrap(), blob);
        assert_eq!(a.load_voice(a.msgs[0].id).unwrap(), blob);
        let _ = fs::remove_dir_all(&da);
        let _ = fs::remove_dir_all(&db);
    }

    #[test]
    fn codes_and_escaping_roundtrip() {
        assert_eq!(code_of(0xA1B2C3D4), "A1B2-C3D4");
        assert_eq!(parse_code("a1b2-c3d4"), Some(0xA1B2C3D4));
        assert_eq!(parse_code("xyz"), None);
        let s = "tab\there\nnew\\slash \u{fc}";
        assert_eq!(unesc(&esc(s)), s);
        assert_eq!(jesc("a\"b\\c\n"), "a\\\"b\\\\c\\n");
    }
}
