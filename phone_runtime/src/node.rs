// core/src/node.rs
// One phone = the relay (Mesh) + the app (App) + the LoRa port. Android (JNI) and iPhone (C API)
// both talk to this and nothing else, through two functions: call() and poll().

use crate::app::{parse_code, App, SosParams};
use crate::lora::{parse_setup, LoraPort, LORA_PEER};
use crate::mesh::{now_ms, Mesh};
use crate::voice::{decode_note, encode_note, MAX_SAMPLES, SAMPLE_RATE};
use lora_link::ham::Kind as HamKind;
use std::path::Path;
use std::sync::{Condvar, Mutex, OnceLock};
use std::time::Duration;

// Operations for call(op, num, text, data) -> Option<bytes>
pub const OP_INIT: i32 = 0; //          text = data directory
pub const OP_PEER_UP: i32 = 1; //       num = peer id
pub const OP_PEER_DOWN: i32 = 2; //     num = peer id
pub const OP_FRAME: i32 = 3; //         num = peer id, data = a frame from that peer
pub const OP_ME: i32 = 4; //            -> JSON {"id","code","name"}
pub const OP_SET_NAME: i32 = 5; //      text = name
pub const OP_ADD_CONTACT: i32 = 6; //   text = "CODE|name" -> [1] on success, [0] otherwise
pub const OP_CONTACTS: i32 = 7; //      -> JSON array
pub const OP_THREAD: i32 = 8; //        num = contact id -> JSON array (last 200 messages)
pub const OP_SOS_LIST: i32 = 9; //      -> JSON array (code is -1 for a plain SOS)
pub const OP_SEND_TEXT: i32 = 10; //    num = contact id, text
pub const OP_SEND_SOS: i32 = 11; //     text (a plain SOS)
pub const OP_SEND_VOICE: i32 = 12; //   num = contact id, data = 8 kHz mono i16 little-endian PCM
pub const OP_LOAD_VOICE: i32 = 13; //   num = message id -> PCM, same format

// LoRa
pub const OP_LORA_START: i32 = 14; //        text = "radio,region,sf,bw_hz", e.g. "meshtastic,eu868,9,125000" -> [1] or [0]
pub const OP_LORA_CONNECTED: i32 = 15; //    the Bluetooth link to the node is up and its services are discovered
pub const OP_LORA_DISCONNECTED: i32 = 16; // the link dropped
pub const OP_LORA_MTU_SET: i32 = 17; //      the MTU request finished (call it even if refused)
pub const OP_LORA_FROM_RADIO: i32 = 18; //   Meshtastic: data = what a read of FromRadio returned (empty = drained)
pub const OP_LORA_FROM_NUM: i32 = 19; //     Meshtastic: num = the FromNum notification value
pub const OP_LORA_FRAME: i32 = 20; //        MeshCore: data = one notification frame
pub const OP_LORA_STATUS: i32 = 21; //       -> JSON {"state","mode","callsign","sent","gated","blocked","failed"}
pub const OP_HAM_MODE: i32 = 22; //          text = callsign ("" = leave ham mode), num = ID interval in seconds (0 = 600) -> [1]/[0]
pub const OP_HAM_SEND: i32 = 23; //          text = message, num = kind (0 text, 2 position, 3 check-in, 4 emergency) -> [1]/[0]
pub const OP_HAM_LIST: i32 = 24; //          -> JSON array of ham messages heard
pub const OP_SET_ORIGIN: i32 = 25; //        text = "lat,lon" of the service area's south-west corner -> [1]/[0]
pub const OP_SEND_SOS_BEACON: i32 = 26; //   text = "lat,lon,accuracy_m,age_min,code,flags,stale_min,note" -> [1]/[0]

// Events from poll():
//   [1][peer u64 BE][frame]   send this frame to that Bluetooth neighbor
//   [3]                       something changed, re-read what the UI shows
//   [4][1][mtu u16 BE]        LoRa: request this MTU, then report OP_LORA_MTU_SET
//   [4][2][bytes]             LoRa: write these bytes to the node (ToRadio, or the MeshCore RX characteristic)
//   [4][3]                    LoRa, Meshtastic: read FromRadio once, then report OP_LORA_FROM_RADIO
// Do the LoRa actions one at a time, in order.

#[derive(Default)]
pub struct Node {
    mesh: Mesh,
    app: App,
    lora: LoraPort,
}

fn parse_pair(s: &str) -> Option<(f64, f64)> {
    let (a, b) = s.split_once(',')?;
    Some((a.trim().parse().ok()?, b.trim().parse().ok()?))
}

// "lat,lon,accuracy_m,age_min,code,flags,stale_min,note"; the note may contain commas.
fn parse_sos(s: &str) -> Option<(SosParams, String)> {
    let mut it = s.splitn(8, ',');
    let p = SosParams {
        lat: it.next()?.trim().parse().ok()?,
        lon: it.next()?.trim().parse().ok()?,
        accuracy_m: it.next()?.trim().parse().ok()?,
        age_min: it.next()?.trim().parse().ok()?,
        code: it.next()?.trim().parse().ok()?,
        flags: it.next()?.trim().parse().ok()?,
        stale_min: it.next()?.trim().parse().ok()?,
    };
    Some((p, it.next().unwrap_or("").to_string()))
}

fn ham_kind(n: i64) -> HamKind {
    match n {
        2 => HamKind::Position,
        3 => HamKind::CheckIn,
        4 => HamKind::Emergency,
        _ => HamKind::Text,
    }
}

impl Node {
    fn open(&mut self, dir: &Path) {
        self.mesh.open(dir);
        self.app = App::open(dir);
    }

    // Move everything along: LoRa in, mesh to app, mesh to LoRa out, and tell the UI if it changed.
    fn settle(&mut self) {
        // The radio came up or went down, and the frames it heard go into the mesh.
        if let Some(up) = self.lora.ready_changed() {
            if up {
                self.mesh.peer_up(LORA_PEER);
            } else {
                self.mesh.peer_down(LORA_PEER);
            }
            self.app.changed = true;
        }
        for f in self.lora.take_inbound() {
            self.mesh.on_frame(LORA_PEER, &f);
        }
        // New frames go to the app, and what the app wants to send back goes into the mesh.
        while let Some(f) = self.mesh.pop_delivered() {
            for out in self.app.ingest(&f) {
                self.mesh.send_local(&out);
            }
        }
        // Frames the mesh wants to send to the LoRa peer go through the gate instead of a link.
        let now = now_ms();
        for f in self.mesh.take_for(LORA_PEER) {
            self.lora.outbound(&f, now);
        }
        if std::mem::take(&mut self.lora.changed) {
            self.app.changed = true;
        }
        if std::mem::take(&mut self.app.changed) {
            self.mesh.push_event(vec![3]);
        }
    }

    fn has_pending(&self) -> bool {
        self.mesh.has_events() || self.lora.has_actions()
    }

    fn pop_event(&mut self) -> Option<Vec<u8>> {
        self.mesh.pop_event().or_else(|| self.lora.pop_action())
    }

    fn dispatch(&mut self, op: i32, num: i64, text: &str, data: &[u8]) -> Option<Vec<u8>> {
        match op {
            OP_INIT => self.open(Path::new(text)),
            OP_PEER_UP => self.mesh.peer_up(num as u64),
            OP_PEER_DOWN => self.mesh.peer_down(num as u64),
            OP_FRAME => self.mesh.on_frame(num as u64, data),
            OP_ME => return Some(self.app.me_json().into_bytes()),
            OP_SET_NAME => self.app.set_name(text),
            OP_ADD_CONTACT => {
                let (code, name) = text.split_once('|').unwrap_or((text, ""));
                let ok = parse_code(code).map(|id| self.app.add_contact(id, name)).unwrap_or(false);
                return Some(vec![ok as u8]);
            }
            OP_CONTACTS => return Some(self.app.contacts_json().into_bytes()),
            OP_THREAD => return Some(self.app.thread_json(num as u32).into_bytes()),
            OP_SOS_LIST => return Some(self.app.sos_json().into_bytes()),
            OP_SEND_TEXT => {
                let f = self.app.send_text(num as u32, text);
                self.mesh.send_local(&f);
            }
            OP_SEND_SOS => {
                let f = self.app.send_sos(text);
                self.mesh.send_local(&f);
            }
            OP_SEND_VOICE => {
                let pcm: Vec<i16> =
                    data.chunks_exact(2).map(|b| i16::from_le_bytes([b[0], b[1]])).collect();
                let ms = (pcm.len().min(MAX_SAMPLES) * 1000 / SAMPLE_RATE) as u16;
                if let Some(blob) = encode_note(&pcm) {
                    let f = self.app.send_voice(num as u32, &blob, ms);
                    self.mesh.send_local(&f);
                }
            }
            OP_LOAD_VOICE => {
                let blob = self.app.load_voice(num as u64)?;
                let pcm = decode_note(&blob)?;
                return Some(pcm.iter().flat_map(|s| s.to_le_bytes()).collect());
            }

            OP_LORA_START => {
                let ok = parse_setup(text).map(|s| self.lora.start(&s, now_ms())).unwrap_or(false);
                return Some(vec![ok as u8]);
            }
            OP_LORA_CONNECTED => self.lora.connected(),
            OP_LORA_DISCONNECTED => self.lora.disconnected(),
            OP_LORA_MTU_SET => self.lora.mtu_set(),
            OP_LORA_FROM_RADIO => self.lora.from_radio(data),
            OP_LORA_FROM_NUM => self.lora.from_num(num as u32),
            OP_LORA_FRAME => self.lora.frame(data),
            OP_LORA_STATUS => return Some(self.lora.status_json().into_bytes()),
            OP_HAM_MODE => {
                let ok = self.lora.set_ham(text, num.max(0) as u64).is_ok();
                return Some(vec![ok as u8]);
            }
            OP_HAM_SEND => {
                let ok = self.lora.ham_send(ham_kind(num), text, now_ms()).is_ok();
                return Some(vec![ok as u8]);
            }
            OP_HAM_LIST => return Some(self.lora.ham_json().into_bytes()),
            OP_SET_ORIGIN => {
                let ok = parse_pair(text).map(|(a, b)| self.app.set_origin(a, b)).unwrap_or(false);
                return Some(vec![ok as u8]);
            }
            OP_SEND_SOS_BEACON => {
                let mut ok = false;
                if let Some((p, note)) = parse_sos(text) {
                    if let Some(f) = self.app.send_sos_beacon(&p, &note) {
                        self.mesh.send_local(&f);
                        ok = true;
                    }
                }
                return Some(vec![ok as u8]);
            }
            _ => {}
        }
        None
    }
}

// ---------------------------------------------------------------- the one global node

static NODE: OnceLock<(Mutex<Node>, Condvar)> = OnceLock::new();

fn node() -> &'static (Mutex<Node>, Condvar) {
    NODE.get_or_init(|| (Mutex::new(Node::default()), Condvar::new()))
}

pub fn call(op: i32, num: i64, text: &str, data: &[u8]) -> Option<Vec<u8>> {
    let (lock, cv) = node();
    let mut n = lock.lock().unwrap();
    let out = n.dispatch(op, num, text, data);
    n.settle();
    drop(n);
    cv.notify_all();
    out
}

/// Waits up to `timeout_ms` for the next event.
pub fn poll(timeout_ms: u64) -> Option<Vec<u8>> {
    let (lock, cv) = node();
    let mut n = lock.lock().unwrap();
    if !n.has_pending() {
        n = cv.wait_timeout(n, Duration::from_millis(timeout_ms)).unwrap().0;
    }
    n.pop_event()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lora::{CONFIG_ID, PORTNUM};
    use crate::mesh::rand_u64;
    use lora_link::wire::{self, TxPacket};
    use std::fs;
    use std::path::PathBuf;

    fn tmp() -> PathBuf {
        std::env::temp_dir().join(format!("clown_node_{:x}", rand_u64()))
    }

    // Shuttle events between two nodes (each knows the other as peer 1). Returns how many
    // "changed" notifications were raised.
    fn pump(a: &mut Node, b: &mut Node) -> usize {
        let mut changed = 0;
        loop {
            let mut moved = false;
            while let Some(ev) = a.mesh.pop_event() {
                moved = true;
                match ev[0] {
                    1 => {
                        b.mesh.on_frame(1, &ev[9..]);
                        b.settle();
                    }
                    3 => changed += 1,
                    _ => {}
                }
            }
            while let Some(ev) = b.mesh.pop_event() {
                moved = true;
                match ev[0] {
                    1 => {
                        a.mesh.on_frame(1, &ev[9..]);
                        a.settle();
                    }
                    3 => changed += 1,
                    _ => {}
                }
            }
            if !moved {
                return changed;
            }
        }
    }

    fn pair() -> (Node, Node, PathBuf, PathBuf) {
        let (da, db) = (tmp(), tmp());
        let (mut a, mut b) = (Node::default(), Node::default());
        a.open(&da);
        b.open(&db);
        a.mesh.peer_up(1);
        b.mesh.peer_up(1);
        (a, b, da, db)
    }

    // What a Meshtastic node hands the phone when it hears a packet on our port.
    fn heard(payload: &[u8]) -> Vec<u8> {
        let mp = wire::encode_mesh_packet(&TxPacket {
            to: wire::BROADCAST,
            channel: 0,
            portnum: PORTNUM,
            payload,
            id: 5,
            hop_limit: 2,
            want_ack: false,
        });
        let mut fr = vec![0x12];
        wire::put_varint(&mut fr, mp.len() as u64);
        fr.extend(mp);
        fr
    }

    // Walk the Bluetooth session to the point where the radio is usable.
    fn ready_radio(n: &mut Node) {
        assert_eq!(n.dispatch(OP_LORA_START, 0, "meshtastic,eu868,9,125000", &[]).unwrap(), vec![1]);
        n.dispatch(OP_LORA_CONNECTED, 0, "", &[]);
        n.dispatch(OP_LORA_MTU_SET, 0, "", &[]);
        let mut done = vec![0x38];
        wire::put_varint(&mut done, CONFIG_ID as u64);
        n.dispatch(OP_LORA_FROM_RADIO, 0, "", &done);
        n.settle();
        assert!(n.lora.is_ready());
        while n.pop_event().is_some() {} // the handshake actions and the "changed" event
    }

    #[test]
    fn text_and_receipt_through_the_node_api() {
        let (mut a, mut b, da, db) = pair();
        let (a_id, b_id) = (a.app.my_id as i64, b.app.my_id as i64);
        a.dispatch(OP_SEND_TEXT, b_id, "hello", &[]);
        a.settle();
        assert!(pump(&mut a, &mut b) >= 2); // the sender's screen and the receiver's screen
        let at_b = String::from_utf8(b.dispatch(OP_THREAD, a_id, "", &[]).unwrap()).unwrap();
        assert!(at_b.contains("\"text\":\"hello\""), "{at_b}");
        let at_a = String::from_utf8(a.dispatch(OP_THREAD, b_id, "", &[]).unwrap()).unwrap();
        assert!(at_a.contains("\"delivered\":true"), "{at_a}");
        let _ = fs::remove_dir_all(&da);
        let _ = fs::remove_dir_all(&db);
    }

    #[test]
    fn duplicate_voice_note_frame_creates_one_delivery_and_one_ack() {
        let (mut a, mut b, da, db) = pair();
        let pcm: Vec<i16> = (0..1600).map(|i| ((i as f32 * 0.2).sin() * 8000.0) as i16).collect();
        let blob = encode_note(&pcm).unwrap();
        let frame = a.app.send_voice(b.app.my_id, &blob, 200);
        b.mesh.on_frame(1, &frame);
        b.mesh.on_frame(1, &frame); // radio/peer retransmission of the same logical frame
        b.settle();

        assert_eq!(b.app.msgs.len(), 1, "duplicate VNOTE must not create a second inbox item");
        let mut ack_count = 0;
        while let Some(ev) = b.mesh.pop_event() {
            if ev.first() == Some(&1) {
                if crate::mesh::parse(&ev[9..]).map(|p| p.ftype) == Some(crate::mesh::T_ACK) {
                    ack_count += 1;
                }
            }
        }
        assert_eq!(ack_count, 1, "duplicate VNOTE must produce one delivery ACK");
        let _ = fs::remove_dir_all(&da);
        let _ = fs::remove_dir_all(&db);
    }

    #[test]
    fn voice_note_end_to_end() {
        let (mut a, mut b, da, db) = pair();
        let b_id = b.app.my_id as i64;
        let pcm: Vec<u8> = (0..1600)
            .flat_map(|i| (((i as f32 * 0.2).sin() * 8000.0) as i16).to_le_bytes())
            .collect();
        a.dispatch(OP_SEND_VOICE, b_id, "", &pcm);
        a.settle();
        pump(&mut a, &mut b);
        let id = b.app.msgs[0].id as i64;
        assert_eq!(b.app.msgs[0].voice_ms, 200);
        let back = b.dispatch(OP_LOAD_VOICE, id, "", &[]).unwrap();
        assert_eq!(back.len(), pcm.len());
        assert!(a.app.msgs[0].delivered);
        let _ = fs::remove_dir_all(&da);
        let _ = fs::remove_dir_all(&db);
    }

    #[test]
    fn adding_a_contact_by_code() {
        let mut n = Node::default();
        n.app.my_id = 1;
        assert_eq!(n.dispatch(OP_ADD_CONTACT, 0, "0000-0005|Eve", &[]).unwrap(), vec![1]);
        assert_eq!(n.dispatch(OP_ADD_CONTACT, 0, "nonsense", &[]).unwrap(), vec![0]);
        assert_eq!(n.dispatch(OP_ADD_CONTACT, 0, "0000-0001|Me", &[]).unwrap(), vec![0]); // yourself
        let json = String::from_utf8(n.dispatch(OP_CONTACTS, 0, "", &[]).unwrap()).unwrap();
        assert!(json.contains("\"name\":\"Eve\""), "{json}");
    }

    #[test]
    fn a_text_crosses_lora_and_its_receipt_comes_back_the_same_way() {
        let (da, db) = (tmp(), tmp());
        let (mut a, mut b) = (Node::default(), Node::default());
        a.open(&da);
        b.open(&db);
        ready_radio(&mut a);
        ready_radio(&mut b);
        let (a_id, b_id) = (a.app.my_id as i64, b.app.my_id as i64);

        a.dispatch(OP_SEND_TEXT, b_id, "hi there", &[]);
        a.settle();
        let chat = a.lora.sent_log.last().expect("the text went out over LoRa").clone();
        assert!(chat.len() <= 64);

        // The air gap: what A's radio sent is what B's radio hears.
        b.dispatch(OP_LORA_FROM_RADIO, 0, "", &heard(&chat));
        b.settle();
        let at_b = String::from_utf8(b.dispatch(OP_THREAD, a_id, "", &[]).unwrap()).unwrap();
        assert!(at_b.contains("\"text\":\"hi there\""), "{at_b}");

        // B answered with a 4-byte receipt, and A marks the message delivered.
        let receipt = b.lora.sent_log.last().expect("the receipt went out over LoRa").clone();
        assert_eq!(receipt.len(), 4);
        a.dispatch(OP_LORA_FROM_RADIO, 0, "", &heard(&receipt));
        a.settle();
        let at_a = String::from_utf8(a.dispatch(OP_THREAD, b_id, "", &[]).unwrap()).unwrap();
        assert!(at_a.contains("\"delivered\":true"), "{at_a}");
        let _ = fs::remove_dir_all(&da);
        let _ = fs::remove_dir_all(&db);
    }

    #[test]
    fn a_structured_sos_crosses_lora_as_ten_bytes() {
        let (da, db) = (tmp(), tmp());
        let (mut a, mut b) = (Node::default(), Node::default());
        a.open(&da);
        b.open(&db);
        ready_radio(&mut a);
        ready_radio(&mut b);
        for n in [&mut a, &mut b] {
            assert_eq!(n.dispatch(OP_SET_ORIGIN, 0, "45.30,12.20", &[]).unwrap(), vec![1]);
        }

        // lat, lon, accuracy m, age min, code 1 = trapped, flags 5 = medical + group, stale min, note
        let sos = "45.4345,12.3387,12,4,1,5,30,second floor, stairs blocked";
        assert_eq!(a.dispatch(OP_SEND_SOS_BEACON, 0, sos, &[]).unwrap(), vec![1]);
        a.settle();
        let beacon = a.lora.sent_log.last().expect("the beacon went out over LoRa").clone();
        assert_eq!(beacon.len(), 10);
        assert_eq!(beacon[9] >> 5, 2); // one LoRa hop spent

        b.dispatch(OP_LORA_FROM_RADIO, 0, "", &heard(&beacon));
        b.settle();
        let i = b.app.sos[0].info.as_ref().expect("a structured SOS");
        assert_eq!((i.code, i.flags, i.stale_min), (1, 5, 30));
        let (lat, lon) = i.pos.unwrap();
        assert!((lat - 45.4345).abs() < 0.0001 && (lon - 12.3387).abs() < 0.0001);
        assert!(!b.app.sos[0].mine && a.app.sos[0].mine);
        assert_eq!(a.app.sos[0].text, "second floor, stairs blocked"); // the note stays on Bluetooth
        assert_eq!(b.app.sos[0].text, "");
        let _ = fs::remove_dir_all(&da);
        let _ = fs::remove_dir_all(&db);
    }

    #[test]
    fn a_beacon_heard_over_lora_is_passed_on_to_bluetooth_neighbors_but_not_back() {
        let (da, db) = (tmp(), tmp());
        let (mut a, mut b) = (Node::default(), Node::default());
        a.open(&da);
        b.open(&db);
        ready_radio(&mut a);
        ready_radio(&mut b);
        for n in [&mut a, &mut b] {
            n.dispatch(OP_SET_ORIGIN, 0, "45.30,12.20", &[]);
        }
        b.mesh.peer_up(1); // B also has a Bluetooth neighbor
        a.dispatch(OP_SEND_SOS_BEACON, 0, "45.4345,12.3387,12,4,1,5,30,", &[]);
        a.settle();
        let beacon = a.lora.sent_log.last().unwrap().clone();
        b.dispatch(OP_LORA_FROM_RADIO, 0, "", &heard(&beacon));
        b.settle();
        let mut to_bluetooth = 0;
        while let Some(ev) = b.pop_event() {
            if ev[0] == 1 {
                to_bluetooth += 1; // forwarded to the Bluetooth neighbor
            }
        }
        assert_eq!(to_bluetooth, 1);
        assert_eq!(b.lora.sent_log.len(), 0); // and not re-sent onto LoRa
        let _ = fs::remove_dir_all(&da);
        let _ = fs::remove_dir_all(&db);
    }

    #[test]
    fn ham_mode_keeps_the_civilian_mesh_off_the_air() {
        let da = tmp();
        let mut a = Node::default();
        a.open(&da);
        ready_radio(&mut a);
        assert_eq!(a.dispatch(OP_HAM_MODE, 0, "IW5EDI", &[]).unwrap(), vec![1]);
        a.dispatch(OP_SEND_TEXT, 99, "hello", &[]);
        a.settle();
        assert!(a.lora.sent_log.is_empty()); // the civilian text is not sent while in ham mode
        assert_eq!(a.dispatch(OP_HAM_SEND, 0, "ciao", &[]).unwrap(), vec![1]);
        assert_eq!(a.lora.sent_log.len(), 2); // identification, then the message
        let status = String::from_utf8(a.dispatch(OP_LORA_STATUS, 0, "", &[]).unwrap()).unwrap();
        assert!(status.contains("\"mode\":\"ham\"") && status.contains("\"blocked\":1"), "{status}");
        assert_eq!(a.dispatch(OP_HAM_MODE, 0, "not a callsign!", &[]).unwrap(), vec![0]);
        let _ = fs::remove_dir_all(&da);
    }
}