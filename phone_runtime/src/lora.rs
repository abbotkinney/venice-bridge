// core/src/lora.rs
// Ties the lora_link crate into the mesh. A LoRa radio is one more peer (LORA_PEER) behind an
// airtime gate; only what is small and urgent crosses it.
//
//   mesh frame            on LoRa
//   --------------------  ------------------------------------------------------------
//   text (T_MSG)          the compact frame as is, if it is at most MAX_CHAT_LORA bytes
//   delivery receipt      4-byte lora_link ack (code None + the 24-bit counter)
//   plain SOS (T_SOS)     the compact frame as is, if it is at most MAX_SOS_FRAME bytes
//   structured SOS        the bare 10-byte beacon, its hop budget lowered by one
//   voice notes, INV, REQ never
//
// What comes back is told apart by the top two bits of its first byte:
//   00  ham frame (first byte is 1)      01  beacon or ack      10  one of our compact frames
//
// Ham mode and the civilian network never bridge (lora_link::ham::bridge_allowed): in ham mode
// civilian frames are not sent and civilian packets are dropped; in civilian mode ham frames
// are dropped. The platform layer drives the Bluetooth session through the action events below.

use crate::mesh::{build, now_ms, parse, rand_u64, LORA_ACK_SRC, LORA_SOS_SRC, T_ACK, T_MSG, T_SOS, T_SOSB, TTL};
use lora_link::beacon::{self, Code, Origin, Packet, BEACON_LEN};
use lora_link::gate::{self, Class, Gate};
use lora_link::ham::{self, Domain, HamError, IdTimer, Kind as HamKind};
use lora_link::meshcore::{self, McAction, McConfig, McEvent, McLink, McState};
use lora_link::node_link::{self, Action, Config, NodeLink};
use std::collections::VecDeque;

/// The mesh peer id of the LoRa node.
pub const LORA_PEER: u64 = u64::MAX;
/// Our private Meshtastic port (256 to 511 are reserved for private apps).
pub const PORTNUM: u32 = 256;
/// Any non-zero number; the node echoes it back when its config download is done.
pub const CONFIG_ID: u32 = 0x434C_4F57;

const MAX_CHAT_LORA: usize = 64; // longest text frame allowed onto LoRa, in bytes
const MAX_SOS_FRAME: usize = 100; // longest plain-SOS frame allowed onto LoRa
const MAX_HAM_FRAME: usize = 100;
const HAM_INBOX: usize = 100;
const DEFAULT_ID_INTERVAL_S: u64 = 600; // unverified for any country: set it from the local rules

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RadioKind {
    Meshtastic,
    MeshCore,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Region {
    Eu868,
    Us915,
}

#[derive(Clone, Copy, Debug)]
pub struct Setup {
    pub radio: RadioKind,
    pub region: Region,
    pub sf: u8,
    pub bw_hz: u32,
}

/// "meshtastic,eu868,9,125000": radio, region, spreading factor, bandwidth in Hz.
/// These must match what the node itself is set to.
pub fn parse_setup(s: &str) -> Option<Setup> {
    let mut it = s.split(',').map(str::trim);
    let radio = match it.next()? {
        "meshtastic" => RadioKind::Meshtastic,
        "meshcore" => RadioKind::MeshCore,
        _ => return None,
    };
    let region = match it.next()? {
        "eu868" => Region::Eu868,
        "us915" => Region::Us915,
        _ => return None,
    };
    let sf: u8 = it.next()?.parse().ok()?;
    let bw_hz: u32 = it.next()?.parse().ok()?;
    if !(5..=12).contains(&sf) || bw_hz == 0 {
        return None;
    }
    Some(Setup { radio, region, sf, bw_hz })
}

enum Radio {
    Meshtastic(NodeLink),
    MeshCore(McLink),
}

struct HamState {
    callsign: String,
    timer: IdTimer,
}

pub struct HamMsg {
    pub callsign: String,
    pub kind: HamKind,
    pub text: String,
    pub time: i64,
}

#[derive(Debug)]
pub enum HamSendError {
    NotHamMode,
    NotReady,
    Gated,
    Ham(HamError),
}

#[derive(Default)]
struct Stats {
    sent: u32,
    gated: u32,   // refused by the airtime gate
    blocked: u32, // refused because ham and civilian traffic must not bridge
    failed: u32,  // the radio session refused it
}

#[derive(Default)]
pub struct LoraPort {
    radio: Option<Radio>,
    gate: Option<Gate>,
    ham: Option<HamState>,
    pub(crate) ham_inbox: Vec<HamMsg>,
    registered: bool,           // whether the mesh currently has us as a peer
    actions: VecDeque<Vec<u8>>, // platform actions, ready to hand out as events
    rx: VecDeque<Vec<u8>>,      // payloads the radio received, not yet translated
    stats: Stats,
    pub(crate) changed: bool,
    #[cfg(test)]
    pub(crate) sent_log: Vec<Vec<u8>>, // every payload handed to the radio, for tests
}

// ---------------------------------------------------------------- what may cross, and in what form

fn translate_out(frame: &[u8]) -> Option<(Class, Vec<u8>)> {
    let p = parse(frame)?;
    match p.ftype {
        T_SOSB => {
            let b = p.payload.get(..BEACON_LEN)?;
            let budget = b[9] >> 5;
            if budget == 0 {
                return None; // it has already used up its LoRa hops
            }
            let mut out = b.to_vec();
            out[9] = ((budget - 1) << 5) | (b[9] & 0x1F);
            Some((Class::Sos, out))
        }
        T_SOS if frame.len() <= MAX_SOS_FRAME => {
            Some((gate::class_for(T_SOS, frame.len(), MAX_CHAT_LORA)?, frame.to_vec()))
        }
        T_MSG => Some((gate::class_for(T_MSG, frame.len(), MAX_CHAT_LORA)?, frame.to_vec())),
        T_ACK if p.payload.len() >= 3 => {
            let id = ((p.payload[0] as u32) << 16) | ((p.payload[1] as u32) << 8) | p.payload[2] as u32;
            Some((Class::Ack, beacon::encode_ack(Code::None, id).ok()?.to_vec()))
        }
        _ => None,
    }
}

impl LoraPort {
    // ---- setup

    /// Starts a session for the node the user carries. False if the setup is unusable.
    pub fn start(&mut self, s: &Setup, now_ms: u64) -> bool {
        let overhead = match s.radio {
            RadioKind::Meshtastic => gate::MESH_OVERHEAD,
            RadioKind::MeshCore => gate::MESHCORE_OVERHEAD,
        };
        let gate = match s.region {
            Region::Eu868 => Gate::default_eu868(s.sf, now_ms).with_link(overhead, s.bw_hz),
            Region::Us915 => Gate::default_us915(s.sf, s.bw_hz, now_ms).with_link(overhead, s.bw_hz),
        };
        let radio = match s.radio {
            RadioKind::Meshtastic => Radio::Meshtastic(NodeLink::new(
                Config { portnum: PORTNUM, channel: 0, hop_limit: 3, want_ack: false, config_id: CONFIG_ID },
                rand_u64() as u32,
            )),
            RadioKind::MeshCore => {
                let cfg = McConfig {
                    app_name: "ClownCall".to_string(),
                    channel_idx: 1,
                    channel_name: "clowncall".to_string(),
                    channel_secret: None,
                    data_type: 0xFF00,
                };
                match McLink::new(cfg) {
                    Ok(l) => Radio::MeshCore(l),
                    Err(_) => return false,
                }
            }
        };
        self.radio = Some(radio);
        self.gate = Some(gate);
        self.rx.clear();
        self.actions.clear();
        true
    }

    // ---- the platform layer reports what happened on the Bluetooth link

    pub fn connected(&mut self) {
        match &mut self.radio {
            Some(Radio::Meshtastic(l)) => l.connected(),
            Some(Radio::MeshCore(l)) => l.connected(),
            None => {}
        }
        self.collect();
    }

    pub fn disconnected(&mut self) {
        match &mut self.radio {
            Some(Radio::Meshtastic(l)) => l.disconnected(),
            Some(Radio::MeshCore(l)) => l.disconnected(),
            None => {}
        }
        self.collect();
    }

    pub fn mtu_set(&mut self) {
        match &mut self.radio {
            Some(Radio::Meshtastic(l)) => l.mtu_set(),
            Some(Radio::MeshCore(l)) => l.mtu_set(),
            None => {}
        }
        self.collect();
    }

    /// Meshtastic: the result of reading the FromRadio characteristic (empty = drained).
    pub fn from_radio(&mut self, data: &[u8]) {
        if let Some(Radio::Meshtastic(l)) = &mut self.radio {
            l.from_radio(data);
        }
        self.collect();
    }

    /// Meshtastic: the FromNum characteristic notified.
    pub fn from_num(&mut self, n: u32) {
        if let Some(Radio::Meshtastic(l)) = &mut self.radio {
            l.from_num(n);
        }
        self.collect();
    }

    /// MeshCore: one notification frame from the node.
    pub fn frame(&mut self, data: &[u8]) {
        if let Some(Radio::MeshCore(l)) = &mut self.radio {
            l.frame(data);
        }
        self.collect();
    }

    // What the platform must do, as events: [4][1][mtu u16 BE] request this MTU,
    // [4][2][bytes] write these bytes to the radio, [4][3] read the FromRadio characteristic.
    fn collect(&mut self) {
        match &mut self.radio {
            Some(Radio::Meshtastic(l)) => {
                while let Some(a) = l.pop_action() {
                    self.actions.push_back(match a {
                        Action::RequestMtu(n) => vec![4, 1, (n >> 8) as u8, n as u8],
                        Action::WriteToRadio(b) => [&[4u8, 2][..], &b[..]].concat(),
                        Action::ReadFromRadio => vec![4, 3],
                    });
                }
                while let Some(p) = l.pop_rx() {
                    self.rx.push_back(p.payload);
                }
            }
            Some(Radio::MeshCore(l)) => {
                while let Some(a) = l.pop_action() {
                    self.actions.push_back(match a {
                        McAction::RequestMtu(n) => vec![4, 1, (n >> 8) as u8, n as u8],
                        McAction::Write(b) => [&[4u8, 2][..], &b[..]].concat(),
                    });
                }
                while let Some(e) = l.pop_event() {
                    if let McEvent::Rx(rx) = e {
                        self.rx.push_back(rx.payload);
                    }
                }
            }
            None => {}
        }
    }

    pub fn has_actions(&self) -> bool {
        !self.actions.is_empty()
    }

    pub fn pop_action(&mut self) -> Option<Vec<u8>> {
        self.actions.pop_front()
    }

    // ---- is the radio usable, and does the mesh know it

    pub fn is_ready(&self) -> bool {
        match &self.radio {
            Some(Radio::Meshtastic(l)) => l.state() == node_link::State::Ready,
            Some(Radio::MeshCore(l)) => l.state() == McState::Ready,
            None => false,
        }
    }

    /// Some(true) when the radio just became usable (register it as a mesh peer),
    /// Some(false) when it just stopped being usable, None if nothing changed.
    pub fn ready_changed(&mut self) -> Option<bool> {
        let r = self.is_ready();
        if r == self.registered {
            None
        } else {
            self.registered = r;
            Some(r)
        }
    }

    fn max_payload(&self) -> usize {
        match &self.radio {
            Some(Radio::Meshtastic(_)) => node_link::MAX_PAYLOAD,
            Some(Radio::MeshCore(_)) => meshcore::MAX_DATAGRAM,
            None => 0,
        }
    }

    fn domain(&self) -> Domain {
        if self.ham.is_some() {
            Domain::Ham
        } else {
            Domain::Encrypted
        }
    }

    // ---- mesh -> LoRa

    fn transmit(&mut self, class: Class, payload: &[u8], now_ms: u64) -> bool {
        if !self.is_ready() {
            return false;
        }
        let Some(g) = self.gate.as_mut() else { return false };
        if !g.try_send(now_ms, class, payload.len()) {
            self.stats.gated += 1;
            return false;
        }
        let ok = match &mut self.radio {
            Some(Radio::Meshtastic(l)) => l.send(payload).is_ok(),
            Some(Radio::MeshCore(l)) => l.send(payload).is_ok(),
            None => false,
        };
        if ok {
            self.stats.sent += 1;
            #[cfg(test)]
            self.sent_log.push(payload.to_vec());
        } else {
            self.stats.failed += 1;
        }
        self.collect();
        ok
    }

    /// A frame the mesh wants sent to the LoRa peer. It goes out only if it is the right kind,
    /// short enough, allowed by the bridging rule and affordable.
    pub fn outbound(&mut self, frame: &[u8], now_ms: u64) {
        let Some((class, bytes)) = translate_out(frame) else { return };
        if !ham::bridge_allowed(Domain::Encrypted, self.domain()) {
            self.stats.blocked += 1;
            return;
        }
        self.transmit(class, &bytes, now_ms);
    }

    // ---- LoRa -> mesh

    /// Frames the radio heard, translated into mesh frames to feed in with `on_frame(LORA_PEER, ..)`.
    pub fn take_inbound(&mut self) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        while let Some(p) = self.rx.pop_front() {
            if let Some(f) = self.translate_in(&p) {
                out.push(f);
            }
        }
        out
    }

    fn translate_in(&mut self, p: &[u8]) -> Option<Vec<u8>> {
        let first = *p.first()?;
        let theirs = if first >> 6 == 0 { Domain::Ham } else { Domain::Encrypted };
        if !ham::bridge_allowed(theirs, self.domain()) {
            self.stats.blocked += 1;
            return None;
        }
        match first >> 6 {
            0 => {
                self.take_ham(p);
                None
            }
            1 => match beacon::decode(p, &Origin { lat: 0.0, lon: 0.0 }).ok()? {
                // Only the shape is checked here; the app decodes the position with the real origin.
                Packet::Beacon(b) => {
                    Some(build(T_SOSB, 0, TTL, ((LORA_SOS_SRC as u64) << 24) | b.id as u64, 0, p))
                }
                Packet::Ack { code: Code::None, id } => {
                    let counter = [(id >> 16) as u8, (id >> 8) as u8, id as u8];
                    Some(build(T_ACK, 0, TTL, ((LORA_ACK_SRC as u64) << 24) | id as u64, 0, &counter))
                }
                Packet::Ack { .. } => None, // an SOS acknowledgement from a responder: not handled yet
            },
            3 => {
                // Only the isolated FTW runtime v3 frame registry is accepted here.
                let q = parse(p)?;
                matches!(q.ftype, T_MSG | T_ACK | T_SOS | T_SOSB).then(|| p.to_vec())
            }
            _ => None,
        }
    }

    // ---- ham mode

    /// Switches ham mode on with this callsign, or off with an empty one. In ham mode nothing from
    /// the civilian mesh is sent and nothing civilian is accepted. `id_interval_s` of 0 means 600.
    pub fn set_ham(&mut self, callsign: &str, id_interval_s: u64) -> Result<(), HamError> {
        if callsign.trim().is_empty() {
            self.ham = None;
        } else {
            let cs = ham::normalize_callsign(callsign)?;
            let secs = if id_interval_s == 0 { DEFAULT_ID_INTERVAL_S } else { id_interval_s };
            self.ham = Some(HamState { callsign: cs, timer: IdTimer::new(secs) });
        }
        self.changed = true;
        Ok(())
    }

    /// Sends a plaintext ham frame with our callsign, first an identification frame if one is due.
    pub fn ham_send(&mut self, kind: HamKind, text: &str, now_ms: u64) -> Result<(), HamSendError> {
        let cs = self.ham.as_ref().ok_or(HamSendError::NotHamMode)?.callsign.clone();
        if !self.is_ready() {
            return Err(HamSendError::NotReady);
        }
        let now_s = now_ms / 1000;
        let max = self.max_payload().min(MAX_HAM_FRAME);
        let due = self.ham.as_ref().map_or(false, |h| h.timer.id_due(now_s));
        if due && kind != HamKind::Id {
            let id = ham::encode(&cs, HamKind::Id, &[], max).map_err(HamSendError::Ham)?;
            if !self.transmit(Class::Status, &id, now_ms) {
                return Err(HamSendError::Gated);
            }
            if let Some(h) = self.ham.as_mut() {
                h.timer.note_sent(now_s);
            }
        }
        let frame = ham::encode(&cs, kind, text.as_bytes(), max).map_err(HamSendError::Ham)?;
        let class = match kind {
            HamKind::Emergency => Class::Sos,
            HamKind::Id | HamKind::Position => Class::Status,
            HamKind::Text | HamKind::CheckIn => Class::Chat,
        };
        if !self.transmit(class, &frame, now_ms) {
            return Err(HamSendError::Gated);
        }
        if let Some(h) = self.ham.as_mut() {
            h.timer.note_sent(now_s);
        }
        self.changed = true;
        Ok(())
    }

    fn take_ham(&mut self, p: &[u8]) {
        let Ok(h) = ham::decode(p) else { return };
        self.ham_inbox.push(HamMsg {
            callsign: h.callsign,
            kind: h.kind,
            text: String::from_utf8_lossy(&h.payload).into_owned(),
            time: now_ms() as i64,
        });
        if self.ham_inbox.len() > HAM_INBOX {
            self.ham_inbox.remove(0);
        }
        self.changed = true;
    }

    // ---- JSON for the UI

    pub fn status_json(&self) -> String {
        let state = match &self.radio {
            None => "off",
            Some(_) if self.is_ready() => "ready",
            Some(_) => "connecting",
        };
        let (mode, call) = match &self.ham {
            Some(h) => ("ham", h.callsign.as_str()),
            None => ("civilian", ""),
        };
        format!(
            "{{\"state\":\"{}\",\"mode\":\"{}\",\"callsign\":\"{}\",\"sent\":{},\"gated\":{},\"blocked\":{},\"failed\":{}}}",
            state, mode, call, self.stats.sent, self.stats.gated, self.stats.blocked, self.stats.failed
        )
    }

    pub fn ham_json(&self) -> String {
        let items: Vec<String> = self
            .ham_inbox
            .iter()
            .map(|m| {
                let text: String = m
                    .text
                    .chars()
                    .flat_map(|c| match c {
                        '"' => vec!['\\', '"'],
                        '\\' => vec!['\\', '\\'],
                        c if (c as u32) < 0x20 => vec![' '],
                        c => vec![c],
                    })
                    .collect();
                format!(
                    "{{\"callsign\":\"{}\",\"kind\":{},\"text\":\"{}\",\"time\":{}}}",
                    m.callsign, m.kind as u8, text, m.time
                )
            })
            .collect();
        format!("[{}]", items.join(","))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lora_link::beacon::{Beacon, Flags, Kind};
    use lora_link::wire::{self, TxPacket};

    fn setup_sf(sf: u8) -> Setup {
        Setup { radio: RadioKind::Meshtastic, region: Region::Eu868, sf, bw_hz: 125_000 }
    }

    fn setup() -> Setup {
        setup_sf(9)
    }

    fn config_complete() -> Vec<u8> {
        let mut v = vec![0x38]; // FromRadio field 7, varint
        wire::put_varint(&mut v, CONFIG_ID as u64);
        v
    }

    // A FromRadio carrying one packet on our private port.
    fn rx(payload: &[u8]) -> Vec<u8> {
        let mp = wire::encode_mesh_packet(&TxPacket {
            to: wire::BROADCAST,
            channel: 0,
            portnum: PORTNUM,
            payload,
            id: 5,
            hop_limit: 2,
            want_ack: false,
        });
        let mut fr = vec![0x12]; // FromRadio.packet = field 2
        wire::put_varint(&mut fr, mp.len() as u64);
        fr.extend(mp);
        fr
    }

    fn ready_sf(sf: u8) -> LoraPort {
        let mut p = LoraPort::default();
        assert!(p.start(&setup_sf(sf), 0));
        p.connected();
        p.mtu_set();
        p.from_radio(&config_complete());
        assert_eq!(p.ready_changed(), Some(true));
        while p.pop_action().is_some() {}
        p
    }

    fn ready() -> LoraPort {
        ready_sf(9)
    }

    fn written(p: &mut LoraPort) -> Vec<Vec<u8>> {
        let mut v = Vec::new();
        while let Some(a) = p.pop_action() {
            if a[1] == 2 {
                v.push(a[2..].to_vec());
            }
        }
        v
    }

    fn contains(hay: &[u8], needle: &[u8]) -> bool {
        hay.windows(needle.len()).any(|w| w == needle)
    }

    fn beacon_bytes(budget: u8) -> [u8; 10] {
        Beacon {
            kind: Kind::Sos,
            code: Code::Trapped,
            id: 0xABCDEF,
            lat: 45.4345,
            lon: 12.3387,
            stale_idx: 1,
            accuracy_idx: 1,
            flags: Flags::default(),
            hop_budget: budget,
            age_min: 4,
        }
        .encode(&Origin { lat: 45.30, lon: 12.20 })
        .unwrap()
    }

    #[test]
    fn the_handshake_is_handed_to_the_platform_as_actions() {
        let mut p = LoraPort::default();
        assert!(p.start(&setup(), 0));
        assert!(!p.is_ready());
        p.connected();
        assert_eq!(p.pop_action(), Some(vec![4, 1, 2, 0])); // request MTU 512
        p.mtu_set();
        let a = p.pop_action().unwrap();
        assert_eq!(a[..2], [4, 2]); // write want_config
        assert_eq!(p.pop_action(), Some(vec![4, 3])); // then read FromRadio
        p.from_radio(&config_complete());
        assert_eq!(p.ready_changed(), Some(true));
        assert_eq!(p.ready_changed(), None);
        p.disconnected();
        assert_eq!(p.ready_changed(), Some(false));
    }

    #[test]
    fn nothing_is_sent_before_the_radio_is_ready() {
        let mut p = LoraPort::default();
        assert!(p.start(&setup(), 0));
        p.outbound(&build(T_MSG, 0, TTL, 7, 9, b"hello"), 1000);
        assert!(p.sent_log.is_empty());
    }

    #[test]
    fn a_short_text_goes_out_as_is() {
        let mut p = ready();
        let f = build(T_MSG, 0, TTL, 7, 9, b"hello");
        p.outbound(&f, 1000);
        assert_eq!(p.sent_log, vec![f.clone()]);
        assert!(written(&mut p).iter().any(|w| contains(w, &f)));
    }

    #[test]
    fn long_texts_voice_notes_and_gossip_never_go_out() {
        let mut p = ready();
        p.outbound(&build(T_MSG, 0, TTL, 7, 9, &[b'x'; 80]), 1000); // too long for chat
        p.outbound(&build(crate::mesh::T_VNOTE, 0, TTL, 8, 9, &[1u8; 40]), 1000);
        p.outbound(&build(crate::mesh::T_INV, 0, 1, 9, 0, &[0u8; 14]), 1000);
        p.outbound(&build(T_SOS, 0, TTL, 10, 0, &[b'x'; 120]), 1000); // too long even for SOS
        assert!(p.sent_log.is_empty());
    }

    #[test]
    fn voice_notes_are_not_forwarded_to_sf7_or_sf8_lora() {
        // The legacy VNOTE path is store-and-forward over the phone mesh, not a LoRa packet.
        // Keep it blocked at both constrained spreading factors until a fragment protocol exists.
        for sf in [7, 8] {
            let mut p = ready_sf(sf);
            let note = build(crate::mesh::T_VNOTE, 0, TTL, 0x1234, 9, &[0x55; 80]);
            p.outbound(&note, 1000);
            assert!(p.sent_log.is_empty(), "VNOTE leaked onto SF{sf}");
        }
    }

    #[test]
    fn a_receipt_becomes_a_4_byte_ack() {
        let mut p = ready();
        p.outbound(&build(T_ACK, 0, TTL, 5, 9, &[0x12, 0x34, 0x56]), 1000);
        assert_eq!(p.sent_log, vec![beacon::encode_ack(Code::None, 0x123456).unwrap().to_vec()]);
    }

    #[test]
    fn a_structured_sos_goes_out_as_the_bare_beacon_with_one_less_hop() {
        let mut p = ready();
        let b = beacon_bytes(3);
        p.outbound(&build(T_SOSB, 0, TTL, (7u64 << 24) | 0xABCDEF, 0, &b), 1000);
        let mut want = b;
        want[9] = (2 << 5) | (b[9] & 0x1F);
        assert_eq!(p.sent_log, vec![want.to_vec()]);
        assert_eq!(p.sent_log[0].len(), 10);
        // a beacon with no hops left is not re-sent
        p.outbound(&build(T_SOSB, 0, TTL, (7u64 << 24) | 0xABCDE0, 0, &beacon_bytes(0)), 2000);
        assert_eq!(p.sent_log.len(), 1);
    }

    #[test]
    fn the_gate_stops_a_flood() {
        let mut p = ready();
        for i in 0..200u64 {
            p.outbound(&build(T_MSG, 0, TTL, 100 + i, 9, b"spam spam spam"), 1000);
        }
        assert!(p.sent_log.len() < 200);
        assert!(p.stats.gated > 0);
    }

    #[test]
    fn a_heard_beacon_becomes_a_structured_sos_frame() {
        let mut p = ready();
        let b = beacon_bytes(3);
        p.from_radio(&rx(&b));
        let frames = p.take_inbound();
        assert_eq!(frames.len(), 1);
        let q = parse(&frames[0]).unwrap();
        assert_eq!((q.ftype, q.id, q.src), (T_SOSB, 0xABCDEF, LORA_SOS_SRC));
        assert_eq!(q.payload, &b[..]);
    }

    #[test]
    fn a_heard_ack_becomes_an_anonymous_receipt() {
        let mut p = ready();
        p.from_radio(&rx(&beacon::encode_ack(Code::None, 0x123456).unwrap()));
        let frames = p.take_inbound();
        let q = parse(&frames[0]).unwrap();
        assert_eq!((q.ftype, q.src, q.dst), (T_ACK, LORA_ACK_SRC, 0));
        assert_eq!(q.payload, &[0x12, 0x34, 0x56]);
        // an SOS acknowledgement from a responder (code other than None) is not a delivery receipt
        p.from_radio(&rx(&beacon::encode_ack(Code::Safe, 0x123456).unwrap()));
        assert!(p.take_inbound().is_empty());
    }

    #[test]
    fn only_our_own_kinds_of_compact_frame_come_in() {
        let mut p = ready();
        let chat = build(T_MSG, 0, TTL, 7, 9, b"hi");
        p.from_radio(&rx(&chat));
        p.from_radio(&rx(&build(crate::mesh::T_VNOTE, 0, TTL, 8, 9, b"abc")));
        p.from_radio(&rx(&build(crate::mesh::T_INV, 0, 1, 9, 0, &[])));
        p.from_radio(&rx(&[0xFF, 0xFF, 0xFF]));
        assert_eq!(p.take_inbound(), vec![chat]);
    }

    #[test]
    fn ham_mode_and_the_civilian_network_never_bridge() {
        let mut p = ready();
        let ham_frame = ham::encode("IW5EDI", HamKind::Text, b"ciao", MAX_HAM_FRAME).unwrap();

        // civilian mode: a ham frame is dropped
        p.from_radio(&rx(&ham_frame));
        assert!(p.take_inbound().is_empty() && p.ham_inbox.is_empty());
        assert_eq!(p.stats.blocked, 1);

        // ham mode: civilian traffic is neither sent nor accepted
        p.set_ham("iw5edi/p", 0).unwrap();
        p.outbound(&build(T_MSG, 0, TTL, 7, 9, b"hello"), 1000);
        assert!(p.sent_log.is_empty());
        p.from_radio(&rx(&beacon_bytes(3)));
        assert!(p.take_inbound().is_empty());

        // ...but ham frames are accepted, into their own inbox
        p.from_radio(&rx(&ham_frame));
        assert!(p.take_inbound().is_empty());
        assert_eq!(p.ham_inbox.len(), 1);
        assert_eq!((p.ham_inbox[0].callsign.as_str(), p.ham_inbox[0].text.as_str()), ("IW5EDI", "ciao"));
        assert!(p.ham_json().contains("\"callsign\":\"IW5EDI\""));

        // leaving ham mode lets civilian traffic through again
        p.set_ham("", 0).unwrap();
        p.outbound(&build(T_MSG, 0, TTL, 7, 9, b"hello"), 5000);
        assert_eq!(p.sent_log.len(), 1);
    }

    #[test]
    fn ham_traffic_is_identified_before_the_first_message_and_then_on_the_timer() {
        let mut p = ready();
        assert!(matches!(p.ham_send(HamKind::Text, "ciao", 1_000), Err(HamSendError::NotHamMode)));
        p.set_ham("IW5EDI", 600).unwrap();
        p.ham_send(HamKind::Text, "ciao", 1_000).unwrap();
        let id = ham::encode("IW5EDI", HamKind::Id, &[], MAX_HAM_FRAME).unwrap();
        let text = ham::encode("IW5EDI", HamKind::Text, b"ciao", MAX_HAM_FRAME).unwrap();
        assert_eq!(p.sent_log, vec![id.clone(), text.clone()]); // ID first, then the message
        p.ham_send(HamKind::Text, "ciao", 2_000).unwrap(); // identified moments ago
        assert_eq!(p.sent_log.len(), 3);
        p.ham_send(HamKind::Text, "ciao", 700_000).unwrap(); // ten minutes later: ID again
        assert_eq!(p.sent_log.len(), 5);
        assert_eq!(p.sent_log[3], id);
    }

    #[test]
    fn setup_strings_are_checked() {
        assert!(parse_setup("meshtastic,eu868,9,125000").is_some());
        assert!(parse_setup("meshcore, us915, 11, 500000").is_some());
        assert!(parse_setup("lorawan,eu868,9,125000").is_none());
        assert!(parse_setup("meshtastic,eu868,99,125000").is_none());
        assert!(parse_setup("meshtastic,eu868").is_none());
    }

    #[test]
    fn status_reports_the_state() {
        let mut p = LoraPort::default();
        assert!(p.status_json().contains("\"state\":\"off\""));
        assert!(p.start(&setup(), 0));
        assert!(p.status_json().contains("\"state\":\"connecting\""));
        let r = ready();
        assert!(r.status_json().contains("\"state\":\"ready\"") && r.status_json().contains("\"mode\":\"civilian\""));
    }
}