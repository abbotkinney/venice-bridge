// core/src/mesh.rs
// One node's relay brain: dedup, TTL forwarding, store-and-forward, INV/REQ gossip.
// No globals and no JNI in here, so the tests can run many nodes in one process.

use crate::store::Store;
use crate::transport::{Transport, TransportError};
use crate::types::{has_dst, keep_for, stores};
pub(crate) use crate::types::{T_ACK, T_HELLO, T_INV, T_MSG, T_REQ, T_SOS, T_UNKNOWN, T_VNOTE, T_BOARD};
use std::collections::{HashSet, VecDeque};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) const VER: u8 = 2;
pub(crate) const SIG_LEN: usize = 64;
pub(crate) const FLAG_SIGNED: u8 = 0x01; // reserved: a 64-byte signature follows the payload
pub(crate) const FLAG_NAMED: u8 = 0x02; // the payload starts with the sender's name and a NUL
pub(crate) const TTL: u8 = 64; // hop limit; hops travelled = TTL - ttl
pub(crate) const ID_MASK: u64 = (1 << 56) - 1; // ids are 56 bits: sender (32) + counter (24)
const HDR_BROADCAST: usize = 9;
const HDR_DIRECTED: usize = 13;

const SEEN_CAP: usize = 20_000;
const INV_MAX: usize = 100; // ids advertised per connect
const REQ_MAX: usize = 50; // frames sent per REQ
const REQ_BYTES: usize = 64 * 1024; // byte budget per REQ (voice notes are big)
// ---------------------------------------------------------------- helpers

pub(crate) fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub(crate) fn rand_u64() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u128(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0),
    );
    h.finish()
}

/// Frame layout (big-endian):
///   0  byte0 = version(2 bits) | type(4 bits) | flags(2 bits)
///   1  ttl
///   2  src (4)
///   6  counter (3)          src + counter = the 56-bit message id
///   9  dst (4)              only for directed types (MSG, ACK, VNOTE)
///   .. payload              (its length is whatever is left; the link frames each message)
///   .. 64-byte signature    only if FLAG_SIGNED is set
pub(crate) struct Parsed<'a> {
    pub ftype: u8,
    pub flags: u8,
    pub ttl: u8,
    pub id: u64,
    pub src: u32,
    pub dst: u32, // 0 for frames that have no destination
    pub payload: &'a [u8],
}

pub(crate) fn parse(f: &[u8]) -> Option<Parsed<'_>> {
    if f.len() < HDR_BROADCAST || f[0] >> 6 != VER {
        return None;
    }
    let ftype = (f[0] >> 2) & 0x0F;
    let flags = f[0] & 0x03;
    let hdr = if has_dst(ftype) { HDR_DIRECTED } else { HDR_BROADCAST };
    let sig = if flags & FLAG_SIGNED != 0 { SIG_LEN } else { 0 };
    if f.len() < hdr + sig {
        return None;
    }
    let src = u32::from_be_bytes(f[2..6].try_into().unwrap());
    let counter = ((f[6] as u64) << 16) | ((f[7] as u64) << 8) | f[8] as u64;
    let dst = if has_dst(ftype) { u32::from_be_bytes(f[9..13].try_into().unwrap()) } else { 0 };
    Some(Parsed {
        ftype,
        flags,
        ttl: f[1],
        id: ((src as u64) << 24) | counter,
        src,
        dst,
        payload: &f[hdr..f.len() - sig],
    })
}

/// `id` carries the sender in its upper 32 bits (of the 56) and a counter in the lower 24.
pub(crate) fn build(ftype: u8, flags: u8, ttl: u8, id: u64, dst: u32, payload: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(HDR_DIRECTED + payload.len());
    f.push((VER << 6) | ((ftype & 0x0F) << 2) | (flags & 0x03));
    f.push(ttl);
    f.extend_from_slice(&((id >> 24) as u32).to_be_bytes());
    f.extend_from_slice(&(id as u32).to_be_bytes()[1..]);
    if has_dst(ftype) {
        f.extend_from_slice(&dst.to_be_bytes());
    }
    f.extend_from_slice(payload);
    f
}

// One-hop control frame (INV / REQ). Its id is never used for dedup, so it can be random.
fn control(ftype: u8, payload: &[u8]) -> Vec<u8> {
    build(ftype, 0, 1, rand_u64() & ID_MASK, 0, payload)
}

// Ids travel in INV and REQ as 7 bytes each.
fn put7(v: &mut Vec<u8>, id: u64) {
    v.extend_from_slice(&id.to_be_bytes()[1..]);
}

fn get7(c: &[u8]) -> u64 {
    c.iter().fold(0u64, |a, b| (a << 8) | *b as u64)
}

// Event bytes for the platform layer: [1][peer u64 BE][frame] = send this frame to that peer.
fn send_event(peer: u64, frame: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(9 + frame.len());
    v.push(1);
    v.extend_from_slice(&peer.to_be_bytes());
    v.extend_from_slice(frame);
    v
}

// ---------------------------------------------------------------- one node

#[derive(Default)]
pub struct Mesh {
    peers: HashSet<u64>,
    seen: HashSet<u64>,
    seen_order: VecDeque<u64>,
    events: VecDeque<Vec<u8>>,    // what the platform layer must do (send a frame, ...)
    delivered: VecDeque<Vec<u8>>, // new frames for the app layer
    store: Store,
    transport_peers: HashSet<u64>,
}

impl Mesh {
    /// Keeps stored frames in `<dir>/frames` and reloads recent ids so restarts don't redeliver.
    pub fn open(&mut self, dir: &Path) {
        self.store = Store::open(&dir.join("frames"));
        for id in self.store.ids(SEEN_CAP).into_iter().rev() {
            self.mark_seen(id);
        }
    }

    pub fn peer_up(&mut self, peer: u64) {
        self.peers.insert(peer);
        self.store.purge();
        let ids = self.store.ids(INV_MAX);
        if !ids.is_empty() {
            let mut p = Vec::with_capacity(ids.len() * 7);
            for id in ids {
                put7(&mut p, id);
            }
            self.events.push_back(send_event(peer, &control(T_INV, &p)));
        }
    }

    pub fn peer_down(&mut self, peer: u64) {
        self.peers.remove(&peer);
    }

    pub fn on_frame(&mut self, from: u64, frame: &[u8]) {
        let Some(p) = parse(frame) else { return };
        match p.ftype {
            T_INV => return self.handle_inv(from, p.payload),
            T_REQ => return self.handle_req(from, p.payload),
            T_HELLO => return,
            _ => {}
        }
        if !self.mark_seen(p.id) {
            return; // duplicate
        }
        if stores(p.ftype) {
            self.store.put(p.id, p.ftype, keep_for(p.ftype), frame);
        }
        self.delivered.push_back(frame.to_vec());

        // Relay: ttl is byte 1.
        if frame[1] > 1 {
            let mut fwd = frame.to_vec();
            fwd[1] -= 1;
            let targets: Vec<u64> = self.peers.iter().copied().filter(|x| *x != from).collect();
            for t in targets {
                self.events.push_back(send_event(t, &fwd));
            }
        }
    }

    /// Originate a frame. It is stored (if it is a storable type) so it survives with zero neighbors.
    pub fn send_local(&mut self, frame: &[u8]) {
        let Some(p) = parse(frame) else { return };
        if matches!(p.ftype, T_HELLO | T_INV | T_REQ) {
            return;
        }
        self.mark_seen(p.id);
        if stores(p.ftype) {
            self.store.put(p.id, p.ftype, keep_for(p.ftype), frame);
        }
        let peers: Vec<u64> = self.peers.iter().copied().collect();
        for t in peers {
            self.events.push_back(send_event(t, frame));
        }
    }

    /// Synchronize transport peers, exchange queued mesh events, and ingest
    /// available frames. Repeats locally until this node has no immediate work.
    ///
    /// The caller drives this method for each node in a deterministic test
    /// network, or from the runtime's event loop for a real transport.
    /// The returned count is frames sent plus frames received during this pump.
    pub fn pump_transport<T: Transport>(
        &mut self,
        transport: &mut T,
    ) -> Result<usize, TransportError> {
        let current: HashSet<u64> = transport.peers().into_iter().collect();

        let departed: Vec<u64> = self
            .transport_peers
            .difference(&current)
            .copied()
            .collect();
        for peer in departed {
            self.peer_down(peer);
            self.transport_peers.remove(&peer);
        }

        let arrived: Vec<u64> = current
            .difference(&self.transport_peers)
            .copied()
            .collect();
        for peer in arrived {
            if !self.peers.contains(&peer) {
                self.peer_up(peer);
            }
            self.transport_peers.insert(peer);
        }

        let mut transferred = 0usize;
        loop {
            let mut progressed = false;
            let mut failed_events = Vec::new();
            let mut send_error = None;

            while let Some(event) = self.pop_event() {
                // Platform event format: [kind=1][peer u64 BE][complete frame].
                if event.len() < 10 || event[0] != 1 {
                    continue;
                }
                let peer = u64::from_be_bytes(
                    event[1..9].try_into().expect("fixed-width event peer"),
                );
                let frame = &event[9..];
                if frame.len() > transport.max_frame_len() {
                    let actual = frame.len();
                    let maximum = transport.max_frame_len();
                    failed_events.push(event);
                    send_error.get_or_insert(TransportError::FrameTooLarge {
                        actual,
                        maximum,
                    });
                    continue;
                }
                if let Err(error) = transport.send_frame(peer, frame) {
                    // Keep failed events for a later pump, but continue trying
                    // other peers so one unavailable link cannot block all
                    // unrelated queued transmissions.
                    failed_events.push(event);
                    send_error.get_or_insert(error);
                    continue;
                }
                transferred += 1;
                progressed = true;
            }

            for event in failed_events {
                self.push_event(event);
            }

            while let Some(received) = transport.recv_frame()? {
                self.on_frame(received.peer, &received.bytes);
                transferred += 1;
                progressed = true;
            }

            // Return after one send pass. Requeued events are retried on the
            // next host-driven pump, never repeatedly in this same call.
            if let Some(error) = send_error {
                return Err(error);
            }

            if !progressed {
                break;
            }
        }

        Ok(transferred)
    }

    /// Snapshot currently connected mesh peer handles.
    pub fn connected_peers(&self) -> Vec<u64> {
        let mut peers: Vec<u64> = self.peers.iter().copied().collect();
        peers.sort_unstable();
        peers
    }

    /// Read-only access to locally retained frame IDs for application projections.
    pub fn stored_ids(&self, limit: usize) -> Vec<u64> {
        self.store.ids(limit)
    }

    /// Read a retained frame by its immutable mesh event ID.
    pub fn stored_frame(&self, id: u64) -> Option<Vec<u8>> {
        self.store.get(id)
    }

    pub fn has_events(&self) -> bool {
        !self.events.is_empty()
    }

    pub fn pop_event(&mut self) -> Option<Vec<u8>> {
        self.events.pop_front()
    }

    pub fn push_event(&mut self, ev: Vec<u8>) {
        self.events.push_back(ev);
    }

    pub fn pop_delivered(&mut self) -> Option<Vec<u8>> {
        self.delivered.pop_front()
    }

    // ---- gossip sync

    // A peer told us which frames it holds; ask for the ones we lack.
    fn handle_inv(&mut self, from: u64, payload: &[u8]) {
        let mut want = Vec::new();
        for c in payload.chunks_exact(7).take(INV_MAX) {
            let id = get7(c);
            if !self.seen.contains(&id) && !self.store.has(id) {
                put7(&mut want, id);
            }
        }
        if !want.is_empty() {
            self.events.push_back(send_event(from, &control(T_REQ, &want)));
        }
    }

    // A peer asked for specific frames; send them from the store.
    fn handle_req(&mut self, from: u64, payload: &[u8]) {
        let mut budget = REQ_BYTES;
        for c in payload.chunks_exact(7).take(REQ_MAX) {
            if let Some(f) = self.store.get(get7(c)) {
                if f.len() > budget {
                    break; // the peer asks again on its next connect
                }
                budget -= f.len();
                self.events.push_back(send_event(from, &f));
            }
        }
    }

    fn mark_seen(&mut self, id: u64) -> bool {
        if !self.seen.insert(id) {
            return false;
        }
        self.seen_order.push_back(id);
        if self.seen_order.len() > SEEN_CAP {
            if let Some(old) = self.seen_order.pop_front() {
                self.seen.remove(&old);
            }
        }
        true
    }
}

// ---------------------------------------------------------------- tests: N simulated phones in memory
// Run on your computer:  cargo test --lib

#[cfg(test)]
mod tests {
    use super::*;

    const MSG: u8 = T_MSG;
    const SOS: u8 = T_SOS;

    fn frame(ftype: u8, id: u64, ttl: u8) -> Vec<u8> {
        build(ftype, 0, ttl, id, 0, b"hello")
    }

    fn blob(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
    }

    // Phones are indexes; each phone knows its neighbor by that index as its peer id.
    struct Net {
        nodes: Vec<Mesh>,
        got: Vec<Vec<u64>>,        // msg ids delivered to each phone's app
        frames: Vec<Vec<Vec<u8>>>, // full frames delivered to each phone's app
    }

    impl Net {
        fn new(n: usize) -> Self {
            Net {
                nodes: (0..n).map(|_| Mesh::default()).collect(),
                got: vec![vec![]; n],
                frames: vec![vec![]; n],
            }
        }

        fn link(&mut self, a: usize, b: usize) {
            self.nodes[a].peer_up(b as u64);
            self.nodes[b].peer_up(a as u64);
            self.run();
        }

        fn send(&mut self, from: usize, f: Vec<u8>) {
            self.nodes[from].send_local(&f);
            self.run();
        }

        // Shuttle frames between phones until the network goes quiet.
        fn run(&mut self) {
            let mut rounds = 0;
            loop {
                let mut moved = false;
                for i in 0..self.nodes.len() {
                    while let Some(ev) = self.nodes[i].pop_event() {
                        moved = true;
                        if ev[0] == 1 {
                            let to = u64::from_be_bytes(ev[1..9].try_into().unwrap()) as usize;
                            self.nodes[to].on_frame(i as u64, &ev[9..]);
                        }
                    }
                    while let Some(f) = self.nodes[i].pop_delivered() {
                        self.got[i].push(parse(&f).unwrap().id);
                        self.frames[i].push(f);
                    }
                }
                rounds += 1;
                assert!(rounds < 10_000, "network never went quiet (relay loop?)");
                if !moved {
                    break;
                }
            }
        }
    }

    #[test]
    fn header_fields_roundtrip() {
        let id = (0xA1B2C3D4u64 << 24) | 0x123456;
        let f = build(T_VNOTE, FLAG_NAMED, 40, id, 0xDEADBEEF, b"xyz");
        assert_eq!(f.len(), 13 + 3);
        let p = parse(&f).unwrap();
        assert_eq!(
            (p.ftype, p.flags, p.ttl, p.id, p.src, p.dst),
            (T_VNOTE, FLAG_NAMED, 40, id, 0xA1B2C3D4, 0xDEADBEEF)
        );
        assert_eq!(p.payload, b"xyz");
    }

    #[test]
    fn headers_are_13_bytes_for_directed_frames_and_9_for_broadcasts() {
        assert_eq!(frame(MSG, 1, 8).len(), 13 + 5);
        assert_eq!(frame(T_ACK, 1, 8).len(), 13 + 5);
        assert_eq!(frame(SOS, 1, 8).len(), 9 + 5);
        assert_eq!(control(T_INV, &[]).len(), 9);
    }

    #[test]
    fn the_signed_flag_still_works_but_is_not_used() {
        let f = frame(MSG, 1, 8);
        let mut g = f.clone();
        g[0] |= FLAG_SIGNED;
        assert!(parse(&g).is_none()); // flag says a signature follows, but it is missing
        g.extend_from_slice(&[0u8; SIG_LEN]);
        assert_eq!(parse(&g).unwrap().payload, b"hello");
    }

    #[test]
    fn relays_along_a_line() {
        let mut n = Net::new(4);
        n.link(0, 1);
        n.link(1, 2);
        n.link(2, 3);
        n.send(0, frame(MSG, 1, 8));
        assert!(n.got[0].is_empty()); // the sender is not handed its own message
        for i in 1..4 {
            assert_eq!(n.got[i], vec![1], "phone {i}");
        }
    }

    #[test]
    fn ttl_limits_the_spread() {
        let mut n = Net::new(4);
        n.link(0, 1);
        n.link(1, 2);
        n.link(2, 3);
        n.send(0, frame(MSG, 2, 2));
        assert_eq!(n.got[1], vec![2]);
        assert_eq!(n.got[2], vec![2]);
        assert!(n.got[3].is_empty());
    }

    #[test]
    fn a_64_hop_limit_reaches_the_end_of_a_long_chain() {
        let mut n = Net::new(40);
        for i in 1..40 {
            n.link(i - 1, i);
        }
        n.send(0, frame(MSG, 50, 64));
        assert_eq!(n.got[39], vec![50]);
        n.send(0, frame(MSG, 51, 12)); // a limit of 12 dies after 12 hops
        assert_eq!(n.got[12], vec![50, 51]);
        assert_eq!(n.got[13], vec![50]);
        assert_eq!(n.got[39], vec![50]);
    }

    #[test]
    fn triangle_delivers_exactly_once() {
        let mut n = Net::new(3);
        n.link(0, 1);
        n.link(1, 2);
        n.link(0, 2);
        n.send(0, frame(MSG, 3, 8));
        assert_eq!(n.got[1], vec![3]);
        assert_eq!(n.got[2], vec![3]);
    }

    #[test]
    fn message_waits_until_someone_shows_up() {
        let mut n = Net::new(2);
        n.send(0, frame(MSG, 4, 8)); // nobody in range
        assert!(n.got[1].is_empty());
        n.link(0, 1); // INV -> REQ -> frame
        assert_eq!(n.got[1], vec![4]);
    }

    #[test]
    fn data_mule_carries_sos_between_islands() {
        let mut n = Net::new(4);
        n.link(0, 1);
        n.send(0, frame(SOS, 5, 8));
        assert_eq!(n.got[1], vec![5]);
        n.link(1, 2); // phone 1 walks into range of phone 2
        assert_eq!(n.got[2], vec![5]);
        n.link(2, 3); // and 2 carries it on
        assert_eq!(n.got[3], vec![5]);
    }

    #[test]
    fn reserved_types_are_relayed_but_not_stored() {
        let mut n = Net::new(3);
        n.link(0, 1);
        n.link(1, 2);
        n.send(0, frame(T_UNKNOWN, 6, 8));
        assert_eq!(n.got[2], vec![6]);
        assert!(n.nodes[1].store.ids(10).is_empty());
    }

    #[test]
    fn garbage_frames_are_ignored() {
        let mut m = Mesh::default();
        m.peer_up(1);
        m.on_frame(1, &[]);
        m.on_frame(1, &[1, 2, 3]);
        let good = frame(MSG, 7, 8);
        m.on_frame(1, &good[..8]); // cut off inside the header
        let mut wrong_version = good.clone();
        wrong_version[0] &= 0x3F;
        m.on_frame(1, &wrong_version);
        assert!(m.pop_event().is_none());
        assert!(m.pop_delivered().is_none());
    }

    #[test]
    fn random_mesh_of_30_phones_reaches_everyone_once() {
        let mut rng = Rng(0x9E3779B97F4A7C15);
        let count = 30;
        let mut n = Net::new(count);
        let mut linked = HashSet::new();
        for i in 1..count {
            linked.insert((i - 1, i)); // backbone keeps it connected
            n.link(i - 1, i);
        }
        for _ in 0..60 {
            let a = (rng.next() % count as u64) as usize;
            let b = (rng.next() % count as u64) as usize;
            let key = (a.min(b), a.max(b));
            if a != b && linked.insert(key) {
                n.link(key.0, key.1);
            }
        }
        n.send(0, frame(SOS, 99, 32));
        for i in 1..count {
            assert_eq!(n.got[i], vec![99], "phone {i}");
        }
    }

    #[test]
    fn ack_travels_back_and_is_stored() {
        let mut n = Net::new(3);
        n.link(0, 1);
        n.link(1, 2);
        n.send(2, frame(T_ACK, 20, 8));
        assert_eq!(n.got[0], vec![20]);
        assert_eq!(n.nodes[1].store.ids(10), vec![20]);
    }

    #[test]
    fn voice_note_crosses_hops_intact_and_is_stored() {
        let payload = blob(6000); // about 15 s of Codec2 3200
        let mut n = Net::new(3);
        n.link(0, 1);
        n.link(1, 2);
        n.send(0, build(T_VNOTE, 0, 12, 30, 0, &payload));
        assert_eq!(parse(&n.frames[2][0]).unwrap().payload, &payload[..]);
        assert_eq!(n.nodes[1].store.ids(10), vec![30]);
    }

    #[test]
    fn voice_note_reaches_a_phone_that_arrives_later() {
        let payload = blob(6000);
        let mut n = Net::new(3);
        n.link(0, 1);
        n.send(0, build(T_VNOTE, 0, 12, 31, 0, &payload));
        n.link(1, 2); // late joiner pulls it through INV/REQ
        assert_eq!(parse(&n.frames[2][0]).unwrap().payload, &payload[..]);
    }

    #[test]
    fn a_burst_of_voice_notes_respects_the_req_byte_budget() {
        let mut n = Net::new(2);
        for id in 0..100u64 {
            n.nodes[0].send_local(&build(T_VNOTE, 0, 12, 100 + id, 0, &blob(1024)));
        }
        n.link(0, 1); // 100 x ~1KB; the 64KB REQ byte budget limits this sync.
        let first = n.got[1].len();
        assert!(first > 0 && first < 100, "got {first}");
        n.link(0, 1); // a later inventory/request cycle retrieves the remainder
        assert!(n.got[1].len() > first);
    }
}
