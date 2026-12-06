//! Deterministic in-memory transport for multi-node tests.
//!
//! A MemoryNetwork is a shared fabric. Each node gets a MemoryEndpoint with
//! a stable local ID. Links are explicit and bidirectional; frames are queued
//! FIFO and delivered only when the destination endpoint pumps its transport.
//! No threads, clocks, sockets, randomness, or async runtime are involved.

use crate::transport::{
    validate_frame_len, PeerId, ReceivedFrame, Transport, TransportError, TransportKind,
};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::rc::Rc;

#[derive(Clone)]
pub struct MemoryNetwork {
    inner: Rc<RefCell<Fabric>>,
    max_frame_len: usize,
}

#[derive(Default)]
struct Fabric {
    links: BTreeMap<PeerId, BTreeSet<PeerId>>,
    inboxes: BTreeMap<PeerId, VecDeque<ReceivedFrame>>,
}

pub struct MemoryEndpoint {
    id: PeerId,
    network: MemoryNetwork,
}

impl MemoryNetwork {
    pub fn new(max_frame_len: usize) -> Self {
        Self {
            inner: Rc::new(RefCell::new(Fabric::default())),
            max_frame_len,
        }
    }

    pub fn endpoint(&self, id: PeerId) -> MemoryEndpoint {
        let mut fabric = self.inner.borrow_mut();
        fabric.links.entry(id).or_default();
        fabric.inboxes.entry(id).or_default();
        drop(fabric);
        MemoryEndpoint {
            id,
            network: self.clone(),
        }
    }

    /// Create a bidirectional link between two known or future endpoint IDs.
    pub fn connect(&self, a: PeerId, b: PeerId) {
        if a == b {
            return;
        }
        let mut fabric = self.inner.borrow_mut();
        fabric.links.entry(a).or_default().insert(b);
        fabric.links.entry(b).or_default().insert(a);
        fabric.inboxes.entry(a).or_default();
        fabric.inboxes.entry(b).or_default();
    }

    pub fn disconnect(&self, a: PeerId, b: PeerId) {
        let mut fabric = self.inner.borrow_mut();
        if let Some(peers) = fabric.links.get_mut(&a) {
            peers.remove(&b);
        }
        if let Some(peers) = fabric.links.get_mut(&b) {
            peers.remove(&a);
        }
    }

    pub fn queued_frames(&self, id: PeerId) -> usize {
        self.inner
            .borrow()
            .inboxes
            .get(&id)
            .map_or(0, VecDeque::len)
    }
}

impl MemoryEndpoint {
    pub fn id(&self) -> PeerId {
        self.id
    }
}

impl Transport for MemoryEndpoint {
    fn kind(&self) -> TransportKind {
        TransportKind::Memory
    }

    fn max_frame_len(&self) -> usize {
        self.network.max_frame_len
    }

    fn send_frame(&mut self, peer: PeerId, frame: &[u8]) -> Result<(), TransportError> {
        validate_frame_len(frame.len(), self.max_frame_len())?;
        let mut fabric = self.network.inner.borrow_mut();
        let linked = fabric
            .links
            .get(&self.id)
            .is_some_and(|peers| peers.contains(&peer));
        if !linked {
            return Err(TransportError::PeerUnavailable(peer));
        }
        let inbox = fabric.inboxes.entry(peer).or_default();
        inbox.push_back(ReceivedFrame {
            peer: self.id,
            bytes: frame.to_vec(),
        });
        Ok(())
    }

    fn recv_frame(&mut self) -> Result<Option<ReceivedFrame>, TransportError> {
        let mut fabric = self.network.inner.borrow_mut();
        Ok(fabric.inboxes.entry(self.id).or_default().pop_front())
    }

    fn peers(&self) -> Vec<PeerId> {
        self.network
            .inner
            .borrow()
            .links
            .get(&self.id)
            .map(|peers| peers.iter().copied().collect())
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mesh_event_pump_gossips_between_independent_nodes() {
        use crate::mesh::{build, Mesh, T_SOS};

        let network = MemoryNetwork::new(16 * 1024);
        let mut mesh_a = Mesh::default();
        let mut mesh_b = Mesh::default();
        let mut endpoint_a = network.endpoint(10);
        let mut endpoint_b = network.endpoint(20);
        network.connect(10, 20);

        // First pump discovers peers and exchanges INV/REQ control frames.
        mesh_a.pump_transport(&mut endpoint_a).unwrap();
        mesh_b.pump_transport(&mut endpoint_b).unwrap();
        mesh_a.pump_transport(&mut endpoint_a).unwrap();
        mesh_b.pump_transport(&mut endpoint_b).unwrap();

        let event = build(T_SOS, 0, 8, (0xAABBCCDDu64 << 24) | 1, 0, b"test sos");
        mesh_a.send_local(&event);
        mesh_a.pump_transport(&mut endpoint_a).unwrap();
        mesh_b.pump_transport(&mut endpoint_b).unwrap();

        assert_eq!(mesh_b.pop_delivered(), Some(event));
    }

    #[test]
    fn mesh_transport_pump_observes_link_removal() {
        use crate::mesh::Mesh;
        let network = MemoryNetwork::new(1024);
        let mut mesh = Mesh::default();
        let mut endpoint = network.endpoint(1);
        let _peer = network.endpoint(2);
        network.connect(1, 2);
        mesh.pump_transport(&mut endpoint).unwrap();
        assert!(mesh.connected_peers().contains(&2));
        network.disconnect(1, 2);
        mesh.pump_transport(&mut endpoint).unwrap();
        assert!(!mesh.connected_peers().contains(&2));
    }

    #[test]
    fn endpoints_exchange_frames_fifo_with_explicit_peer_identity() {
        let network = MemoryNetwork::new(256);
        let mut a = network.endpoint(1);
        let mut b = network.endpoint(2);
        network.connect(1, 2);
        a.send_frame(2, b"first").unwrap();
        a.send_frame(2, b"second").unwrap();
        assert_eq!(
            b.recv_frame().unwrap(),
            Some(ReceivedFrame {
                peer: 1,
                bytes: b"first".to_vec()
            })
        );
        assert_eq!(
            b.recv_frame().unwrap(),
            Some(ReceivedFrame {
                peer: 1,
                bytes: b"second".to_vec()
            })
        );
        assert_eq!(b.recv_frame().unwrap(), None);
    }

    #[test]
    fn disconnected_peer_cannot_receive() {
        let network = MemoryNetwork::new(256);
        let mut a = network.endpoint(1);
        let _b = network.endpoint(2);
        network.connect(1, 2);
        network.disconnect(1, 2);
        assert_eq!(
            a.send_frame(2, b"x"),
            Err(TransportError::PeerUnavailable(2))
        );
    }

    #[test]
    fn oversized_frames_are_rejected_before_queueing() {
        let network = MemoryNetwork::new(4);
        let mut a = network.endpoint(1);
        let _b = network.endpoint(2);
        network.connect(1, 2);
        assert!(matches!(
            a.send_frame(2, b"12345"),
            Err(TransportError::FrameTooLarge {
                actual: 5,
                maximum: 4
            })
        ));
        assert_eq!(network.queued_frames(2), 0);
    }
}
