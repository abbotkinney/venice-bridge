//! Non-blocking UDP transport for trusted local-network peers.
//!
//! This adapter carries complete Venice frames over an owner-configured UDP
//! socket. It does not discover peers, authenticate them, encrypt payloads,
//! fragment frames, or provide durable delivery. Use an authenticated network
//! boundary (for example, a separately configured VPN) and the Venice
//! application security layer when crossing an untrusted network.
//!
//! Peer IDs are local handles mapped explicitly to socket addresses. Unknown
//! source addresses are dropped rather than promoted into the peer table.

use crate::adapter::{AdapterDescriptor, AdapterVersion, LinkCapabilities};
use crate::transport::{
    validate_frame_len, PeerId, ReceivedFrame, Transport, TransportError, TransportKind,
};
use std::collections::BTreeMap;
use std::net::{SocketAddr, UdpSocket};

/// Maximum UDP payload size for IPv4 (excluding IP and UDP headers).
const MAX_UDP_PAYLOAD: usize = 65_507;

/// A non-blocking UDP socket with an explicit peer allowlist.
pub struct LocalDatagramTransport {
    socket: UdpSocket,
    max_frame_len: usize,
    rx_buffer: Vec<u8>,
    peers_by_id: BTreeMap<PeerId, SocketAddr>,
    ids_by_addr: BTreeMap<SocketAddr, PeerId>,
}

impl LocalDatagramTransport {
    /// Bind a UDP socket and set it non-blocking.
    ///
    /// `max_frame_len` is capped at the largest IPv4 UDP payload. The caller
    /// must register peers with `register_peer` before sending to them.
    pub fn bind(
        address: SocketAddr,
        max_frame_len: usize,
    ) -> Result<Self, TransportError> {
        if max_frame_len > MAX_UDP_PAYLOAD {
            return Err(TransportError::Io(format!(
                "maximum frame length {max_frame_len} exceeds UDP payload limit {MAX_UDP_PAYLOAD}"
            )));
        }
        let socket = UdpSocket::bind(address).map_err(map_io_error)?;
        socket.set_nonblocking(true).map_err(map_io_error)?;
        Ok(Self {
            socket,
            max_frame_len,
            rx_buffer: vec![0_u8; max_frame_len + 1],
            peers_by_id: BTreeMap::new(),
            ids_by_addr: BTreeMap::new(),
        })
    }

    /// Return the actual local socket address (useful with port 0 in tests).
    pub fn local_addr(&self) -> Result<SocketAddr, TransportError> {
        self.socket.local_addr().map_err(map_io_error)
    }

    /// Register a peer mapping. Re-registering the same pair is idempotent;
    /// conflicting mappings are rejected.
    pub fn register_peer(
        &mut self,
        peer: PeerId,
        address: SocketAddr,
    ) -> Result<(), TransportError> {
        if let Some(existing) = self.peers_by_id.get(&peer) {
            if *existing != address {
                return Err(TransportError::Io(format!(
                    "peer {peer} is already mapped to {existing}"
                )));
            }
        }
        if let Some(existing_peer) = self.ids_by_addr.get(&address) {
            if *existing_peer != peer {
                return Err(TransportError::Io(format!(
                    "address {address} is already mapped to peer {existing_peer}"
                )));
            }
        }
        self.peers_by_id.insert(peer, address);
        self.ids_by_addr.insert(address, peer);
        Ok(())
    }

    /// Remove a peer and its reverse address mapping.
    pub fn remove_peer(&mut self, peer: PeerId) -> bool {
        if let Some(address) = self.peers_by_id.remove(&peer) {
            self.ids_by_addr.remove(&address);
            true
        } else {
            false
        }
    }
}

impl Transport for LocalDatagramTransport {
    fn descriptor(&self) -> AdapterDescriptor {
        AdapterDescriptor::new(
            "venice.local-udp",
            AdapterVersion::V1_0_0,
            TransportKind::LocalDatagram,
            LinkCapabilities {
                max_frame_len: self.max_frame_len,
                supports_unicast: true,
                supports_broadcast: false,
                supports_fragmentation: false,
                persistent_queue: false,
                authenticated_link: false,
                estimated_latency_ms: None,
            },
        )
    }

    fn kind(&self) -> TransportKind {
        TransportKind::LocalDatagram
    }

    fn max_frame_len(&self) -> usize {
        self.max_frame_len
    }

    fn send_frame(&mut self, peer: PeerId, frame: &[u8]) -> Result<(), TransportError> {
        validate_frame_len(frame.len(), self.max_frame_len)?;
        let address = self
            .peers_by_id
            .get(&peer)
            .copied()
            .ok_or(TransportError::PeerUnavailable(peer))?;
        match self.socket.send_to(frame, address) {
            Ok(written) if written == frame.len() => Ok(()),
            Ok(written) => Err(TransportError::Io(format!(
                "UDP datagram was only partially accepted: {written}/{} bytes",
                frame.len()
            ))),
            Err(error) => Err(map_io_error(error)),
        }
    }

    /// Read at most one datagram per poll. Unknown sources are discarded.
    /// A max+1 receive buffer detects oversized frames without allocating an
    /// unbounded buffer from untrusted network input.
    fn recv_frame(&mut self) -> Result<Option<ReceivedFrame>, TransportError> {
        const MAX_UNKNOWN_SOURCES_PER_POLL: usize = 64;
        let mut discarded = 0usize;

        loop {
            let (length, address) = match self.socket.recv_from(&mut self.rx_buffer) {
                Ok(result) => result,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    return Ok(None);
                }
                Err(error) => return Err(map_io_error(error)),
            };

            // Unknown UDP sources are discarded. Keep draining the socket so
            // one unregistered datagram cannot hide a queued authorized frame.
            let Some(peer) = self.ids_by_addr.get(&address).copied() else {
                discarded += 1;
                if discarded >= MAX_UNKNOWN_SOURCES_PER_POLL {
                    return Ok(None);
                }
                continue;
            };

            if length > self.max_frame_len {
                return Err(TransportError::FrameTooLarge {
                    actual: length,
                    maximum: self.max_frame_len,
                });
            }

            return Ok(Some(ReceivedFrame {
                peer,
                bytes: self.rx_buffer[..length].to_vec(),
            }));
        }
    }

    fn peers(&self) -> Vec<PeerId> {
        self.peers_by_id.keys().copied().collect()
    }
}

fn map_io_error(error: std::io::Error) -> TransportError {
    if error.kind() == std::io::ErrorKind::WouldBlock {
        TransportError::WouldBlock
    } else {
        TransportError::Io(error.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn loopback() -> SocketAddr {
        "127.0.0.1:0".parse().expect("valid loopback address")
    }

    #[test]
    fn exchanges_complete_frames_between_registered_peers() {
        let mut a = LocalDatagramTransport::bind(loopback(), 1024).unwrap();
        let mut b = LocalDatagramTransport::bind(loopback(), 1024).unwrap();
        let a_addr = a.local_addr().unwrap();
        let b_addr = b.local_addr().unwrap();
        a.register_peer(20, b_addr).unwrap();
        b.register_peer(10, a_addr).unwrap();

        a.send_frame(20, b"venice-local-frame").unwrap();

        assert_eq!(
            b.recv_frame().unwrap(),
            Some(ReceivedFrame {
                peer: 10,
                bytes: b"venice-local-frame".to_vec(),
            })
        );
    }

    #[test]
    fn non_blocking_receive_returns_none_when_idle() {
        let mut transport = LocalDatagramTransport::bind(loopback(), 128).unwrap();
        assert_eq!(transport.recv_frame().unwrap(), None);
    }

    #[test]
    fn rejects_oversized_frames_before_sending() {
        let mut a = LocalDatagramTransport::bind(loopback(), 4).unwrap();
        let b = LocalDatagramTransport::bind(loopback(), 4).unwrap();
        a.register_peer(2, b.local_addr().unwrap()).unwrap();
        assert_eq!(
            a.send_frame(2, b"12345"),
            Err(TransportError::FrameTooLarge {
                actual: 5,
                maximum: 4,
            })
        );
    }

    #[test]
    fn refuses_unknown_peer_ids_and_conflicting_address_mappings() {
        let mut a = LocalDatagramTransport::bind(loopback(), 128).unwrap();
        let b = LocalDatagramTransport::bind(loopback(), 128).unwrap();
        let address = b.local_addr().unwrap();
        assert_eq!(
            a.send_frame(99, b"hello"),
            Err(TransportError::PeerUnavailable(99))
        );
        a.register_peer(1, address).unwrap();
        assert!(a.register_peer(2, address).is_err());
        assert!(a.register_peer(1, "127.0.0.1:65530".parse().unwrap()).is_err());
    }

    #[test]
    fn descriptor_is_truthful_about_security_and_delivery() {
        let transport = LocalDatagramTransport::bind(loopback(), 512).unwrap();
        let descriptor = transport.descriptor();
        assert_eq!(descriptor.adapter_id, "venice.local-udp");
        assert_eq!(descriptor.transport_kind, TransportKind::LocalDatagram);
        assert_eq!(descriptor.capabilities.max_frame_len, 512);
        assert!(descriptor.capabilities.supports_unicast);
        assert!(!descriptor.capabilities.authenticated_link);
        assert!(!descriptor.capabilities.persistent_queue);
    }

    #[test]
    fn rejects_oversized_inbound_datagrams() {
        let mut receiver = LocalDatagramTransport::bind(loopback(), 4).unwrap();
        let mut sender = LocalDatagramTransport::bind(loopback(), 16).unwrap();
        let sender_addr = sender.local_addr().unwrap();
        let receiver_addr = receiver.local_addr().unwrap();
        receiver.register_peer(1, sender_addr).unwrap();
        sender.register_peer(2, receiver_addr).unwrap();

        sender.send_frame(2, b"12345").unwrap();

        assert_eq!(
            receiver.recv_frame(),
            Err(TransportError::FrameTooLarge {
                actual: 5,
                maximum: 4,
            })
        );
    }

    #[test]
    fn silently_discards_datagrams_from_unregistered_sources() {
        let mut receiver = LocalDatagramTransport::bind(loopback(), 128).unwrap();
        let mut sender = LocalDatagramTransport::bind(loopback(), 128).unwrap();
        sender.register_peer(2, receiver.local_addr().unwrap()).unwrap();
        sender.send_frame(2, b"untrusted").unwrap();

        assert_eq!(receiver.recv_frame().unwrap(), None);
        assert!(receiver.peers().is_empty());
    }

    #[test]
    fn drains_unknown_sources_before_returning_a_registered_frame() {
        let mut receiver = LocalDatagramTransport::bind(loopback(), 128).unwrap();
        let mut unknown_sender = LocalDatagramTransport::bind(loopback(), 128).unwrap();
        let mut known_sender = LocalDatagramTransport::bind(loopback(), 128).unwrap();
        let receiver_addr = receiver.local_addr().unwrap();
        let known_addr = known_sender.local_addr().unwrap();

        receiver.register_peer(7, known_addr).unwrap();
        unknown_sender.register_peer(8, receiver_addr).unwrap();
        known_sender.register_peer(9, receiver_addr).unwrap();

        unknown_sender.send_frame(8, b"drop this").unwrap();
        known_sender.send_frame(9, b"deliver this").unwrap();

        assert_eq!(
            receiver.recv_frame().unwrap(),
            Some(ReceivedFrame {
                peer: 7,
                bytes: b"deliver this".to_vec(),
            })
        );
    }

    #[test]
    fn re_registering_the_same_peer_address_is_idempotent() {
        let mut transport = LocalDatagramTransport::bind(loopback(), 128).unwrap();
        let peer = LocalDatagramTransport::bind(loopback(), 128).unwrap();
        let address = peer.local_addr().unwrap();
        transport.register_peer(4, address).unwrap();
        transport.register_peer(4, address).unwrap();
        assert_eq!(transport.peers(), vec![4]);
    }

    #[test]
    fn existing_mesh_pump_exchanges_events_over_local_udp() {
        use crate::mesh::{build, Mesh, T_SOS};

        let mut transport_a = LocalDatagramTransport::bind(loopback(), 16 * 1024).unwrap();
        let mut transport_b = LocalDatagramTransport::bind(loopback(), 16 * 1024).unwrap();
        let address_a = transport_a.local_addr().unwrap();
        let address_b = transport_b.local_addr().unwrap();
        transport_a.register_peer(20, address_b).unwrap();
        transport_b.register_peer(10, address_a).unwrap();

        let mut mesh_a = Mesh::default();
        let mut mesh_b = Mesh::default();

        // Exchange the existing mesh inventory/request control frames.
        mesh_a.pump_transport(&mut transport_a).unwrap();
        mesh_b.pump_transport(&mut transport_b).unwrap();
        mesh_a.pump_transport(&mut transport_a).unwrap();
        mesh_b.pump_transport(&mut transport_b).unwrap();

        let event = build(T_SOS, 0, 8, (0xAABBCCDDu64 << 24) | 1, 0, b"udp sos");
        mesh_a.send_local(&event);
        mesh_a.pump_transport(&mut transport_a).unwrap();
        mesh_b.pump_transport(&mut transport_b).unwrap();

        assert_eq!(mesh_b.pop_delivered(), Some(event));
    }

    #[test]
    fn existing_mesh_pump_relays_between_three_udp_nodes() {
        use crate::mesh::{build, Mesh, T_SOS};

        let mut transport_a = LocalDatagramTransport::bind(loopback(), 16 * 1024).unwrap();
        let mut transport_b = LocalDatagramTransport::bind(loopback(), 16 * 1024).unwrap();
        let mut transport_c = LocalDatagramTransport::bind(loopback(), 16 * 1024).unwrap();

        let address_a = transport_a.local_addr().unwrap();
        let address_b = transport_b.local_addr().unwrap();
        let address_c = transport_c.local_addr().unwrap();

        // A—B—C: B is the only path between A and C.
        transport_a.register_peer(20, address_b).unwrap();
        transport_b.register_peer(10, address_a).unwrap();
        transport_b.register_peer(30, address_c).unwrap();
        transport_c.register_peer(20, address_b).unwrap();

        let mut mesh_a = Mesh::default();
        let mut mesh_b = Mesh::default();
        let mut mesh_c = Mesh::default();

        mesh_a.pump_transport(&mut transport_a).unwrap();
        mesh_b.pump_transport(&mut transport_b).unwrap();
        mesh_c.pump_transport(&mut transport_c).unwrap();

        let event = build(T_SOS, 0, 8, (0x11223344u64 << 24) | 2, 0, b"three node relay");
        mesh_a.send_local(&event);
        mesh_a.pump_transport(&mut transport_a).unwrap();
        mesh_b.pump_transport(&mut transport_b).unwrap();
        mesh_c.pump_transport(&mut transport_c).unwrap();

        assert_eq!(mesh_b.pop_delivered(), Some(event.clone()));
        assert_eq!(mesh_c.pop_delivered(), Some(event));
    }

    #[test]
    fn remove_peer_clears_both_directions() {
        let mut a = LocalDatagramTransport::bind(loopback(), 128).unwrap();
        let b = LocalDatagramTransport::bind(loopback(), 128).unwrap();
        a.register_peer(7, b.local_addr().unwrap()).unwrap();
        assert!(a.remove_peer(7));
        assert!(a.peers().is_empty());
        assert!(!a.remove_peer(7));
    }
}
