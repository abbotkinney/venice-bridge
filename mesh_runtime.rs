//! Small, deterministic runtime wrapper around the existing mesh and transport.
//!
//! This is deliberately a caller-driven runtime core, not a daemon or HTTP API.
//! The host owns its event loop and decides when to call `pump`. Persistent
//! custody uses the existing Mesh/Store implementation. UDP peers must be
//! explicitly configured and should only be used on an owner-controlled LAN
//! or authenticated overlay.

use crate::adapter::AdapterDescriptor;
use crate::local_datagram::LocalDatagramTransport;
use crate::mesh::{self, Mesh, T_HELLO, T_INV, T_REQ};
use crate::transport::{Transport, TransportError};
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::path::Path;

#[derive(Debug)]
pub enum RuntimeError {
    Transport(TransportError),
    Io(io::Error),
    InvalidFrame,
    ControlFrameNotAllowed,
}

impl fmt::Display for RuntimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(error) => write!(f, "transport error: {error}"),
            Self::Io(error) => write!(f, "runtime storage error: {error}"),
            Self::InvalidFrame => write!(f, "invalid Venice mesh frame"),
            Self::ControlFrameNotAllowed => write!(f, "mesh control frames cannot be published by applications"),
        }
    }
}

impl std::error::Error for RuntimeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Transport(error) => Some(error),
            Self::Io(error) => Some(error),
            Self::InvalidFrame | Self::ControlFrameNotAllowed => None,
        }
    }
}

impl From<TransportError> for RuntimeError {
    fn from(error: TransportError) -> Self { Self::Transport(error) }
}

/// Counters describe local runtime activity, not remote delivery guarantees.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RuntimeStats {
    pub publish_accepted: u64,
    /// Frames counted by completed successful pump calls only.
    pub transport_frames_moved: u64,
    /// Pump calls that returned an error; partial progress is not counted above.
    pub pump_errors: u64,
    pub app_frames_dequeued: u64,
}

/// A single-threaded Venice mesh runtime core.
///
/// The embedding application drives this with a bounded polling cadence.
/// It does not create background threads, open public listeners, or claim
/// delivery beyond the evidence actually provided by the transport.
pub struct MeshRuntime<T: Transport = LocalDatagramTransport> {
    mesh: Mesh,
    transport: T,
    stats: RuntimeStats,
}

impl MeshRuntime<LocalDatagramTransport> {
    /// Bind the local UDP endpoint, register the configured peer allowlist,
    /// and open the existing persistent frame store under `data_dir`.
    pub fn open(
        bind: SocketAddr,
        max_frame_len: usize,
        data_dir: &Path,
        peers: &[(u64, SocketAddr)],
    ) -> Result<Self, RuntimeError> {
        std::fs::create_dir_all(data_dir.join("frames")).map_err(RuntimeError::Io)?;
        let mut transport = LocalDatagramTransport::bind(bind, max_frame_len)?;
        for (peer_id, address) in peers {
            transport.register_peer(*peer_id, *address)?;
        }

        let mut mesh = Mesh::default();
        mesh.open(data_dir);

        Ok(Self { mesh, transport, stats: RuntimeStats::default() })
    }

    /// Actual bound address, including an OS-assigned port when binding :0.
    pub fn local_addr(&self) -> Result<SocketAddr, RuntimeError> {
        Ok(self.transport.local_addr()?)
    }

    /// Add or update an explicitly configured UDP peer. The mesh observes the
    /// change on the next call to `pump` and performs its normal peer-up sync.
    pub fn register_peer(
        &mut self,
        peer_id: u64,
        address: SocketAddr,
    ) -> Result<(), RuntimeError> {
        self.transport.register_peer(peer_id, address)?;
        Ok(())
    }

    /// Remove a configured UDP peer.
    pub fn remove_peer(&mut self, peer_id: u64) -> bool {
        self.transport.remove_peer(peer_id)
    }
}

impl<T: Transport> MeshRuntime<T> {
    /// Construct the same Venice mesh runtime over any implementation of the
    /// existing complete-frame Transport contract. The transport owns its
    /// native link/MAC, framing and retry behavior; this runtime only pumps
    /// complete Venice mesh frames.
    pub fn from_transport(transport: T, data_dir: &Path) -> Result<Self, RuntimeError> {
        std::fs::create_dir_all(data_dir.join("frames")).map_err(RuntimeError::Io)?;
        let mut mesh = Mesh::default();
        mesh.open(data_dir);
        Ok(Self { mesh, transport, stats: RuntimeStats::default() })
    }

    pub fn descriptor(&self) -> AdapterDescriptor {
        self.transport.descriptor()
    }

    /// Peer handles configured on this local transport. These are not
    /// authenticated Venice identities.
    pub fn configured_peers(&self) -> Vec<u64> {
        self.transport.peers()
    }

    pub fn max_frame_len(&self) -> usize {
        self.transport.max_frame_len()
    }

    /// Submit one complete application frame to the mesh.
    ///
    /// The mesh validates frame structure and owns deduplication, relay, and
    /// store-and-forward behavior. Application callers cannot inject INV/REQ
    /// gossip control frames or HELLO control frames through this method.
    pub fn publish_frame(&mut self, frame: &[u8]) -> Result<(), RuntimeError> {
        if frame.len() > self.transport.max_frame_len() {
            return Err(RuntimeError::Transport(TransportError::FrameTooLarge {
                actual: frame.len(),
                maximum: self.transport.max_frame_len(),
            }));
        }
        let parsed = mesh::parse(frame).ok_or(RuntimeError::InvalidFrame)?;
        if matches!(parsed.ftype, T_HELLO | T_INV | T_REQ) {
            return Err(RuntimeError::ControlFrameNotAllowed);
        }
        self.mesh.send_local(frame);
        self.stats.publish_accepted = self.stats.publish_accepted.saturating_add(1);
        Ok(())
    }

    /// Advance peer lifecycle, transmit queued mesh events, and ingest ready
    /// datagrams. A successful send remains local socket acceptance only.
    pub fn pump(&mut self) -> Result<usize, RuntimeError> {
        match self.mesh.pump_transport(&mut self.transport) {
            Ok(moved) => {
                self.stats.transport_frames_moved =
                    self.stats.transport_frames_moved.saturating_add(moved as u64);
                Ok(moved)
            }
            Err(error) => {
                self.stats.pump_errors = self.stats.pump_errors.saturating_add(1);
                Err(RuntimeError::Transport(error))
            }
        }
    }

    /// Pop one newly received application frame accepted by the mesh's
    /// deduplication/relay path. This is not proof of application processing
    /// or durable custody by the receiving application.
    pub fn pop_delivered(&mut self) -> Option<Vec<u8>> {
        let frame = self.mesh.pop_delivered()?;
        self.stats.app_frames_dequeued = self.stats.app_frames_dequeued.saturating_add(1);
        Some(frame)
    }

    pub fn connected_peers(&self) -> Vec<u64> {
        self.mesh.connected_peers()
    }

    pub fn stored_ids(&self, limit: usize) -> Vec<u64> {
        self.mesh.stored_ids(limit)
    }

    pub fn stored_frame(&self, id: u64) -> Option<Vec<u8>> {
        self.mesh.stored_frame(id)
    }

    pub fn stats(&self) -> RuntimeStats { self.stats }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mesh::{build, T_SOS};
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn loopback() -> SocketAddr { "127.0.0.1:0".parse().unwrap() }

    fn temp_dir() -> std::path::PathBuf {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        std::env::temp_dir().join(format!("venice-runtime-{nonce}"))
    }

    #[test]
    fn generic_runtime_uses_existing_transport_contract_without_udp_assumptions() {
        use crate::memory_transport::MemoryNetwork;

        let network = MemoryNetwork::new(16 * 1024);
        let endpoint_a = network.endpoint(101);
        let endpoint_b = network.endpoint(202);
        network.connect(101, 202);
        let dir_a = temp_dir();
        let dir_b = temp_dir();
        let mut a = MeshRuntime::from_transport(endpoint_a, &dir_a).unwrap();
        let mut b = MeshRuntime::from_transport(endpoint_b, &dir_b).unwrap();

        a.pump().unwrap();
        b.pump().unwrap();
        let frame = build(T_SOS, 0, 8, (0xAABBCCDDu64 << 24) | 21, 0, b"generic adapter path");
        a.publish_frame(&frame).unwrap();
        a.pump().unwrap();
        b.pump().unwrap();
        assert_eq!(b.pop_delivered(), Some(frame));
        assert_eq!(a.descriptor().adapter_id, "venice.memory");

        drop(a);
        drop(b);
        let _ = fs::remove_dir_all(dir_a);
        let _ = fs::remove_dir_all(dir_b);
    }

    #[test]
    fn opens_persistent_mesh_and_exposes_adapter_state() {
        let dir = temp_dir();
        let runtime = MeshRuntime::open(loopback(), 4096, &dir, &[]).unwrap();
        assert_eq!(runtime.descriptor().adapter_id, "venice.local-udp");
        assert!(runtime.connected_peers().is_empty());
        drop(runtime);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn peer_allowlist_can_be_updated_and_mesh_state_tracks_removal() {
        let dir = temp_dir();
        let mut runtime = MeshRuntime::open(loopback(), 4096, &dir, &[]).unwrap();
        let remote = std::net::UdpSocket::bind(loopback()).unwrap();
        let remote_addr = remote.local_addr().unwrap();

        runtime.register_peer(42, remote_addr).unwrap();
        runtime.pump().unwrap();
        assert_eq!(runtime.connected_peers(), vec![42]);

        assert!(runtime.remove_peer(42));
        runtime.pump().unwrap();
        assert!(runtime.connected_peers().is_empty());
        assert!(!runtime.remove_peer(42));

        drop(remote);
        drop(runtime);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn unavailable_peer_does_not_block_other_peer_delivery() {
        let dir_a = temp_dir();
        let dir_b = temp_dir();
        let dir_c = temp_dir();
        let socket_a = std::net::UdpSocket::bind(loopback()).unwrap();
        let socket_b = std::net::UdpSocket::bind(loopback()).unwrap();
        let socket_c = std::net::UdpSocket::bind(loopback()).unwrap();
        let addr_a = socket_a.local_addr().unwrap();
        let addr_b = socket_b.local_addr().unwrap();
        let addr_c = socket_c.local_addr().unwrap();
        drop(socket_a);
        drop(socket_b);
        drop(socket_c);

        let mut a = MeshRuntime::open(
            addr_a,
            16 * 1024,
            &dir_a,
            &[(2, addr_b), (3, addr_c)],
        ).unwrap();
        let mut b = MeshRuntime::open(addr_b, 16 * 1024, &dir_b, &[(1, addr_a)]).unwrap();
        let mut c = MeshRuntime::open(addr_c, 16 * 1024, &dir_c, &[(1, addr_a)]).unwrap();
        a.pump().unwrap();
        b.pump().unwrap();
        c.pump().unwrap();

        let frame = build(T_SOS, 0, 8, (0xAABBCCDDu64 << 24) | 11, 0, b"healthy peer path");
        a.publish_frame(&frame).unwrap();
        assert!(a.remove_peer(2));
        assert!(a.pump().is_err());
        c.pump().unwrap();
        assert_eq!(c.pop_delivered(), Some(frame));

        drop(a);
        drop(b);
        drop(c);
        let _ = fs::remove_dir_all(dir_a);
        let _ = fs::remove_dir_all(dir_b);
        let _ = fs::remove_dir_all(dir_c);
    }

    #[test]
    fn inbound_frames_remain_available_when_pump_returns_send_error() {
        let dir_a = temp_dir();
        let dir_c = temp_dir();
        let socket_a = std::net::UdpSocket::bind(loopback()).unwrap();
        let socket_b = std::net::UdpSocket::bind(loopback()).unwrap();
        let socket_c = std::net::UdpSocket::bind(loopback()).unwrap();
        let addr_a = socket_a.local_addr().unwrap();
        let addr_b = socket_b.local_addr().unwrap();
        let addr_c = socket_c.local_addr().unwrap();
        drop(socket_a);
        drop(socket_b);
        drop(socket_c);

        let mut a = MeshRuntime::open(
            addr_a,
            16 * 1024,
            &dir_a,
            &[(2, addr_b), (3, addr_c)],
        ).unwrap();
        let mut c = MeshRuntime::open(addr_c, 16 * 1024, &dir_c, &[(1, addr_a)]).unwrap();
        a.pump().unwrap();
        c.pump().unwrap();

        let outbound = build(T_SOS, 0, 8, (0xAABBCCDDu64 << 24) | 12, 0, b"outbound");
        a.publish_frame(&outbound).unwrap();
        assert!(a.remove_peer(2));

        let inbound = build(T_SOS, 0, 8, (0xAABBCCDDu64 << 24) | 13, 0, b"inbound");
        c.publish_frame(&inbound).unwrap();
        c.pump().unwrap();

        // The unavailable peer causes an error, but the same pump still
        // receives and queues the healthy peer's inbound application frame.
        assert!(a.pump().is_err());
        assert_eq!(a.pop_delivered(), Some(inbound));

        drop(a);
        drop(c);
        let _ = fs::remove_dir_all(dir_a);
        let _ = fs::remove_dir_all(dir_c);
    }

    #[test]
    fn queued_application_frame_survives_peer_loss_and_retries() {
        let dir_a = temp_dir();
        let dir_b = temp_dir();
        let socket_a = std::net::UdpSocket::bind(loopback()).unwrap();
        let socket_b = std::net::UdpSocket::bind(loopback()).unwrap();
        let addr_a = socket_a.local_addr().unwrap();
        let addr_b = socket_b.local_addr().unwrap();
        drop(socket_a);
        drop(socket_b);

        let mut a = MeshRuntime::open(addr_a, 16 * 1024, &dir_a, &[(2, addr_b)]).unwrap();
        let mut b = MeshRuntime::open(addr_b, 16 * 1024, &dir_b, &[(1, addr_a)]).unwrap();
        a.pump().unwrap();
        b.pump().unwrap();

        let frame = build(T_SOS, 0, 8, (0xAABBCCDDu64 << 24) | 10, 0, b"retry after peer loss");
        a.publish_frame(&frame).unwrap();
        assert!(a.remove_peer(2));
        assert!(a.pump().is_err());
        assert_eq!(a.stats().pump_errors, 1);

        a.register_peer(2, addr_b).unwrap();
        a.pump().unwrap();
        b.pump().unwrap();
        assert_eq!(b.pop_delivered(), Some(frame));

        drop(a);
        drop(b);
        let _ = fs::remove_dir_all(dir_a);
        let _ = fs::remove_dir_all(dir_b);
    }

    #[test]
    fn stored_application_frame_survives_runtime_reopen() {
        let dir = temp_dir();
        let frame = build(T_SOS, 0, 8, (0xAABBCCDDu64 << 24) | 9, 0, b"persistent runtime");
        {
            let mut runtime = MeshRuntime::open(loopback(), 4096, &dir, &[]).unwrap();
            runtime.publish_frame(&frame).unwrap();
            assert!(runtime.stored_ids(10).contains(&((0xAABBCCDDu64 << 24) | 9)));
        }
        {
            let runtime = MeshRuntime::open(loopback(), 4096, &dir, &[]).unwrap();
            assert_eq!(
                runtime.stored_frame((0xAABBCCDDu64 << 24) | 9),
                Some(frame)
            );
        }
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn application_ingress_rejects_malformed_and_control_frames() {
        let dir = temp_dir();
        let mut runtime = MeshRuntime::open(loopback(), 4096, &dir, &[]).unwrap();
        assert!(matches!(runtime.publish_frame(b"not a frame"), Err(RuntimeError::InvalidFrame)));
        let hello = build(crate::mesh::T_HELLO, 0, 1, 1, 0, b"hello");
        assert!(matches!(runtime.publish_frame(&hello), Err(RuntimeError::ControlFrameNotAllowed)));
        assert_eq!(runtime.stats().publish_accepted, 0);
        drop(runtime);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn two_runtime_instances_exchange_mesh_events() {
        let dir_a = temp_dir();
        let dir_b = temp_dir();
        let socket_a = std::net::UdpSocket::bind(loopback()).unwrap();
        let socket_b = std::net::UdpSocket::bind(loopback()).unwrap();
        let addr_a = socket_a.local_addr().unwrap();
        let addr_b = socket_b.local_addr().unwrap();
        drop(socket_a);
        drop(socket_b);
        let mut a = MeshRuntime::open(addr_a, 16 * 1024, &dir_a, &[(2, addr_b)]).unwrap();
        let mut b = MeshRuntime::open(addr_b, 16 * 1024, &dir_b, &[(1, addr_a)]).unwrap();

        // First poll establishes the configured transport peers in Mesh.
        a.pump().unwrap();
        b.pump().unwrap();

        let frame = build(T_SOS, 0, 8, (0xAABBCCDDu64 << 24) | 7, 0, b"runtime test");
        a.publish_frame(&frame).unwrap();
        a.pump().unwrap();
        b.pump().unwrap();
        assert_eq!(b.pop_delivered(), Some(frame));
        assert_eq!(a.stats().publish_accepted, 1);
        assert_eq!(b.stats().app_frames_dequeued, 1);

        drop(a);
        drop(b);
        let _ = fs::remove_dir_all(dir_a);
        let _ = fs::remove_dir_all(dir_b);
    }
}
