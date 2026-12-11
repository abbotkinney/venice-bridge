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

impl std::error::Error for RuntimeError {}

impl From<TransportError> for RuntimeError {
    fn from(error: TransportError) -> Self { Self::Transport(error) }
}

/// Counters describe local runtime activity, not remote delivery guarantees.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RuntimeStats {
    pub publish_accepted: u64,
    pub transport_frames_moved: u64,
    pub app_frames_dequeued: u64,
}

/// A single-threaded Venice mesh runtime core.
///
/// The embedding application drives this with a bounded polling cadence.
/// It does not create background threads, open public listeners, or claim
/// delivery beyond the evidence actually provided by the transport.
pub struct MeshRuntime {
    mesh: Mesh,
    transport: LocalDatagramTransport,
    stats: RuntimeStats,
}

impl MeshRuntime {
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

    pub fn descriptor(&self) -> AdapterDescriptor {
        self.transport.descriptor()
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
        let moved = self.mesh.pump_transport(&mut self.transport)?;
        self.stats.transport_frames_moved =
            self.stats.transport_frames_moved.saturating_add(moved as u64);
        Ok(moved)
    }

    /// Pop one newly received application frame. The caller is responsible
    /// for its own bounded application queue and durable processing policy.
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
    fn opens_persistent_mesh_and_exposes_adapter_state() {
        let dir = temp_dir();
        let runtime = MeshRuntime::open(loopback(), 4096, &dir, &[]).unwrap();
        assert_eq!(runtime.descriptor().adapter_id, "venice.local-udp");
        assert!(runtime.connected_peers().is_empty());
        drop(runtime);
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
