//! Transport boundary for Venice Bridge.
//!
//! Transports move complete Venice mesh frames between opaque peer IDs. They
//! do not parse application payloads, establish Venice membership, or provide
//! end-to-end message encryption. Link encryption (for example, WireGuard)
//! does not replace application security.
//!
//! The synchronous datagram contract matches the current Mesh pump. Stream
//! transports such as a future Tor adapter must implement length-delimited
//! framing internally and return exactly one complete frame.

use std::fmt;

/// Opaque transport-local peer handle; not a Venice NodeId or credential.
pub type PeerId = u64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportKind { LocalDatagram, Memory, WireGuard, LoRa, Tor, Other }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceivedFrame {
    pub peer: PeerId,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportError {
    FrameTooLarge { actual: usize, maximum: usize },
    PeerUnavailable(PeerId),
    WouldBlock,
    Closed,
    Io(String),
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FrameTooLarge { actual, maximum } => write!(f, "frame too large: {actual} > {maximum}"),
            Self::PeerUnavailable(peer) => write!(f, "peer {peer} unavailable"),
            Self::WouldBlock => write!(f, "transport would block"),
            Self::Closed => write!(f, "transport closed"),
            Self::Io(message) => write!(f, "transport I/O error: {message}"),
        }
    }
}
impl std::error::Error for TransportError {}

/// Replaceable path for complete Venice mesh frames.
///
/// Implementations preserve bytes and frame boundaries, enforce size bounds,
/// and never equate a transport peer handle with an authenticated identity.
/// A successful send means accepted by the local transport, not durable
/// delivery. recv_frame is non-blocking and returns None when no frame is ready.
pub trait Transport {
    /// Stable adapter metadata. The default keeps existing implementations source-compatible.
    fn descriptor(&self) -> crate::adapter::AdapterDescriptor {
        crate::adapter::AdapterDescriptor::legacy(self.kind(), self.max_frame_len())
    }

    fn kind(&self) -> TransportKind;
    fn max_frame_len(&self) -> usize;
    fn send_frame(&mut self, peer: PeerId, frame: &[u8]) -> Result<(), TransportError>;
    fn recv_frame(&mut self) -> Result<Option<ReceivedFrame>, TransportError>;
    fn peers(&self) -> Vec<PeerId>;
}

pub fn validate_frame_len(frame_len: usize, maximum: usize) -> Result<(), TransportError> {
    if frame_len > maximum {
        return Err(TransportError::FrameTooLarge { actual: frame_len, maximum });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn accepts_frame_at_limit() { assert_eq!(validate_frame_len(128, 128), Ok(())); }
    #[test]
    fn rejects_frame_over_limit() {
        assert_eq!(validate_frame_len(129, 128),
            Err(TransportError::FrameTooLarge { actual: 129, maximum: 128 }));
    }
}
