//! Additive adapter metadata and shared delivery vocabulary.
//!
//! This module deliberately extends the existing synchronous `Transport`
//! contract instead of introducing a competing transport trait. The current
//! `Transport::send_frame` result continues to mean local adapter acceptance
//! only; later delivery stages require explicit evidence from the relevant
//! layer and must never be inferred from a successful local send.

use crate::transport::TransportKind;

/// Version of an adapter implementation, independent of the Venice wire version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct AdapterVersion {
    pub major: u16,
    pub minor: u16,
    pub patch: u16,
}

impl AdapterVersion {
    pub const V1_0_0: Self = Self {
        major: 1,
        minor: 0,
        patch: 0,
    };
}

/// Capabilities and hard limits advertised by one adapter instance.
///
/// These describe the link/adapter, not application module support. A module
/// must not assume that a message can use a link merely because the peer is
/// reachable; it must also respect the advertised limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkCapabilities {
    pub max_frame_len: usize,
    pub supports_unicast: bool,
    pub supports_broadcast: bool,
    pub supports_fragmentation: bool,
    pub persistent_queue: bool,
    pub authenticated_link: bool,
    pub estimated_latency_ms: Option<u32>,
}

impl LinkCapabilities {
    pub const fn complete_frame_unicast(max_frame_len: usize) -> Self {
        Self {
            max_frame_len,
            supports_unicast: true,
            supports_broadcast: false,
            supports_fragmentation: false,
            persistent_queue: false,
            authenticated_link: false,
            estimated_latency_ms: None,
        }
    }
}

/// Stable, inspectable identity and capability manifest for a transport adapter.
///
/// `adapter_id` is a namespaced implementation identifier, not a peer identity
/// and not a protocol message type. Keep it stable across compatible releases.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdapterDescriptor {
    pub adapter_id: &'static str,
    pub version: AdapterVersion,
    pub transport_kind: TransportKind,
    pub capabilities: LinkCapabilities,
}

impl AdapterDescriptor {
    pub const fn new(
        adapter_id: &'static str,
        version: AdapterVersion,
        transport_kind: TransportKind,
        capabilities: LinkCapabilities,
    ) -> Self {
        Self {
            adapter_id,
            version,
            transport_kind,
            capabilities,
        }
    }

    /// Conservative metadata for implementations that have not yet supplied
    /// their own stable descriptor. This preserves source compatibility while
    /// making the legacy status visible to callers.
    pub const fn legacy(
        transport_kind: TransportKind,
        max_frame_len: usize,
    ) -> Self {
        Self::new(
            "venice.transport.legacy",
            AdapterVersion::V1_0_0,
            transport_kind,
            LinkCapabilities::complete_frame_unicast(max_frame_len),
        )
    }
}

/// Delivery evidence levels, ordered from local creation to independently
/// verified durable custody. Reaching one stage never implies a later stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DeliveryStage {
    Created,
    AcceptedByRuntime,
    QueuedByAdapter,
    LinkAcknowledged,
    RemoteBridgeReceived,
    ApplicationAccepted,
    DurableCustodyVerified,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory_transport::MemoryNetwork;
    use crate::transport::{Transport, TransportError};

    /// Shared v1 conformance checks for a connected pair. Future adapter tests
    /// can reuse this contract instead of inventing adapter-specific semantics.
    fn assert_pair_conformance<A: Transport, B: Transport>(
        a: &mut A,
        b: &mut B,
        peer_a: u64,
        peer_b: u64,
    ) {
        assert!(a.peers().contains(&peer_b));
        assert!(b.peers().contains(&peer_a));

        let payload = b"venice-adapter-conformance-v1";
        a.send_frame(peer_b, payload).unwrap();

        let received = b.recv_frame().unwrap().expect("frame should be available");
        assert_eq!(received.peer, peer_a);
        assert_eq!(received.bytes, payload);
        assert!(b.recv_frame().unwrap().is_none());
    }

    #[test]
    fn memory_transport_passes_shared_pair_conformance() {
        let network = MemoryNetwork::new(256);
        let mut a = network.endpoint(101);
        let mut b = network.endpoint(202);
        network.connect(101, 202);

        assert_pair_conformance(&mut a, &mut b, 101, 202);
    }

    #[test]
    fn memory_adapter_advertises_conservative_truthful_capabilities() {
        let network = MemoryNetwork::new(4096);
        let endpoint = network.endpoint(1);
        let descriptor = endpoint.descriptor();

        assert_eq!(descriptor.adapter_id, "venice.memory");
        assert_eq!(descriptor.version, AdapterVersion::V1_0_0);
        assert_eq!(descriptor.transport_kind, TransportKind::Memory);
        assert_eq!(descriptor.capabilities.max_frame_len, 4096);
        assert!(descriptor.capabilities.supports_unicast);
        assert!(!descriptor.capabilities.supports_broadcast);
        assert!(!descriptor.capabilities.supports_fragmentation);
        assert!(!descriptor.capabilities.persistent_queue);
        assert!(!descriptor.capabilities.authenticated_link);
    }

    #[test]
    fn delivery_stages_do_not_collapse_local_acceptance_into_delivery() {
        assert!(DeliveryStage::QueuedByAdapter < DeliveryStage::LinkAcknowledged);
        assert!(DeliveryStage::LinkAcknowledged < DeliveryStage::RemoteBridgeReceived);
        assert!(DeliveryStage::RemoteBridgeReceived < DeliveryStage::ApplicationAccepted);
        assert!(DeliveryStage::ApplicationAccepted < DeliveryStage::DurableCustodyVerified);
    }

    #[test]
    fn legacy_descriptor_is_available_without_changing_existing_implementors() {
        struct LegacyTransport;
        impl Transport for LegacyTransport {
            fn kind(&self) -> TransportKind { TransportKind::Other }
            fn max_frame_len(&self) -> usize { 512 }
            fn send_frame(&mut self, _: u64, _: &[u8]) -> Result<(), TransportError> { Ok(()) }
            fn recv_frame(&mut self) -> Result<Option<crate::transport::ReceivedFrame>, TransportError> { Ok(None) }
            fn peers(&self) -> Vec<u64> { Vec::new() }
        }

        let descriptor = LegacyTransport.descriptor();
        assert_eq!(descriptor.adapter_id, "venice.transport.legacy");
        assert_eq!(descriptor.capabilities.max_frame_len, 512);
        assert!(!descriptor.capabilities.authenticated_link);
    }
}
