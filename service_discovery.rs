//! Transport-independent service advertisements and advisory next-hop routes.
//!
//! This module is deliberately a deterministic core, not a network listener.
//! mDNS, BLE, LoRa, MeshCore, Wi-Fi Aware, or another adapter may carry these
//! records. The adapter must authenticate the advertising neighbor before
//! calling the ingest methods. Discovery never grants service access.

use std::collections::BTreeMap;

pub type NodeId = [u8; 16];

pub const MAX_LEASE_MS: u64 = 5 * 60 * 1000;
pub const MAX_ENDPOINT_BYTES: usize = 256;
pub const MAX_HOPS: u8 = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ServiceKind {
    RadioPlayer,
    RadioStream,
    BridgeApi,
    VeniceVoiceSignal,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceAdvertisement {
    pub version: u8,
    pub node_id: NodeId,
    pub kind: ServiceKind,
    /// HTTP(S) endpoint for user-facing services; never a credential.
    pub endpoint: String,
    /// Monotonically increasing per-node/per-service sequence.
    pub sequence: u64,
    /// Requested lease. Receivers clamp it to MAX_LEASE_MS.
    pub lease_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscoveryError {
    UnsupportedVersion,
    IdentityMismatch,
    InvalidEndpoint,
    EmptyLease,
    StaleSequence,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveService {
    pub advertisement: ServiceAdvertisement,
    pub expires_at_ms: u64,
}

#[derive(Debug, Default)]
pub struct ServiceRegistry {
    entries: BTreeMap<(NodeId, ServiceKind), LiveService>,
}

impl ServiceAdvertisement {
    pub fn validate(&self, authenticated_node: &NodeId) -> Result<(), DiscoveryError> {
        if self.version != 1 {
            return Err(DiscoveryError::UnsupportedVersion);
        }
        if &self.node_id != authenticated_node {
            return Err(DiscoveryError::IdentityMismatch);
        }
        if self.endpoint.is_empty()
            || self.endpoint.len() > MAX_ENDPOINT_BYTES
            || self.endpoint.chars().any(char::is_control)
            || !(self.endpoint.starts_with("http://") || self.endpoint.starts_with("https://"))
            || self.endpoint.contains('@')
            || self.endpoint.contains('#')
        {
            return Err(DiscoveryError::InvalidEndpoint);
        }
        if self.lease_ms == 0 {
            return Err(DiscoveryError::EmptyLease);
        }
        Ok(())
    }
}

impl ServiceRegistry {
    /// Accept only advertisements bound to an identity already authenticated
    /// by the caller. Expiry uses caller-supplied monotonic milliseconds.
    pub fn ingest(
        &mut self,
        advertisement: ServiceAdvertisement,
        authenticated_node: &NodeId,
        now_ms: u64,
    ) -> Result<(), DiscoveryError> {
        advertisement.validate(authenticated_node)?;
        let key = (advertisement.node_id, advertisement.kind);
        if let Some(existing) = self.entries.get(&key) {
            if advertisement.sequence <= existing.advertisement.sequence {
                return Err(DiscoveryError::StaleSequence);
            }
        }
        let lease = advertisement.lease_ms.min(MAX_LEASE_MS);
        let expires_at_ms = now_ms.saturating_add(lease);
        self.entries.insert(key, LiveService { advertisement, expires_at_ms });
        Ok(())
    }

    /// Remove expired advertisements and return the number removed.
    pub fn expire(&mut self, now_ms: u64) -> usize {
        let before = self.entries.len();
        self.entries.retain(|_, entry| entry.expires_at_ms > now_ms);
        before - self.entries.len()
    }

    pub fn get(&self, node: &NodeId, kind: ServiceKind, now_ms: u64) -> Option<&LiveService> {
        self.entries.get(&(*node, kind)).filter(|entry| entry.expires_at_ms > now_ms)
    }

    /// Deterministic snapshot order: NodeId, then service kind.
    pub fn live(&self, now_ms: u64) -> Vec<&LiveService> {
        self.entries.values().filter(|entry| entry.expires_at_ms > now_ms).collect()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Route {
    pub destination: NodeId,
    /// Immediate authenticated neighbor used as the next hop.
    pub next_hop: NodeId,
    pub hop_count: u8,
    pub expires_at_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteError {
    SelfRoute,
    InvalidHopCount,
    EmptyLease,
}

#[derive(Debug)]
pub struct RouteTable {
    local_node: NodeId,
    routes: BTreeMap<NodeId, Route>,
}

impl RouteTable {
    pub fn new(local_node: NodeId) -> Self {
        Self { local_node, routes: BTreeMap::new() }
    }

    /// Learn a destination through the authenticated neighbor that supplied
    /// the advertisement. The advertised hop count is from that neighbor to
    /// the destination; this node adds exactly one hop.
    pub fn learn(
        &mut self,
        destination: NodeId,
        authenticated_neighbor: NodeId,
        advertised_hops: u8,
        lease_ms: u64,
        now_ms: u64,
    ) -> Result<bool, RouteError> {
        if destination == self.local_node || destination == authenticated_neighbor {
            return Err(RouteError::SelfRoute);
        }
        if advertised_hops >= MAX_HOPS {
            return Err(RouteError::InvalidHopCount);
        }
        if lease_ms == 0 {
            return Err(RouteError::EmptyLease);
        }
        let candidate = Route {
            destination,
            next_hop: authenticated_neighbor,
            hop_count: advertised_hops + 1,
            expires_at_ms: now_ms.saturating_add(lease_ms.min(MAX_LEASE_MS)),
        };
        let replace = match self.routes.get(&destination) {
            None => true,
            Some(current) if current.expires_at_ms <= now_ms => true,
            Some(current) if candidate.hop_count < current.hop_count => true,
            Some(current) if candidate.hop_count == current.hop_count
                && candidate.next_hop == current.next_hop => true,
            _ => false,
        };
        if replace {
            self.routes.insert(destination, candidate);
        }
        Ok(replace)
    }

    pub fn lookup(&self, destination: &NodeId, now_ms: u64) -> Option<Route> {
        self.routes.get(destination).copied().filter(|route| route.expires_at_ms > now_ms)
    }

    pub fn expire(&mut self, now_ms: u64) -> usize {
        let before = self.routes.len();
        self.routes.retain(|_, route| route.expires_at_ms > now_ms);
        before - self.routes.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> NodeId { [n; 16] }

    fn ad(node: u8, sequence: u64, lease_ms: u64) -> ServiceAdvertisement {
        ServiceAdvertisement {
            version: 1,
            node_id: id(node),
            kind: ServiceKind::RadioPlayer,
            endpoint: "http://venice.local:8088/".into(),
            sequence,
            lease_ms,
        }
    }

    #[test]
    fn advertisement_requires_authenticated_identity_binding() {
        let mut registry = ServiceRegistry::default();
        assert_eq!(registry.ingest(ad(2, 1, 1000), &id(3), 0), Err(DiscoveryError::IdentityMismatch));
        assert!(registry.live(0).is_empty());
    }

    #[test]
    fn leases_are_clamped_and_expire() {
        let mut registry = ServiceRegistry::default();
        registry.ingest(ad(2, 1, u64::MAX), &id(2), 10).unwrap();
        assert_eq!(registry.get(&id(2), ServiceKind::RadioPlayer, 10).unwrap().expires_at_ms, 10 + MAX_LEASE_MS);
        assert_eq!(registry.expire(10 + MAX_LEASE_MS), 1);
    }

    #[test]
    fn stale_sequence_cannot_resurrect_or_replace_a_service() {
        let mut registry = ServiceRegistry::default();
        registry.ingest(ad(2, 4, 1000), &id(2), 0).unwrap();
        assert_eq!(registry.ingest(ad(2, 3, 1000), &id(2), 1), Err(DiscoveryError::StaleSequence));
        assert_eq!(registry.get(&id(2), ServiceKind::RadioPlayer, 1).unwrap().advertisement.sequence, 4);
    }

    #[test]
    fn rejects_unsafe_or_unbounded_endpoints() {
        let mut registry = ServiceRegistry::default();
        let mut bad = ad(2, 1, 1000);
        bad.endpoint = "http://user:pass@host/".into();
        assert_eq!(registry.ingest(bad, &id(2), 0), Err(DiscoveryError::InvalidEndpoint));
    }

    #[test]
    fn route_prefers_shorter_path_and_expires() {
        let mut routes = RouteTable::new(id(1));
        assert!(routes.learn(id(9), id(2), 3, 1000, 0).unwrap());
        assert!(!routes.learn(id(9), id(3), 4, 1000, 1).unwrap());
        assert!(routes.learn(id(9), id(4), 1, 1000, 2).unwrap());
        assert_eq!(routes.lookup(&id(9), 2).unwrap().next_hop, id(4));
        assert_eq!(routes.expire(1002), 1);
    }

    #[test]
    fn route_rejects_self_and_excessive_hops() {
        let mut routes = RouteTable::new(id(1));
        assert_eq!(routes.learn(id(1), id(2), 0, 100, 0), Err(RouteError::SelfRoute));
        assert_eq!(routes.learn(id(9), id(2), MAX_HOPS, 100, 0), Err(RouteError::InvalidHopCount));
    }
}
