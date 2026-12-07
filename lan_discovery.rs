//! Signed, link-local IPv4 multicast discovery for Venice service advertisements.
//!
//! This is a control-plane adapter, not the mesh frame transport. It discovers
//! authenticated service endpoints on one LAN. It does not forward application
//! messages, establish mesh routes, or grant access to the advertised service.

use crate::service_discovery::{DiscoveryError as RegistryError, ServiceAdvertisement, ServiceKind, ServiceRegistry};
use crate::{node_id_from_ed25519_public_key, MembershipRegistry};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};

pub const MULTICAST_GROUP: Ipv4Addr = Ipv4Addr::new(239, 255, 77, 77);
pub const MULTICAST_PORT: u16 = 47_777;
pub const MAX_DATAGRAM_BYTES: usize = 512;
const MAGIC: &[u8; 4] = b"VSD1";
const SIGNATURE_DOMAIN: &[u8] = b"VENICE/SERVICE-DISCOVERY/V1\0";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LanDiscoveryError {
    InvalidAdvertisement,
    InvalidPublicKey,
    IdentityMismatch,
    InvalidSignature,
    NotEnrolled,
    EnrollmentKeyMismatch,
    Registry(RegistryError),
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PollStats {
    pub accepted: usize,
    pub rejected: usize,
}

pub struct LanDiscovery {
    socket: UdpSocket,
}

impl LanDiscovery {
    /// Bind one discovery agent per Venice node. The interface must be the
    /// IPv4 address of the LAN interface on which multicast should operate.
    pub fn bind(interface: Ipv4Addr) -> io::Result<Self> {
        let socket = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, MULTICAST_PORT))?;
        socket.join_multicast_v4(&MULTICAST_GROUP, &interface)?;
        socket.set_multicast_loop_v4(true)?;
        socket.set_multicast_ttl_v4(1)?;
        socket.set_nonblocking(true)?;
        Ok(Self { socket })
    }

    /// Send a signed service advertisement to this LAN only (multicast TTL=1).
    pub fn announce(
        &self,
        advertisement: &ServiceAdvertisement,
        signing_key: &SigningKey,
    ) -> io::Result<usize> {
        let bytes = encode_signed(advertisement, signing_key)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid signed service advertisement"))?;
        self.socket.send_to(&bytes, SocketAddrV4::new(MULTICAST_GROUP, MULTICAST_PORT))
    }

    /// Drain available advertisements. Only enrolled Ed25519 identities are
    /// admitted to the registry. Invalid, unknown, or stale packets are
    /// counted and dropped without interrupting the caller's event loop.
    pub fn poll_into(
        &self,
        membership: &MembershipRegistry,
        registry: &mut ServiceRegistry,
        now_ms: u64,
    ) -> io::Result<PollStats> {
        let mut stats = PollStats::default();
        let mut buffer = [0u8; MAX_DATAGRAM_BYTES];
        loop {
            let (length, _source) = match self.socket.recv_from(&mut buffer) {
                Ok(received) => received,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => return Err(error),
            };
            let result = decode_signed(&buffer[..length]).and_then(|(advertisement, enrollment)| {
                let enrolled = membership.get(&enrollment.node_id).ok_or(LanDiscoveryError::NotEnrolled)?;
                if enrolled.public_key != enrollment.public_key {
                    return Err(LanDiscoveryError::EnrollmentKeyMismatch);
                }
                registry
                    .ingest(advertisement, &enrollment.node_id, now_ms)
                    .map_err(LanDiscoveryError::Registry)?;
                Ok(())
            });
            if result.is_ok() {
                stats.accepted += 1;
            } else {
                stats.rejected += 1;
            }
        }
        Ok(stats)
    }
}

fn service_code(kind: ServiceKind) -> u8 {
    match kind {
        ServiceKind::RadioPlayer => 1,
        ServiceKind::RadioStream => 2,
        ServiceKind::BridgeApi => 3,
        ServiceKind::VeniceVoiceSignal => 4,
    }
}

fn parse_service(code: u8) -> Option<ServiceKind> {
    match code {
        1 => Some(ServiceKind::RadioPlayer),
        2 => Some(ServiceKind::RadioStream),
        3 => Some(ServiceKind::BridgeApi),
        4 => Some(ServiceKind::VeniceVoiceSignal),
        _ => None,
    }
}

/// Canonical signed bytes: domain || magic || node_id || public_key || kind
/// || endpoint_len(u16 BE) || endpoint || sequence(u64 BE) || lease_ms(u64 BE).
fn signing_bytes(advertisement: &ServiceAdvertisement, public_key: &[u8; 32]) -> Vec<u8> {
    let endpoint = advertisement.endpoint.as_bytes();
    let mut bytes = Vec::with_capacity(SIGNATURE_DOMAIN.len() + 4 + 16 + 32 + 1 + 2 + endpoint.len() + 16);
    bytes.extend_from_slice(SIGNATURE_DOMAIN);
    bytes.extend_from_slice(MAGIC);
    bytes.extend_from_slice(&advertisement.node_id);
    bytes.extend_from_slice(public_key);
    bytes.push(service_code(advertisement.kind));
    bytes.extend_from_slice(&(endpoint.len() as u16).to_be_bytes());
    bytes.extend_from_slice(endpoint);
    bytes.extend_from_slice(&advertisement.sequence.to_be_bytes());
    bytes.extend_from_slice(&advertisement.lease_ms.to_be_bytes());
    bytes
}

fn encode_signed(
    advertisement: &ServiceAdvertisement,
    signing_key: &SigningKey,
) -> Result<Vec<u8>, LanDiscoveryError> {
    let public_key = signing_key.verifying_key().to_bytes();
    let derived = node_id_from_ed25519_public_key(&public_key);
    advertisement
        .validate(&derived)
        .map_err(|_| LanDiscoveryError::InvalidAdvertisement)?;
    let mut packet = signing_bytes(advertisement, &public_key);
    let signature = signing_key.sign(&packet).to_bytes();
    packet.extend_from_slice(&signature);
    if packet.len() > MAX_DATAGRAM_BYTES {
        return Err(LanDiscoveryError::InvalidAdvertisement);
    }
    Ok(packet)
}

fn decode_signed(
    packet: &[u8],
) -> Result<(ServiceAdvertisement, crate::Enrollment), LanDiscoveryError> {
    const FIXED: usize = 4 + 16 + 32 + 1 + 2 + 8 + 8 + 64;
    if packet.len() < SIGNATURE_DOMAIN.len() + FIXED || packet.len() > MAX_DATAGRAM_BYTES {
        return Err(LanDiscoveryError::InvalidAdvertisement);
    }
    if !packet.starts_with(SIGNATURE_DOMAIN) {
        return Err(LanDiscoveryError::InvalidAdvertisement);
    }
    let body = &packet[SIGNATURE_DOMAIN.len()..];
    if &body[..4] != MAGIC {
        return Err(LanDiscoveryError::InvalidAdvertisement);
    }
    let node_id: [u8; 16] = body[4..20].try_into().map_err(|_| LanDiscoveryError::InvalidAdvertisement)?;
    let public_key: [u8; 32] = body[20..52].try_into().map_err(|_| LanDiscoveryError::InvalidAdvertisement)?;
    if node_id_from_ed25519_public_key(&public_key) != node_id {
        return Err(LanDiscoveryError::IdentityMismatch);
    }
    let kind = parse_service(body[52]).ok_or(LanDiscoveryError::InvalidAdvertisement)?;
    let endpoint_len = u16::from_be_bytes([body[53], body[54]]) as usize;
    let expected_len = 55usize
        .checked_add(endpoint_len)
        .and_then(|n| n.checked_add(16 + 64))
        .ok_or(LanDiscoveryError::InvalidAdvertisement)?;
    if endpoint_len == 0 || endpoint_len > crate::service_discovery::MAX_ENDPOINT_BYTES || body.len() != expected_len {
        return Err(LanDiscoveryError::InvalidAdvertisement);
    }
    let endpoint_start = 55;
    let endpoint_end = endpoint_start + endpoint_len;
    let endpoint = std::str::from_utf8(&body[endpoint_start..endpoint_end])
        .map_err(|_| LanDiscoveryError::InvalidAdvertisement)?
        .to_owned();
    let sequence = u64::from_be_bytes(body[endpoint_end..endpoint_end + 8].try_into().map_err(|_| LanDiscoveryError::InvalidAdvertisement)?);
    let lease_ms = u64::from_be_bytes(body[endpoint_end + 8..endpoint_end + 16].try_into().map_err(|_| LanDiscoveryError::InvalidAdvertisement)?);
    let signature_bytes: [u8; 64] = body[endpoint_end + 16..].try_into().map_err(|_| LanDiscoveryError::InvalidAdvertisement)?;
    let verifying_key = VerifyingKey::from_bytes(&public_key).map_err(|_| LanDiscoveryError::InvalidPublicKey)?;
    let signature = Signature::from_bytes(&signature_bytes);
    verifying_key
        .verify(&packet[..packet.len() - 64], &signature)
        .map_err(|_| LanDiscoveryError::InvalidSignature)?;
    let advertisement = ServiceAdvertisement {
        version: 1,
        node_id,
        kind,
        endpoint,
        sequence,
        lease_ms,
    };
    advertisement.validate(&node_id).map_err(|_| LanDiscoveryError::InvalidAdvertisement)?;
    Ok((advertisement, crate::Enrollment { node_id, public_key }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Enrollment;

    fn advertisement(key: &SigningKey) -> ServiceAdvertisement {
        ServiceAdvertisement {
            version: 1,
            node_id: node_id_from_ed25519_public_key(&key.verifying_key().to_bytes()),
            kind: ServiceKind::RadioPlayer,
            endpoint: "http://192.168.1.10:8088/".into(),
            sequence: 7,
            lease_ms: 30_000,
        }
    }

    #[test]
    fn signed_advertisement_round_trips_and_verifies() {
        let key = SigningKey::from_bytes(&[42; 32]);
        let ad = advertisement(&key);
        let packet = encode_signed(&ad, &key).unwrap();
        let (decoded, enrollment) = decode_signed(&packet).unwrap();
        assert_eq!(decoded, ad);
        assert_eq!(enrollment, Enrollment::from_public_key(key.verifying_key().to_bytes()));
    }

    #[test]
    fn tampering_with_endpoint_invalidates_signature() {
        let key = SigningKey::from_bytes(&[43; 32]);
        let mut packet = encode_signed(&advertisement(&key), &key).unwrap();
        let endpoint_offset = SIGNATURE_DOMAIN.len() + 55;
        packet[endpoint_offset] ^= 1;
        assert_eq!(decode_signed(&packet), Err(LanDiscoveryError::InvalidSignature));
    }

    #[test]
    fn rejects_unbounded_or_wrong_version_packets() {
        let key = SigningKey::from_bytes(&[44; 32]);
        let mut packet = encode_signed(&advertisement(&key), &key).unwrap();
        packet.push(0);
        assert_eq!(decode_signed(&packet), Err(LanDiscoveryError::InvalidAdvertisement));
        packet[0] ^= 1;
        assert!(decode_signed(&packet).is_err());
    }
    #[test]
    fn modified_domain_separator_is_rejected() {
        let key = SigningKey::from_bytes(&[45; 32]);
        let mut packet = encode_signed(&advertisement(&key), &key).unwrap();
        packet[0] ^= 1;
        assert_eq!(decode_signed(&packet), Err(LanDiscoveryError::InvalidAdvertisement));
    }

    #[test]
    fn signature_created_under_wrong_domain_is_rejected() {
        let key = SigningKey::from_bytes(&[46; 32]);
        let ad = advertisement(&key);
        let public_key = key.verifying_key().to_bytes();

        let mut wrong_domain_bytes = signing_bytes(&ad, &public_key);
        wrong_domain_bytes[0] ^= 1;
        let wrong_domain_signature = key.sign(&wrong_domain_bytes).to_bytes();

        let mut packet = signing_bytes(&ad, &public_key);
        packet.extend_from_slice(&wrong_domain_signature);
        assert_eq!(decode_signed(&packet), Err(LanDiscoveryError::InvalidSignature));
    }
}
