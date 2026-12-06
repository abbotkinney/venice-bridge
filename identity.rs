//! Shared identity primitives for Venice Bridge application modules.
//!
//! This module deliberately separates cryptographic device identity, scoped
//! application pseudonyms, and mesh event IDs. A NodeId is not a display name
//! and does not prove a civil identity. Pseudonyms are unlinkable across
//! scopes only when callers use distinct scope labels and protect the local
//! pseudonym secret.

use crate::{node_id_from_ed25519_public_key, NodeId};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::fmt;

type HmacSha256 = Hmac<Sha256>;
const SIGN_DOMAIN: &[u8] = b"VENICE/APP/EVENT/v1\0";
const PSEUDONYM_DOMAIN: &[u8] = b"VENICE/APP/PSEUDONYM/v1\0";
const MAX_COUNTER: u32 = 0x00ff_ffff;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentityModuleError {
    EmptyScope,
    ScopeTooLong,
    CounterExhausted,
    InvalidPublicKey,
    InvalidSignature,
}
impl fmt::Display for IdentityModuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for IdentityModuleError {}

/// A device signing identity. The caller is responsible for loading and
/// protecting its 32-byte signing seed using platform secure storage.
pub struct DeviceIdentity {
    signing_key: SigningKey,
    node_id: NodeId,
}
impl DeviceIdentity {
    pub fn from_signing_key(signing_key: SigningKey) -> Self {
        let public = signing_key.verifying_key().to_bytes();
        Self {
            signing_key,
            node_id: node_id_from_ed25519_public_key(&public),
        }
    }
    pub fn node_id(&self) -> NodeId {
        self.node_id
    }
    pub fn public_key(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    /// Sign an application event with protocol domain separation.
    pub fn sign_event(
        &self,
        scope: &[u8],
        event_id: u64,
        payload: &[u8],
    ) -> Result<[u8; 64], IdentityModuleError> {
        if scope.is_empty() {
            return Err(IdentityModuleError::EmptyScope);
        }
        if scope.len() > 255 {
            return Err(IdentityModuleError::ScopeTooLong);
        }
        let message = signed_event_bytes(scope, self.node_id, event_id, payload);
        Ok(self.signing_key.sign(&message).to_bytes())
    }
}

/// Verify a signed event against an already-enrolled public key. Enrollment
/// and authorization policy must be checked by the caller separately.
pub fn verify_event(
    public_key: &[u8; 32],
    scope: &[u8],
    node_id: NodeId,
    event_id: u64,
    payload: &[u8],
    signature: &[u8; 64],
) -> Result<(), IdentityModuleError> {
    if scope.is_empty() {
        return Err(IdentityModuleError::EmptyScope);
    }
    if scope.len() > 255 {
        return Err(IdentityModuleError::ScopeTooLong);
    }
    if node_id_from_ed25519_public_key(public_key) != node_id {
        return Err(IdentityModuleError::InvalidPublicKey);
    }
    let key =
        VerifyingKey::from_bytes(public_key).map_err(|_| IdentityModuleError::InvalidPublicKey)?;
    let sig = Signature::from_bytes(signature);
    key.verify(&signed_event_bytes(scope, node_id, event_id, payload), &sig)
        .map_err(|_| IdentityModuleError::InvalidSignature)
}

fn signed_event_bytes(scope: &[u8], node_id: NodeId, event_id: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(SIGN_DOMAIN.len() + 1 + scope.len() + 16 + 8 + payload.len());
    out.extend_from_slice(SIGN_DOMAIN);
    out.push(scope.len().min(255) as u8);
    out.extend_from_slice(&scope[..scope.len().min(255)]);
    out.extend_from_slice(&node_id);
    out.extend_from_slice(&event_id.to_be_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Derive a 128-bit pseudonym for one application scope. The secret must be
/// random, local, and stored securely. Reusing the same scope links activity
/// within that module; different scopes produce different identifiers.
pub fn scoped_pseudonym(secret: &[u8; 32], scope: &[u8]) -> Result<[u8; 16], IdentityModuleError> {
    if scope.is_empty() {
        return Err(IdentityModuleError::EmptyScope);
    }
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(PSEUDONYM_DOMAIN);
    mac.update(&(scope.len() as u32).to_be_bytes());
    mac.update(scope);
    let digest = mac.finalize().into_bytes();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    Ok(out)
}

/// Allocates mesh IDs as provisioned sender(32 bits) || monotonic counter(24 bits).
/// The 32-bit sender namespace must be assigned uniquely by enrollment/config;
/// truncating a 128-bit NodeId would create avoidable collisions. Persist the
/// counter atomically before reusing this allocator after restart. Never restore
/// an older snapshot: that can cause ID collisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EventIdAllocator {
    source: u32,
    next_counter: u32,
}
impl EventIdAllocator {
    pub fn new(node_id: NodeId, next_counter: u32) -> Result<Self, IdentityModuleError> {
        if next_counter > MAX_COUNTER {
            return Err(IdentityModuleError::CounterExhausted);
        }
        let source = u32::from_be_bytes(node_id[..4].try_into().expect("fixed slice"));
        Ok(Self {
            source,
            next_counter,
        })
    }
    pub fn next_id(&mut self) -> Result<u64, IdentityModuleError> {
        if self.next_counter > MAX_COUNTER {
            return Err(IdentityModuleError::CounterExhausted);
        }
        let id = ((self.source as u64) << 24) | self.next_counter as u64;
        self.next_counter += 1;
        Ok(id)
    }
    pub fn snapshot(&self) -> (u32, u32) {
        (self.source, self.next_counter)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    #[test]
    fn signed_event_is_bound_to_scope_id_and_payload() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let identity = DeviceIdentity::from_signing_key(key);
        let id = 0x1234_000001;
        let payload = b"board post";
        let sig = identity.sign_event(b"beachboard", id, payload).unwrap();
        assert!(verify_event(
            &identity.public_key(),
            b"beachboard",
            identity.node_id(),
            id,
            payload,
            &sig
        )
        .is_ok());
        assert!(verify_event(
            &identity.public_key(),
            b"direct-message",
            identity.node_id(),
            id,
            payload,
            &sig
        )
        .is_err());
        assert!(verify_event(
            &identity.public_key(),
            b"beachboard",
            identity.node_id(),
            id,
            b"changed",
            &sig
        )
        .is_err());
    }

    #[test]
    fn pseudonyms_are_stable_per_scope_and_separated_between_scopes() {
        let secret = [9; 32];
        assert_eq!(
            scoped_pseudonym(&secret, b"board").unwrap(),
            scoped_pseudonym(&secret, b"board").unwrap()
        );
        assert_ne!(
            scoped_pseudonym(&secret, b"board").unwrap(),
            scoped_pseudonym(&secret, b"voice").unwrap()
        );
    }

    #[test]
    fn event_ids_follow_mesh_source_counter_layout() {
        let node = [0x12, 0x34, 0x56, 0x78, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let mut ids = EventIdAllocator::new(node, 4).unwrap();
        assert_eq!(ids.next_id().unwrap(), 0x0012_3456_7800_0004);
        assert_eq!(ids.snapshot(), (0x12345678, 5));
    }

    #[test]
    fn event_counter_exhaustion_is_reported() {
        let mut ids = EventIdAllocator::new([1; 16], MAX_COUNTER).unwrap();
        assert!(ids.next_id().is_ok());
        assert_eq!(ids.next_id(), Err(IdentityModuleError::CounterExhausted));
    }
}
