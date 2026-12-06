//! Compact quorum checkpoint primitives for trusted membership.
//!
//! Wire layout (117 bytes): version:u8 | epoch:u32 BE | ledger_root[24] |
//! trusted_set_root[24] | Ed25519 signature[64]. The signature is over a
//! domain-separated canonical proposal; the domain is not transmitted.
//!
//! Roots are the first 24 bytes of SHA-256 (192-bit preimage strength and
//! approximately 96-bit generic collision strength). This is a compact
//! commitment, not a full 256-bit digest.

use crate::{Enrollment, Hash32, MembershipRegistry, NodeId, PrudencePost};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

pub const CHECKPOINT_VERSION: u8 = 1;
pub const CHECKPOINT_WIRE_LEN: usize = 117;
pub const CHECKPOINT_ROOT_LEN: usize = 24;
const PROPOSAL_DOMAIN: &[u8] = b"VENICE/POP/CHECKPOINT/v1\0";
const TRUSTED_SET_DOMAIN: &[u8] = b"VENICE/POP/TRUSTED-SET/v1\0";
const LEDGER_ROOT_DOMAIN: &[u8] = b"VENICE/POP/LEDGER-ROOT/v1\0";

pub type CompactRoot = [u8; CHECKPOINT_ROOT_LEN];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckpointError {
    UnsupportedVersion(u8),
    InvalidLength,
    InvalidSignature,
    StaleEpoch { current: u32, proposed: u32 },
    TooManyMembers,
    DuplicateMember(NodeId),
    InvalidEnrollment(NodeId),
    MemberNotEnrolled(NodeId),
    MemberKeyMismatch(NodeId),
    TrustedRootMismatch,
    LedgerRootMismatch,
}
impl fmt::Display for CheckpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedVersion(v) => write!(f, "unsupported checkpoint version {v}"),
            Self::InvalidLength => {
                write!(f, "checkpoint must be exactly {CHECKPOINT_WIRE_LEN} bytes")
            }
            Self::InvalidSignature => write!(f, "checkpoint signature is invalid"),
            Self::StaleEpoch { current, proposed } => {
                write!(f, "checkpoint epoch {proposed} is not newer than {current}")
            }
            Self::TooManyMembers => write!(f, "trusted set exceeds the wire count limit"),
            Self::DuplicateMember(_) => write!(f, "trusted set contains a duplicate NodeId"),
            Self::InvalidEnrollment(_) => write!(f, "trusted set contains an invalid enrollment"),
            Self::MemberNotEnrolled(_) => {
                write!(f, "trusted set includes a node not enrolled locally")
            }
            Self::MemberKeyMismatch(_) => {
                write!(f, "trusted set public key differs from local enrollment")
            }
            Self::TrustedRootMismatch => write!(f, "trusted set does not match the signed root"),
            Self::LedgerRootMismatch => write!(f, "admitted ledger does not match the signed root"),
        }
    }
}
impl std::error::Error for CheckpointError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckpointProposal {
    pub epoch: u32,
    pub ledger_root: CompactRoot,
    pub trusted_set_root: CompactRoot,
}
impl CheckpointProposal {
    pub fn signing_message(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PROPOSAL_DOMAIN.len() + 1 + 4 + 48);
        out.extend_from_slice(PROPOSAL_DOMAIN);
        out.push(CHECKPOINT_VERSION);
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.ledger_root);
        out.extend_from_slice(&self.trusted_set_root);
        out
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuorumCheckpoint {
    pub epoch: u32,
    pub ledger_root: CompactRoot,
    pub trusted_set_root: CompactRoot,
    pub signature: [u8; 64],
}
impl QuorumCheckpoint {
    pub fn from_signature(proposal: CheckpointProposal, signature: [u8; 64]) -> Self {
        Self {
            epoch: proposal.epoch,
            ledger_root: proposal.ledger_root,
            trusted_set_root: proposal.trusted_set_root,
            signature,
        }
    }

    pub fn sign(proposal: CheckpointProposal, signing_key: &SigningKey) -> Self {
        let signature = signing_key.sign(&proposal.signing_message()).to_bytes();
        Self::from_signature(proposal, signature)
    }

    pub fn proposal(&self) -> CheckpointProposal {
        CheckpointProposal {
            epoch: self.epoch,
            ledger_root: self.ledger_root,
            trusted_set_root: self.trusted_set_root,
        }
    }

    pub fn verify(&self, pinned_group_key: &VerifyingKey) -> Result<(), CheckpointError> {
        let signature = Signature::from_bytes(&self.signature);
        pinned_group_key
            .verify(&self.proposal().signing_message(), &signature)
            .map_err(|_| CheckpointError::InvalidSignature)
    }

    pub fn encode_wire(&self) -> [u8; CHECKPOINT_WIRE_LEN] {
        let mut out = [0u8; CHECKPOINT_WIRE_LEN];
        out[0] = CHECKPOINT_VERSION;
        out[1..5].copy_from_slice(&self.epoch.to_be_bytes());
        out[5..29].copy_from_slice(&self.ledger_root);
        out[29..53].copy_from_slice(&self.trusted_set_root);
        out[53..117].copy_from_slice(&self.signature);
        out
    }

    pub fn decode_wire(bytes: &[u8]) -> Result<Self, CheckpointError> {
        if bytes.len() != CHECKPOINT_WIRE_LEN {
            return Err(CheckpointError::InvalidLength);
        }
        if bytes[0] != CHECKPOINT_VERSION {
            return Err(CheckpointError::UnsupportedVersion(bytes[0]));
        }
        let mut ledger_root = [0u8; CHECKPOINT_ROOT_LEN];
        ledger_root.copy_from_slice(&bytes[5..29]);
        let mut trusted_set_root = [0u8; CHECKPOINT_ROOT_LEN];
        trusted_set_root.copy_from_slice(&bytes[29..53]);
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&bytes[53..117]);
        Ok(Self {
            epoch: u32::from_be_bytes(bytes[1..5].try_into().expect("fixed slice")),
            ledger_root,
            trusted_set_root,
            signature,
        })
    }
}

/// Hash a canonical, NodeId-sorted set of full (NodeId, Ed25519 key) bindings.
/// Including the public key makes key rotation a membership change.
pub fn compute_trusted_set_root(members: &[Enrollment]) -> Result<CompactRoot, CheckpointError> {
    if members.len() > u32::MAX as usize {
        return Err(CheckpointError::TooManyMembers);
    }
    let mut sorted = BTreeMap::<NodeId, [u8; 32]>::new();
    for member in members {
        member
            .validate()
            .map_err(|_| CheckpointError::InvalidEnrollment(member.node_id))?;
        if sorted.insert(member.node_id, member.public_key).is_some() {
            return Err(CheckpointError::DuplicateMember(member.node_id));
        }
    }
    let mut bytes = Vec::with_capacity(TRUSTED_SET_DOMAIN.len() + 4 + sorted.len() * 48);
    bytes.extend_from_slice(TRUSTED_SET_DOMAIN);
    bytes.extend_from_slice(&(sorted.len() as u32).to_be_bytes());
    for (node_id, public_key) in sorted {
        bytes.extend_from_slice(&node_id);
        bytes.extend_from_slice(&public_key);
    }
    Ok(truncate_hash(Sha256::digest(bytes)))
}

/// Commit to a deterministic set of already-admitted posts. Callers must
/// perform signature/chain admission before including posts here.
pub fn compute_ledger_root(posts: &[PrudencePost]) -> CompactRoot {
    let mut unique = BTreeMap::<Hash32, ()>::new();
    for post in posts {
        unique.insert(post.post_id(), ());
    }
    let mut bytes = Vec::with_capacity(LEDGER_ROOT_DOMAIN.len() + 4 + unique.len() * 32);
    bytes.extend_from_slice(LEDGER_ROOT_DOMAIN);
    bytes.extend_from_slice(&(unique.len() as u32).to_be_bytes());
    for post_id in unique.keys() {
        bytes.extend_from_slice(post_id);
    }
    truncate_hash(Sha256::digest(bytes))
}

fn truncate_hash(digest: impl AsRef<[u8]>) -> CompactRoot {
    let mut out = [0u8; CHECKPOINT_ROOT_LEN];
    out.copy_from_slice(&digest.as_ref()[..CHECKPOINT_ROOT_LEN]);
    out
}

impl MembershipRegistry {
    /// Highest quorum checkpoint applied to this in-memory registry.
    pub fn checkpoint_epoch(&self) -> u32 {
        self.checkpoint_epoch
    }

    /// Apply a quorum-signed trusted set atomically. Candidate enrollments
    /// must already exist locally with exactly the same public keys.
    pub fn apply_checkpoint(
        &mut self,
        checkpoint: &QuorumCheckpoint,
        pinned_group_key: &VerifyingKey,
        trusted_candidates: &[Enrollment],
        admitted_posts: &[PrudencePost],
    ) -> Result<(), CheckpointError> {
        checkpoint.verify(pinned_group_key)?;
        if compute_ledger_root(admitted_posts) != checkpoint.ledger_root {
            return Err(CheckpointError::LedgerRootMismatch);
        }
        if checkpoint.epoch <= self.checkpoint_epoch {
            return Err(CheckpointError::StaleEpoch {
                current: self.checkpoint_epoch,
                proposed: checkpoint.epoch,
            });
        }
        let root = compute_trusted_set_root(trusted_candidates)?;
        if root != checkpoint.trusted_set_root {
            return Err(CheckpointError::TrustedRootMismatch);
        }

        let mut next_trusted = BTreeSet::new();
        for candidate in trusted_candidates {
            let Some(local) = self.enrollments.get(&candidate.node_id) else {
                return Err(CheckpointError::MemberNotEnrolled(candidate.node_id));
            };
            if local.public_key != candidate.public_key {
                return Err(CheckpointError::MemberKeyMismatch(candidate.node_id));
            }
            next_trusted.insert(candidate.node_id);
        }

        // No mutation occurs until signature, epoch, root and every enrollment
        // binding have passed validation.
        self.trusted = next_trusted;
        self.checkpoint_epoch = checkpoint.epoch;
        self.latest_checkpoint = Some(*checkpoint);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node_id_from_ed25519_public_key;

    fn enrollment(seed: u8) -> (Enrollment, SigningKey) {
        let key = SigningKey::from_bytes(&[seed; 32]);
        (
            Enrollment::from_public_key(key.verifying_key().to_bytes()),
            key,
        )
    }

    #[test]
    fn checkpoint_wire_is_exactly_117_bytes_and_round_trips() {
        let (member, group_key) = enrollment(101);
        let proposal = CheckpointProposal {
            epoch: 1,
            ledger_root: [3; 24],
            trusted_set_root: compute_trusted_set_root(&[member]).unwrap(),
        };
        let checkpoint = QuorumCheckpoint::sign(proposal, &group_key);
        let wire = checkpoint.encode_wire();
        assert_eq!(wire.len(), 117);
        assert_eq!(QuorumCheckpoint::decode_wire(&wire).unwrap(), checkpoint);
        checkpoint.verify(&group_key.verifying_key()).unwrap();
    }

    #[test]
    fn checkpoint_apply_is_atomic_and_monotonic() {
        let (a, _) = enrollment(102);
        let (b, _) = enrollment(103);
        let (_, group_key) = enrollment(104);
        let mut registry = MembershipRegistry::default();
        registry.enroll(a).unwrap();
        registry.enroll(b).unwrap();

        let proposal = CheckpointProposal {
            epoch: 1,
            ledger_root: compute_ledger_root(&[]),
            trusted_set_root: compute_trusted_set_root(&[a]).unwrap(),
        };
        let checkpoint = QuorumCheckpoint::sign(proposal, &group_key);
        registry
            .apply_checkpoint(&checkpoint, &group_key.verifying_key(), &[a], &[])
            .unwrap();
        assert_eq!(registry.checkpoint_epoch(), 1);
        assert!(registry.is_trusted(&a.node_id));
        assert!(!registry.is_trusted(&b.node_id));

        let bad_proposal = CheckpointProposal {
            epoch: 2,
            ledger_root: compute_ledger_root(&[]),
            trusted_set_root: compute_trusted_set_root(&[b]).unwrap(),
        };
        let bad = QuorumCheckpoint::sign(bad_proposal, &group_key);
        assert!(matches!(
            registry.apply_checkpoint(&bad, &group_key.verifying_key(), &[a], &[]),
            Err(CheckpointError::TrustedRootMismatch)
        ));
        let wrong_ledger = QuorumCheckpoint::sign(
            CheckpointProposal {
                epoch: 2,
                ledger_root: [9; 24],
                trusted_set_root: compute_trusted_set_root(&[a]).unwrap(),
            },
            &group_key,
        );
        assert_eq!(
            registry.apply_checkpoint(&wrong_ledger, &group_key.verifying_key(), &[a], &[]),
            Err(CheckpointError::LedgerRootMismatch)
        );
        assert_eq!(registry.checkpoint_epoch(), 1);
        assert!(registry.is_trusted(&a.node_id));
        assert!(!registry.is_trusted(&b.node_id));

        assert!(matches!(
            registry.apply_checkpoint(&checkpoint, &group_key.verifying_key(), &[a], &[]),
            Err(CheckpointError::StaleEpoch { .. })
        ));
    }

    #[test]
    fn trusted_root_commits_to_public_key_and_ignores_input_order() {
        let (a, _) = enrollment(105);
        let (b, _) = enrollment(106);
        assert_eq!(
            compute_trusted_set_root(&[a, b]).unwrap(),
            compute_trusted_set_root(&[b, a]).unwrap()
        );
        let alternate_key = SigningKey::from_bytes(&[107; 32]);
        let alternate_public_key = alternate_key.verifying_key().to_bytes();
        let alternate = Enrollment {
            node_id: node_id_from_ed25519_public_key(&alternate_public_key),
            public_key: alternate_public_key,
        };
        assert_ne!(
            compute_trusted_set_root(&[a]).unwrap(),
            compute_trusted_set_root(&[alternate]).unwrap()
        );
        assert_ne!(a.node_id, node_id_from_ed25519_public_key(&b.public_key));
    }
}
