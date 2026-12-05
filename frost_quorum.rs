//! FROST(Ed25519, SHA-512) quorum signing for `QuorumCheckpoint`.
//!
//! Written against `frost-ed25519` 2.x and `rand_core` 0.6. It has NOT been
//! compiled: those crates were not available where it was written. The
//! safety-critical checks it relies on (`approve_checkpoint_proposal`) live in
//! `lib.rs` and are tested there.
//!
//! ```toml
//! frost-ed25519 = "2"
//! rand_core = { version = "0.6", features = ["getrandom"] }
//! ```
//!
//! Flow:
//! 1. Key setup (once): `dkg_start` → broadcast round-1 package →
//!    `DkgRound1::transcript` → exchange transcript hashes →
//!    `DkgRound1::finish_round1` → send each round-2 package privately →
//!    `DkgRound2::finish`. Then pin `group_verifying_key` on every node.
//! 2. Each signer, after every boot: `CheckpointSigner::new` and
//!    `offer_commitments`, sent to the coordinator.
//! 3. Per checkpoint: coordinator calls `build_signing_request`; each signer
//!    calls `sign_checkpoint`; coordinator calls `finalize_checkpoint`, which
//!    returns a `QuorumCheckpoint` already verified with `ed25519_dalek`.
//!
//! Transport requirements this module cannot enforce:
//! - Round-1 packages, transcript hashes, nonce offers and signing requests
//!   must be authenticated (signed with the sender's enrolled Ed25519 key or
//!   sent over an authenticated channel).
//! - Each round-2 DKG package must be encrypted to its one recipient.

use crate::{
    approve_checkpoint_proposal, CheckpointError, CheckpointProposal, Enrollment, Hash32, NodeId,
    ProposalError, QuorumCheckpoint, SignerStateStore,
};
use frost::keys::dkg;
use frost_ed25519 as frost;
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

type Identifier = frost::Identifier;

#[derive(Debug)]
pub enum QuorumError {
    Frost(frost::Error),
    Proposal(ProposalError),
    Checkpoint(CheckpointError),
    /// A package set did not cover exactly the expected participants.
    UnexpectedParticipants,
    /// A peer saw a different set of round-1 packages than this node.
    TranscriptMismatch { peer: Identifier },
    /// The request refers to nonces from an earlier boot of this signer.
    StaleNoncePool { expected: u64, received: u64 },
    NonceNotFound(u64),
    /// The coordinator has used up a signer's offered commitments.
    NoCommitmentsLeft { signer: Identifier },
    /// The coordinator's copy of this signer's commitment does not match.
    CommitmentMismatch,
    NotEnoughSigners { required: usize, actual: usize },
    BadEncoding(&'static str),
}

impl fmt::Display for QuorumError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Frost(e) => write!(f, "FROST error: {e:?}"),
            Self::Proposal(e) => write!(f, "{e}"),
            Self::Checkpoint(e) => write!(f, "{e}"),
            Self::UnexpectedParticipants => write!(f, "unexpected set of participants"),
            Self::TranscriptMismatch { .. } => {
                write!(f, "a peer saw different round-1 packages")
            }
            Self::StaleNoncePool { .. } => write!(f, "nonce offer is from an earlier boot"),
            Self::NonceNotFound(seq) => write!(f, "nonce {seq} is unknown or already used"),
            Self::NoCommitmentsLeft { .. } => {
                write!(f, "signer has no unused commitments; ask for a new offer")
            }
            Self::CommitmentMismatch => write!(f, "signing commitment does not match"),
            Self::NotEnoughSigners { required, actual } => {
                write!(f, "{actual} signers, {required} required")
            }
            Self::BadEncoding(what) => write!(f, "bad encoding: {what}"),
        }
    }
}

impl std::error::Error for QuorumError {}

impl From<frost::Error> for QuorumError {
    fn from(e: frost::Error) -> Self {
        Self::Frost(e)
    }
}

impl From<ProposalError> for QuorumError {
    fn from(e: ProposalError) -> Self {
        Self::Proposal(e)
    }
}

impl From<CheckpointError> for QuorumError {
    fn from(e: CheckpointError) -> Self {
        Self::Checkpoint(e)
    }
}

/// Deterministic, non-zero FROST identifier for a ledger NodeId.
pub fn frost_id_from_node_id(node_id: &NodeId) -> Result<Identifier, QuorumError> {
    Ok(Identifier::derive(node_id)?)
}

/// The group key as an `ed25519_dalek` key, for pinning on every node and
/// passing to `MembershipRegistry::apply_checkpoint`.
pub fn group_verifying_key(
    public_key_package: &frost::keys::PublicKeyPackage,
) -> Result<ed25519_dalek::VerifyingKey, QuorumError> {
    let bytes = public_key_package.verifying_key().serialize()?;
    let array: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| QuorumError::BadEncoding("group key is not 32 bytes"))?;
    ed25519_dalek::VerifyingKey::from_bytes(&array)
        .map_err(|_| QuorumError::BadEncoding("group key is not a valid Ed25519 point"))
}

// -------------------------------------------------------------------
// Key setup (DKG)
// -------------------------------------------------------------------

const DKG_TRANSCRIPT_DOMAIN: &[u8] = b"VENICE/POP/DKG-R1/v1\0";

/// Hash of every participant's round-1 package, including this node's own.
/// All participants must arrive at the same value before round 2.
pub fn dkg_round1_transcript_hash(
    all_round1: &BTreeMap<Identifier, dkg::round1::Package>,
) -> Result<Hash32, QuorumError> {
    let mut buf = Vec::new();
    buf.extend_from_slice(DKG_TRANSCRIPT_DOMAIN);
    buf.extend_from_slice(&(all_round1.len() as u32).to_be_bytes());
    for (id, package) in all_round1 {
        let id_bytes = id.serialize();
        let id_bytes: &[u8] = id_bytes.as_ref();
        buf.extend_from_slice(&(id_bytes.len() as u32).to_be_bytes());
        buf.extend_from_slice(id_bytes);
        let package_bytes = package.serialize()?;
        buf.extend_from_slice(&(package_bytes.len() as u32).to_be_bytes());
        buf.extend_from_slice(&package_bytes);
    }
    Ok(Sha256::digest(&buf).into())
}

/// This node's state after DKG round 1.
pub struct DkgRound1 {
    pub id: Identifier,
    /// Broadcast this to every peer.
    pub package: dkg::round1::Package,
    secret: dkg::round1::SecretPackage,
    peers: BTreeSet<Identifier>,
}

/// Start key setup. `participants` lists every signer's NodeId, including
/// this one; `min_signers` is t in t-of-n.
pub fn dkg_start(
    node_id: &NodeId,
    participants: &[NodeId],
    min_signers: u16,
) -> Result<DkgRound1, QuorumError> {
    let id = frost_id_from_node_id(node_id)?;
    let mut all = BTreeSet::new();
    for participant in participants {
        if !all.insert(frost_id_from_node_id(participant)?) {
            return Err(QuorumError::UnexpectedParticipants);
        }
    }
    if !all.contains(&id) {
        return Err(QuorumError::UnexpectedParticipants);
    }
    let max_signers =
        u16::try_from(all.len()).map_err(|_| QuorumError::UnexpectedParticipants)?;
    let (secret, package) = dkg::part1(id, max_signers, min_signers, &mut OsRng)?;
    all.remove(&id);
    Ok(DkgRound1 {
        id,
        package,
        secret,
        peers: all,
    })
}

impl DkgRound1 {
    fn check_peers<V>(&self, map: &BTreeMap<Identifier, V>) -> Result<(), QuorumError> {
        if map.keys().copied().collect::<BTreeSet<_>>() == self.peers {
            Ok(())
        } else {
            Err(QuorumError::UnexpectedParticipants)
        }
    }

    /// This node's transcript hash once every peer's round-1 package has
    /// arrived. Send it (authenticated) to every peer.
    pub fn transcript(
        &self,
        peer_round1: &BTreeMap<Identifier, dkg::round1::Package>,
    ) -> Result<Hash32, QuorumError> {
        self.check_peers(peer_round1)?;
        let mut all = peer_round1.clone();
        all.insert(self.id, self.package.clone());
        dkg_round1_transcript_hash(&all)
    }

    /// Round 2. Runs only if every peer reported the same transcript hash as
    /// this node. Each returned package must be sent, encrypted, to the one
    /// peer it is keyed by.
    pub fn finish_round1(
        self,
        peer_round1: BTreeMap<Identifier, dkg::round1::Package>,
        peer_transcripts: &BTreeMap<Identifier, Hash32>,
    ) -> Result<(DkgRound2, BTreeMap<Identifier, dkg::round2::Package>), QuorumError> {
        let mine = self.transcript(&peer_round1)?;
        self.check_peers(peer_transcripts)?;
        for (peer, hash) in peer_transcripts {
            if *hash != mine {
                return Err(QuorumError::TranscriptMismatch { peer: *peer });
            }
        }
        let peers = self.peers.clone();
        let (secret, outgoing) = dkg::part2(self.secret, &peer_round1)?;
        Ok((
            DkgRound2 {
                secret,
                peer_round1,
                peers,
            },
            outgoing,
        ))
    }
}

/// This node's state after DKG round 2.
pub struct DkgRound2 {
    secret: dkg::round2::SecretPackage,
    peer_round1: BTreeMap<Identifier, dkg::round1::Package>,
    peers: BTreeSet<Identifier>,
}

impl DkgRound2 {
    /// Finish key setup. Afterwards, every participant should compare
    /// `group_verifying_key` out of band before it is pinned anywhere.
    pub fn finish(
        self,
        peer_round2: &BTreeMap<Identifier, dkg::round2::Package>,
    ) -> Result<(frost::keys::KeyPackage, frost::keys::PublicKeyPackage), QuorumError> {
        if peer_round2.keys().copied().collect::<BTreeSet<_>>() != self.peers {
            return Err(QuorumError::UnexpectedParticipants);
        }
        Ok(dkg::part3(&self.secret, &self.peer_round1, peer_round2)?)
    }
}

// -------------------------------------------------------------------
// Signing
// -------------------------------------------------------------------

/// Commitments a signer offers to the coordinator, valid until it reboots.
#[derive(Debug, Clone)]
pub struct NonceOffer {
    pub signer: Identifier,
    pub pool_id: u64,
    pub commitments: Vec<(u64, frost::round1::SigningCommitments)>,
}

/// One signing round's request, sent to every chosen signer.
#[derive(Debug, Clone)]
pub struct SigningRequest {
    pub proposal: CheckpointProposal,
    pub commitments: BTreeMap<Identifier, frost::round1::SigningCommitments>,
    /// For each signer: (pool_id, nonce sequence number) of its commitment.
    pub nonce_refs: BTreeMap<Identifier, (u64, u64)>,
}

/// A quorum member's signing state.
///
/// Secret nonces live only in RAM and are never written to disk. After a
/// reboot the pool is empty and has a new random `pool_id`, so requests that
/// refer to the old pool are refused and the coordinator needs a fresh
/// `NonceOffer`. A lost nonce costs one message; a restored one could leak
/// this signer's key share.
pub struct CheckpointSigner {
    pub node_id: NodeId,
    pub id: Identifier,
    key_package: frost::keys::KeyPackage,
    pool_id: u64,
    next_seq: u64,
    nonces: BTreeMap<u64, (frost::round1::SigningNonces, frost::round1::SigningCommitments)>,
}

impl CheckpointSigner {
    pub fn new(node_id: NodeId, key_package: frost::keys::KeyPackage) -> Result<Self, QuorumError> {
        let id = frost_id_from_node_id(&node_id)?;
        if *key_package.identifier() != id {
            return Err(QuorumError::BadEncoding(
                "key package identifier does not match this NodeId",
            ));
        }
        Ok(Self {
            node_id,
            id,
            key_package,
            pool_id: OsRng.next_u64(),
            next_seq: 0,
            nonces: BTreeMap::new(),
        })
    }

    pub fn pool_id(&self) -> u64 {
        self.pool_id
    }

    /// Generate `count` fresh nonces and return their public commitments.
    pub fn offer_commitments(&mut self, count: usize) -> NonceOffer {
        let mut commitments = Vec::with_capacity(count);
        for _ in 0..count {
            let seq = self.next_seq;
            self.next_seq += 1;
            let (nonces, commitment) =
                frost::round1::commit(self.key_package.signing_share(), &mut OsRng);
            self.nonces.insert(seq, (nonces, commitment.clone()));
            commitments.push((seq, commitment));
        }
        NonceOffer {
            signer: self.id,
            pool_id: self.pool_id,
            commitments,
        }
    }

    /// Produce this signer's share for a checkpoint, after checking it.
    ///
    /// `admitted_post_ids` are posts this node has verified itself;
    /// `approved_trusted` is the trusted list its operator approved for the
    /// next checkpoint. No nonce is used unless every check passes, and the
    /// nonce is removed from the pool before signing.
    pub fn sign_checkpoint(
        &mut self,
        request: &SigningRequest,
        admitted_post_ids: &BTreeSet<Hash32>,
        approved_trusted: &[Enrollment],
        store: &mut dyn SignerStateStore,
    ) -> Result<frost::round2::SignatureShare, QuorumError> {
        let (pool_id, seq) = *request
            .nonce_refs
            .get(&self.id)
            .ok_or(QuorumError::UnexpectedParticipants)?;
        if pool_id != self.pool_id {
            return Err(QuorumError::StaleNoncePool {
                expected: self.pool_id,
                received: pool_id,
            });
        }
        let my_commitment = self
            .nonces
            .get(&seq)
            .map(|(_, c)| c.clone())
            .ok_or(QuorumError::NonceNotFound(seq))?;
        if request.commitments.get(&self.id) != Some(&my_commitment) {
            return Err(QuorumError::CommitmentMismatch);
        }
        let required = *self.key_package.min_signers() as usize;
        if request.commitments.len() < required {
            return Err(QuorumError::NotEnoughSigners {
                required,
                actual: request.commitments.len(),
            });
        }

        // Content checks and durable epoch record. Nothing is signed if this fails.
        let message = approve_checkpoint_proposal(
            &request.proposal,
            admitted_post_ids,
            approved_trusted,
            store,
        )?;

        // Single use: take the nonce out of the pool before signing.
        let (nonces, _) = self
            .nonces
            .remove(&seq)
            .ok_or(QuorumError::NonceNotFound(seq))?;
        let package = frost::SigningPackage::new(request.commitments.clone(), &message);
        Ok(frost::round2::sign(&package, &nonces, &self.key_package)?)
    }
}

// -------------------------------------------------------------------
// Coordinator
// -------------------------------------------------------------------

/// Take one unused commitment from each chosen signer's offer. Used
/// commitments are removed from `offers` so they are never handed out twice.
pub fn build_signing_request(
    proposal: CheckpointProposal,
    offers: &mut BTreeMap<Identifier, NonceOffer>,
    signers: &[Identifier],
) -> Result<SigningRequest, QuorumError> {
    let mut commitments = BTreeMap::new();
    let mut nonce_refs = BTreeMap::new();
    for signer in signers {
        let offer = offers
            .get_mut(signer)
            .ok_or(QuorumError::UnexpectedParticipants)?;
        if offer.commitments.is_empty() {
            return Err(QuorumError::NoCommitmentsLeft { signer: *signer });
        }
        let (seq, commitment) = offer.commitments.remove(0);
        if commitments.insert(*signer, commitment).is_some() {
            return Err(QuorumError::UnexpectedParticipants);
        }
        nonce_refs.insert(*signer, (offer.pool_id, seq));
    }
    Ok(SigningRequest {
        proposal,
        commitments,
        nonce_refs,
    })
}

/// Combine signature shares into a checkpoint and verify it with the same
/// `ed25519_dalek` path every node uses before it is broadcast.
pub fn finalize_checkpoint(
    request: &SigningRequest,
    shares: &BTreeMap<Identifier, frost::round2::SignatureShare>,
    public_key_package: &frost::keys::PublicKeyPackage,
) -> Result<QuorumCheckpoint, QuorumError> {
    let message = request.proposal.signing_message()?;
    let package = frost::SigningPackage::new(request.commitments.clone(), &message);
    let signature = frost::aggregate(&package, shares, public_key_package)?;
    let signature_bytes = signature.serialize()?;
    let signature: [u8; 64] = signature_bytes
        .as_slice()
        .try_into()
        .map_err(|_| QuorumError::BadEncoding("signature is not 64 bytes"))?;

    let checkpoint = QuorumCheckpoint::from_signature(
        request.proposal.epoch,
        request.proposal.ledger_root(),
        request.proposal.trusted_set_root()?,
        signature,
    );
    checkpoint.verify(&group_verifying_key(public_key_package)?)?;
    Ok(checkpoint)
}
