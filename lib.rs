
//! Proof of Prudence ledger — layers 1, 2, 5 and 8.
//!
//! Implemented here:
//! 1. Hash-linked append-only records for one author node.
//! 2. Hybrid logical clock timestamps and deterministic cross-node ordering.
//! 5. Ed25519 enrollment and membership admission.
//! 8. Third-party evidence verification and non-transferable prudence points.
//!
//! Deliberately not implemented here:
//! - quorum or checkpoints;
//! - external timestamp anchoring;
//! - payment balances or transferable points;
//! - loading the trusted tier from a quorum-signed checkpoint (it is set
//!   locally with `MembershipRegistry::mark_trusted` for now).
//!
//! This draft uses `sha2` for the record hash. The real project must reconcile
//! this with its existing crypto dependencies and canonical FTW identity types.

pub mod types;
pub mod store;
pub mod mesh;
pub mod board;
pub mod identity;
pub mod ledger_policy;
pub mod transport;
pub mod clock;
pub mod envelope_framing;
pub mod prudence_glue;
pub mod prudence_snapshot;
pub mod pop_api_binary;
pub mod pop_api_compact;
pub mod pop_api_secure_envelope;
pub mod checkpoint;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

pub type NodeId = [u8; 16];
pub type Hash32 = [u8; 32];

const LEDGER_DOMAIN: &[u8] = b"VENICE/POP/POST/v1\0";
const SIGNATURE_DOMAIN: &[u8] = b"VENICE/POP/SIG/v1\0";
const WIRE_DOMAIN: &[u8] = b"VENICE/POP/WIRE/v1\0";
pub const DEFAULT_MAX_REMOTE_AHEAD_MS: u64 = 5 * 60 * 1000;
pub const MAX_EVIDENCE_HASHES: usize = 2;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentityError {
    NodeIdMismatch,
    InvalidPublicKey,
    InvalidSignature,
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NodeIdMismatch => write!(f, "enrolled NodeId does not match the public key"),
            Self::InvalidPublicKey => write!(f, "invalid Ed25519 public key"),
            Self::InvalidSignature => write!(f, "invalid Ed25519 signature"),
        }
    }
}

impl std::error::Error for IdentityError {}

/// Enrollment binds the compact 16-byte NodeId to the complete Ed25519 key.
/// A membership store must reject a second public key for an existing NodeId.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Enrollment {
    pub node_id: NodeId,
    pub public_key: [u8; 32],
}

impl Enrollment {
    pub fn from_public_key(public_key: [u8; 32]) -> Self {
        Self {
            node_id: node_id_from_ed25519_public_key(&public_key),
            public_key,
        }
    }

    pub fn validate(&self) -> Result<VerifyingKey, IdentityError> {
        if node_id_from_ed25519_public_key(&self.public_key) != self.node_id {
            return Err(IdentityError::NodeIdMismatch);
        }
        VerifyingKey::from_bytes(&self.public_key).map_err(|_| IdentityError::InvalidPublicKey)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MembershipError {
    InvalidEnrollment(IdentityError),
    NodeIdCollision { node_id: NodeId },
    NotEnrolled { node_id: NodeId },
    InvalidPost(IdentityError),
}

impl fmt::Display for MembershipError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEnrollment(e) => write!(f, "invalid enrollment: {e}"),
            Self::NodeIdCollision { .. } => {
                write!(f, "NodeId is already bound to another public key")
            }
            Self::NotEnrolled { .. } => write!(f, "author is not enrolled"),
            Self::InvalidPost(e) => write!(f, "signed post failed verification: {e}"),
        }
    }
}

impl std::error::Error for MembershipError {}

/// Enrolled members, split into two tiers. Every member can author posts and
/// issue receipts; only trusted members' receipts can make a post earn points.
///
/// The trusted set should eventually be loaded from a quorum-signed
/// checkpoint, not edited locally on each node.
#[derive(Debug, Clone, Default)]
pub struct MembershipRegistry {
    enrollments: BTreeMap<NodeId, Enrollment>,
    trusted: BTreeSet<NodeId>,
    checkpoint_epoch: u32,
    /// Most recently applied quorum checkpoint; required for authenticated snapshot restore.
    pub(crate) latest_checkpoint: Option<crate::checkpoint::QuorumCheckpoint>,
}

impl MembershipRegistry {
    /// Promote an already-enrolled member into the trusted tier.
    pub(crate) fn mark_trusted(&mut self, node_id: NodeId) -> Result<(), MembershipError> {
        if !self.enrollments.contains_key(&node_id) {
            return Err(MembershipError::NotEnrolled { node_id });
        }
        self.trusted.insert(node_id);
        Ok(())
    }

    pub fn revoke_trusted(&mut self, node_id: &NodeId) {
        self.trusted.remove(node_id);
    }

    pub fn is_trusted(&self, node_id: &NodeId) -> bool {
        self.trusted.contains(node_id)
    }

    pub fn enroll(&mut self, enrollment: Enrollment) -> Result<(), MembershipError> {
        enrollment
            .validate()
            .map_err(MembershipError::InvalidEnrollment)?;
        if let Some(existing) = self.enrollments.get(&enrollment.node_id) {
            if existing.public_key != enrollment.public_key {
                return Err(MembershipError::NodeIdCollision {
                    node_id: enrollment.node_id,
                });
            }
            return Ok(());
        }
        self.enrollments.insert(enrollment.node_id, enrollment);
        Ok(())
    }

    pub fn get(&self, node_id: &NodeId) -> Option<&Enrollment> {
        self.enrollments.get(node_id)
    }

    /// Iterate over enrolled members currently in the trusted tier.
    pub fn trusted_enrollments(&self) -> impl Iterator<Item = &Enrollment> {
        self.enrollments
            .values()
            .filter(|enrollment| self.trusted.contains(&enrollment.node_id))
    }

    /// Iterate over enrolled members not currently in the trusted tier.
    pub fn untrusted_enrollments(&self) -> impl Iterator<Item = &Enrollment> {
        self.enrollments
            .values()
            .filter(|enrollment| !self.trusted.contains(&enrollment.node_id))
    }

    /// Iterate over every enrolled member, independent of trust tier.
    /// The underlying BTreeMap keeps iteration deterministic by NodeId.
    /// Returned references borrow this registry; no state is copied.
    pub fn all_enrollments(&self) -> impl Iterator<Item = &Enrollment> {
        self.enrollments.values()
    }

    pub fn verify_signed_post(&self, signed: &SignedPost) -> Result<(), MembershipError> {
        let enrollment = self
            .get(&signed.post.author)
            .ok_or(MembershipError::NotEnrolled {
                node_id: signed.post.author,
            })?;
        signed
            .verify(enrollment)
            .map_err(MembershipError::InvalidPost)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedPost {
    pub post: PrudencePost,
    pub public_key: [u8; 32],
    pub signature: [u8; 64],
}

impl SignedPost {
    pub fn sign(post: PrudencePost, signing_key: &SigningKey) -> Self {
        let public_key = signing_key.verifying_key().to_bytes();
        let signature = signing_key
            .sign(&signature_message(&post.post_id()))
            .to_bytes();
        Self {
            post,
            public_key,
            signature,
        }
    }

    pub fn enrollment(&self) -> Enrollment {
        Enrollment::from_public_key(self.public_key)
    }

    pub fn verify(&self, enrollment: &Enrollment) -> Result<(), IdentityError> {
        if self.post.author != enrollment.node_id || self.public_key != enrollment.public_key {
            return Err(IdentityError::NodeIdMismatch);
        }
        let key = enrollment.validate()?;
        let signature = Signature::from_bytes(&self.signature);
        key.verify(&signature_message(&self.post.post_id()), &signature)
            .map_err(|_| IdentityError::InvalidSignature)
    }
}

fn signature_message(post_id: &Hash32) -> Vec<u8> {
    let mut message = Vec::with_capacity(SIGNATURE_DOMAIN.len() + post_id.len());
    message.extend_from_slice(SIGNATURE_DOMAIN);
    message.extend_from_slice(post_id);
    message
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HlcTimestamp {
    pub physical_ms: u64,
    pub logical: u32,
}

impl HlcTimestamp {
    pub const ZERO: Self = Self {
        physical_ms: 0,
        logical: 0,
    };

    /// Advance a local clock. A wall-clock rollback does not move the HLC
    /// backwards; it advances the logical component instead.
    pub fn tick(&mut self, wall_now_ms: u64) -> Result<Self, ClockError> {
        if wall_now_ms > self.physical_ms {
            self.physical_ms = wall_now_ms;
            self.logical = 0;
        } else {
            self.logical = self
                .logical
                .checked_add(1)
                .ok_or(ClockError::LogicalOverflow)?;
        }
        Ok(*self)
    }

    /// Observe a remote timestamp using the standard HLC max rule. This keeps
    /// local causal order without treating the remote wall clock as truth.
    pub fn observe(&mut self, remote: Self, wall_now_ms: u64) -> Result<Self, ClockError> {
        let next_physical = self.physical_ms.max(remote.physical_ms).max(wall_now_ms);
        let next_logical =
            if next_physical == self.physical_ms && next_physical == remote.physical_ms {
                self.logical
                    .max(remote.logical)
                    .checked_add(1)
                    .ok_or(ClockError::LogicalOverflow)?
            } else if next_physical == self.physical_ms {
                self.logical
                    .checked_add(1)
                    .ok_or(ClockError::LogicalOverflow)?
            } else if next_physical == remote.physical_ms {
                remote
                    .logical
                    .checked_add(1)
                    .ok_or(ClockError::LogicalOverflow)?
            } else {
                0
            };
        self.physical_ms = next_physical;
        self.logical = next_logical;
        Ok(*self)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HlcClock {
    current: HlcTimestamp,
}

impl Default for HlcClock {
    fn default() -> Self {
        Self {
            current: HlcTimestamp::ZERO,
        }
    }
}

impl HlcClock {
    pub fn now(&self) -> HlcTimestamp {
        self.current
    }

    pub fn tick(&mut self, wall_now_ms: u64) -> Result<HlcTimestamp, ClockError> {
        self.current.tick(wall_now_ms)
    }

    pub fn observe(
        &mut self,
        remote: HlcTimestamp,
        wall_now_ms: u64,
    ) -> Result<HlcTimestamp, ClockError> {
        self.observe_bounded(remote, wall_now_ms, DEFAULT_MAX_REMOTE_AHEAD_MS)
    }

    /// Reject a remote HLC that is too far ahead of the local wall-clock
    /// estimate. A peer must not be able to push the whole node into a fake
    /// future and thereby activate scheduled releases or expiry decisions.
    pub fn observe_bounded(
        &mut self,
        remote: HlcTimestamp,
        wall_now_ms: u64,
        max_remote_ahead_ms: u64,
    ) -> Result<HlcTimestamp, ClockError> {
        let limit = wall_now_ms.saturating_add(max_remote_ahead_ms);
        if remote.physical_ms > limit {
            return Err(ClockError::RemoteTooFarAhead {
                remote: remote.physical_ms,
                limit,
            });
        }
        self.current.observe(remote, wall_now_ms)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClockError {
    RemoteTooFarAhead { remote: u64, limit: u64 },
    LogicalOverflow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionResult {
    Success = 0,
    Rejected = 1,
    FailedAndReported = 2,
    Conflict = 3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionKind {
    CustodyPersisted = 1,
    Forwarded = 2,
    FinalDeliveryAcknowledged = 3,
    InvalidPacketRejected = 4,
    SyncCompleted = 5,
    TelemetryReported = 6,
    ConflictDisclosed = 7,
}

/// A prudence post records one action. It does not assert that the author is
/// globally trustworthy. Evidence hashes refer to canonical FTW receipts,
/// telemetry, or other records stored separately.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrudencePost {
    pub version: u8,
    pub author: NodeId,
    pub previous_hash: Hash32,
    pub seq: u64,
    pub hlc: HlcTimestamp,
    pub wall_time_hint_ms: u64,
    pub action: ActionKind,
    pub subject_hash: Hash32,
    pub policy_version: u32,
    pub evidence_hashes: Vec<Hash32>,
    pub result: ActionResult,
}

impl PrudencePost {
    /// Canonical unsigned bytes. Field order and integer endianness are part
    /// of the ledger protocol and must not be changed without a version bump.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(128 + self.evidence_hashes.len() * 32);
        out.extend_from_slice(LEDGER_DOMAIN);
        out.push(self.version);
        out.extend_from_slice(&self.author);
        out.extend_from_slice(&self.previous_hash);
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&self.hlc.physical_ms.to_be_bytes());
        out.extend_from_slice(&self.hlc.logical.to_be_bytes());
        out.extend_from_slice(&self.wall_time_hint_ms.to_be_bytes());
        out.extend_from_slice(&(self.action as u16).to_be_bytes());
        out.extend_from_slice(&self.subject_hash);
        out.extend_from_slice(&self.policy_version.to_be_bytes());
        out.extend_from_slice(&(self.evidence_hashes.len() as u32).to_be_bytes());
        for evidence in &self.evidence_hashes {
            out.extend_from_slice(evidence);
        }
        out.push(self.result as u8);
        out
    }

    pub fn validate_size(&self) -> Result<(), AppendError> {
        if self.version != 1 {
            return Err(AppendError::UnsupportedVersion(self.version));
        }
        if self.evidence_hashes.len() > MAX_EVIDENCE_HASHES {
            return Err(AppendError::TooManyEvidenceHashes {
                actual: self.evidence_hashes.len(),
                maximum: MAX_EVIDENCE_HASHES,
            });
        }
        Ok(())
    }

    pub fn post_id(&self) -> Hash32 {
        sha256(&self.canonical_bytes())
    }

    pub fn encode_wire(&self) -> Vec<u8> {
        self.canonical_bytes()
    }

    pub fn decode_wire(bytes: &[u8]) -> Result<Self, WireError> {
        decode_post_wire(bytes)
    }
}

impl SignedPost {
    pub fn encode_wire(&self) -> Vec<u8> {
        let post = self.post.encode_wire();
        let mut out = Vec::with_capacity(WIRE_DOMAIN.len() + 4 + post.len() + 32 + 64);
        out.extend_from_slice(WIRE_DOMAIN);
        out.extend_from_slice(&(post.len() as u32).to_be_bytes());
        out.extend_from_slice(&post);
        out.extend_from_slice(&self.public_key);
        out.extend_from_slice(&self.signature);
        out
    }

    pub fn decode_wire(bytes: &[u8]) -> Result<Self, WireError> {
        let mut c = Cursor::new(bytes);
        c.expect(WIRE_DOMAIN)?;
        let post_len = c.u32()? as usize;
        if post_len > c.remaining().saturating_sub(32 + 64) {
            return Err(WireError::LengthMismatch);
        }
        let post = PrudencePost::decode_wire(c.take(post_len)?)?;
        let public_key = c.array32()?;
        let signature = c.array64()?;
        c.finish()?;
        Ok(Self {
            post,
            public_key,
            signature,
        })
    }
}

/// v2: the signed bytes now include `beneficiary`. v1 receipts are not
/// accepted, because they do not say which node performed the action.
const EVIDENCE_DOMAIN: &[u8] = b"VENICE/POP/EVIDENCE/v2\0";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceReceipt {
    pub issuer: NodeId,
    /// The node whose action this receipt attests. Only this node's posts
    /// may cite the receipt.
    pub beneficiary: NodeId,
    pub subject_hash: Hash32,
    pub action: ActionKind,
    pub result: ActionResult,
    pub payload_hash: Hash32,
    pub signature: [u8; 64],
}

impl EvidenceReceipt {
    fn unsigned_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(EVIDENCE_DOMAIN.len() + 16 + 16 + 32 + 2 + 1 + 32);
        out.extend_from_slice(EVIDENCE_DOMAIN);
        out.extend_from_slice(&self.issuer);
        out.extend_from_slice(&self.beneficiary);
        out.extend_from_slice(&self.subject_hash);
        out.extend_from_slice(&(self.action as u16).to_be_bytes());
        out.push(self.result as u8);
        out.extend_from_slice(&self.payload_hash);
        out
    }

    pub fn receipt_id(&self) -> Hash32 {
        sha256(&self.unsigned_bytes())
    }

    pub fn sign(
        issuer: NodeId,
        beneficiary: NodeId,
        subject_hash: Hash32,
        action: ActionKind,
        result: ActionResult,
        payload_hash: Hash32,
        signing_key: &SigningKey,
    ) -> Self {
        let mut receipt = Self {
            issuer,
            beneficiary,
            subject_hash,
            action,
            result,
            payload_hash,
            signature: [0; 64],
        };
        receipt.signature = signing_key.sign(&receipt.unsigned_bytes()).to_bytes();
        receipt
    }

    pub fn verify(&self, membership: &MembershipRegistry) -> Result<(), EvidenceError> {
        let enrollment = membership
            .get(&self.issuer)
            .ok_or(EvidenceError::IssuerNotEnrolled)?;
        let key = enrollment.validate().map_err(EvidenceError::Identity)?;
        let signature = Signature::from_bytes(&self.signature);
        key.verify(&self.unsigned_bytes(), &signature)
            .map_err(|_| EvidenceError::InvalidSignature)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvidenceError {
    AuthorNotEnrolled,
    IssuerNotEnrolled,
    InvalidSignature,
    Identity(IdentityError),
    NoEvidence,
    PostNotSuccessful,
    DuplicateReceipt(Hash32),
    /// One witness may contribute at most one receipt to a single claim.
    DuplicateIssuer(NodeId),
    MissingReceipt(Hash32),
    SelfAttested,
    SubjectMismatch,
    BeneficiaryMismatch,
    ActionMismatch,
    ReceiptNotSuccessful,
    NoTrustedCorroboration,
}

impl fmt::Display for EvidenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AuthorNotEnrolled => write!(f, "prudence author is not enrolled"),
            Self::NoEvidence => write!(f, "post cites no evidence receipt"),
            Self::PostNotSuccessful => write!(f, "only successful actions earn points"),
            Self::DuplicateReceipt(_) => write!(f, "post cites the same receipt twice"),
            Self::DuplicateIssuer(_) => write!(f, "post cites more than one receipt from the same issuer"),
            Self::BeneficiaryMismatch => {
                write!(f, "evidence receipt attests a different node")
            }
            Self::ActionMismatch => write!(f, "evidence action does not match the post"),
            Self::ReceiptNotSuccessful => write!(f, "evidence receipt does not attest success"),
            Self::NoTrustedCorroboration => {
                write!(f, "no receipt is from a trusted member")
            }
            Self::IssuerNotEnrolled => write!(f, "evidence issuer is not enrolled"),
            Self::InvalidSignature => write!(f, "evidence signature is invalid"),
            Self::Identity(e) => write!(f, "evidence identity error: {e}"),
            Self::MissingReceipt(_) => write!(f, "referenced evidence receipt is missing"),
            Self::SelfAttested => write!(f, "evidence issuer must differ from the prudence author"),
            Self::SubjectMismatch => write!(f, "evidence subject does not match the prudence post"),
        }
    }
}

impl std::error::Error for EvidenceError {}

#[derive(Debug, Clone, Default)]
pub struct EvidenceStore {
    receipts: BTreeMap<Hash32, EvidenceReceipt>,
}

impl EvidenceStore {
    pub fn insert(&mut self, receipt: EvidenceReceipt) -> Hash32 {
        let id = receipt.receipt_id();
        self.receipts.insert(id, receipt);
        id
    }

    pub fn get(&self, id: &Hash32) -> Option<&EvidenceReceipt> {
        self.receipts.get(id)
    }

    /// Iterate over stored receipts in deterministic receipt-ID order.
    pub fn all_receipts(&self) -> impl Iterator<Item = &EvidenceReceipt> {
        self.receipts.values()
    }
}

/// Proof that a signed post passed `verify_action_for_points`. The private
/// field means code outside this module cannot build one by hand and hand it
/// straight to `PointLedger::award_verified`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPrudenceAction {
    post_id: Hash32,
    author: NodeId,
    action: ActionKind,
    subject_hash: Hash32,
    evidence_ids: Vec<Hash32>,
    _sealed: (),
}

impl VerifiedPrudenceAction {
    /// Canonical post identifier covered by this verified action.
    pub fn post_id(&self) -> &Hash32 {
        &self.post_id
    }

    /// Enrolled author whose signed post was verified.
    pub fn author(&self) -> &NodeId {
        &self.author
    }

    /// Action covered by the verified post.
    pub fn action(&self) -> ActionKind {
        self.action
    }

    /// Subject identifier covered by the verified post and receipts.
    pub fn subject_hash(&self) -> &Hash32 {
        &self.subject_hash
    }

    /// Receipt identifiers that were individually verified.
    pub fn evidence_ids(&self) -> &[Hash32] {
        &self.evidence_ids
    }
}

/// A post earns points only when:
/// - its author is enrolled and its signature verifies;
/// - its own result is `Success`;
/// - it cites at least one receipt, and no receipt twice;
/// - every receipt is signed by a different enrolled member, names this
///   author as beneficiary, and attests the same subject, the same action and
///   a `Success` result;
/// - at least one receipt comes from a trusted member. Receipts from
///   untrusted members are still verified and returned in `evidence_ids`
///   (useful for building their reputation later), but two untrusted
///   members cannot earn points by vouching for each other.
pub fn verify_action_for_points(
    signed: &SignedPost,
    membership: &MembershipRegistry,
    evidence: &EvidenceStore,
) -> Result<VerifiedPrudenceAction, EvidenceError> {
    membership.verify_signed_post(signed).map_err(|e| match e {
        MembershipError::NotEnrolled { .. } => EvidenceError::AuthorNotEnrolled,
        MembershipError::InvalidPost(identity) | MembershipError::InvalidEnrollment(identity) => {
            EvidenceError::Identity(identity)
        }
        MembershipError::NodeIdCollision { .. } => {
            EvidenceError::Identity(IdentityError::NodeIdMismatch)
        }
    })?;
    let post = &signed.post;
    if post.result != ActionResult::Success {
        return Err(EvidenceError::PostNotSuccessful);
    }
    if post.evidence_hashes.is_empty() {
        return Err(EvidenceError::NoEvidence);
    }
    let mut evidence_ids = Vec::with_capacity(post.evidence_hashes.len());
    let mut issuer_ids = BTreeSet::new();
    let mut trusted_corroboration = false;
    for id in &post.evidence_hashes {
        if evidence_ids.contains(id) {
            return Err(EvidenceError::DuplicateReceipt(*id));
        }
        let receipt = evidence.get(id).ok_or(EvidenceError::MissingReceipt(*id))?;
        if !issuer_ids.insert(receipt.issuer) {
            return Err(EvidenceError::DuplicateIssuer(receipt.issuer));
        }
        if receipt.issuer == post.author {
            return Err(EvidenceError::SelfAttested);
        }
        if receipt.beneficiary != post.author {
            return Err(EvidenceError::BeneficiaryMismatch);
        }
        if receipt.subject_hash != post.subject_hash {
            return Err(EvidenceError::SubjectMismatch);
        }
        if receipt.action != post.action {
            return Err(EvidenceError::ActionMismatch);
        }
        if receipt.result != ActionResult::Success {
            return Err(EvidenceError::ReceiptNotSuccessful);
        }
        receipt.verify(membership)?;
        trusted_corroboration |= membership.is_trusted(&receipt.issuer);
        evidence_ids.push(*id);
    }
    if !trusted_corroboration {
        return Err(EvidenceError::NoTrustedCorroboration);
    }
    Ok(VerifiedPrudenceAction {
        post_id: post.post_id(),
        author: post.author,
        action: post.action,
        subject_hash: post.subject_hash,
        evidence_ids,
        _sealed: (),
    })
}

/// Local, non-transferable prudence points. This is deliberately not a
/// balance or payment system: points cannot be transferred, spent, or minted
/// without a verified signed post and independently signed third-party receipt.
#[derive(Debug, Clone, Default)]
pub struct PointLedger {
    points: BTreeMap<NodeId, u64>,
    counted_posts: BTreeSet<Hash32>,
    /// One award per (author, action, subject). Stops an author from writing
    /// several posts about the same action, citing the same receipt or a
    /// second receipt for the same work, and earning each time.
    counted_claims: BTreeSet<(NodeId, u16, Hash32)>,
}

impl PointLedger {
    pub fn points_for(&self, author: &NodeId) -> u64 {
        self.points.get(author).copied().unwrap_or(0)
    }

    /// Award only inside this crate after the verification pipeline has
    /// produced an immutable proof. External callers must use verify_and_award.
    pub(crate) fn award_verified(&mut self, verified: &VerifiedPrudenceAction) -> u64 {
        if self.counted_posts.contains(&verified.post_id) {
            return 0;
        }
        let claim = (
            verified.author,
            verified.action as u16,
            verified.subject_hash,
        );
        if !self.counted_claims.insert(claim) {
            return 0;
        }
        self.counted_posts.insert(verified.post_id);
        let award = match verified.action {
            ActionKind::CustodyPersisted => 1,
            ActionKind::Forwarded => 1,
            ActionKind::FinalDeliveryAcknowledged => 3,
            ActionKind::InvalidPacketRejected => 1,
            ActionKind::SyncCompleted => 1,
            ActionKind::TelemetryReported | ActionKind::ConflictDisclosed => 0,
        };
        let total = self.points.entry(verified.author).or_default();
        *total = total.saturating_add(award);
        award
    }

    pub fn verify_and_award(
        &mut self,
        signed: &SignedPost,
        membership: &MembershipRegistry,
        evidence: &EvidenceStore,
    ) -> Result<u64, EvidenceError> {
        let verified = verify_action_for_points(signed, membership, evidence)?;
        Ok(self.award_verified(&verified))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireError {
    Truncated,
    LengthMismatch,
    TrailingBytes,
    InvalidDomain,
    UnsupportedVersion(u8),
    InvalidAction(u16),
    InvalidResult(u8),
    TooManyEvidenceHashes(usize),
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => write!(f, "wire value is truncated"),
            Self::LengthMismatch => write!(f, "wire length does not match its fields"),
            Self::TrailingBytes => write!(f, "wire value has trailing bytes"),
            Self::InvalidDomain => write!(f, "wire domain prefix is invalid"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported wire version {v}"),
            Self::InvalidAction(v) => write!(f, "invalid action value {v}"),
            Self::InvalidResult(v) => write!(f, "invalid result value {v}"),
            Self::TooManyEvidenceHashes(n) => write!(f, "wire contains {n} evidence hashes"),
        }
    }
}

impl std::error::Error for WireError {}

fn decode_post_wire(bytes: &[u8]) -> Result<PrudencePost, WireError> {
    let mut c = Cursor::new(bytes);
    c.expect(LEDGER_DOMAIN)?;
    let version = c.u8()?;
    if version != 1 {
        return Err(WireError::UnsupportedVersion(version));
    }
    let author = c.array16()?;
    let previous_hash = c.array32()?;
    let seq = c.u64()?;
    let hlc = HlcTimestamp {
        physical_ms: c.u64()?,
        logical: c.u32()?,
    };
    let wall_time_hint_ms = c.u64()?;
    let action_value = c.u16()?;
    let action = match action_value {
        1 => ActionKind::CustodyPersisted,
        2 => ActionKind::Forwarded,
        3 => ActionKind::FinalDeliveryAcknowledged,
        4 => ActionKind::InvalidPacketRejected,
        5 => ActionKind::SyncCompleted,
        6 => ActionKind::TelemetryReported,
        7 => ActionKind::ConflictDisclosed,
        other => return Err(WireError::InvalidAction(other)),
    };
    let subject_hash = c.array32()?;
    let policy_version = c.u32()?;
    let evidence_count = c.u32()? as usize;
    if evidence_count > MAX_EVIDENCE_HASHES {
        return Err(WireError::TooManyEvidenceHashes(evidence_count));
    }
    let mut evidence_hashes = Vec::with_capacity(evidence_count);
    for _ in 0..evidence_count {
        evidence_hashes.push(c.array32()?);
    }
    let result_value = c.u8()?;
    let result = match result_value {
        0 => ActionResult::Success,
        1 => ActionResult::Rejected,
        2 => ActionResult::FailedAndReported,
        3 => ActionResult::Conflict,
        other => return Err(WireError::InvalidResult(other)),
    };
    c.finish()?;
    Ok(PrudencePost {
        version,
        author,
        previous_hash,
        seq,
        hlc,
        wall_time_hint_ms,
        action,
        subject_hash,
        policy_version,
        evidence_hashes,
        result,
    })
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }
    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], WireError> {
        if self.remaining() < n {
            return Err(WireError::Truncated);
        }
        let start = self.pos;
        self.pos += n;
        Ok(&self.bytes[start..self.pos])
    }
    fn expect(&mut self, expected: &[u8]) -> Result<(), WireError> {
        if self.take(expected.len())? != expected {
            return Err(WireError::InvalidDomain);
        }
        Ok(())
    }
    fn finish(&self) -> Result<(), WireError> {
        if self.remaining() == 0 {
            Ok(())
        } else {
            Err(WireError::TrailingBytes)
        }
    }
    fn u8(&mut self) -> Result<u8, WireError> {
        Ok(*self.take(1)?.first().unwrap())
    }
    fn u16(&mut self) -> Result<u16, WireError> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn u32(&mut self) -> Result<u32, WireError> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64, WireError> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn array16(&mut self) -> Result<[u8; 16], WireError> {
        Ok(self.take(16)?.try_into().unwrap())
    }
    fn array32(&mut self) -> Result<[u8; 32], WireError> {
        Ok(self.take(32)?.try_into().unwrap())
    }
    fn array64(&mut self) -> Result<[u8; 64], WireError> {
        Ok(self.take(64)?.try_into().unwrap())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppendError {
    WrongAuthor,
    UnsupportedVersion(u8),
    PreviousHashMismatch {
        expected: Hash32,
        actual: Hash32,
    },
    HlcNotAfter {
        previous: HlcTimestamp,
        next: HlcTimestamp,
    },
    SequenceMismatch {
        expected: u64,
        actual: u64,
    },
    FutureHlc {
        physical_ms: u64,
        limit: u64,
    },
    TooManyEvidenceHashes {
        actual: usize,
        maximum: usize,
    },
}

impl fmt::Display for AppendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongAuthor => write!(f, "post author does not match this local log"),
            Self::UnsupportedVersion(version) => write!(f, "unsupported post version {version}"),
            Self::PreviousHashMismatch { .. } => {
                write!(f, "previous hash does not link to the local tail")
            }
            Self::HlcNotAfter { .. } => {
                write!(f, "post HLC must be strictly later than the local tail")
            }
            Self::SequenceMismatch { expected, actual } => {
                write!(f, "post sequence is {actual}; expected {expected}")
            }
            Self::FutureHlc { physical_ms, limit } => write!(
                f,
                "post HLC physical time {physical_ms} exceeds validation limit {limit}"
            ),
            Self::TooManyEvidenceHashes { actual, maximum } => {
                write!(f, "post has {actual} evidence hashes; maximum is {maximum}")
            }
        }
    }
}

impl std::error::Error for AppendError {}

/// One node's append-only chain. A node may have multiple chains over time
/// only if a new authorized identity is created; a key rotation record must be
/// handled by the future membership layer.
#[derive(Debug, Clone)]
pub struct AuthorLog {
    author: NodeId,
    posts: Vec<PrudencePost>,
    ids: BTreeSet<Hash32>,
}

impl AuthorLog {
    pub fn new(author: NodeId) -> Self {
        Self {
            author,
            posts: Vec::new(),
            ids: BTreeSet::new(),
        }
    }

    pub fn author(&self) -> NodeId {
        self.author
    }

    pub fn posts(&self) -> &[PrudencePost] {
        &self.posts
    }

    pub fn tail_hash(&self) -> Hash32 {
        self.posts
            .last()
            .map(PrudencePost::post_id)
            .unwrap_or([0; 32])
    }

    /// Structural append without a wall-clock admission check. Call
    /// `append_at` at an ingress boundary when the local wall clock is known.
    pub fn append(&mut self, post: PrudencePost) -> Result<Hash32, AppendError> {
        self.append_inner(post, None)
    }

    pub fn append_at(
        &mut self,
        post: PrudencePost,
        wall_now_ms: u64,
        max_future_skew_ms: u64,
    ) -> Result<Hash32, AppendError> {
        self.append_inner(post, Some((wall_now_ms, max_future_skew_ms)))
    }

    fn append_inner(
        &mut self,
        post: PrudencePost,
        clock_limit: Option<(u64, u64)>,
    ) -> Result<Hash32, AppendError> {
        if post.author != self.author {
            return Err(AppendError::WrongAuthor);
        }
        post.validate_size()?;

        let id = post.post_id();
        if self.ids.contains(&id) {
            return Ok(id);
        }

        let expected_previous = self.tail_hash();
        if post.previous_hash != expected_previous {
            return Err(AppendError::PreviousHashMismatch {
                expected: expected_previous,
                actual: post.previous_hash,
            });
        }

        let expected_seq = self.posts.last().map(|p| p.seq + 1).unwrap_or(0);
        if post.seq != expected_seq {
            return Err(AppendError::SequenceMismatch {
                expected: expected_seq,
                actual: post.seq,
            });
        }
        if let Some(previous) = self.posts.last() {
            if post.hlc <= previous.hlc {
                return Err(AppendError::HlcNotAfter {
                    previous: previous.hlc,
                    next: post.hlc,
                });
            }
        }

        if let Some((wall_now_ms, max_future_skew_ms)) = clock_limit {
            let limit = wall_now_ms.saturating_add(max_future_skew_ms);
            if post.hlc.physical_ms > limit {
                return Err(AppendError::FutureHlc {
                    physical_ms: post.hlc.physical_ms,
                    limit,
                });
            }
        }
        self.posts.push(post);
        self.ids.insert(id);
        Ok(id)
    }
}

/// Deterministic key for cross-node display and merge ordering. This is not a
/// claim of global physical-time truth; it only guarantees every node that has
/// the same valid set produces the same order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MergeKey {
    pub hlc: HlcTimestamp,
    pub author: NodeId,
    pub post_id: Hash32,
}

impl Ord for MergeKey {
    fn cmp(&self, other: &Self) -> Ordering {
        self.hlc
            .cmp(&other.hlc)
            .then_with(|| self.author.cmp(&other.author))
            .then_with(|| self.post_id.cmp(&other.post_id))
    }
}

impl PartialOrd for MergeKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

pub fn merge_key(post: &PrudencePost) -> MergeKey {
    MergeKey {
        hlc: post.hlc,
        author: post.author,
        post_id: post.post_id(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Equivocation {
    pub author: NodeId,
    pub seq: u64,
    pub previous_hash: Hash32,
    pub post_ids: Vec<Hash32>,
}

/// Detects candidate forks in two ways: a common parent, and a common author
/// sequence number. The sequence grouping still works when the parent record
/// was pruned or has not arrived yet. These are advisory observations only:
/// they must not affect membership, points, forwarding, or custody until both
/// posts have valid signatures for the enrolled author key.
pub fn detect_equivocations(posts: &[PrudencePost]) -> Vec<Equivocation> {
    let mut by_parent: BTreeMap<(NodeId, Hash32), (u64, BTreeSet<Hash32>)> = BTreeMap::new();
    let mut by_seq: BTreeMap<(NodeId, u64), (Hash32, BTreeSet<Hash32>)> = BTreeMap::new();
    for post in posts {
        by_parent
            .entry((post.author, post.previous_hash))
            .or_insert_with(|| (post.seq, BTreeSet::new()))
            .1
            .insert(post.post_id());
        by_seq
            .entry((post.author, post.seq))
            .or_insert_with(|| (post.previous_hash, BTreeSet::new()))
            .1
            .insert(post.post_id());
    }

    let mut findings: BTreeMap<(NodeId, u64, Hash32), BTreeSet<Hash32>> = BTreeMap::new();
    for ((author, previous_hash), (seq, ids)) in by_parent {
        if ids.len() > 1 {
            findings.insert((author, seq, previous_hash), ids);
        }
    }
    for ((author, seq), (previous_hash, ids)) in by_seq {
        if ids.len() > 1 {
            findings
                .entry((author, seq, previous_hash))
                .or_default()
                .extend(ids);
        }
    }

    findings
        .into_iter()
        .map(|((author, seq, previous_hash), post_ids)| Equivocation {
            author,
            seq,
            previous_hash,
            post_ids: post_ids.into_iter().collect(),
        })
        .collect()
}

/// Merge valid per-author chains by post ID and report real conflicts as
/// equivocations. A SHA-256 ID cannot legitimately identify two different
/// canonical bodies, so conflict detection belongs on `(author, previous_hash)`
/// branches rather than on a same-ID map.
pub fn deterministic_merge(
    logs: impl IntoIterator<Item = AuthorLog>,
) -> (Vec<PrudencePost>, Vec<Equivocation>) {
    merge_posts(logs.into_iter().flat_map(|log| log.posts))
}

/// Merge an arbitrary set of already-admitted posts. This is the associative
/// set-union primitive used when logs arrive in different batches.
pub fn merge_posts(
    posts_in: impl IntoIterator<Item = PrudencePost>,
) -> (Vec<PrudencePost>, Vec<Equivocation>) {
    let mut unique: BTreeMap<Hash32, PrudencePost> = BTreeMap::new();

    for post in posts_in {
        let id = post.post_id();
        unique.entry(id).or_insert(post);
    }

    let mut posts: Vec<_> = unique.into_values().collect();
    posts.sort_by_key(merge_key);
    let equivocations = detect_equivocations(&posts);
    (posts, equivocations)
}

/// Checked remote merge ingress. Invalid remote records are rejected before
/// deduplication, so a peer cannot bypass the evidence/version bounds by
/// sending a post outside an `AuthorLog`.
pub fn try_merge_posts(
    posts_in: impl IntoIterator<Item = PrudencePost>,
) -> Result<(Vec<PrudencePost>, Vec<Equivocation>), AppendError> {
    let posts: Vec<_> = posts_in.into_iter().collect();
    for post in &posts {
        post.validate_size()?;
    }
    Ok(merge_posts(posts))
}

/// A compact set of hashes useful for inventory exchange before requesting
/// full posts. This is not a checkpoint or quorum proof.
pub fn inventory(posts: &[PrudencePost]) -> BTreeSet<Hash32> {
    posts.iter().map(PrudencePost::post_id).collect()
}

/// The only ledger object intended for a constrained radio announcement.
/// Full `PrudencePost` values are exchanged over BLE, LAN, HTTPS, or an
/// already-authorized FTW custody path. A radio token never becomes packet
/// identity; it is only a compact reference to the canonical post ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CompactPostReference {
    pub post_id: Hash32,
}

/// A checkpoint announcement has the same compact shape. It is not a quorum
/// proof until the future membership/checkpoint layer attaches valid signatures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CompactCheckpointReference {
    pub checkpoint_root: Hash32,
}

pub fn compact_post_reference(post: &PrudencePost) -> CompactPostReference {
    CompactPostReference {
        post_id: post.post_id(),
    }
}

/// Node identity decision for the future signature layer:
/// `node_id = SHA-256(ed25519_public_key)[0..16]`. Enrollment must carry and
/// bind the full 32-byte public key to this derived ID. The signature is not
/// included in `post_id`; instead, Ed25519 signs the 32-byte `post_id` with a
/// separate domain prefix. This keeps IDs stable and avoids a signature
/// circularity while making the signed identity explicit.
pub fn node_id_from_ed25519_public_key(public_key: &[u8; 32]) -> NodeId {
    let digest = sha256(public_key);
    let mut id = [0u8; 16];
    id.copy_from_slice(&digest[..16]);
    id
}

fn sha256(bytes: &[u8]) -> Hash32 {
    let digest = Sha256::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(n: u8) -> NodeId {
        [n; 16]
    }
    fn subject(n: u8) -> Hash32 {
        [n; 32]
    }

    #[test]
    fn membership_accessors_partition_and_enumerate_deterministically() {
        let keys = [
            SigningKey::from_bytes(&[71; 32]),
            SigningKey::from_bytes(&[72; 32]),
            SigningKey::from_bytes(&[73; 32]),
        ];
        let enrollments: Vec<_> = keys
            .iter()
            .map(|key| Enrollment::from_public_key(key.verifying_key().to_bytes()))
            .collect();

        let mut membership = MembershipRegistry::default();
        for enrollment in &enrollments {
            membership.enroll(*enrollment).unwrap();
        }
        membership.mark_trusted(enrollments[1].node_id).unwrap();

        let trusted: Vec<_> = membership
            .trusted_enrollments()
            .map(|e| e.node_id)
            .collect();
        let untrusted: Vec<_> = membership
            .untrusted_enrollments()
            .map(|e| e.node_id)
            .collect();
        let all: Vec<_> = membership.all_enrollments().map(|e| e.node_id).collect();

        assert_eq!(trusted, vec![enrollments[1].node_id]);
        assert_eq!(untrusted.len(), 2);
        assert!(untrusted.contains(&enrollments[0].node_id));
        assert!(untrusted.contains(&enrollments[2].node_id));
        assert_eq!(all.len(), 3);
        assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
        assert_eq!(trusted.len() + untrusted.len(), all.len());
    }

    #[test]
    fn evidence_store_accessor_returns_all_receipts_in_id_order() {
        let issuer_a = SigningKey::from_bytes(&[81; 32]);
        let issuer_b = SigningKey::from_bytes(&[82; 32]);
        let issuer_a_id = node_id_from_ed25519_public_key(
            &issuer_a.verifying_key().to_bytes(),
        );
        let issuer_b_id = node_id_from_ed25519_public_key(
            &issuer_b.verifying_key().to_bytes(),
        );
        let mut store = EvidenceStore::default();

        let receipt_a = EvidenceReceipt::sign(
            issuer_a_id, node(9), subject(1), ActionKind::Forwarded,
            ActionResult::Success, subject(11), &issuer_a,
        );
        let receipt_b = EvidenceReceipt::sign(
            issuer_b_id, node(9), subject(2), ActionKind::Forwarded,
            ActionResult::Success, subject(12), &issuer_b,
        );
        let id_a = store.insert(receipt_a);
        let id_b = store.insert(receipt_b);

        let ids: Vec<_> = store.all_receipts().map(EvidenceReceipt::receipt_id).collect();
        let mut expected = vec![id_a, id_b];
        expected.sort();
        assert_eq!(ids, expected);
        assert_eq!(ids.len(), 2);
    }

    fn post(
        author: NodeId,
        previous_hash: Hash32,
        seq: u64,
        hlc: HlcTimestamp,
        n: u8,
    ) -> PrudencePost {
        PrudencePost {
            version: 1,
            author,
            previous_hash,
            seq,
            hlc,
            wall_time_hint_ms: hlc.physical_ms,
            action: ActionKind::CustodyPersisted,
            subject_hash: subject(n),
            policy_version: 1,
            evidence_hashes: vec![subject(n.wrapping_add(1))],
            result: ActionResult::Success,
        }
    }

    #[test]
    fn append_links_previous_hash_and_advances_hlc() {
        let mut log = AuthorLog::new(node(1));
        let first = post(
            node(1),
            [0; 32],
            0,
            HlcTimestamp {
                physical_ms: 10,
                logical: 0,
            },
            1,
        );
        let first_id = log.append(first).unwrap();
        let second = post(
            node(1),
            first_id,
            1,
            HlcTimestamp {
                physical_ms: 10,
                logical: 1,
            },
            2,
        );
        log.append(second).unwrap();
        assert_eq!(log.posts().len(), 2);
    }

    #[test]
    fn rejects_broken_link() {
        let mut log = AuthorLog::new(node(1));
        let bad = post(
            node(1),
            [9; 32],
            0,
            HlcTimestamp {
                physical_ms: 1,
                logical: 0,
            },
            1,
        );
        assert!(matches!(
            log.append(bad),
            Err(AppendError::PreviousHashMismatch { .. })
        ));
    }

    #[test]
    fn hlc_observes_remote_causality() {
        let mut clock = HlcClock::default();
        clock.tick(100).unwrap();
        let observed = clock
            .observe(
                HlcTimestamp {
                    physical_ms: 100,
                    logical: 4,
                },
                100,
            )
            .unwrap();
        assert_eq!(
            observed,
            HlcTimestamp {
                physical_ms: 100,
                logical: 5
            }
        );
    }

    #[test]
    fn rejects_remote_hlc_too_far_ahead() {
        let mut clock = HlcClock::default();
        let result = clock.observe_bounded(
            HlcTimestamp {
                physical_ms: 10_001,
                logical: 0,
            },
            1,
            5,
        );
        assert!(matches!(result, Err(ClockError::RemoteTooFarAhead { .. })));
    }

    #[test]
    fn merge_order_is_deterministic() {
        let mut a = AuthorLog::new(node(1));
        let mut b = AuthorLog::new(node(2));
        a.append(post(
            node(1),
            [0; 32],
            0,
            HlcTimestamp {
                physical_ms: 20,
                logical: 0,
            },
            1,
        ))
        .unwrap();
        b.append(post(
            node(2),
            [0; 32],
            0,
            HlcTimestamp {
                physical_ms: 10,
                logical: 0,
            },
            2,
        ))
        .unwrap();
        let (merged, conflicts) = deterministic_merge(vec![a, b]);
        assert!(conflicts.is_empty());
        assert_eq!(merged.len(), 2);
        assert_eq!(merged[0].hlc.physical_ms, 10);
    }

    #[test]
    fn merge_is_idempotent() {
        let mut a = AuthorLog::new(node(1));
        a.append(post(
            node(1),
            [0; 32],
            0,
            HlcTimestamp {
                physical_ms: 1,
                logical: 0,
            },
            1,
        ))
        .unwrap();
        let (once, conflicts_once) = deterministic_merge(vec![a.clone()]);
        let (twice, conflicts_twice) = deterministic_merge(vec![a.clone(), a]);
        assert_eq!(once, twice);
        assert_eq!(conflicts_once, conflicts_twice);
    }

    #[test]
    fn merge_is_commutative() {
        let mut a = AuthorLog::new(node(1));
        let mut b = AuthorLog::new(node(2));
        a.append(post(
            node(1),
            [0; 32],
            0,
            HlcTimestamp {
                physical_ms: 1,
                logical: 0,
            },
            1,
        ))
        .unwrap();
        b.append(post(
            node(2),
            [0; 32],
            0,
            HlcTimestamp {
                physical_ms: 2,
                logical: 0,
            },
            2,
        ))
        .unwrap();
        let (ab, cab) = deterministic_merge(vec![a.clone(), b.clone()]);
        let (ba, cba) = deterministic_merge(vec![b, a]);
        assert_eq!(ab, ba);
        assert_eq!(cab, cba);
    }

    #[test]
    fn merge_is_associative() {
        let a = post(
            node(1),
            [0; 32],
            0,
            HlcTimestamp {
                physical_ms: 1,
                logical: 0,
            },
            1,
        );
        let b = post(
            node(2),
            [0; 32],
            0,
            HlcTimestamp {
                physical_ms: 2,
                logical: 0,
            },
            2,
        );
        let c = post(
            node(3),
            [0; 32],
            0,
            HlcTimestamp {
                physical_ms: 3,
                logical: 0,
            },
            3,
        );
        let (ab, _) = merge_posts(vec![a.clone(), b.clone()]);
        let (bc, _) = merge_posts(vec![b, c.clone()]);
        let (left, left_findings) = merge_posts(ab.into_iter().chain(vec![c.clone()]));
        let (right, right_findings) = merge_posts(vec![a].into_iter().chain(bc));
        assert_eq!(left, right);
        assert_eq!(left_findings, right_findings);
    }

    #[test]
    fn detects_same_tail_equivocation() {
        let first = post(
            node(1),
            [0; 32],
            0,
            HlcTimestamp {
                physical_ms: 1,
                logical: 0,
            },
            1,
        );
        let second_a = post(
            node(1),
            first.post_id(),
            1,
            HlcTimestamp {
                physical_ms: 2,
                logical: 0,
            },
            2,
        );
        let second_b = post(
            node(1),
            first.post_id(),
            1,
            HlcTimestamp {
                physical_ms: 2,
                logical: 0,
            },
            3,
        );
        let findings = detect_equivocations(&[first, second_a, second_b]);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].post_ids.len(), 2);
    }

    #[test]
    fn detects_same_sequence_even_when_parent_is_missing() {
        let a = post(
            node(1),
            [7; 32],
            4,
            HlcTimestamp {
                physical_ms: 4,
                logical: 0,
            },
            1,
        );
        let b = post(
            node(1),
            [8; 32],
            4,
            HlcTimestamp {
                physical_ms: 5,
                logical: 0,
            },
            2,
        );
        let findings = detect_equivocations(&[a, b]);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].seq, 4);
        assert_eq!(findings[0].post_ids.len(), 2);
    }

    #[test]
    fn evidence_limit_is_rejected_before_append_and_merge_admission() {
        let mut oversized = post(
            node(1),
            [0; 32],
            0,
            HlcTimestamp {
                physical_ms: 1,
                logical: 0,
            },
            1,
        );
        oversized.evidence_hashes = vec![[1; 32]; MAX_EVIDENCE_HASHES + 1];
        assert!(matches!(
            oversized.validate_size(),
            Err(AppendError::TooManyEvidenceHashes { .. })
        ));
        let mut log = AuthorLog::new(node(1));
        assert!(matches!(
            log.append(oversized),
            Err(AppendError::TooManyEvidenceHashes { .. })
        ));

        let mut oversized_remote = post(
            node(2),
            [0; 32],
            0,
            HlcTimestamp {
                physical_ms: 1,
                logical: 0,
            },
            2,
        );
        oversized_remote.evidence_hashes = vec![[2; 32]; MAX_EVIDENCE_HASHES + 1];
        assert!(matches!(
            try_merge_posts(vec![oversized_remote]),
            Err(AppendError::TooManyEvidenceHashes { .. })
        ));
    }

    #[test]
    fn duplicate_append_is_idempotent_and_sequence_is_strict() {
        let mut log = AuthorLog::new(node(1));
        let first = post(
            node(1),
            [0; 32],
            0,
            HlcTimestamp {
                physical_ms: 1,
                logical: 0,
            },
            1,
        );
        let id = log.append(first.clone()).unwrap();
        assert_eq!(log.append(first).unwrap(), id);
        assert_eq!(log.posts().len(), 1);
        let bad = post(
            node(1),
            id,
            3,
            HlcTimestamp {
                physical_ms: 2,
                logical: 0,
            },
            2,
        );
        assert!(matches!(
            log.append(bad),
            Err(AppendError::SequenceMismatch { .. })
        ));
    }

    #[test]
    fn append_at_rejects_far_future_hlc() {
        let mut log = AuthorLog::new(node(1));
        let future = post(
            node(1),
            [0; 32],
            0,
            HlcTimestamp {
                physical_ms: 10_001,
                logical: 0,
            },
            1,
        );
        assert!(matches!(
            log.append_at(future, 1, 5),
            Err(AppendError::FutureHlc { .. })
        ));
    }

    #[test]
    fn compact_reference_is_canonical_post_id() {
        let p = post(
            node(1),
            [0; 32],
            0,
            HlcTimestamp {
                physical_ms: 1,
                logical: 0,
            },
            1,
        );
        assert_eq!(compact_post_reference(&p).post_id, p.post_id());
        assert_eq!(node_id_from_ed25519_public_key(&[7; 32]).len(), 16);
    }

    #[test]
    fn ed25519_signature_and_membership_are_verified() {
        let key = SigningKey::from_bytes(&[11; 32]);
        let enrollment = Enrollment::from_public_key(key.verifying_key().to_bytes());
        let p = post(
            enrollment.node_id,
            [0; 32],
            0,
            HlcTimestamp {
                physical_ms: 1,
                logical: 0,
            },
            1,
        );
        let signed = SignedPost::sign(p, &key);
        let mut membership = MembershipRegistry::default();
        membership.enroll(enrollment).unwrap();
        membership.verify_signed_post(&signed).unwrap();
        let mut tampered = signed.clone();
        tampered.post.policy_version = 2;
        assert!(membership.verify_signed_post(&tampered).is_err());
    }

    #[test]
    fn wire_round_trip_is_exact_and_rejects_trailing_bytes() {
        let key = SigningKey::from_bytes(&[12; 32]);
        let enrollment = Enrollment::from_public_key(key.verifying_key().to_bytes());
        let p = post(
            enrollment.node_id,
            [0; 32],
            0,
            HlcTimestamp {
                physical_ms: 1,
                logical: 0,
            },
            1,
        );
        let signed = SignedPost::sign(p.clone(), &key);
        assert_eq!(PrudencePost::decode_wire(&p.encode_wire()).unwrap(), p);
        assert_eq!(
            SignedPost::decode_wire(&signed.encode_wire()).unwrap(),
            signed
        );
        let mut trailing = p.encode_wire();
        trailing.push(0);
        assert!(matches!(
            PrudencePost::decode_wire(&trailing),
            Err(WireError::TrailingBytes)
        ));
        let mut bad_length = signed.encode_wire();
        let length_pos = WIRE_DOMAIN.len();
        bad_length[length_pos + 3] = bad_length[length_pos + 3].wrapping_add(1);
        assert!(SignedPost::decode_wire(&bad_length).is_err());
    }

    #[test]
    fn third_party_evidence_is_required_for_points_and_duplicate_is_free() {
        let author_key = SigningKey::from_bytes(&[13; 32]);
        let witness_key = SigningKey::from_bytes(&[14; 32]);
        let author = Enrollment::from_public_key(author_key.verifying_key().to_bytes());
        let witness = Enrollment::from_public_key(witness_key.verifying_key().to_bytes());
        let mut membership = MembershipRegistry::default();
        membership.enroll(author).unwrap();
        membership.enroll(witness).unwrap();
        membership.mark_trusted(witness.node_id).unwrap();
        let subject_hash = subject(42);
        let receipt = EvidenceReceipt::sign(
            witness.node_id,
            author.node_id,
            subject_hash,
            ActionKind::CustodyPersisted,
            ActionResult::Success,
            subject(43),
            &witness_key,
        );
        let receipt_id = receipt.receipt_id();
        let mut evidence = EvidenceStore::default();
        assert_eq!(evidence.insert(receipt), receipt_id);
        let mut p = post(
            author.node_id,
            [0; 32],
            0,
            HlcTimestamp {
                physical_ms: 1,
                logical: 0,
            },
            42,
        );
        p.evidence_hashes = vec![receipt_id];
        let signed = SignedPost::sign(p, &author_key);
        let mut points = PointLedger::default();
        assert_eq!(
            points
                .verify_and_award(&signed, &membership, &evidence)
                .unwrap(),
            1
        );
        assert_eq!(
            points
                .verify_and_award(&signed, &membership, &evidence)
                .unwrap(),
            0
        );
        assert_eq!(points.points_for(&author.node_id), 1);
    }

    // ---- Points fixes 1–4 ----

    struct Fixture {
        author_key: SigningKey,
        author: Enrollment,
        witness_key: SigningKey,
        witness: Enrollment,
        other_key: SigningKey,
        other: Enrollment,
        membership: MembershipRegistry,
        evidence: EvidenceStore,
    }

    fn fixture() -> Fixture {
        let author_key = SigningKey::from_bytes(&[21; 32]);
        let witness_key = SigningKey::from_bytes(&[22; 32]);
        let other_key = SigningKey::from_bytes(&[23; 32]);
        let author = Enrollment::from_public_key(author_key.verifying_key().to_bytes());
        let witness = Enrollment::from_public_key(witness_key.verifying_key().to_bytes());
        let other = Enrollment::from_public_key(other_key.verifying_key().to_bytes());
        let mut membership = MembershipRegistry::default();
        membership.enroll(author).unwrap();
        membership.enroll(witness).unwrap();
        membership.enroll(other).unwrap();
        membership.mark_trusted(witness.node_id).unwrap(); // `other` stays untrusted
        Fixture {
            author_key,
            author,
            witness_key,
            witness,
            other_key,
            other,
            membership,
            evidence: EvidenceStore::default(),
        }
    }

    impl Fixture {
        /// A receipt for the author's CustodyPersisted on `subject(50)`,
        /// issued by the untrusted `other` member.
        fn untrusted_receipt(&mut self) -> Hash32 {
            self.evidence.insert(EvidenceReceipt::sign(
                self.other.node_id,
                self.author.node_id,
                subject(50),
                ActionKind::CustodyPersisted,
                ActionResult::Success,
                subject(97),
                &self.other_key,
            ))
        }

        fn trusted_receipt(&mut self) -> Hash32 {
            let author = self.author.node_id;
            self.receipt(
                author,
                subject(50),
                ActionKind::CustodyPersisted,
                ActionResult::Success,
            )
        }

        fn receipt(
            &mut self,
            beneficiary: NodeId,
            subject_hash: Hash32,
            action: ActionKind,
            result: ActionResult,
        ) -> Hash32 {
            self.evidence.insert(EvidenceReceipt::sign(
                self.witness.node_id,
                beneficiary,
                subject_hash,
                action,
                result,
                subject(99),
                &self.witness_key,
            ))
        }

        fn signed(&self, seq: u64, subject_n: u8, evidence: Vec<Hash32>) -> SignedPost {
            let mut p = post(
                self.author.node_id,
                [seq as u8; 32],
                seq,
                HlcTimestamp {
                    physical_ms: seq + 1,
                    logical: 0,
                },
                subject_n,
            );
            p.evidence_hashes = evidence;
            SignedPost::sign(p, &self.author_key)
        }

        fn verify(&self, s: &SignedPost) -> Result<VerifiedPrudenceAction, EvidenceError> {
            verify_action_for_points(s, &self.membership, &self.evidence)
        }
    }

    #[test]
    fn fix1_post_without_evidence_earns_nothing() {
        let f = fixture();
        let mut p = post(
            f.author.node_id,
            [0; 32],
            0,
            HlcTimestamp {
                physical_ms: 1,
                logical: 0,
            },
            50,
        );
        p.action = ActionKind::FinalDeliveryAcknowledged;
        p.evidence_hashes = vec![];
        let s = SignedPost::sign(p, &f.author_key);
        assert_eq!(f.verify(&s), Err(EvidenceError::NoEvidence));
        let mut points = PointLedger::default();
        assert!(points
            .verify_and_award(&s, &f.membership, &f.evidence)
            .is_err());
        assert_eq!(points.points_for(&f.author.node_id), 0);
    }

    #[test]
    fn fix2_one_receipt_cannot_back_several_posts() {
        let mut f = fixture();
        let r = f.receipt(
            f.author.node_id,
            subject(50),
            ActionKind::CustodyPersisted,
            ActionResult::Success,
        );
        let first = f.signed(0, 50, vec![r]);
        let second = f.signed(1, 50, vec![r]); // different post_id, same receipt
        assert_ne!(first.post.post_id(), second.post.post_id());
        let mut points = PointLedger::default();
        assert_eq!(
            points.verify_and_award(&first, &f.membership, &f.evidence),
            Ok(1)
        );
        assert_eq!(
            points.verify_and_award(&second, &f.membership, &f.evidence),
            Ok(0)
        );
        assert_eq!(points.points_for(&f.author.node_id), 1);
    }

    #[test]
    fn fix2_second_receipt_for_same_work_does_not_pay_twice() {
        let mut f = fixture();
        let r1 = f.receipt(
            f.author.node_id,
            subject(50),
            ActionKind::CustodyPersisted,
            ActionResult::Success,
        );
        let r2 = EvidenceReceipt::sign(
            f.witness.node_id,
            f.author.node_id,
            subject(50),
            ActionKind::CustodyPersisted,
            ActionResult::Success,
            subject(98), // different payload, so a different receipt ID
            &f.witness_key,
        );
        let r2_id = f.evidence.insert(r2);
        assert_ne!(r1, r2_id);
        let mut points = PointLedger::default();
        assert_eq!(
            points.verify_and_award(&f.signed(0, 50, vec![r1]), &f.membership, &f.evidence),
            Ok(1)
        );
        assert_eq!(
            points.verify_and_award(&f.signed(1, 50, vec![r2_id]), &f.membership, &f.evidence),
            Ok(0)
        );
    }

    #[test]
    fn fix2_same_receipt_twice_in_one_post_is_rejected() {
        let mut f = fixture();
        let r = f.receipt(
            f.author.node_id,
            subject(50),
            ActionKind::CustodyPersisted,
            ActionResult::Success,
        );
        assert_eq!(
            f.verify(&f.signed(0, 50, vec![r, r])),
            Err(EvidenceError::DuplicateReceipt(r))
        );
    }

    #[test]
    fn pop022_distinct_receipts_from_one_issuer_are_rejected() {
        let mut f = fixture();
        let first = f.trusted_receipt();
        let second = f.evidence.insert(EvidenceReceipt::sign(
            f.witness.node_id,
            f.author.node_id,
            subject(50),
            ActionKind::CustodyPersisted,
            ActionResult::Success,
            subject(96), // distinct receipt ID, same issuer and same claim
            &f.witness_key,
        ));
        assert_ne!(first, second);
        assert_eq!(
            f.verify(&f.signed(0, 50, vec![first, second])),
            Err(EvidenceError::DuplicateIssuer(f.witness.node_id))
        );
    }

    #[test]
    fn fix3_receipt_for_another_node_cannot_be_claimed() {
        let mut f = fixture();
        let other = f.other.node_id;
        let r = f.receipt(
            other,
            subject(50),
            ActionKind::CustodyPersisted,
            ActionResult::Success,
        );
        assert_eq!(
            f.verify(&f.signed(0, 50, vec![r])),
            Err(EvidenceError::BeneficiaryMismatch)
        );
    }

    #[test]
    fn fix3_beneficiary_is_covered_by_the_signature() {
        let mut f = fixture();
        let mut receipt = EvidenceReceipt::sign(
            f.witness.node_id,
            f.other.node_id,
            subject(50),
            ActionKind::CustodyPersisted,
            ActionResult::Success,
            subject(99),
            &f.witness_key,
        );
        receipt.beneficiary = f.author.node_id; // retarget without re-signing
        let id = f.evidence.insert(receipt);
        assert_eq!(
            f.verify(&f.signed(0, 50, vec![id])),
            Err(EvidenceError::InvalidSignature)
        );
    }

    #[test]
    fn fix4_receipt_action_must_match_post() {
        let mut f = fixture();
        let r = f.receipt(
            f.author.node_id,
            subject(50),
            ActionKind::Forwarded,
            ActionResult::Success,
        );
        // post() builds a CustodyPersisted post
        assert_eq!(
            f.verify(&f.signed(0, 50, vec![r])),
            Err(EvidenceError::ActionMismatch)
        );
    }

    #[test]
    fn fix4_receipt_must_attest_success() {
        let mut f = fixture();
        let r = f.receipt(
            f.author.node_id,
            subject(50),
            ActionKind::CustodyPersisted,
            ActionResult::Rejected,
        );
        assert_eq!(
            f.verify(&f.signed(0, 50, vec![r])),
            Err(EvidenceError::ReceiptNotSuccessful)
        );
    }

    #[test]
    fn fix4_unsuccessful_post_earns_nothing() {
        let mut f = fixture();
        let r = f.receipt(
            f.author.node_id,
            subject(50),
            ActionKind::CustodyPersisted,
            ActionResult::Success,
        );
        let mut p = f.signed(0, 50, vec![r]).post;
        p.result = ActionResult::FailedAndReported;
        let s = SignedPost::sign(p, &f.author_key);
        assert_eq!(f.verify(&s), Err(EvidenceError::PostNotSuccessful));
    }

    #[test]
    fn verified_action_exposes_claim_data_read_only() {
        let mut f = fixture();
        let receipt = f.trusted_receipt();
        let signed = f.signed(0, 50, vec![receipt]);
        let verified = f.verify(&signed).unwrap();

        assert_eq!(*verified.post_id(), signed.post.post_id());
        assert_eq!(*verified.author(), f.author.node_id);
        assert_eq!(verified.action(), ActionKind::CustodyPersisted);
        assert_eq!(*verified.subject_hash(), subject(50));
        assert_eq!(verified.evidence_ids(), &[receipt]);
    }

    // ---- Fix 5: trusted corroboration ----

    #[test]
    fn fix5_untrusted_receipt_alone_earns_nothing() {
        let mut f = fixture();
        let r = f.untrusted_receipt();
        let s = f.signed(0, 50, vec![r]);
        assert_eq!(f.verify(&s), Err(EvidenceError::NoTrustedCorroboration));
        let mut points = PointLedger::default();
        assert!(points
            .verify_and_award(&s, &f.membership, &f.evidence)
            .is_err());
        assert_eq!(points.points_for(&f.author.node_id), 0);
    }

    #[test]
    fn fix5_untrusted_plus_trusted_receipt_earns_and_both_are_recorded() {
        let mut f = fixture();
        let untrusted = f.untrusted_receipt();
        let trusted = f.trusted_receipt();
        let s = f.signed(0, 50, vec![untrusted, trusted]);
        let verified = f.verify(&s).unwrap();
        assert_eq!(verified.evidence_ids, vec![untrusted, trusted]);
        let mut points = PointLedger::default();
        assert_eq!(
            points.verify_and_award(&s, &f.membership, &f.evidence),
            Ok(1)
        );
    }

    #[test]
    fn fix5_bad_untrusted_receipt_still_rejects_the_post() {
        // A trusted receipt does not excuse a second receipt that fails checks.
        let mut f = fixture();
        let trusted = f.trusted_receipt();
        let mut bad = EvidenceReceipt::sign(
            f.other.node_id,
            f.author.node_id,
            subject(50),
            ActionKind::CustodyPersisted,
            ActionResult::Success,
            subject(96),
            &f.other_key,
        );
        bad.signature[0] ^= 1;
        let bad_id = f.evidence.insert(bad);
        assert_eq!(
            f.verify(&f.signed(0, 50, vec![trusted, bad_id])),
            Err(EvidenceError::InvalidSignature)
        );
    }

    #[test]
    fn fix5_revoking_trust_stops_future_awards() {
        let mut f = fixture();
        let r = f.trusted_receipt();
        let s = f.signed(0, 50, vec![r]);
        assert!(f.verify(&s).is_ok());
        let witness = f.witness.node_id;
        f.membership.revoke_trusted(&witness);
        assert_eq!(f.verify(&s), Err(EvidenceError::NoTrustedCorroboration));
    }

    #[test]
    fn fix5_only_enrolled_members_can_be_trusted() {
        let mut f = fixture();
        assert!(matches!(
            f.membership.mark_trusted([0xAB; 16]),
            Err(MembershipError::NotEnrolled { .. })
        ));
    }

    #[test]
    fn unenrolled_author_gets_a_clear_error() {
        let f = fixture();
        let stranger = SigningKey::from_bytes(&[77; 32]);
        let id = node_id_from_ed25519_public_key(&stranger.verifying_key().to_bytes());
        let p = post(
            id,
            [0; 32],
            0,
            HlcTimestamp {
                physical_ms: 1,
                logical: 0,
            },
            50,
        );
        let s = SignedPost::sign(p, &stranger);
        assert_eq!(f.verify(&s), Err(EvidenceError::AuthorNotEnrolled));
    }
}

pub mod memory_transport;


#[cfg(test)]
mod glue_accessor_tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    #[test]
    fn membership_accessors_partition_enrollments_without_copying_state() {
        let trusted_key = SigningKey::from_bytes(&[201; 32]);
        let untrusted_key = SigningKey::from_bytes(&[202; 32]);
        let trusted = Enrollment::from_public_key(trusted_key.verifying_key().to_bytes());
        let untrusted = Enrollment::from_public_key(untrusted_key.verifying_key().to_bytes());

        let mut membership = MembershipRegistry::default();
        membership.enroll(trusted).unwrap();
        membership.enroll(untrusted).unwrap();
        membership.mark_trusted(trusted.node_id).unwrap();

        let trusted_ids: Vec<_> = membership.trusted_enrollments().map(|e| e.node_id).collect();
        let untrusted_ids: Vec<_> = membership.untrusted_enrollments().map(|e| e.node_id).collect();
        let all_ids: Vec<_> = membership.all_enrollments().map(|e| e.node_id).collect();

        assert_eq!(trusted_ids, vec![trusted.node_id]);
        assert_eq!(untrusted_ids, vec![untrusted.node_id]);
        assert_eq!(all_ids.len(), 2);
        assert_eq!(trusted_ids.len() + untrusted_ids.len(), all_ids.len());
    }

    #[test]
    fn evidence_accessor_iterates_every_stored_receipt() {
        let issuer = SigningKey::from_bytes(&[203; 32]);
        let beneficiary = SigningKey::from_bytes(&[204; 32]);
        let issuer_id = node_id_from_ed25519_public_key(&issuer.verifying_key().to_bytes());
        let beneficiary_id =
            node_id_from_ed25519_public_key(&beneficiary.verifying_key().to_bytes());
        let mut evidence = EvidenceStore::default();

        let first = EvidenceReceipt::sign(
            issuer_id,
            beneficiary_id,
            [1; 32],
            ActionKind::CustodyPersisted,
            ActionResult::Success,
            [2; 32],
            &issuer,
        );
        let second = EvidenceReceipt::sign(
            issuer_id,
            beneficiary_id,
            [3; 32],
            ActionKind::Forwarded,
            ActionResult::Success,
            [4; 32],
            &issuer,
        );
        let first_id = evidence.insert(first);
        let second_id = evidence.insert(second);

        let ids: BTreeSet<_> = evidence.all_receipts().map(EvidenceReceipt::receipt_id).collect();
        assert_eq!(ids, BTreeSet::from([first_id, second_id]));
    }


    #[test]
    fn verified_action_exposes_claim_data_read_only() {
        let author_key = SigningKey::from_bytes(&[211; 32]);
        let witness_key = SigningKey::from_bytes(&[212; 32]);
        let author = Enrollment::from_public_key(author_key.verifying_key().to_bytes());
        let witness = Enrollment::from_public_key(witness_key.verifying_key().to_bytes());
        let mut membership = MembershipRegistry::default();
        membership.enroll(author).unwrap();
        membership.enroll(witness).unwrap();
        membership.mark_trusted(witness.node_id).unwrap();
        let mut evidence = EvidenceStore::default();
        let receipt = EvidenceReceipt::sign(
            witness.node_id, author.node_id, [50; 32],
            ActionKind::CustodyPersisted, ActionResult::Success, [51; 32], &witness_key,
        );
        let receipt_id = evidence.insert(receipt);
        let post = PrudencePost {
            version: 1, author: author.node_id, previous_hash: [0; 32], seq: 0,
            hlc: HlcTimestamp { physical_ms: 1, logical: 0 }, wall_time_hint_ms: 1,
            action: ActionKind::CustodyPersisted, subject_hash: [50; 32], policy_version: 1,
            evidence_hashes: vec![receipt_id], result: ActionResult::Success,
        };
        post.validate_size().unwrap();
        let signed = SignedPost::sign(post, &author_key);
        let verified = verify_action_for_points(&signed, &membership, &evidence).unwrap();
        assert_eq!(*verified.post_id(), signed.post.post_id());
        assert_eq!(*verified.author(), author.node_id);
        assert_eq!(verified.action(), ActionKind::CustodyPersisted);
        assert_eq!(*verified.subject_hash(), [50; 32]);
        assert_eq!(verified.evidence_ids(), &[receipt_id]);
    }
}