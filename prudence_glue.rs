//! Core Prudence orchestration over the existing ledger and clock APIs.
//!
//! This module intentionally does not own duplicate membership, evidence,
//! points, or HLC state. It coordinates the canonical stores already defined
//! in `lib.rs` and delegates time to `VeniceClock`.
//!
//! Transport framing, quorum checkpoints, durable snapshots, and sealed
//! envelope delivery remain separate adapters; this module does not pretend
//! those protocols are wired until their wire contracts are part of the
//! active library.

use crate::clock::{VeniceClock, VeniceClockError};
use crate::ledger_policy::{self, LedgerEventKind, LedgerPolicyDecision};
use crate::{
    node_id_from_ed25519_public_key, verify_action_for_points, ActionKind, ActionResult,
    AppendError, AuthorLog, EvidenceError, EvidenceReceipt, EvidenceStore, Hash32, MembershipError,
    MembershipRegistry, NodeId, PointLedger, PrudencePost, SignedPost, VerifiedPrudenceAction,
    DEFAULT_MAX_REMOTE_AHEAD_MS,
};
use ed25519_dalek::SigningKey;
use std::collections::BTreeMap;

/// Errors returned by the orchestration layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrudenceEngineError {
    PolicyDenied,
    UnsupportedLedgerEvent(LedgerEventKind),
    WrongLocalAuthor,
    Membership(MembershipError),
    Evidence(EvidenceError),
    Append(AppendError),
    Clock(VeniceClockError),
}

impl std::fmt::Display for PrudenceEngineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for PrudenceEngineError {}

impl From<MembershipError> for PrudenceEngineError {
    fn from(value: MembershipError) -> Self {
        Self::Membership(value)
    }
}
impl From<EvidenceError> for PrudenceEngineError {
    fn from(value: EvidenceError) -> Self {
        Self::Evidence(value)
    }
}
impl From<AppendError> for PrudenceEngineError {
    fn from(value: AppendError) -> Self {
        Self::Append(value)
    }
}
impl From<VeniceClockError> for PrudenceEngineError {
    fn from(value: VeniceClockError) -> Self {
        Self::Clock(value)
    }
}

/// Result of recording a local action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedAction {
    pub signed_post: SignedPost,
    pub award: u64,
}

/// Single-owner coordinator for Prudence state.
///
/// Membership, evidence, points, and author logs each have one authoritative
/// owner here. The clock remains an injected dependency, allowing production
/// and deterministic simulated clocks to share the same engine logic.
pub struct PrudenceEngine<C: VeniceClock> {
    clock: C,
    membership: MembershipRegistry,
    evidence: EvidenceStore,
    points: PointLedger,
    author_logs: BTreeMap<NodeId, AuthorLog>,
    signed_posts: BTreeMap<Hash32, SignedPost>,
}

impl<C: VeniceClock> PrudenceEngine<C> {
    pub fn new(clock: C, membership: MembershipRegistry) -> Self {
        Self {
            clock,
            membership,
            evidence: EvidenceStore::default(),
            points: PointLedger::default(),
            author_logs: BTreeMap::new(),
            signed_posts: BTreeMap::new(),
        }
    }

    pub fn clock(&self) -> &C {
        &self.clock
    }
    pub fn clock_mut(&mut self) -> &mut C {
        &mut self.clock
    }
    pub fn membership(&self) -> &MembershipRegistry {
        &self.membership
    }
    pub fn evidence(&self) -> &EvidenceStore {
        &self.evidence
    }
    pub fn points(&self) -> &PointLedger {
        &self.points
    }
    pub fn author_log(&self, author: &NodeId) -> Option<&AuthorLog> {
        self.author_logs.get(author)
    }
    pub fn signed_post(&self, post_id: &Hash32) -> Option<&SignedPost> {
        self.signed_posts.get(post_id)
    }

    /// Deterministic signed-post enumeration for persistence and replication.
    pub fn signed_posts(&self) -> impl Iterator<Item = &SignedPost> {
        self.signed_posts.values()
    }

    /// Verify an evidence receipt against the canonical membership registry
    /// before admitting it to the canonical evidence store.
    pub fn ingest_receipt(
        &mut self,
        receipt: EvidenceReceipt,
    ) -> Result<Hash32, PrudenceEngineError> {
        receipt.verify(&self.membership)?;
        Ok(self.evidence.insert(receipt))
    }

    /// Create and append a locally signed, policy-allowlisted action.
    ///
    /// At this stage only custody and final-delivery receipts have matching
    /// action semantics in the current ActionKind wire enum. Other allowlisted
    /// administrative events need an explicit versioned action mapping before
    /// they can be represented as Prudence posts.
    pub fn record_local_action(
        &mut self,
        event: LedgerEventKind,
        signing_key: &SigningKey,
        subject_hash: Hash32,
        evidence_hashes: Vec<Hash32>,
        result: ActionResult,
    ) -> Result<RecordedAction, PrudenceEngineError> {
        let policy_version = match ledger_policy::evaluate(event) {
            LedgerPolicyDecision::Allow { policy_version } => policy_version,
            LedgerPolicyDecision::Deny => return Err(PrudenceEngineError::PolicyDenied),
        };
        let action = match event {
            LedgerEventKind::CustodyReceipt => ActionKind::CustodyPersisted,
            LedgerEventKind::FinalDeliveryReceipt => ActionKind::FinalDeliveryAcknowledged,
            other => return Err(PrudenceEngineError::UnsupportedLedgerEvent(other)),
        };
        let public_key = signing_key.verifying_key().to_bytes();
        let author = node_id_from_ed25519_public_key(&public_key);
        let enrollment = self.membership.get(&author).ok_or({
            PrudenceEngineError::Membership(MembershipError::NotEnrolled { node_id: author })
        })?;
        if enrollment.public_key != public_key {
            return Err(PrudenceEngineError::WrongLocalAuthor);
        }

        let hlc = self.clock.tick()?;
        let wall_now_ms = self.clock.wall_now_ms();
        let log = self
            .author_logs
            .entry(author)
            .or_insert_with(|| AuthorLog::new(author));
        let post = PrudencePost {
            version: 1,
            author,
            previous_hash: log.tail_hash(),
            seq: log.posts().len() as u64,
            hlc,
            wall_time_hint_ms: wall_now_ms,
            action,
            subject_hash,
            policy_version,
            evidence_hashes,
            result,
        };
        let signed_post = SignedPost::sign(post.clone(), signing_key);
        self.membership.verify_signed_post(&signed_post)?;

        // Validate successful claims before mutating the author chain. Failed,
        // rejected, or conflicting outcomes remain auditable but earn no points.
        let verified: Option<VerifiedPrudenceAction> = if result == ActionResult::Success {
            Some(verify_action_for_points(
                &signed_post,
                &self.membership,
                &self.evidence,
            )?)
        } else {
            None
        };
        let post_id = log.append_at(post, wall_now_ms, DEFAULT_MAX_REMOTE_AHEAD_MS)?;
        let award = verified
            .as_ref()
            .map_or(0, |v| self.points.award_verified(v));
        self.signed_posts.insert(post_id, signed_post.clone());
        Ok(RecordedAction { signed_post, award })
    }

    /// Admit a peer's signed post. Signature, author-chain structure, and
    /// bounded future time are checked before it becomes part of the log.
    /// Evidence failures never mint points: the signed post can be retained
    /// for audit, but an award is made only after full evidence verification.
    pub fn ingest_signed_post(
        &mut self,
        signed_post: SignedPost,
        max_remote_ahead_ms: u64,
    ) -> Result<u64, PrudenceEngineError> {
        self.membership.verify_signed_post(&signed_post)?;
        let post = signed_post.post.clone();
        let wall_now_ms = self.clock.wall_now_ms();
        let limit = wall_now_ms.saturating_add(max_remote_ahead_ms);
        if post.hlc.physical_ms > limit {
            return Err(PrudenceEngineError::Clock(VeniceClockError::Hlc(
                crate::ClockError::RemoteTooFarAhead {
                    remote: post.hlc.physical_ms,
                    limit,
                },
            )));
        }

        let log = self
            .author_logs
            .entry(post.author)
            .or_insert_with(|| AuthorLog::new(post.author));
        let post_id = log.append_at(post.clone(), wall_now_ms, max_remote_ahead_ms)?;
        self.clock.observe_hlc(post.hlc, max_remote_ahead_ms)?;
        let award = if post.result == ActionResult::Success {
            match verify_action_for_points(&signed_post, &self.membership, &self.evidence) {
                Ok(verified) => self.points.award_verified(&verified),
                Err(_) => 0,
            }
        } else {
            0
        };
        self.signed_posts.entry(post_id).or_insert(signed_post);
        Ok(award)
    }

    pub fn current_hlc(&self) -> crate::HlcTimestamp {
        self.clock.hlc_now()
    }

    pub fn current_points(&self, author: &NodeId) -> u64 {
        self.points.points_for(author)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::SimulatedClock;

    fn membership() -> (MembershipRegistry, SigningKey, SigningKey, NodeId, NodeId) {
        let author_key = SigningKey::from_bytes(&[31; 32]);
        let witness_key = SigningKey::from_bytes(&[32; 32]);
        let author = node_id_from_ed25519_public_key(&author_key.verifying_key().to_bytes());
        let witness = node_id_from_ed25519_public_key(&witness_key.verifying_key().to_bytes());
        let mut registry = MembershipRegistry::default();
        registry
            .enroll(crate::Enrollment::from_public_key(
                author_key.verifying_key().to_bytes(),
            ))
            .unwrap();
        registry
            .enroll(crate::Enrollment::from_public_key(
                witness_key.verifying_key().to_bytes(),
            ))
            .unwrap();
        registry.mark_trusted(witness).unwrap();
        (registry, author_key, witness_key, author, witness)
    }

    #[test]
    fn local_custody_action_uses_clock_policy_and_verified_evidence() {
        let (registry, author_key, witness_key, author, witness) = membership();
        let mut engine = PrudenceEngine::new(SimulatedClock::new(10_000), registry);
        let subject = [9; 32];
        let receipt = EvidenceReceipt::sign(
            witness,
            author,
            subject,
            ActionKind::CustodyPersisted,
            ActionResult::Success,
            [8; 32],
            &witness_key,
        );
        let receipt_id = engine.ingest_receipt(receipt).unwrap();

        let recorded = engine
            .record_local_action(
                LedgerEventKind::CustodyReceipt,
                &author_key,
                subject,
                vec![receipt_id],
                ActionResult::Success,
            )
            .unwrap();

        assert_eq!(recorded.award, 1);
        assert_eq!(engine.current_points(&author), 1);
        assert_eq!(engine.author_log(&author).unwrap().posts().len(), 1);
        assert_eq!(
            engine.signed_post(&recorded.signed_post.post.post_id()),
            Some(&recorded.signed_post)
        );
    }

    #[test]
    fn policy_denied_social_content_never_enters_the_ledger() {
        let (registry, author_key, _, author, _) = membership();
        let mut engine = PrudenceEngine::new(SimulatedClock::new(10_000), registry);
        assert_eq!(
            engine.record_local_action(
                LedgerEventKind::BoardPost,
                &author_key,
                [1; 32],
                vec![],
                ActionResult::Success,
            ),
            Err(PrudenceEngineError::PolicyDenied),
        );
        assert!(engine.author_log(&author).is_none());
        assert_eq!(engine.current_points(&author), 0);
    }

    #[test]
    fn failed_action_is_auditable_but_does_not_award_points() {
        let (registry, author_key, _, author, _) = membership();
        let mut engine = PrudenceEngine::new(SimulatedClock::new(10_000), registry);
        let recorded = engine
            .record_local_action(
                LedgerEventKind::CustodyReceipt,
                &author_key,
                [4; 32],
                vec![],
                ActionResult::FailedAndReported,
            )
            .unwrap();
        assert_eq!(recorded.award, 0);
        assert_eq!(engine.author_log(&author).unwrap().posts().len(), 1);
        assert_eq!(engine.current_points(&author), 0);
    }
}
