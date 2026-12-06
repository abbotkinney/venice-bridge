//! Crash-safe persistence for the Prudence engine.
//!
//! Snapshots contain public enrollment keys, signed evidence receipts, signed
//! posts, and the local HLC watermark. Point totals are deliberately omitted:
//! restore recomputes awards by replaying the signed history.
//!
//! SHA-256 detects accidental corruption; it is NOT an authenticity mechanism.
//! Protect the snapshot file and its directory with the host's normal access
//! controls. This implementation assumes one writer per snapshot path.

use crate::clock::VeniceClock;
use crate::prudence_glue::PrudenceEngineError;
use crate::{
    checkpoint::{compute_ledger_root, QuorumCheckpoint},
    ActionKind, ActionResult, Enrollment, EvidenceReceipt, HlcTimestamp, MembershipRegistry,
    SignedPost,
};
use ed25519_dalek::VerifyingKey;
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

const MAGIC: &[u8; 8] = b"VPRSNAP1";
const VERSION: u16 = 2;
const FLOOR_MAGIC: &[u8; 8] = b"VPEPOCH1";
const MAX_SNAPSHOT_BYTES: usize = 64 * 1024 * 1024;
const MAX_RECORDS: usize = 100_000;

#[derive(Debug)]
pub enum SnapshotError {
    Io(io::Error),
    Format(&'static str),
    Engine(PrudenceEngineError),
    TooLarge,
    MissingCheckpoint,
    Checkpoint(crate::checkpoint::CheckpointError),
    EpochRollback { floor: u32, snapshot: u32 },
}
impl std::fmt::Display for SnapshotError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "snapshot I/O: {e}"),
            Self::Format(e) => write!(f, "invalid snapshot: {e}"),
            Self::Engine(e) => write!(f, "snapshot restore: {e}"),
            Self::TooLarge => write!(f, "snapshot exceeds configured size limit"),
            Self::MissingCheckpoint => write!(f, "snapshot has no authenticated quorum checkpoint"),
            Self::Checkpoint(e) => write!(f, "snapshot checkpoint: {e}"),
            Self::EpochRollback { floor, snapshot } => write!(
                f,
                "snapshot epoch {snapshot} is below durable floor {floor}"
            ),
        }
    }
}
impl std::error::Error for SnapshotError {}
impl From<io::Error> for SnapshotError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}
impl From<PrudenceEngineError> for SnapshotError {
    fn from(value: PrudenceEngineError) -> Self {
        Self::Engine(value)
    }
}

impl<C: VeniceClock> super::prudence_glue::PrudenceEngine<C> {
    /// Atomically replace the target with a checksummed snapshot.
    pub fn persist_snapshot(&self, path: impl AsRef<Path>) -> Result<(), SnapshotError> {
        let mut out = Vec::new();
        out.extend_from_slice(MAGIC);
        put_u16(&mut out, VERSION);
        let hlc = self.current_hlc();
        put_u64(&mut out, hlc.physical_ms);
        put_u32(&mut out, hlc.logical);

        let checkpoint = self
            .membership()
            .latest_checkpoint
            .as_ref()
            .ok_or(SnapshotError::MissingCheckpoint)?;
        out.extend_from_slice(&checkpoint.encode_wire());

        let enrollments: Vec<_> = self.membership().all_enrollments().collect();
        let receipts: Vec<_> = self.evidence().all_receipts().collect();
        let posts: Vec<_> = self.signed_posts().collect();
        if enrollments.len() > MAX_RECORDS
            || receipts.len() > MAX_RECORDS
            || posts.len() > MAX_RECORDS
        {
            return Err(SnapshotError::TooLarge);
        }
        put_u32(&mut out, enrollments.len() as u32);
        for enrollment in enrollments {
            out.extend_from_slice(&enrollment.node_id);
            out.extend_from_slice(&enrollment.public_key);
            // Candidate-set hint only. Trust is reconstructed from checkpoint signature/root.
            out.push(u8::from(self.membership().is_trusted(&enrollment.node_id)));
        }
        put_u32(&mut out, receipts.len() as u32);
        for receipt in receipts {
            encode_receipt(&mut out, receipt);
        }
        put_u32(&mut out, posts.len() as u32);
        for post in posts {
            let bytes = post.encode_wire();
            if bytes.len() > u32::MAX as usize {
                return Err(SnapshotError::TooLarge);
            }
            put_u32(&mut out, bytes.len() as u32);
            out.extend_from_slice(&bytes);
        }
        if out.len().saturating_add(32) > MAX_SNAPSHOT_BYTES {
            return Err(SnapshotError::TooLarge);
        }
        let checksum = Sha256::digest(&out);
        out.extend_from_slice(&checksum);

        let path = path.as_ref();
        let temp = temporary_path(path);
        let result = (|| -> Result<(), SnapshotError> {
            let mut file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&temp)?;
            file.write_all(&out)?;
            file.sync_all()?;
            fs::rename(&temp, path)?;
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    File::open(parent)?.sync_all()?;
                }
            }
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temp);
        }
        result
    }

    /// Restore into a fresh engine. Signed posts are replayed in per-author
    /// sequence order; point totals and deduplication indexes are rebuilt.
    pub fn restore_snapshot(
        clock: C,
        path: impl AsRef<Path>,
        max_remote_ahead_ms: u64,
        quorum_key: &VerifyingKey,
        epoch_floor: &mut CheckpointEpochFloor,
    ) -> Result<Self, SnapshotError> {
        let minimum_epoch = epoch_floor.current();
        let engine =
            Self::restore_candidate(clock, path, max_remote_ahead_ms, quorum_key, minimum_epoch)?;
        epoch_floor.advance(snapshot_epoch(&engine))?;
        Ok(engine)
    }

    /// Recover the canonical snapshot using a fresh clock for every candidate.
    ///
    /// The staged candidate is fully replayed before it can replace canonical
    /// state. If it is invalid, it is removed and canonical state is replayed
    /// with a new clock. A canonical snapshot below the durable floor is never
    /// accepted.
    pub fn recover_engine<F>(
        mut make_clock: F,
        canonical_path: impl AsRef<Path>,
        max_remote_ahead_ms: u64,
        quorum_key: &VerifyingKey,
        epoch_floor: &mut CheckpointEpochFloor,
    ) -> Result<Self, SnapshotError>
    where
        F: FnMut() -> C,
    {
        let canonical_path = canonical_path.as_ref();
        let staged_path = staged_snapshot_path(canonical_path);
        let minimum_epoch = epoch_floor.current();

        // Replay both candidates independently. Comparing validated epochs
        // prevents a valid but older staged file from replacing a newer
        // canonical snapshot.
        let staged = if staged_path.exists() {
            Self::restore_candidate(
                make_clock(),
                &staged_path,
                max_remote_ahead_ms,
                quorum_key,
                minimum_epoch,
            )
            .ok()
        } else {
            None
        };
        let canonical = if canonical_path.exists() {
            Self::restore_candidate(
                make_clock(),
                canonical_path,
                max_remote_ahead_ms,
                quorum_key,
                minimum_epoch,
            )
            .ok()
        } else {
            None
        };

        match (staged, canonical) {
            (Some(staged_engine), Some(canonical_engine)) => {
                let staged_epoch = snapshot_epoch(&staged_engine);
                let canonical_epoch = snapshot_epoch(&canonical_engine);
                if staged_epoch > canonical_epoch {
                    promote_staged_snapshot(&staged_path, canonical_path)?;
                    epoch_floor.advance(staged_epoch)?;
                    Ok(staged_engine)
                } else {
                    remove_staged_snapshot(&staged_path, canonical_path)?;
                    epoch_floor.advance(canonical_epoch)?;
                    Ok(canonical_engine)
                }
            }
            (Some(staged_engine), None) => {
                let staged_epoch = snapshot_epoch(&staged_engine);
                promote_staged_snapshot(&staged_path, canonical_path)?;
                epoch_floor.advance(staged_epoch)?;
                Ok(staged_engine)
            }
            (None, Some(canonical_engine)) => {
                remove_staged_snapshot_if_present(&staged_path, canonical_path)?;
                epoch_floor.advance(snapshot_epoch(&canonical_engine))?;
                Ok(canonical_engine)
            }
            (None, None) => {
                // Invalid staged state is discarded durably even when the
                // canonical candidate is also unusable. At floor E this still
                // fails closed: cleanup must never authorize rollback.
                remove_staged_snapshot_if_present(&staged_path, canonical_path)?;
                // Re-run canonical restoration only to return its precise
                // failure (not a generic "no candidate" error).
                Self::restore_candidate(
                    make_clock(),
                    canonical_path,
                    max_remote_ahead_ms,
                    quorum_key,
                    minimum_epoch,
                )
            }
        }
    }

    fn restore_candidate(
        clock: C,
        path: impl AsRef<Path>,
        max_remote_ahead_ms: u64,
        quorum_key: &VerifyingKey,
        minimum_epoch: u32,
    ) -> Result<Self, SnapshotError> {
        let mut file = File::open(path)?;
        let size = file.metadata()?.len() as usize;
        if size > MAX_SNAPSHOT_BYTES || size < MAGIC.len() + 2 + 8 + 4 + 117 + 4 + 4 + 4 + 32 {
            return Err(SnapshotError::TooLarge);
        }
        let mut bytes = Vec::with_capacity(size);
        file.read_to_end(&mut bytes)?;
        if bytes.len() > MAX_SNAPSHOT_BYTES {
            return Err(SnapshotError::TooLarge);
        }
        let payload_len = bytes.len() - 32;
        let expected = Sha256::digest(&bytes[..payload_len]);
        if expected.as_slice() != &bytes[payload_len..] {
            return Err(SnapshotError::Format("checksum mismatch"));
        }
        let mut c = Cursor::new(&bytes[..payload_len]);
        if c.take(8)? != MAGIC {
            return Err(SnapshotError::Format("bad magic"));
        }
        if c.u16()? != VERSION {
            return Err(SnapshotError::Format("unsupported version"));
        }
        let watermark = HlcTimestamp {
            physical_ms: c.u64()?,
            logical: c.u32()?,
        };
        let checkpoint =
            QuorumCheckpoint::decode_wire(c.take(crate::checkpoint::CHECKPOINT_WIRE_LEN)?)
                .map_err(SnapshotError::Checkpoint)?;
        checkpoint
            .verify(quorum_key)
            .map_err(SnapshotError::Checkpoint)?;
        if checkpoint.epoch < minimum_epoch {
            return Err(SnapshotError::EpochRollback {
                floor: minimum_epoch,
                snapshot: checkpoint.epoch,
            });
        }

        let enrollment_count = c.count()?;
        let mut membership = MembershipRegistry::default();
        let mut trusted_candidates = Vec::<Enrollment>::new();
        for _ in 0..enrollment_count {
            let node_id = c.array16()?;
            let public_key = c.array32()?;
            let enrollment = Enrollment {
                node_id,
                public_key,
            };
            let is_candidate = match c.byte()? {
                0 => false,
                1 => true,
                _ => return Err(SnapshotError::Format("invalid trust candidate flag")),
            };
            membership
                .enroll(enrollment)
                .map_err(|_| SnapshotError::Format("invalid enrollment"))?;
            if is_candidate {
                trusted_candidates.push(enrollment);
            }
        }

        let receipt_count = c.count()?;
        let mut receipts = Vec::with_capacity(receipt_count);
        for _ in 0..receipt_count {
            receipts.push(decode_receipt(&mut c)?);
        }

        let post_count = c.count()?;
        let mut posts = Vec::with_capacity(post_count);
        for _ in 0..post_count {
            let len = c.u32()? as usize;
            if len > c.remaining() {
                return Err(SnapshotError::Format("truncated signed post"));
            }
            let signed = SignedPost::decode_wire(c.take(len)?)
                .map_err(|_| SnapshotError::Format("invalid signed-post encoding"))?;
            posts.push(signed);
        }
        c.finish()?;
        posts.sort_by_key(|p| (p.post.author, p.post.seq));

        // Validate every post's signature and per-author chain before including it in the root.
        for receipt in &receipts {
            receipt
                .verify(&membership)
                .map_err(|_| SnapshotError::Format("invalid evidence receipt"))?;
        }
        let wall_now_ms = clock.wall_now_ms();
        let mut author_logs = std::collections::BTreeMap::new();
        for signed in &posts {
            membership
                .verify_signed_post(signed)
                .map_err(|_| SnapshotError::Format("signed post is not from an enrolled author"))?;
            let log = author_logs
                .entry(signed.post.author)
                .or_insert_with(|| crate::AuthorLog::new(signed.post.author));
            log.append_at(signed.post.clone(), wall_now_ms, max_remote_ahead_ms)
                .map_err(|_| {
                    SnapshotError::Format("signed-post chain or timestamp validation failed")
                })?;
        }
        let admitted_posts: Vec<_> = posts.iter().map(|signed| signed.post.clone()).collect();
        if compute_ledger_root(&admitted_posts) != checkpoint.ledger_root {
            return Err(SnapshotError::Format(
                "checkpoint ledger root does not match admitted posts",
            ));
        }

        membership
            .apply_checkpoint(
                &checkpoint,
                quorum_key,
                &trusted_candidates,
                &admitted_posts,
            )
            .map_err(SnapshotError::Checkpoint)?;
        // Rebuild every derived store and restore the HLC in an isolated engine
        // before changing the durable anti-rollback floor. Any replay or clock
        // failure therefore leaves the previously accepted floor untouched.
        let mut engine = Self::new(clock, membership);
        for receipt in receipts {
            engine.ingest_receipt(receipt)?;
        }
        for signed in posts {
            engine.ingest_signed_post(signed, max_remote_ahead_ms)?;
        }
        engine
            .clock_mut()
            .restore_hlc(watermark)
            .map_err(|e| SnapshotError::Engine(PrudenceEngineError::Clock(e)))?;

        // Candidate validation is side-effect-free with respect to the durable
        // epoch floor. The caller publishes the candidate only after replay succeeds.
        Ok(engine)
    }
}

/// Durable monotonic epoch floor. The checksum detects torn/corrupt writes;
/// filesystem access control is still required against an attacker who can
/// replace both this file and the snapshot.
#[derive(Debug, Clone)]
pub struct CheckpointEpochFloor {
    path: PathBuf,
    epoch: u32,
}
impl CheckpointEpochFloor {
    pub fn open_or_init(path: impl AsRef<Path>) -> Result<Self, SnapshotError> {
        let path = path.as_ref().to_path_buf();
        if path.exists() {
            let bytes = fs::read(&path)?;
            if bytes.len() != 8 + 4 + 32 || &bytes[..8] != FLOOR_MAGIC {
                return Err(SnapshotError::Format("invalid checkpoint epoch floor"));
            }
            let digest = Sha256::digest(&bytes[..12]);
            if digest.as_slice() != &bytes[12..] {
                return Err(SnapshotError::Format(
                    "checkpoint epoch floor checksum mismatch",
                ));
            }
            let epoch = u32::from_be_bytes(bytes[8..12].try_into().unwrap());
            Ok(Self { path, epoch })
        } else {
            let floor = Self { path, epoch: 0 };
            floor.write_epoch(0)?;
            Ok(floor)
        }
    }
    pub fn current(&self) -> u32 {
        self.epoch
    }
    pub fn advance(&mut self, epoch: u32) -> Result<(), SnapshotError> {
        if epoch < self.epoch {
            return Err(SnapshotError::EpochRollback {
                floor: self.epoch,
                snapshot: epoch,
            });
        }
        if epoch > self.epoch {
            // Persist the candidate first. A failed write must not move the
            // in-memory floor ahead of the durable floor.
            self.write_epoch(epoch)?;
            self.epoch = epoch;
        }
        Ok(())
    }
    fn write_epoch(&self, epoch: u32) -> Result<(), SnapshotError> {
        let mut bytes = Vec::with_capacity(44);
        bytes.extend_from_slice(FLOOR_MAGIC);
        put_u32(&mut bytes, epoch);
        let digest = Sha256::digest(&bytes);
        bytes.extend_from_slice(&digest);
        let temp = temporary_path(&self.path);
        let result = (|| -> Result<(), SnapshotError> {
            let mut file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&temp)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            fs::rename(&temp, &self.path)?;
            if let Some(parent) = self.path.parent() {
                if !parent.as_os_str().is_empty() {
                    File::open(parent)?.sync_all()?;
                }
            }
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temp);
        }
        result
    }
}

fn snapshot_epoch<C: VeniceClock>(engine: &crate::prudence_glue::PrudenceEngine<C>) -> u32 {
    engine
        .membership()
        .latest_checkpoint
        .as_ref()
        .expect("restored snapshots always carry a verified checkpoint")
        .epoch
}

fn remove_staged_snapshot(staged: &Path, canonical: &Path) -> Result<(), SnapshotError> {
    fs::remove_file(staged)?;
    sync_parent_dir(canonical)
}

fn remove_staged_snapshot_if_present(staged: &Path, canonical: &Path) -> Result<(), SnapshotError> {
    if staged.exists() {
        remove_staged_snapshot(staged, canonical)?;
    }
    Ok(())
}

fn staged_snapshot_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".staged");
    PathBuf::from(name)
}

fn sync_parent_dir(path: &Path) -> Result<(), SnapshotError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            File::open(parent)?.sync_all()?;
        }
    }
    Ok(())
}

fn promote_staged_snapshot(staged: &Path, canonical: &Path) -> Result<(), SnapshotError> {
    fs::rename(staged, canonical)?;
    sync_parent_dir(canonical)
}

fn temporary_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".tmp");
    PathBuf::from(name)
}
fn put_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}
fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}
fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn encode_receipt(out: &mut Vec<u8>, r: &EvidenceReceipt) {
    out.extend_from_slice(&r.issuer);
    out.extend_from_slice(&r.beneficiary);
    out.extend_from_slice(&r.subject_hash);
    put_u16(out, r.action as u16);
    out.push(r.result as u8);
    out.extend_from_slice(&r.payload_hash);
    out.extend_from_slice(&r.signature);
}
fn decode_receipt(c: &mut Cursor<'_>) -> Result<EvidenceReceipt, SnapshotError> {
    let issuer = c.array16()?;
    let beneficiary = c.array16()?;
    let subject_hash = c.array32()?;
    let action = match c.u16()? {
        1 => ActionKind::CustodyPersisted,
        2 => ActionKind::Forwarded,
        3 => ActionKind::FinalDeliveryAcknowledged,
        4 => ActionKind::InvalidPacketRejected,
        5 => ActionKind::SyncCompleted,
        6 => ActionKind::TelemetryReported,
        7 => ActionKind::ConflictDisclosed,
        _ => return Err(SnapshotError::Format("unknown evidence action")),
    };
    let result = match c.byte()? {
        0 => ActionResult::Success,
        1 => ActionResult::Rejected,
        2 => ActionResult::FailedAndReported,
        3 => ActionResult::Conflict,
        _ => return Err(SnapshotError::Format("unknown evidence result")),
    };
    Ok(EvidenceReceipt {
        issuer,
        beneficiary,
        subject_hash,
        action,
        result,
        payload_hash: c.array32()?,
        signature: c.array64()?,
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
    fn take(&mut self, n: usize) -> Result<&'a [u8], SnapshotError> {
        if n > self.remaining() {
            return Err(SnapshotError::Format("truncated field"));
        }
        let start = self.pos;
        self.pos += n;
        Ok(&self.bytes[start..self.pos])
    }
    fn byte(&mut self) -> Result<u8, SnapshotError> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, SnapshotError> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn u32(&mut self) -> Result<u32, SnapshotError> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64, SnapshotError> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn array16(&mut self) -> Result<[u8; 16], SnapshotError> {
        Ok(self.take(16)?.try_into().unwrap())
    }
    fn array32(&mut self) -> Result<[u8; 32], SnapshotError> {
        Ok(self.take(32)?.try_into().unwrap())
    }
    fn array64(&mut self) -> Result<[u8; 64], SnapshotError> {
        Ok(self.take(64)?.try_into().unwrap())
    }
    fn count(&mut self) -> Result<usize, SnapshotError> {
        let n = self.u32()? as usize;
        if n > MAX_RECORDS {
            return Err(SnapshotError::TooLarge);
        }
        Ok(n)
    }
    fn finish(&self) -> Result<(), SnapshotError> {
        if self.remaining() == 0 {
            Ok(())
        } else {
            Err(SnapshotError::Format("trailing bytes"))
        }
    }
}

#[cfg(test)]
mod staged_recovery_tests {
    use super::*;
    use crate::checkpoint::{
        compute_ledger_root, compute_trusted_set_root, CheckpointProposal, QuorumCheckpoint,
    };
    use crate::clock::SimulatedClock;
    use ed25519_dalek::SigningKey;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir() -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "venice-staged-recovery-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_valid_snapshot(path: &Path, epoch: u32, quorum: &SigningKey) {
        let candidates = [];
        let mut membership = MembershipRegistry::default();
        let checkpoint = QuorumCheckpoint::sign(
            CheckpointProposal {
                epoch,
                ledger_root: compute_ledger_root(&[]),
                trusted_set_root: compute_trusted_set_root(&candidates).unwrap(),
            },
            quorum,
        );
        membership
            .apply_checkpoint(&checkpoint, &quorum.verifying_key(), &candidates, &[])
            .unwrap();
        let engine =
            crate::prudence_glue::PrudenceEngine::new(SimulatedClock::new(10_000), membership);
        engine.persist_snapshot(path).unwrap();
    }

    #[test]
    fn floor_e_minus_one_promotes_fully_valid_staged_snapshot() {
        let dir = temp_dir();
        let canonical = dir.join("ledger.snap");
        let staged = staged_snapshot_path(&canonical);
        let quorum = SigningKey::from_bytes(&[61; 32]);
        write_valid_snapshot(&canonical, 1, &quorum);
        write_valid_snapshot(&staged, 2, &quorum);
        let floor_path = dir.join("floor.bin");
        let mut floor = CheckpointEpochFloor::open_or_init(&floor_path).unwrap();
        floor.advance(1).unwrap();

        let engine = crate::prudence_glue::PrudenceEngine::<SimulatedClock>::recover_engine(
            || SimulatedClock::new(10_000),
            &canonical,
            30_000,
            &quorum.verifying_key(),
            &mut floor,
        )
        .unwrap();

        assert_eq!(snapshot_epoch(&engine), 2);
        assert_eq!(floor.current(), 2);
        assert!(!staged.exists());
        let reopened = CheckpointEpochFloor::open_or_init(&floor_path).unwrap();
        assert_eq!(reopened.current(), 2);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn invalid_staged_snapshot_at_old_floor_is_removed_and_canonical_restored() {
        let dir = temp_dir();
        let canonical = dir.join("ledger.snap");
        let staged = staged_snapshot_path(&canonical);
        let quorum = SigningKey::from_bytes(&[62; 32]);
        write_valid_snapshot(&canonical, 1, &quorum);
        fs::write(&staged, b"torn staged snapshot").unwrap();
        let mut floor = CheckpointEpochFloor::open_or_init(dir.join("floor.bin")).unwrap();
        floor.advance(1).unwrap();

        let engine = crate::prudence_glue::PrudenceEngine::<SimulatedClock>::recover_engine(
            || SimulatedClock::new(10_000),
            &canonical,
            30_000,
            &quorum.verifying_key(),
            &mut floor,
        )
        .unwrap();

        assert_eq!(snapshot_epoch(&engine), 1);
        assert_eq!(floor.current(), 1);
        assert!(!staged.exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn floor_at_e_fails_closed_when_staged_is_missing_or_corrupt_and_canonical_is_old() {
        for corrupt in [false, true] {
            let dir = temp_dir();
            let canonical = dir.join("ledger.snap");
            let staged = staged_snapshot_path(&canonical);
            let quorum = SigningKey::from_bytes(&[63; 32]);
            write_valid_snapshot(&canonical, 1, &quorum);
            if corrupt {
                fs::write(&staged, b"corrupt").unwrap();
            }
            let mut floor = CheckpointEpochFloor::open_or_init(dir.join("floor.bin")).unwrap();
            floor.advance(2).unwrap();

            let result = crate::prudence_glue::PrudenceEngine::<SimulatedClock>::recover_engine(
                || SimulatedClock::new(10_000),
                &canonical,
                30_000,
                &quorum.verifying_key(),
                &mut floor,
            );
            assert!(result.is_err());
            assert_eq!(floor.current(), 2);
            assert!(!staged.exists());
            fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn canonical_at_floor_repairs_crash_after_promotion_before_floor_advance() {
        let dir = temp_dir();
        let canonical = dir.join("ledger.snap");
        let quorum = SigningKey::from_bytes(&[64; 32]);
        write_valid_snapshot(&canonical, 2, &quorum);
        let floor_path = dir.join("floor.bin");
        let mut floor = CheckpointEpochFloor::open_or_init(&floor_path).unwrap();
        floor.advance(1).unwrap();

        let engine = crate::prudence_glue::PrudenceEngine::<SimulatedClock>::recover_engine(
            || SimulatedClock::new(10_000),
            &canonical,
            30_000,
            &quorum.verifying_key(),
            &mut floor,
        )
        .unwrap();

        assert_eq!(engine.membership().checkpoint_epoch(), 2);
        assert_eq!(floor.current(), 2);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn floor_at_e_accepts_a_valid_staged_candidate() {
        let dir = temp_dir();
        let canonical = dir.join("ledger.snap");
        let staged = staged_snapshot_path(&canonical);
        let quorum = SigningKey::from_bytes(&[65; 32]);
        write_valid_snapshot(&canonical, 1, &quorum);
        write_valid_snapshot(&staged, 2, &quorum);
        let mut floor = CheckpointEpochFloor::open_or_init(dir.join("floor.bin")).unwrap();
        floor.advance(2).unwrap();

        let engine = crate::prudence_glue::PrudenceEngine::<SimulatedClock>::recover_engine(
            || SimulatedClock::new(10_000),
            &canonical,
            30_000,
            &quorum.verifying_key(),
            &mut floor,
        )
        .unwrap();

        assert_eq!(engine.membership().checkpoint_epoch(), 2);
        assert_eq!(floor.current(), 2);
        assert!(!staged.exists());
        fs::remove_dir_all(dir).unwrap();
    }
}

#[cfg(test)]
mod epoch_floor_tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_dir() -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("venice-epoch-floor-{}-{nonce}", std::process::id()))
    }

    #[test]
    fn epoch_floor_advance_is_persisted_and_reopened() {
        let dir = unique_temp_dir();
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("floor.bin");

        let mut floor = CheckpointEpochFloor::open_or_init(&path).unwrap();
        assert_eq!(floor.current(), 0);
        floor.advance(7).unwrap();
        assert_eq!(floor.current(), 7);

        let reopened = CheckpointEpochFloor::open_or_init(&path).unwrap();
        assert_eq!(reopened.current(), 7);
        assert!(matches!(
            floor.advance(6),
            Err(SnapshotError::EpochRollback {
                floor: 7,
                snapshot: 6
            })
        ));

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn failed_floor_write_does_not_advance_in_memory_or_on_disk() {
        let dir = unique_temp_dir();
        fs::create_dir_all(&dir).unwrap();
        let durable_path = dir.join("floor.bin");
        let mut floor = CheckpointEpochFloor::open_or_init(&durable_path).unwrap();

        // Force the atomic rename to fail: the candidate temp file is written
        // beside this existing directory, and cannot replace the directory.
        floor.path = dir.clone();
        assert!(floor.advance(9).is_err());
        assert_eq!(floor.current(), 0);

        let reopened = CheckpointEpochFloor::open_or_init(&durable_path).unwrap();
        assert_eq!(reopened.current(), 0);
        fs::remove_dir_all(dir).unwrap();
    }
}
