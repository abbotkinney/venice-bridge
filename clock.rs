//! Four-way clock contract for Venice Bridge.
//!
//! The clock separates four different notions of time:
//! 1. An estimated UTC wall clock, including its uncertainty and trust status.
//! 2. Monotonic elapsed time for local deadlines and retry intervals.
//! 3. HLC timestamps for causal ordering.
//! 4. Bounded peer-time observations, which are advisory and never become the
//!    local wall clock or an authority for expiry decisions.
//!
//! An operational time service (for example, Chrony/NTS) should feed the wall
//! estimate into this abstraction. This module does not run a time daemon,
//! perform NTS authentication, or infer that a wall clock is authenticated.
//!
//! `boot_id` belongs to the operational monotonic-clock domain. It is
//! intentionally not modeled as a fifth clock here.

use crate::{ClockError, HlcClock, HlcTimestamp, NodeId};
use std::collections::BTreeMap;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Whether the upstream wall-clock estimate has been authenticated by the
/// operational time service. This is metadata, not a claim made by this module.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WallClockTrust {
    Unverified,
    Authenticated,
}

/// A UTC estimate. `uncertainty_ms` is an error bound supplied by the
/// operational clock provider; consumers must not silently treat this as exact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WallTimeEstimate {
    pub unix_epoch_ms: u64,
    pub uncertainty_ms: u64,
    pub trust: WallClockTrust,
}

impl WallTimeEstimate {
    pub const fn unverified(unix_epoch_ms: u64, uncertainty_ms: u64) -> Self {
        Self {
            unix_epoch_ms,
            uncertainty_ms,
            trust: WallClockTrust::Unverified,
        }
    }

    pub const fn authenticated(unix_epoch_ms: u64, uncertainty_ms: u64) -> Self {
        Self {
            unix_epoch_ms,
            uncertainty_ms,
            trust: WallClockTrust::Authenticated,
        }
    }
}

/// A peer's claimed offset from this node's UTC estimate. Positive means the
/// peer claims to be ahead. This observation is advisory only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerTimeObservation {
    pub peer: NodeId,
    pub offset_ms: i64,
    pub uncertainty_ms: u64,
    pub observed_at: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VeniceClockError {
    Hlc(ClockError),
    PeerOffsetOutOfBounds { offset_ms: i64, maximum_ms: u64 },
    ObservationFromFuture,
    StalePeerObservation,
}

impl From<ClockError> for VeniceClockError {
    fn from(value: ClockError) -> Self {
        Self::Hlc(value)
    }
}

/// Shared clock API used by node runtime, ledger, and deterministic tests.
///
/// Implementations must keep monotonic time nondecreasing. Peer observations
/// must remain bounded and must never directly alter the wall estimate.
pub trait VeniceClock {
    fn wall_time(&self) -> WallTimeEstimate;
    fn monotonic_now(&self) -> Duration;
    fn hlc_now(&self) -> HlcTimestamp;

    fn tick(&mut self) -> Result<HlcTimestamp, VeniceClockError>;

    fn observe_hlc(
        &mut self,
        remote: HlcTimestamp,
        max_remote_ahead_ms: u64,
    ) -> Result<HlcTimestamp, VeniceClockError>;

    /// Restore a locally persisted HLC watermark. This is trusted local state,
    /// not a peer timestamp, so it bypasses the remote-future admission bound.
    fn restore_hlc(&mut self, persisted: HlcTimestamp) -> Result<HlcTimestamp, VeniceClockError> {
        self.observe_hlc(persisted, u64::MAX)
    }

    fn record_peer_time(
        &mut self,
        observation: PeerTimeObservation,
        maximum_absolute_offset_ms: u64,
    ) -> Result<(), VeniceClockError>;

    fn peer_time(&self, peer: &NodeId) -> Option<&PeerTimeObservation>;

    fn wall_now_ms(&self) -> u64 {
        self.wall_time().unix_epoch_ms
    }
}

/// Conservative summary of fresh peer clock observations.
///
/// The median resists a single fast/slow peer. The uncertainty includes both
/// the largest reported peer uncertainty and the maximum peer disagreement
/// around the median. This is advisory metadata; it never adjusts wall time
/// or HLC state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerOffsetEstimate {
    pub median_offset_ms: i64,
    pub uncertainty_ms: u64,
    pub supporting_peers: usize,
}

/// Build a quorum-bounded peer estimate from distinct, fresh observations.
/// At least `minimum_peers` must qualify. A peer must be no older than
/// `maximum_age`, and its own uncertainty must not exceed
/// `maximum_peer_uncertainty_ms`.
pub fn estimate_peer_offset(
    observations: impl IntoIterator<Item = PeerTimeObservation>,
    now: Duration,
    maximum_age: Duration,
    maximum_peer_uncertainty_ms: u64,
    minimum_peers: usize,
) -> Option<PeerOffsetEstimate> {
    if minimum_peers == 0 {
        return None;
    }
    let mut fresh: Vec<_> = observations
        .into_iter()
        .filter(|o| {
            o.observed_at <= now
                && now.saturating_sub(o.observed_at) <= maximum_age
                && o.uncertainty_ms <= maximum_peer_uncertainty_ms
        })
        .collect();
    // Defend the helper itself against duplicate peer entries supplied by a caller.
    fresh.sort_by_key(|o| (o.peer, o.observed_at));
    fresh.dedup_by_key(|o| o.peer);
    if fresh.len() < minimum_peers {
        return None;
    }

    let mut offsets: Vec<i64> = fresh.iter().map(|o| o.offset_ms).collect();
    offsets.sort_unstable();
    let middle = offsets.len() / 2;
    let median = if offsets.len() % 2 == 1 {
        offsets[middle]
    } else {
        let sum = i128::from(offsets[middle - 1]) + i128::from(offsets[middle]);
        (sum / 2) as i64
    };
    let disagreement = offsets
        .iter()
        .map(|offset| (i128::from(*offset) - i128::from(median)).unsigned_abs())
        .max()
        .unwrap_or(0)
        .min(u64::MAX as u128) as u64;
    let reported_uncertainty = fresh.iter().map(|o| o.uncertainty_ms).max().unwrap_or(0);

    Some(PeerOffsetEstimate {
        median_offset_ms: median,
        uncertainty_ms: reported_uncertainty.saturating_add(disagreement),
        supporting_peers: fresh.len(),
    })
}

/// Production clock source. Monotonic time is measured from this instance's
/// process-local origin; callers must pair persisted monotonic deadlines with
/// an external boot identifier and must not compare them across restarts.
/// The OS wall clock is deliberately marked unverified until an authenticated
/// time-service adapter supplies stronger provenance.
#[derive(Debug, Clone)]
pub struct SystemClock {
    wall_uncertainty_ms: u64,
    monotonic_origin: Instant,
    hlc: HlcClock,
    peer_observations: BTreeMap<NodeId, PeerTimeObservation>,
}

impl SystemClock {
    pub fn new(wall_uncertainty_ms: u64) -> Self {
        Self {
            wall_uncertainty_ms,
            monotonic_origin: Instant::now(),
            hlc: HlcClock::default(),
            peer_observations: BTreeMap::new(),
        }
    }

    fn read_wall_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis().min(u64::MAX as u128) as u64)
            .unwrap_or(0)
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new(u64::MAX)
    }
}

impl VeniceClock for SystemClock {
    fn wall_time(&self) -> WallTimeEstimate {
        WallTimeEstimate::unverified(Self::read_wall_ms(), self.wall_uncertainty_ms)
    }

    fn monotonic_now(&self) -> Duration {
        self.monotonic_origin.elapsed()
    }

    fn hlc_now(&self) -> HlcTimestamp {
        self.hlc.now()
    }

    fn tick(&mut self) -> Result<HlcTimestamp, VeniceClockError> {
        Ok(self.hlc.tick(Self::read_wall_ms())?)
    }

    fn observe_hlc(
        &mut self,
        remote: HlcTimestamp,
        max_remote_ahead_ms: u64,
    ) -> Result<HlcTimestamp, VeniceClockError> {
        Ok(self
            .hlc
            .observe_bounded(remote, Self::read_wall_ms(), max_remote_ahead_ms)?)
    }

    fn record_peer_time(
        &mut self,
        observation: PeerTimeObservation,
        maximum_absolute_offset_ms: u64,
    ) -> Result<(), VeniceClockError> {
        let observed_at_mono = self.monotonic_now();
        record_peer_observation(
            &mut self.peer_observations,
            observation,
            observed_at_mono,
            maximum_absolute_offset_ms,
        )
    }

    fn peer_time(&self, peer: &NodeId) -> Option<&PeerTimeObservation> {
        self.peer_observations.get(peer)
    }
}

fn record_peer_observation(
    observations: &mut BTreeMap<NodeId, PeerTimeObservation>,
    observation: PeerTimeObservation,
    monotonic_now: Duration,
    maximum_absolute_offset_ms: u64,
) -> Result<(), VeniceClockError> {
    if observation.offset_ms.unsigned_abs() > maximum_absolute_offset_ms {
        return Err(VeniceClockError::PeerOffsetOutOfBounds {
            offset_ms: observation.offset_ms,
            maximum_ms: maximum_absolute_offset_ms,
        });
    }
    if observation.observed_at > monotonic_now {
        return Err(VeniceClockError::ObservationFromFuture);
    }
    if let Some(previous) = observations.get(&observation.peer) {
        if observation.observed_at < previous.observed_at {
            return Err(VeniceClockError::StalePeerObservation);
        }
    }
    observations.insert(observation.peer, observation);
    Ok(())
}

/// Deterministic clock for tests and simulation.
///
/// Wall and monotonic time can be advanced independently to model wall-clock
/// jumps, drift, suspend/resume, and partitions. HLC behavior remains the
/// production `HlcClock` implementation.
#[derive(Debug, Clone)]
pub struct SimulatedClock {
    wall: WallTimeEstimate,
    monotonic: Duration,
    hlc: HlcClock,
    peer_observations: BTreeMap<NodeId, PeerTimeObservation>,
}

impl SimulatedClock {
    pub fn new(unix_epoch_ms: u64) -> Self {
        Self::with_wall_time(WallTimeEstimate::unverified(unix_epoch_ms, 0))
    }

    pub fn with_wall_time(wall: WallTimeEstimate) -> Self {
        Self {
            wall,
            monotonic: Duration::ZERO,
            hlc: HlcClock::default(),
            peer_observations: BTreeMap::new(),
        }
    }

    pub fn set_wall_time(&mut self, wall: WallTimeEstimate) {
        self.wall = wall;
    }

    /// Advance only monotonic time. Useful for modeling a wall clock that is
    /// stalled or moving at a different rate.
    pub fn advance_monotonic(&mut self, elapsed: Duration) {
        self.monotonic = self.monotonic.saturating_add(elapsed);
    }

    /// Advance only UTC wall time. This can move backwards to simulate NTP
    /// correction or a bad wall-clock step; monotonic time is unaffected.
    pub fn advance_wall_ms(&mut self, delta_ms: i64) {
        self.wall.unix_epoch_ms = if delta_ms >= 0 {
            self.wall.unix_epoch_ms.saturating_add(delta_ms as u64)
        } else {
            self.wall
                .unix_epoch_ms
                .saturating_sub(delta_ms.unsigned_abs())
        };
    }

    /// Advance both clocks by the same elapsed duration.
    pub fn advance(&mut self, elapsed: Duration) {
        self.advance_monotonic(elapsed);
        let millis = elapsed.as_millis().min(u64::MAX as u128) as u64;
        self.wall.unix_epoch_ms = self.wall.unix_epoch_ms.saturating_add(millis);
    }

    pub fn peer_observations(&self) -> &BTreeMap<NodeId, PeerTimeObservation> {
        &self.peer_observations
    }
}

impl Default for SimulatedClock {
    fn default() -> Self {
        Self::new(0)
    }
}

impl VeniceClock for SimulatedClock {
    fn wall_time(&self) -> WallTimeEstimate {
        self.wall
    }

    fn monotonic_now(&self) -> Duration {
        self.monotonic
    }

    fn hlc_now(&self) -> HlcTimestamp {
        self.hlc.now()
    }

    fn tick(&mut self) -> Result<HlcTimestamp, VeniceClockError> {
        Ok(self.hlc.tick(self.wall.unix_epoch_ms)?)
    }

    fn observe_hlc(
        &mut self,
        remote: HlcTimestamp,
        max_remote_ahead_ms: u64,
    ) -> Result<HlcTimestamp, VeniceClockError> {
        Ok(self
            .hlc
            .observe_bounded(remote, self.wall.unix_epoch_ms, max_remote_ahead_ms)?)
    }

    fn record_peer_time(
        &mut self,
        observation: PeerTimeObservation,
        maximum_absolute_offset_ms: u64,
    ) -> Result<(), VeniceClockError> {
        record_peer_observation(
            &mut self.peer_observations,
            observation,
            self.monotonic,
            maximum_absolute_offset_ms,
        )
    }

    fn peer_time(&self, peer: &NodeId) -> Option<&PeerTimeObservation> {
        self.peer_observations.get(peer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn monotonic_time_is_independent_of_wall_clock_steps() {
        let mut clock = SimulatedClock::new(10_000);
        clock.advance_monotonic(Duration::from_secs(3));
        clock.advance_wall_ms(-5_000);

        assert_eq!(clock.monotonic_now(), Duration::from_secs(3));
        assert_eq!(clock.wall_now_ms(), 5_000);
    }

    #[test]
    fn hlc_does_not_move_backwards_when_wall_clock_rolls_back() {
        let mut clock = SimulatedClock::new(10_000);
        let first = clock.tick().unwrap();
        clock.advance_wall_ms(-9_000);
        let second = clock.tick().unwrap();

        assert!(second > first);
        assert_eq!(second.physical_ms, first.physical_ms);
    }

    #[test]
    fn remote_hlc_is_bounded_by_local_wall_estimate() {
        let mut clock = SimulatedClock::new(1_000);
        let remote = HlcTimestamp {
            physical_ms: 5_001,
            logical: 0,
        };

        assert_eq!(
            clock.observe_hlc(remote, 4_000),
            Err(VeniceClockError::Hlc(ClockError::RemoteTooFarAhead {
                remote: 5_001,
                limit: 5_000,
            }))
        );
    }

    #[test]
    fn peer_observations_are_bounded_and_do_not_change_wall_time() {
        let mut clock = SimulatedClock::new(20_000);
        let peer = [7; 16];
        let observation = PeerTimeObservation {
            peer,
            offset_ms: 250,
            uncertainty_ms: 20,
            observed_at: Duration::ZERO,
        };

        clock.record_peer_time(observation, 500).unwrap();
        assert_eq!(clock.peer_time(&peer), Some(&observation));
        assert_eq!(clock.wall_now_ms(), 20_000);

        let excessive = PeerTimeObservation {
            offset_ms: 501,
            ..observation
        };
        assert_eq!(
            clock.record_peer_time(excessive, 500),
            Err(VeniceClockError::PeerOffsetOutOfBounds {
                offset_ms: 501,
                maximum_ms: 500,
            })
        );
    }

    #[test]
    fn peer_offset_estimate_uses_median_and_requires_quorum() {
        let observations = vec![
            PeerTimeObservation {
                peer: [1; 16],
                offset_ms: 100,
                uncertainty_ms: 5,
                observed_at: Duration::from_secs(4),
            },
            PeerTimeObservation {
                peer: [2; 16],
                offset_ms: 110,
                uncertainty_ms: 7,
                observed_at: Duration::from_secs(4),
            },
            PeerTimeObservation {
                peer: [3; 16],
                offset_ms: 105,
                uncertainty_ms: 4,
                observed_at: Duration::from_secs(4),
            },
            // A bounded but dishonest outlier cannot drag the median to itself.
            PeerTimeObservation {
                peer: [4; 16],
                offset_ms: 900,
                uncertainty_ms: 8,
                observed_at: Duration::from_secs(4),
            },
        ];
        let estimate = estimate_peer_offset(
            observations.clone(),
            Duration::from_secs(5),
            Duration::from_secs(2),
            10,
            3,
        )
        .unwrap();
        assert_eq!(estimate.median_offset_ms, 107);
        assert_eq!(estimate.supporting_peers, 4);
        assert!(estimate.uncertainty_ms >= 793);
        assert!(estimate_peer_offset(
            observations,
            Duration::from_secs(5),
            Duration::from_secs(2),
            10,
            5,
        )
        .is_none());
    }

    #[test]
    fn peer_offset_estimate_excludes_stale_future_and_uncertain_samples() {
        let samples = vec![
            PeerTimeObservation {
                peer: [1; 16],
                offset_ms: 10,
                uncertainty_ms: 2,
                observed_at: Duration::from_secs(9),
            },
            PeerTimeObservation {
                peer: [2; 16],
                offset_ms: 11,
                uncertainty_ms: 2,
                observed_at: Duration::from_secs(9),
            },
            PeerTimeObservation {
                peer: [3; 16],
                offset_ms: 12,
                uncertainty_ms: 2,
                observed_at: Duration::from_secs(1),
            },
            PeerTimeObservation {
                peer: [4; 16],
                offset_ms: 13,
                uncertainty_ms: 99,
                observed_at: Duration::from_secs(9),
            },
            PeerTimeObservation {
                peer: [5; 16],
                offset_ms: 14,
                uncertainty_ms: 2,
                observed_at: Duration::from_secs(11),
            },
        ];
        let estimate = estimate_peer_offset(
            samples,
            Duration::from_secs(10),
            Duration::from_secs(2),
            10,
            2,
        )
        .unwrap();
        assert_eq!(estimate.median_offset_ms, 10);
        assert_eq!(estimate.supporting_peers, 2);
    }

    #[test]
    fn system_clock_reports_unverified_wall_and_advancing_monotonic_time() {
        let mut clock = SystemClock::new(25);
        assert_eq!(clock.wall_time().trust, WallClockTrust::Unverified);
        assert_eq!(clock.wall_time().uncertainty_ms, 25);
        let before = clock.monotonic_now();
        std::thread::sleep(Duration::from_millis(2));
        assert!(clock.monotonic_now() >= before);
        assert!(clock.tick().is_ok());
    }

    #[test]
    fn peer_observations_cannot_arrive_from_the_future_or_replace_newer_data() {
        let mut clock = SimulatedClock::new(1_000);
        let peer = [9; 16];
        let newer = PeerTimeObservation {
            peer,
            offset_ms: 10,
            uncertainty_ms: 2,
            observed_at: Duration::from_secs(2),
        };
        clock.advance_monotonic(Duration::from_secs(2));
        clock.record_peer_time(newer, 100).unwrap();

        let older = PeerTimeObservation {
            observed_at: Duration::from_secs(1),
            ..newer
        };
        assert_eq!(
            clock.record_peer_time(older, 100),
            Err(VeniceClockError::StalePeerObservation)
        );

        let future = PeerTimeObservation {
            observed_at: Duration::from_secs(3),
            ..newer
        };
        assert_eq!(
            clock.record_peer_time(future, 100),
            Err(VeniceClockError::ObservationFromFuture)
        );
    }
}
