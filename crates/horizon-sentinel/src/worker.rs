//! Operator-driven Sentinel collection ticks. This is not a daemon, network
//! endpoint, credential issuer or deployment-readiness assertion.
use crate::{
    collector::{capture_host_memory, CaptureError, SignedMemory},
    durable::{AdmissionError, CommitIds, SignedFrame},
    Verifier,
};
use horizon_store::evidence::{Binding, Ledger};
use sentinel_core::{NodeId, TenantId};
use std::{
    num::NonZeroU64,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[derive(Debug, Eq, PartialEq)]
pub enum Error {
    Cadence,
    MissingEnrollment,
    Revoked,
    SequenceExhausted,
    NeedsReconciliation,
    Storage(horizon_store::Error),
    Capture(CaptureError),
    Record(AdmissionError),
}

#[derive(Debug, Eq, PartialEq)]
pub enum Outcome {
    NotDue,
    Committed(u64),
}

/// One instance per node. Caller retains signing custody and supplies fresh,
/// operator-allocated native IDs. This runner never stores the signing key.
pub struct Worker<'a> {
    binding: Binding,
    ledger: &'a Ledger,
    verifier: &'a mut Verifier,
    state: Schedule,
    unresolved: Option<SignedMemory>,
}

impl<'a> Worker<'a> {
    /// Reconstruct state only from the native checkpoint matching the bound
    /// node, key, scope and generation. Never restart at a presumed sequence.
    pub fn from_checkpoint(
        binding: Binding,
        ledger: &'a Ledger,
        verifier: &'a mut Verifier,
        lookup: [u8; 16],
        read: [u8; 16],
        interval: Duration,
    ) -> Result<Self, Error> {
        let current = ledger
            .checkpoint(lookup, read, &binding)
            .map_err(Error::Storage)?
            .ok_or(Error::MissingEnrollment)?;
        if !current.active() {
            return Err(Error::Revoked);
        }
        let state = Schedule::new(interval, current.sequence())?;
        Ok(Self {
            binding,
            ledger,
            verifier,
            state,
            unresolved: None,
        })
    }

    /// Exact attempted metadata for read-only reconciliation with Ledger::inspect.
    /// Absence of a receipt is not permission to resubmit an ambiguous write.
    pub fn unresolved(&self) -> Option<horizon_store::evidence::Observation> {
        let memory = self.unresolved.as_ref()?;
        let header = memory.header();
        Some(horizon_store::evidence::Observation {
            signer: self.binding.clone(),
            sequence: header.sequence,
            nonce: header.nonce,
            observed_unix_ms: header.observed_unix_ms,
            signature: *memory.signature(),
        })
    }

    /// At most one attempt per interval. No backlog or retry after a write
    /// error. An operator must reconcile the attempted receipt independently
    /// before constructing another worker from a fresh checkpoint.
    pub fn tick(
        &mut self,
        ids: CommitIds,
        sign: impl FnOnce(&[u8]) -> Result<[u8; 64], CaptureError>,
    ) -> Result<Outcome, Error> {
        self.state.tick(Instant::now(), |sequence| {
            let memory = capture_host_memory(
                NodeId(self.binding.node),
                TenantId(self.binding.sentinel_tenant),
                sequence,
                sign,
            )
            .map_err(Error::Capture)?;
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .ok()
                .and_then(|d| u64::try_from(d.as_millis()).ok())
                .filter(|time| *time > 0)
                .ok_or(Error::Capture(CaptureError::Clock))?;
            let result = self.verifier.record_bound_observation(
                self.ledger,
                &self.binding,
                SignedFrame {
                    header: memory.header(),
                    payload: memory.payload(),
                    signature: memory.signature(),
                },
                now,
                ids,
            );
            if result.is_err() {
                self.unresolved = Some(memory);
            }
            result.map_err(Error::Record)
        })
    }
}

struct Schedule {
    interval: Duration,
    last_attempt: Option<Instant>,
    last_sequence: u64,
    blocked: bool,
}

impl Schedule {
    fn new(interval: Duration, last_sequence: u64) -> Result<Self, Error> {
        if !(Duration::from_secs(1)..=Duration::from_secs(3600)).contains(&interval) {
            return Err(Error::Cadence);
        }
        if last_sequence >= i64::MAX as u64 {
            return Err(Error::SequenceExhausted);
        }
        Ok(Self {
            interval,
            last_attempt: None,
            last_sequence,
            blocked: false,
        })
    }

    fn tick(
        &mut self,
        now: Instant,
        attempt: impl FnOnce(NonZeroU64) -> Result<u64, Error>,
    ) -> Result<Outcome, Error> {
        if self.blocked {
            return Err(Error::NeedsReconciliation);
        }
        if self.last_attempt.is_some_and(|last| {
            now.checked_duration_since(last)
                .is_none_or(|elapsed| elapsed < self.interval)
        }) {
            return Ok(Outcome::NotDue);
        }
        let next = self
            .last_sequence
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .filter(|n| n.get() <= i64::MAX as u64)
            .ok_or(Error::SequenceExhausted)?;
        self.last_sequence = next.get();
        self.last_attempt = Some(now);
        match attempt(next) {
            Ok(receipt) => Ok(Outcome::Committed(receipt)),
            Err(e) => {
                if matches!(e, Error::Record(_)) {
                    self.blocked = true;
                }
                Err(e)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn respects_native_sequence_and_does_not_catch_up_missed_ticks() {
        let now = Instant::now();
        let mut schedule = Schedule::new(Duration::from_secs(3), 41).unwrap();
        assert_eq!(
            schedule.tick(now, |id| {
                assert_eq!(id.get(), 42);
                Ok(8)
            }),
            Ok(Outcome::Committed(8))
        );
        assert_eq!(
            schedule.tick(now + Duration::from_secs(2), |_| panic!("not due")),
            Ok(Outcome::NotDue)
        );
        assert_eq!(
            schedule.tick(now + Duration::from_secs(20), |id| {
                assert_eq!(id.get(), 43);
                Ok(9)
            }),
            Ok(Outcome::Committed(9))
        );
        assert_eq!(
            schedule.tick(now + Duration::from_secs(20), |_| panic!("no catch up")),
            Ok(Outcome::NotDue)
        );
    }

    #[test]
    fn a_lost_receipt_blocks_automatic_resubmission() {
        let now = Instant::now();
        let mut schedule = Schedule::new(Duration::from_secs(1), 3).unwrap();
        assert!(matches!(
            schedule.tick(now, |_| Err(Error::Record(AdmissionError::Store(
                horizon_store::Error::MutationUnknown
            )))),
            Err(Error::Record(_))
        ));
        assert_eq!(
            schedule.tick(now + Duration::from_secs(60), |_| panic!("mutation retry")),
            Err(Error::NeedsReconciliation)
        );
    }

    #[test]
    fn collection_failure_does_not_reuse_sequence() {
        let now = Instant::now();
        let mut schedule = Schedule::new(Duration::from_secs(1), 8).unwrap();
        assert_eq!(
            schedule.tick(now, |id| {
                assert_eq!(id.get(), 9);
                Err(Error::Capture(CaptureError::Signer))
            }),
            Err(Error::Capture(CaptureError::Signer))
        );
        assert_eq!(
            schedule.tick(now + Duration::from_secs(1), |id| {
                assert_eq!(id.get(), 10);
                Ok(4)
            }),
            Ok(Outcome::Committed(4))
        );
        assert!(matches!(
            Schedule::new(Duration::ZERO, 0),
            Err(Error::Cadence)
        ));
        assert!(matches!(
            Schedule::new(Duration::from_secs(1), i64::MAX as u64),
            Err(Error::SequenceExhausted)
        ));
    }
}
