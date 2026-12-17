//! Operator-driven Sentinel collection ticks. This is not a daemon, network
//! endpoint, credential issuer or deployment-readiness assertion.
use crate::{
    collector::{CaptureError, SampleRequest, SignedMemory, SIGNED_MEMORY_LEN},
    durable::{AdmissionError, CommitIds, SignedFrame},
    Verifier,
};
use horizon_store::{
    evidence::{Binding, Ledger},
    nonce::ReceiptState,
};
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
    NoUnresolvedReceipt,
    CheckpointBehindReceipt,
    CheckpointReceiptMismatch,
    RequestIds,
    ReceiptNotConfirmed(ReceiptState),
    ReceiptReadFailed(horizon_store::Error),
    Storage(horizon_store::Error),
    Capture(CaptureError),
    CollectorIo(std::io::ErrorKind),
    Record(AdmissionError),
}

#[derive(Debug, Eq, PartialEq)]
pub enum Outcome {
    NotDue,
    Confirmed(u64),
}

/// Created only when a canonical frame's exact native receipt was read back.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConfirmedReceipt {
    sequence: u64,
    generation: u64,
    nonce: [u8; 16],
}

impl ConfirmedReceipt {
    pub fn sequence(self) -> u64 {
        self.sequence
    }
    pub fn generation(self) -> u64 {
        self.generation
    }
    pub fn nonce(self) -> [u8; 16] {
        self.nonce
    }
}

/// Readback uses its own native request identifiers, not replayed commit IDs.
pub struct TickIds {
    commit: CommitIds,
    lookup_receipt: [u8; 16],
    read_receipt: [u8; 16],
}

impl TickIds {
    pub fn new(
        commit: CommitIds,
        lookup_receipt: [u8; 16],
        read_receipt: [u8; 16],
    ) -> Result<Self, Error> {
        let ids = Self {
            commit,
            lookup_receipt,
            read_receipt,
        };
        check_request_ids(&ids.native_request_ids())?;
        Ok(ids)
    }

    fn native_request_ids(&self) -> [[u8; 16]; 5] {
        [
            self.commit.locate,
            self.commit.read,
            self.commit.commit,
            self.lookup_receipt,
            self.read_receipt,
        ]
    }
}

fn check_request_ids(all: &[[u8; 16]]) -> Result<(), Error> {
    for (i, id) in all.iter().enumerate() {
        if *id == [0; 16] || all[..i].contains(id) {
            return Err(Error::RequestIds);
        }
    }
    Ok(())
}

fn check_reconciliation_ids(attempt: &[[u8; 16]; 5], reads: &[[u8; 16]; 4]) -> Result<(), Error> {
    check_request_ids(reads)?;
    if reads.iter().any(|id| attempt.contains(id)) {
        return Err(Error::RequestIds);
    }
    Ok(())
}

struct UnresolvedAttempt {
    memory: SignedMemory,
    request_ids: [[u8; 16]; 5],
}

/// One instance per node. Caller retains signing custody and supplies fresh,
/// operator-allocated native IDs. This runner never stores the signing key.
pub struct Worker<'a> {
    binding: Binding,
    ledger: &'a Ledger,
    verifier: &'a mut Verifier,
    state: Schedule,
    unresolved: Option<UnresolvedAttempt>,
    confirmed: Option<ConfirmedReceipt>,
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
            confirmed: None,
        })
    }

    #[cfg(all(target_os = "linux", feature = "managed-collector"))]
    pub(crate) fn starts_at(&self, sequence: u64) -> bool {
        self.state.last_attempt.is_none()
            && !self.state.blocked
            && self.state.last_sequence == sequence
    }

    /// Evidence from the latest tick only; missed, failed, or not-due ticks
    /// cannot reuse it. Reconciliation does not manufacture a new receipt.
    pub fn latest_confirmed(&self) -> Option<ConfirmedReceipt> {
        self.confirmed
    }

    /// Exact attempted metadata for read-only reconciliation with Ledger::inspect.
    /// Absence of a receipt is not permission to resubmit an ambiguous write.
    pub fn unresolved(&self) -> Option<horizon_store::evidence::Observation> {
        let attempt = self.unresolved.as_ref()?;
        Some(expected_receipt(&self.binding, &attempt.memory))
    }

    /// Resolve a held attempt through reads only. A matching receipt cannot
    /// reopen a revoked, missing, or lagging checkpoint. Absence never
    /// authorizes resubmission, including after an uncertain response.
    pub fn reconcile(
        &mut self,
        receipt_lookup: [u8; 16],
        receipt_read: [u8; 16],
        checkpoint_lookup: [u8; 16],
        checkpoint_read: [u8; 16],
    ) -> Result<u64, Error> {
        let attempt = self.unresolved.as_ref().ok_or(Error::NoUnresolvedReceipt)?;
        check_reconciliation_ids(
            &attempt.request_ids,
            &[
                receipt_lookup,
                receipt_read,
                checkpoint_lookup,
                checkpoint_read,
            ],
        )?;
        let observed = expected_receipt(&self.binding, &attempt.memory);
        let receipt = self
            .ledger
            .inspect(receipt_lookup, receipt_read, &observed)
            .map_err(Error::ReceiptReadFailed)?;
        let sequence = self.state.reconcile(receipt, || {
            let checkpoint = self
                .ledger
                .checkpoint(checkpoint_lookup, checkpoint_read, &self.binding)
                .map_err(Error::Storage)?
                .ok_or(Error::MissingEnrollment)?;
            if !checkpoint.active() {
                return Err(Error::Revoked);
            }
            if checkpoint.sequence() < observed.sequence {
                return Err(Error::CheckpointBehindReceipt);
            }
            if !checkpoint.covers_receipt(&observed) {
                return Err(Error::CheckpointReceiptMismatch);
            }
            Ok(checkpoint.sequence())
        })?;
        self.unresolved = None;
        Ok(sequence)
    }

    /// At most one attempt per interval. No backlog or retry after a write
    /// error. Reconcile through the independent read path; never reconstruct
    /// a worker merely to evade a blocked state.
    pub fn tick(
        &mut self,
        ids: TickIds,
        sign: impl FnOnce(&[u8]) -> Result<[u8; 64], CaptureError>,
    ) -> Result<Outcome, Error> {
        self.tick_with_sample(ids, |request| request.capture(sign).map_err(Error::Capture))
    }

    /// Ingest only the bounded response to the worker-allocated request.
    /// The trusted adapter is responsible for bounded I/O and authenticating
    /// its collector transport. This does not move private keys into Central.
    pub fn tick_from_collector(
        &mut self,
        ids: TickIds,
        collect: impl FnOnce(SampleRequest) -> Result<[u8; SIGNED_MEMORY_LEN], CaptureError>,
    ) -> Result<Outcome, Error> {
        self.tick_with_sample(ids, |request| {
            request
                .decode_response(&collect(request).map_err(Error::Capture)?)
                .map_err(Error::Capture)
        })
    }

    /// Preserve transport errors separately from signed-frame denials and native
    /// storage ambiguity. The caller owns launch, authentication and deadlines.
    pub fn tick_with_collector_io(
        &mut self,
        ids: TickIds,
        exchange: impl FnOnce(
            SampleRequest,
        ) -> Result<[u8; SIGNED_MEMORY_LEN], crate::collector_io::Error>,
    ) -> Result<Outcome, Error> {
        self.tick_with_sample(ids, |request| {
            let response = exchange(request).map_err(|err| match err {
                crate::collector_io::Error::Io(err) => Error::CollectorIo(err.kind()),
                crate::collector_io::Error::Capture(err) => Error::Capture(err),
            })?;
            request.decode_response(&response).map_err(Error::Capture)
        })
    }

    fn tick_with_sample(
        &mut self,
        ids: TickIds,
        collect: impl FnOnce(SampleRequest) -> Result<SignedMemory, Error>,
    ) -> Result<Outcome, Error> {
        self.confirmed = None;
        self.state.tick(Instant::now(), |sequence| {
            let memory = collect(SampleRequest {
                node: NodeId(self.binding.node),
                tenant: TenantId(self.binding.sentinel_tenant),
                sequence,
            })?;
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .ok()
                .and_then(|d| u64::try_from(d.as_millis()).ok())
                .filter(|time| *time > 0)
                .ok_or(Error::Capture(CaptureError::Clock))?;
            let expected = expected_receipt(&self.binding, &memory);
            let request_ids = ids.native_request_ids();
            let result = run_and_confirm(
                || {
                    self.verifier.record_bound_observation(
                        self.ledger,
                        &self.binding,
                        SignedFrame {
                            header: memory.header(),
                            payload: memory.payload(),
                            signature: memory.signature(),
                        },
                        now,
                        ids.commit,
                    )
                },
                || {
                    self.ledger
                        .inspect(ids.lookup_receipt, ids.read_receipt, &expected)
                },
            );
            match result {
                Ok(generation) => {
                    self.confirmed = Some(ConfirmedReceipt {
                        sequence: expected.sequence,
                        generation,
                        nonce: expected.nonce,
                    });
                    Ok(generation)
                }
                Err(error) => {
                    if requires_reconciliation(&error) {
                        self.unresolved = Some(UnresolvedAttempt {
                            memory,
                            request_ids,
                        });
                    }
                    Err(error)
                }
            }
        })
    }
}

fn expected_receipt(
    binding: &Binding,
    memory: &SignedMemory,
) -> horizon_store::evidence::Observation {
    let header = memory.header();
    horizon_store::evidence::Observation {
        signer: binding.clone(),
        sequence: header.sequence,
        nonce: header.nonce,
        observed_unix_ms: header.observed_unix_ms,
        signature: *memory.signature(),
    }
}

fn run_and_confirm(
    commit: impl FnOnce() -> Result<u64, AdmissionError>,
    readback: impl FnOnce() -> Result<ReceiptState, horizon_store::Error>,
) -> Result<u64, Error> {
    let generation = commit().map_err(Error::Record)?;
    match readback().map_err(Error::ReceiptReadFailed)? {
        ReceiptState::Exact => Ok(generation),
        other => Err(Error::ReceiptNotConfirmed(other)),
    }
}

fn requires_reconciliation(error: &Error) -> bool {
    match error {
        // A pre-submit failure cannot have created a receipt. Keep cadence
        // and consume the attempt sequence, but do not wait for that receipt.
        Error::Record(
            AdmissionError::Verification(_)
            | AdmissionError::Unprovisioned
            | AdmissionError::InvalidRequestIds
            | AdmissionError::CheckpointRead(_)
            | AdmissionError::BindingMismatch,
        ) => false,
        Error::Record(_) | Error::ReceiptReadFailed(_) | Error::ReceiptNotConfirmed(_) => true,
        _ => false,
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

    fn reconcile(
        &mut self,
        receipt: ReceiptState,
        active_sequence: impl FnOnce() -> Result<u64, Error>,
    ) -> Result<u64, Error> {
        if !self.blocked {
            return Err(Error::NoUnresolvedReceipt);
        }
        if receipt != ReceiptState::Exact {
            return Err(Error::ReceiptNotConfirmed(receipt));
        }
        let sequence = active_sequence()?;
        if sequence < self.last_sequence {
            return Err(Error::CheckpointBehindReceipt);
        }
        if sequence >= i64::MAX as u64 {
            return Err(Error::SequenceExhausted);
        }
        self.last_sequence = sequence;
        self.blocked = false;
        Ok(sequence)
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
            Ok(receipt) => Ok(Outcome::Confirmed(receipt)),
            Err(e) => {
                if requires_reconciliation(&e) {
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
    fn read_only_checkpoint_error_does_not_wait_for_a_never_submitted_receipt() {
        let now = Instant::now();
        let mut schedule = Schedule::new(Duration::from_secs(1), 8).unwrap();
        let failed = Error::Record(AdmissionError::CheckpointRead(
            horizon_store::Error::Unavailable,
        ));
        assert_eq!(
            schedule.tick(now, |_| Err(Error::Record(AdmissionError::CheckpointRead(
                horizon_store::Error::Unavailable
            )))),
            Err(failed)
        );
        assert_eq!(
            schedule.tick(now, |_| panic!("cadence remains enforced")),
            Ok(Outcome::NotDue)
        );
        assert_eq!(
            schedule.tick(now + Duration::from_secs(1), |next| {
                assert_eq!(next.get(), 10);
                Ok(11)
            }),
            Ok(Outcome::Confirmed(11))
        );
    }

    #[test]
    fn pre_write_signature_denial_does_not_latch_reconciliation() {
        let now = Instant::now();
        let mut schedule = Schedule::new(Duration::from_secs(1), 8).unwrap();
        assert_eq!(
            schedule.tick(now, |_| Err(Error::Record(AdmissionError::Verification(
                crate::Denial::BadEnvelope
            )))),
            Err(Error::Record(AdmissionError::Verification(
                crate::Denial::BadEnvelope
            )))
        );
        assert_eq!(
            schedule.tick(now, |_| panic!("no immediate retry")),
            Ok(Outcome::NotDue)
        );
        assert_eq!(
            schedule.tick(now + Duration::from_secs(1), |next| {
                assert_eq!(next.get(), 10);
                Ok(17)
            }),
            Ok(Outcome::Confirmed(17))
        );
    }

    #[test]
    fn recovery_requires_an_exact_receipt_and_a_current_active_checkpoint() {
        let at = Instant::now();
        let mut schedule = Schedule::new(Duration::from_secs(1), 9).unwrap();
        assert_eq!(
            schedule.reconcile(ReceiptState::Exact, || panic!("no blocked attempt")),
            Err(Error::NoUnresolvedReceipt)
        );
        let _: Result<_, _> = schedule.tick(at, |_| {
            Err(Error::ReceiptReadFailed(horizon_store::Error::Unavailable))
        });
        for state in [ReceiptState::NotFound, ReceiptState::Conflicting] {
            assert_eq!(
                schedule.reconcile(state, || panic!("receipt is not exact")),
                Err(Error::ReceiptNotConfirmed(state))
            );
        }
        assert_eq!(
            schedule.reconcile(ReceiptState::Exact, || Err(Error::Revoked)),
            Err(Error::Revoked)
        );
        assert_eq!(
            schedule.reconcile(ReceiptState::Exact, || Ok(9)),
            Err(Error::CheckpointBehindReceipt)
        );
        assert_eq!(
            schedule.tick(at + Duration::from_secs(3), |_| panic!("still blocked")),
            Err(Error::NeedsReconciliation)
        );
        assert_eq!(schedule.reconcile(ReceiptState::Exact, || Ok(12)), Ok(12));
        assert_eq!(
            schedule.tick(at, |_| panic!("cadence is preserved")),
            Ok(Outcome::NotDue)
        );
        assert_eq!(
            schedule.tick(at + Duration::from_secs(1), |id| {
                assert_eq!(id.get(), 13);
                Ok(20)
            }),
            Ok(Outcome::Confirmed(20))
        );
    }

    #[test]
    fn only_exact_readback_confirms_and_other_results_latch_the_worker() {
        assert_eq!(run_and_confirm(|| Ok(9), || Ok(ReceiptState::Exact)), Ok(9));
        for state in [ReceiptState::NotFound, ReceiptState::Conflicting] {
            let now = Instant::now();
            let mut schedule = Schedule::new(Duration::from_secs(1), 2).unwrap();
            assert_eq!(
                schedule.tick(now, |_| run_and_confirm(|| Ok(9), || Ok(state))),
                Err(Error::ReceiptNotConfirmed(state))
            );
            assert_eq!(
                schedule.tick(now + Duration::from_secs(3), |_| panic!(
                    "must not resubmit"
                )),
                Err(Error::NeedsReconciliation)
            );
        }
        let now = Instant::now();
        let mut schedule = Schedule::new(Duration::from_secs(1), 2).unwrap();
        assert_eq!(
            schedule.tick(now, |_| run_and_confirm(
                || Ok(9),
                || Err(horizon_store::Error::Unavailable)
            )),
            Err(Error::ReceiptReadFailed(horizon_store::Error::Unavailable))
        );
        assert_eq!(
            schedule.tick(now + Duration::from_secs(1), |_| panic!(
                "must not resubmit"
            )),
            Err(Error::NeedsReconciliation)
        );
        assert!(matches!(
            run_and_confirm(
                || Err(AdmissionError::Store(horizon_store::Error::MutationUnknown)),
                || panic!("write outcome is not known")
            ),
            Err(Error::Record(_))
        ));
    }

    #[test]
    fn rejects_receipt_request_ids_that_alias_the_mutation_or_each_other() {
        let commit = || CommitIds {
            locate: [1; 16],
            read: [2; 16],
            commit: [3; 16],
            receipt_row: NonZeroU64::MIN,
        };
        assert!(TickIds::new(commit(), [4; 16], [5; 16]).is_ok());
        for bad in [[0; 16], [1; 16], [2; 16], [3; 16], [4; 16]] {
            assert!(matches!(
                TickIds::new(commit(), [4; 16], bad),
                Err(Error::RequestIds)
            ));
        }
    }

    #[test]
    fn recovery_reads_cannot_reuse_any_attempt_identifier() {
        let attempt = [[1; 16], [2; 16], [3; 16], [4; 16], [5; 16]];
        let fresh = [[6; 16], [7; 16], [8; 16], [9; 16]];
        assert_eq!(check_reconciliation_ids(&attempt, &fresh), Ok(()));
        for id in attempt.into_iter().chain([[0; 16], [6; 16]]) {
            let mut reads = fresh;
            reads[3] = id;
            assert_eq!(
                check_reconciliation_ids(&attempt, &reads),
                Err(Error::RequestIds)
            );
        }
    }

    #[test]
    fn respects_native_sequence_and_does_not_catch_up_missed_ticks() {
        let now = Instant::now();
        let mut schedule = Schedule::new(Duration::from_secs(3), 41).unwrap();
        assert_eq!(
            schedule.tick(now, |id| {
                assert_eq!(id.get(), 42);
                Ok(8)
            }),
            Ok(Outcome::Confirmed(8))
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
            Ok(Outcome::Confirmed(9))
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
            Ok(Outcome::Confirmed(4))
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
