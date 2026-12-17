//! Native persistence for a successfully verified canonical observation.
use super::{AuthenticObservation, Denial, Verifier};
use horizon_core::catalogue::ZoneKey;
use horizon_store::evidence::{Binding, Ledger, Observation};
use sentinel_verify::EvidenceHeader;
use std::{
    num::NonZeroU64,
    time::{Duration, Instant},
};

#[derive(Debug, Eq, PartialEq)]
pub enum AdmissionError {
    Verification(Denial),
    Unprovisioned,
    InvalidRequestIds,
    CheckpointRead(horizon_store::Error),
    BindingMismatch,
    Store(horizon_store::Error),
}

/// Internal allocator input, not part of the signed collector request.
pub struct CommitIds {
    pub locate: [u8; 16],
    pub read: [u8; 16],
    pub commit: [u8; 16],
    pub receipt_row: NonZeroU64,
}

impl CommitIds {
    fn validate(&self) -> Result<(), AdmissionError> {
        let ids = [self.locate, self.read, self.commit];
        if ids
            .iter()
            .enumerate()
            .any(|(i, id)| *id == [0; 16] || ids[..i].contains(id))
        {
            return Err(AdmissionError::InvalidRequestIds);
        }
        Ok(())
    }
}

/// Original Sentinel signed frame. The current clock is deployment supplied.
pub struct SignedFrame<'a> {
    pub header: EvidenceHeader,
    pub payload: &'a [u8],
    pub signature: &'a [u8; 64],
}

impl Verifier {
    /// Verify the original Sentinel signature, then atomically record proof
    /// metadata against the node generation, version and durable nonce index.
    /// A native commit is an audit event only; it grants no further action.
    /// If verification succeeds but SSDB fails, the local replay guard can
    /// still consume this frame. Do not retry it: reconcile ambiguous writes.
    pub fn record_observation(
        &mut self,
        ledger: &Ledger,
        zone: &ZoneKey,
        frame: SignedFrame<'_>,
        now_unix_ms: u64,
        ids: CommitIds,
    ) -> Result<u64, AdmissionError> {
        ids.validate()?;
        let started = Instant::now();
        let max_age = self.max_age_ms;
        let observed = self
            .observe(
                zone,
                frame.header,
                frame.payload,
                frame.signature,
                now_unix_ms,
            )
            .map_err(AdmissionError::Verification)?;
        let observation = metadata(&observed);
        submit(ledger, &observation, ids, || {
            ensure_fresh_for_commit(
                observation.observed_unix_ms,
                now_unix_ms,
                max_age,
                started.elapsed(),
            )
        })
    }

    /// The worker's enrolled signer binding must match the canonical verifier,
    /// not merely a same-named node at a different generation.
    pub fn record_bound_observation(
        &mut self,
        ledger: &Ledger,
        expected: &Binding,
        frame: SignedFrame<'_>,
        now_unix_ms: u64,
        ids: CommitIds,
    ) -> Result<u64, AdmissionError> {
        ids.validate()?;
        let started = Instant::now();
        let max_age = self.max_age_ms;
        let observed = self
            .observe(
                &expected.zone,
                frame.header,
                frame.payload,
                frame.signature,
                now_unix_ms,
            )
            .map_err(AdmissionError::Verification)?;
        let observation = metadata(&observed);
        if &observation.signer != expected {
            return Err(AdmissionError::BindingMismatch);
        }
        submit(ledger, &observation, ids, || {
            ensure_fresh_for_commit(
                observation.observed_unix_ms,
                now_unix_ms,
                max_age,
                started.elapsed(),
            )
        })
    }
}

fn submit(
    ledger: &Ledger,
    observation: &Observation,
    ids: CommitIds,
    before_commit: impl FnOnce() -> Result<(), AdmissionError>,
) -> Result<u64, AdmissionError> {
    let current = ledger
        .checkpoint(ids.locate, ids.read, &observation.signer)
        .map_err(AdmissionError::CheckpointRead)?
        .ok_or(AdmissionError::Unprovisioned)?;
    before_commit()?;
    ledger
        .record_verified(ids.commit, ids.receipt_row, &current, observation)
        .map_err(AdmissionError::Store)
}

// Native checkpoint I/O can consume the remaining signed freshness window.
fn ensure_fresh_for_commit(
    observed_ms: u64,
    verified_at_ms: u64,
    max_age_ms: u64,
    elapsed: Duration,
) -> Result<(), AdmissionError> {
    let fresh = verified_at_ms.checked_sub(observed_ms).is_some_and(|age| {
        Duration::from_millis(age)
            .checked_add(elapsed)
            .is_some_and(|age| age <= Duration::from_millis(max_age_ms))
    });
    if fresh {
        Ok(())
    } else {
        Err(AdmissionError::Verification(Denial::Freshness))
    }
}

fn metadata(observed: &AuthenticObservation<'_>) -> Observation {
    let h = observed.header();
    Observation {
        signer: Binding {
            zone: observed.zone().clone(),
            sentinel_tenant: h.tenant.0,
            node: h.node.0,
            verifying_key: observed.verifying_key(),
            generation: observed.generation(),
        },
        sequence: h.sequence,
        nonce: h.nonce,
        observed_unix_ms: h.observed_unix_ms,
        signature: observed.signature(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::Fixture;

    #[test]
    fn checkpoint_delay_cannot_extend_signed_freshness() {
        let age = |elapsed| ensure_fresh_for_commit(1000, 1040, 50, elapsed);
        assert_eq!(age(Duration::from_millis(10)), Ok(()));
        assert_eq!(
            age(Duration::from_micros(10_001)),
            Err(AdmissionError::Verification(Denial::Freshness))
        );
        assert!(ensure_fresh_for_commit(1041, 1040, 50, Duration::ZERO).is_err());
    }

    #[test]
    fn durable_requests_require_disjoint_nonzero_native_ids() {
        let ids = |locate, read, commit| CommitIds {
            locate: [locate; 16],
            read: [read; 16],
            commit: [commit; 16],
            receipt_row: NonZeroU64::MIN,
        };
        assert_eq!(ids(1, 2, 3).validate(), Ok(()));
        for (a, b, c) in [
            (0, 2, 3),
            (1, 0, 3),
            (1, 2, 0),
            (1, 1, 3),
            (1, 2, 1),
            (1, 2, 2),
        ] {
            assert_eq!(
                ids(a, b, c).validate(),
                Err(AdmissionError::InvalidRequestIds)
            );
        }
    }

    #[test]
    fn durable_metadata_comes_from_the_canonical_verifier_and_configured_key() {
        let mut f = Fixture::new();
        let sig = f.sign(f.header, b"cpu=1");
        let observed = f
            .verifier
            .observe(&f.zone, f.header, b"cpu=1", &sig, 1000)
            .unwrap();
        let durable = metadata(&observed);
        assert_eq!(durable.signer.zone, f.zone);
        assert_eq!(durable.signer.node, f.header.node.0);
        assert_eq!(durable.signer.sentinel_tenant, f.header.tenant.0);
        assert_eq!(durable.signer.generation, f.key.enrollment.generation);
        assert_eq!(durable.signer.verifying_key, f.key.enrollment.public_key);
        assert_eq!(durable.signature, sig);
        assert_eq!(durable.nonce, f.header.nonce);
        assert_eq!(durable.sequence, f.header.sequence);
    }
}
