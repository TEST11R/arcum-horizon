//! Native persistence for a successfully verified canonical observation.
use super::{AuthenticObservation, Denial, Verifier};
use horizon_core::catalogue::ZoneKey;
use horizon_store::evidence::{Binding, Ledger, Observation};
use sentinel_verify::EvidenceHeader;
use std::num::NonZeroU64;

#[derive(Debug, Eq, PartialEq)]
pub enum AdmissionError {
    Verification(Denial),
    Unprovisioned,
    Store(horizon_store::Error),
}

/// Internal allocator input, not part of the signed collector request.
pub struct CommitIds {
    pub locate: [u8; 16],
    pub read: [u8; 16],
    pub commit: [u8; 16],
    pub receipt_row: NonZeroU64,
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
        submit(ledger, &observation, ids)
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
            return Err(AdmissionError::Store(horizon_store::Error::Scope));
        }
        submit(ledger, &observation, ids)
    }
}

fn submit(
    ledger: &Ledger,
    observation: &Observation,
    ids: CommitIds,
) -> Result<u64, AdmissionError> {
    let current = ledger
        .checkpoint(ids.locate, ids.read, &observation.signer)
        .map_err(AdmissionError::Store)?
        .ok_or(AdmissionError::Unprovisioned)?;
    ledger
        .record_verified(ids.commit, ids.receipt_row, &current, observation)
        .map_err(AdmissionError::Store)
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
