//! Application-side composition of a scoped catalogue lookup and the native
//! signed intent writer. Admission here is not a worker or execution grant.
use crate::{
    intent_recovery::IntentRecovery,
    intent_writer::{
        self, Attempt, Authorization, HistoricalRead, IntentWriter, OriginalAttemptIds,
    },
    regional_advisory::read_window,
    zone_catalogue::NativeId,
    zone_policy::VerifiedZonePolicy,
    Catalogue, ReadError,
};
use horizon_auth::Proofs;
use horizon_core::{
    advisory::{OperationSelection, RecordedIntent},
    catalogue::Protocol,
};
use horizon_store::{
    intent::{intent_digest, IntentObservation},
    Error as StoreError,
};
use sha2::{Digest, Sha256};

/// Application bytes are consumed only as evidence of the signed payload
/// digest and length. This API neither stores those bytes nor forwards them.
pub struct Submission<'a> {
    pub intent: &'a RecordedIntent,
    pub payload: &'a [u8],
    pub protocol: Protocol,
    pub catalogue_token: &'a str,
    pub catalogue_proofs: Proofs<'a>,
    pub write_authorization: Authorization<'a>,
}

impl Submission<'_> {
    pub(crate) fn check_payload(&self) -> Result<u32, Error> {
        self.intent.check_shape().map_err(|_| Error::Payload)?;
        let payload_len = u32::try_from(self.payload.len()).map_err(|_| Error::Payload)?;
        if payload_len != self.intent.payload_bytes
            || <[u8; 32]>::from(Sha256::digest(self.payload)) != self.intent.binding.payload_sha256
        {
            return Err(Error::Payload);
        }
        distinct_proofs(&self.catalogue_proofs, &self.write_authorization.proofs)?;
        Ok(payload_len)
    }
}

pub struct ConfirmedIntent {
    pub native_row_version: u64,
    pub immutable_digest: [u8; 32],
}

/// Preserve this in trusted caller custody for a separately approved
/// observation. An unknown result cannot safely be resubmitted.
pub struct UncertainIntent {
    pub original_ids: OriginalAttemptIds,
    pub immutable_digest: [u8; 32],
}

pub enum Outcome {
    Confirmed(ConfirmedIntent),
    Uncertain(Box<UncertainIntent>),
}

#[derive(Debug, Eq, PartialEq)]
pub enum Error {
    Payload,
    Proofs,
    Unavailable,
    Catalogue(ReadError),
    NotListed,
    RecoveryUnavailable,
    Writer(intent_writer::Error),
}

/// An operator-composed application adapter. It reuses separate authority
/// from the existing catalogue and writer, and does not mint credentials.
pub struct ApplicationSubmission<'a> {
    catalogue: &'a Catalogue,
    writer: &'a IntentWriter<'a>,
    recovery: &'a IntentRecovery,
}

impl<'a> ApplicationSubmission<'a> {
    /// Observe the exact original request after reopening. The local file
    /// only preserves IDs; it cannot grant access or prove a native write.
    pub fn reconcile(
        &self,
        expected: &RecordedIntent,
        read_ids: [NativeId; 2],
        authorization: HistoricalRead<'_>,
    ) -> Result<IntentObservation, Error> {
        let digest =
            intent_digest(expected).map_err(|e| Error::Writer(intent_writer::Error::Store(e)))?;
        let original = self
            .recovery
            .load(expected.binding.intent_nonce, digest)
            .map_err(|_| Error::RecoveryUnavailable)?;
        self.writer
            .reconcile(&original, read_ids, expected, authorization)
            .map_err(Error::Writer)
    }

    pub fn new(
        catalogue: &'a Catalogue,
        writer: &'a IntentWriter<'a>,
        recovery: &'a IntentRecovery,
    ) -> Self {
        Self {
            catalogue,
            writer,
            recovery,
        }
    }

    /// Admit one exact signed request. The bound issuer subject comes from
    /// the verified policy rather than from any application request claim.
    /// The writer still independently checks the signature, its exact grant,
    /// current policy and current native placement around the insert.
    pub fn submit(
        &self,
        policy: &VerifiedZonePolicy,
        request: Submission<'_>,
        attempt: Attempt<'_>,
    ) -> Result<Outcome, Error> {
        let intent = request.intent;
        // This destination must also agree with the verified zone and
        // both trust boundaries independently verify the exact scope.
        if &intent.binding.scope.destination != policy.destination() {
            return Err(Error::Unavailable);
        }
        let binding = &intent.binding;
        let payload_len = request.check_payload()?;
        let principal = policy
            .application_subject(&binding.scope.service.app)
            .ok_or(Error::Unavailable)?;
        let clock = request.write_authorization.clock;
        let now = clock().ok_or(Error::Unavailable)?;
        let expiry = intent.expires_before().map_err(|_| Error::Unavailable)?;
        let active_clock = || clock().filter(|&time| time < expiry && policy.is_current_at(time));
        let continuing = read_window(
            now,
            &active_clock,
            request.write_authorization.still_authoritative,
        );
        if !continuing() {
            return Err(Error::Unavailable);
        }
        let definition = self
            .writer
            .precheck(policy, intent, request.write_authorization.signature, now)
            .map_err(Error::Writer)?;
        if request.protocol != definition.protocol {
            return Err(Error::NotListed);
        }
        let immutable_digest =
            intent_digest(intent).map_err(|e| Error::Writer(intent_writer::Error::Store(e)))?;
        let listed = self
            .catalogue
            .lookup_exact_operation_while(
                request.catalogue_token,
                principal,
                OperationSelection {
                    key: &binding.scope.service,
                    operation: &binding.scope.operation,
                    protocol: definition.protocol,
                    revision: binding.catalogue_revision,
                    payload_bytes: payload_len,
                },
                request.catalogue_proofs,
                &definition,
                &continuing,
            )
            .map_err(Error::Catalogue)?;
        if listed.is_none() {
            return Err(Error::NotListed);
        }
        let original_ids = attempt.original_ids();
        match self.writer.record_after_preflight(
            policy,
            intent,
            Authorization {
                clock: &active_clock,
                still_authoritative: &continuing,
                ..request.write_authorization
            },
            attempt,
            || {
                self.recovery
                    .reserve(binding.intent_nonce, immutable_digest, &original_ids)
            },
        ) {
            Ok(native_row_version) => Ok(Outcome::Confirmed(ConfirmedIntent {
                native_row_version,
                immutable_digest,
            })),
            Err(intent_writer::Error::Store(StoreError::MutationUnknown)) => {
                Ok(Outcome::Uncertain(Box::new(UncertainIntent {
                    original_ids,
                    immutable_digest,
                })))
            }
            Err(intent_writer::Error::RecoveryUnavailable) => Err(Error::RecoveryUnavailable),
            Err(error) => Err(Error::Writer(error)),
        }
    }
}

fn distinct_proofs(read: &Proofs<'_>, write: &Proofs<'_>) -> Result<(), Error> {
    let proofs = [
        read.introspect,
        read.authorize,
        write.introspect,
        write.authorize,
    ];
    for (i, proof) in proofs.iter().enumerate() {
        if proof.is_none_or(str::is_empty) || proofs[..i].contains(proof) {
            return Err(Error::Proofs);
        }
    }
    Ok(())
}
