//! Application-side composition of a scoped catalogue lookup and the native
//! signed intent writer. Admission here is not a worker or execution grant.
use crate::{
    intent_writer::{self, Attempt, Authorization, IntentWriter, OriginalAttemptIds},
    zone_policy::VerifiedZonePolicy,
    Catalogue, ReadError,
};
use horizon_auth::Proofs;
use horizon_core::{
    advisory::{OperationSelection, RecordedIntent},
    catalogue::Protocol,
};
use horizon_store::{intent::intent_digest, Error as StoreError};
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
    Writer(intent_writer::Error),
}

/// An operator-composed application adapter. It reuses separate authority
/// from the existing catalogue and writer, and does not mint credentials.
pub struct ApplicationSubmission<'a> {
    catalogue: &'a Catalogue,
    writer: &'a IntentWriter<'a>,
}

impl<'a> ApplicationSubmission<'a> {
    pub fn new(catalogue: &'a Catalogue, writer: &'a IntentWriter<'a>) -> Self {
        Self { catalogue, writer }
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
        intent.check_shape().map_err(|_| Error::Payload)?;
        let payload_len = u32::try_from(request.payload.len()).map_err(|_| Error::Payload)?;
        if payload_len != intent.payload_bytes
            || <[u8; 32]>::from(Sha256::digest(request.payload)) != binding.payload_sha256
        {
            return Err(Error::Payload);
        }
        distinct_proofs(
            &request.catalogue_proofs,
            &request.write_authorization.proofs,
        )?;
        let principal = policy
            .application_subject(&binding.scope.service.app)
            .ok_or(Error::Unavailable)?;
        let clock = request.write_authorization.clock;
        let now = clock().ok_or(Error::Unavailable)?;
        let expiry = intent.expires_before().map_err(|_| Error::Unavailable)?;
        if now >= expiry
            || !policy.is_current_at(now)
            || !(request.write_authorization.still_authoritative)()
        {
            return Err(Error::Unavailable);
        }
        let immutable_digest =
            intent_digest(intent).map_err(|e| Error::Writer(intent_writer::Error::Store(e)))?;
        let listed = self
            .catalogue
            .lookup_operation(
                request.catalogue_token,
                principal,
                OperationSelection {
                    key: &binding.scope.service,
                    operation: &binding.scope.operation,
                    protocol: request.protocol,
                    revision: binding.catalogue_revision,
                    payload_bytes: payload_len,
                },
                request.catalogue_proofs,
            )
            .map_err(Error::Catalogue)?;
        if listed.is_none() {
            return Err(Error::NotListed);
        }
        let original_ids = attempt.original_ids();
        let continuing = request.write_authorization.still_authoritative;
        let clock = || clock().filter(|&t| t >= now);
        match self.writer.record(
            policy,
            intent,
            Authorization {
                clock: &clock,
                still_authoritative: continuing,
                ..request.write_authorization
            },
            attempt,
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
