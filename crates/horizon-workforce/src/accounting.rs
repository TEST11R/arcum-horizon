//! One-shot Central lease accounting with independent Auth actions.
//! Keep the reference before submission. Reconcile uncertainty by reading
//! it. A receipt is neither a destination permit nor proof of execution.
use super::*;
use horizon_auth::{WorkforceAction, WorkforceDecision};
use horizon_store::worker_approval::{
    assignment::{Assignment, Attempt, OperationKind, Receipt},
    Registry,
};

pub struct Reference<'a> {
    item: Assignment<'a>,
    approval: [u8; 32],
    principal: &'a Name,
    enrollment_bound: bool,
}

impl Reference<'_> {
    pub fn digest(&self) -> [u8; 32] {
        self.item.commitment
    }
}

/// Deterministically reconstructible from the original signed request even
/// after expiry. It carries no usable authority by itself.
pub fn reference<'a>(
    authority: &Authority<'_>,
    evidence: &Evidence<'_>,
    request: &Request<'a>,
    principal: &'a Name,
    lease: &'a Name,
    expires: i64,
) -> Result<Reference<'a>, Error> {
    if request.worker.id != &request.scope.worker || request.worker.zone != &request.scope.app.zone
    {
        return Err(Error::WorkerIdentity);
    }
    let worker = heartbeat::identity(&authority.enrollment, request.worker)?;
    build_reference(
        authority,
        evidence,
        request,
        principal,
        lease,
        expires,
        Some(worker),
    )
}

/// Reconstruct only a pre-HZ-162 receipt for authorized historical reads or
/// revocation. Central never admits new assignments with this format, and
/// normal lookup never falls back to it.
pub fn legacy_reference<'a>(
    authority: &Authority<'_>,
    evidence: &Evidence<'_>,
    request: &Request<'a>,
    principal: &'a Name,
    lease: &'a Name,
    expires: i64,
) -> Result<Reference<'a>, Error> {
    build_reference(
        authority, evidence, request, principal, lease, expires, None,
    )
}

fn build_reference<'a>(
    authority: &Authority<'_>,
    evidence: &Evidence<'_>,
    request: &Request<'a>,
    principal: &'a Name,
    lease: &'a Name,
    expires: i64,
    worker: Option<[u8; 32]>,
) -> Result<Reference<'a>, Error> {
    if request.existing.is_some()
        || request.scope != evidence.owner.scope
        || expires <= 0
        || expires as u64 > evidence.owner.expires
        || expires as u64 <= evidence.owner.valid_from
    {
        return Err(Error::InvalidRecord);
    }
    let approval = commitment(
        evidence.owner,
        request.worker.definition,
        authority,
        evidence.signature,
    )?;
    let mut bytes = match worker {
        Some(_) => b"HZWLS002".to_vec(),
        None => b"HZWLS001".to_vec(),
    };
    bytes.extend(request_digest(approval, principal, request));
    if let Some(worker) = worker {
        bytes.extend(worker);
    }
    field(&mut bytes, lease.as_str());
    bytes.extend(expires.to_be_bytes());
    let commitment = digest(&SHA256, &bytes)
        .as_ref()
        .try_into()
        .expect("SHA-256 length");
    Ok(Reference {
        item: Assignment {
            scope: request.scope,
            lease,
            commitment,
            expires,
        },
        approval,
        principal,
        enrollment_bound: worker.is_some(),
    })
}

fn authorize(
    c: Credentials<'_>,
    reference: &Reference<'_>,
    action: WorkforceAction,
) -> Result<WorkforceDecision, Error> {
    c.client
        .workforce_authorize(
            c.token,
            c.principal,
            &reference.item.scope.app.zone.tenant,
            (action, reference.digest()),
            c.proofs,
        )
        .map_err(|_| Error::Authorization)
}

fn native_time(now: Duration) -> Result<i64, Error> {
    i64::try_from(now.as_secs()).map_err(|_| Error::Clock)
}

fn outcome(result: Result<Receipt, horizon_store::Error>, valid: bool) -> Result<Receipt, Error> {
    match result {
        Err(horizon_store::Error::MutationUnknown) => Err(Error::MutationUnknown),
        Err(_) => Err(Error::Storage),
        Ok(_) if !valid => Err(Error::MutationUnknown),
        Ok(receipt) => Ok(receipt),
    }
}

/// One native assignment attempt plus its independent placement observations.
pub struct AssignmentAttempt<'a> {
    pub operation: Attempt,
    pub placement: &'a placement::PlacementChecks<'a>,
}

impl AssignmentAttempt<'_> {
    /// Capture before submission. This does not persist the snapshot or prove
    /// that submission occurred.
    pub fn original_ids(&self) -> OriginalAttemptSnapshot {
        OriginalAttemptSnapshot::Assignment {
            operation: self.operation.ids,
            placement: self.placement.ids,
        }
    }
}

pub fn assign(
    registry: &Registry,
    checked: AssignmentAttempt<'_>,
    reference: &Reference<'_>,
    credentials: Credentials<'_>,
    authority: &Authority<'_>,
    evidence: &Evidence<'_>,
    request: &Request<'_>,
) -> Result<Receipt, Error> {
    let AssignmentAttempt {
        operation: attempt,
        placement,
    } = checked;
    if !reference.enrollment_bound {
        return Err(Error::InvalidRecord);
    }
    attempt.validate().map_err(|_| Error::InvalidRecord)?;
    placement.validate(&attempt.ids)?;
    let expected_worker = heartbeat::expected(authority, request.worker)?;
    let expected = self::reference(
        authority,
        evidence,
        request,
        credentials.principal,
        reference.item.lease,
        reference.item.expires,
    )?;
    if reference.principal != credentials.principal || reference.digest() != expected.digest() {
        return Err(Error::InvalidRecord);
    }
    let before = wall()?;
    evaluate(before, authority, evidence, request)?;
    verify_package(authority, evidence, request)?;
    let valid_at = |now: Duration| {
        let remaining = Duration::from_secs(reference.item.expires as u64).saturating_sub(now);
        remaining >= Duration::from_millis(request.requested.wall_ms)
            && evaluate(now, authority, evidence, request).is_ok()
    };
    let admitted = wall()?;
    if admitted < before || !valid_at(admitted) {
        return Err(Error::StaleApproval);
    }
    let decision = authorize(credentials, reference, WorkforceAction::Assign)?;
    let now = wall()?;
    if now < admitted || !valid_at(now) {
        return Err(Error::StaleApproval);
    }
    let guard = LiveGuard::new(now);
    let allowed = || {
        guard.check(wall(), |current| {
            decision.is_unexpired() && valid_at(current)
        })
    };
    let expected_zone = authority.enrollment.zone;
    let before_placement = placement.before(expected_zone, &allowed)?;
    let operation = OperationKind::Assign {
        expected_worker,
        revision: evidence.owner.revision,
        approval: reference.approval,
        limit: usize::from(
            evidence
                .owner
                .limit
                .intersect(authority.local_limit)
                .concurrent,
        ),
    };
    let result = registry.account_while(
        attempt,
        &reference.item,
        native_time(now)?,
        operation,
        &allowed,
    );
    let receipt = outcome(result, allowed())?;
    let unchanged = placement.unchanged(expected_zone, &before_placement, &allowed);
    placement::finish(receipt, unchanged && allowed(), true)
}

/// Revocation is separately authorized and must work after owner withdrawal.
pub fn revoke(
    registry: &Registry,
    attempt: Attempt,
    reference: &Reference<'_>,
    credentials: Credentials<'_>,
) -> Result<Receipt, Error> {
    attempt.validate().map_err(|_| Error::InvalidRecord)?;
    let decision = authorize(credentials, reference, WorkforceAction::Revoke)?;
    let observed = wall()?;
    let now = native_time(observed)?;
    let guard = LiveGuard::new(observed);
    let allowed = || guard.check(wall(), |_| decision.is_unexpired());
    let result = registry.account_while(
        attempt,
        &reference.item,
        now,
        OperationKind::Revoke,
        &allowed,
    );
    outcome(result, allowed())
}

pub fn receipt(
    registry: &Registry,
    ids: [[u8; 16]; 2],
    reference: &Reference<'_>,
    credentials: Credentials<'_>,
) -> Result<Option<Receipt>, Error> {
    if ids.contains(&[0; 16]) || ids[0] == ids[1] {
        return Err(Error::InvalidRecord);
    }
    let decision = authorize(credentials, reference, WorkforceAction::Receipt)?;
    let guard = LiveGuard::new(wall()?);
    let allowed = || guard.check(wall(), |_| decision.is_unexpired());
    let result = registry
        .receipt_while(ids, &reference.item, &allowed)
        .map_err(|_| Error::Storage)?;
    if !allowed() {
        return Err(Error::Authorization);
    }
    Ok(result)
}

/// Historical readback after an uncertain assignment or revocation. A missing
/// receipt is unresolved and never authorizes resubmission of the mutation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reconciliation {
    Unresolved,
    Recorded,
    Revoked,
}

fn classify_receipt(receipt: Option<Receipt>) -> Reconciliation {
    match receipt {
        None => Reconciliation::Unresolved,
        Some(Receipt::Recorded) => Reconciliation::Recorded,
        Some(Receipt::Revoked) => Reconciliation::Revoked,
    }
}

/// IDs retained by the caller from the original uncertain attempt.
/// This value cannot authenticate its own history.
pub enum OriginalAttempt<'a> {
    Assignment {
        operation: &'a [[u8; 16]; 9],
        placement: &'a [[u8; 16]; 4],
    },
    Revocation {
        operation: &'a [[u8; 16]; 9],
    },
}

/// Caller-retained request IDs for readback, without credentials or authority.
pub enum OriginalAttemptSnapshot {
    Assignment {
        operation: [[u8; 16]; 9],
        placement: [[u8; 16]; 4],
    },
    Revocation {
        operation: [[u8; 16]; 9],
    },
}

impl OriginalAttemptSnapshot {
    /// Capture the IDs before moving a revocation attempt into `revoke`.
    pub fn revocation(attempt: &Attempt) -> Self {
        Self::Revocation {
            operation: attempt.ids,
        }
    }

    pub fn as_original(&self) -> OriginalAttempt<'_> {
        match self {
            Self::Assignment {
                operation,
                placement,
            } => OriginalAttempt::Assignment {
                operation,
                placement,
            },
            Self::Revocation { operation } => OriginalAttempt::Revocation { operation },
        }
    }
}

fn validate_reconciliation_ids(
    ids: &[[u8; 16]; 2],
    original: OriginalAttempt<'_>,
) -> Result<(), Error> {
    let (operation, placement): (&[_], &[_]) = match original {
        OriginalAttempt::Assignment {
            operation,
            placement,
        } => (operation, placement),
        OriginalAttempt::Revocation { operation } => (operation, &[]),
    };
    let all: std::collections::BTreeSet<_> = ids.iter().chain(operation).chain(placement).collect();
    if all.contains(&[0; 16]) || all.len() != ids.len() + operation.len() + placement.len() {
        return Err(Error::InvalidRecord);
    }
    Ok(())
}

/// Uses the same independently authorized read as `receipt`. The result is
/// historical accounting evidence and grants no permission to dispatch work.
/// Readback IDs must be distinct from all retained original attempt IDs.
pub fn reconcile(
    registry: &Registry,
    ids: [[u8; 16]; 2],
    original: OriginalAttempt<'_>,
    reference: &Reference<'_>,
    credentials: Credentials<'_>,
) -> Result<Reconciliation, Error> {
    validate_reconciliation_ids(&ids, original)?;
    receipt(registry, ids, reference, credentials).map(classify_receipt)
}

/// Operation whose uncertain result is being investigated. These values do
/// not submit an operation and must be retained with its original reference.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UncertainOperation {
    Assignment,
    Revocation,
}

/// Historical receipt observations do not identify the request that caused
/// them. An unresolved result never authorizes resubmitting the operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Resolution {
    Unresolved,
    AssignmentRecorded,
    AssignmentRecordedAndRevoked,
    ReceiptRevoked,
}

impl Reconciliation {
    /// Interpret one independently authorized receipt observation in the
    /// context of the original operation. A revoked receipt proves that an
    /// assignment existed, but grants no current authority. A revoked receipt
    /// does not prove that the original uncertain revocation caused it: the
    /// receipt stores no revocation request identity.
    pub fn for_operation(self, operation: UncertainOperation) -> Resolution {
        use Reconciliation::*;
        use Resolution::{AssignmentRecorded, AssignmentRecordedAndRevoked, ReceiptRevoked};
        match (operation, self) {
            (_, Unresolved) | (UncertainOperation::Revocation, Recorded) => Resolution::Unresolved,
            (UncertainOperation::Assignment, Recorded) => AssignmentRecorded,
            (UncertainOperation::Assignment, Revoked) => AssignmentRecordedAndRevoked,
            (UncertainOperation::Revocation, Revoked) => ReceiptRevoked,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reconciliation_ids_are_distinct_from_the_entire_original_attempt() {
        let operation = std::array::from_fn(|i| [i as u8 + 1; 16]);
        let placement = [[10; 16], [11; 16], [12; 16], [13; 16]];
        let assignment = || OriginalAttempt::Assignment {
            operation: &operation,
            placement: &placement,
        };
        let revoke = || OriginalAttempt::Revocation {
            operation: &operation,
        };
        assert_eq!(
            validate_reconciliation_ids(&[[14; 16], [15; 16]], assignment()),
            Ok(())
        );
        assert_eq!(
            validate_reconciliation_ids(&[[14; 16], [15; 16]], revoke()),
            Ok(())
        );
        for id in operation.iter().chain(&placement) {
            assert_eq!(
                validate_reconciliation_ids(&[[14; 16], *id], assignment()),
                Err(Error::InvalidRecord)
            );
        }
        assert_eq!(
            validate_reconciliation_ids(&[[14; 16]; 2], revoke()),
            Err(Error::InvalidRecord)
        );
        assert_eq!(
            validate_reconciliation_ids(&[[0; 16], [14; 16]], revoke()),
            Err(Error::InvalidRecord)
        );
    }
    #[test]
    fn reconciliation_uses_the_original_operation() {
        use Reconciliation::{Recorded, Revoked, Unresolved};
        use Resolution::{AssignmentRecorded, AssignmentRecordedAndRevoked, ReceiptRevoked};
        use UncertainOperation::{Assignment, Revocation};
        for operation in [Assignment, Revocation] {
            assert_eq!(Unresolved.for_operation(operation), Resolution::Unresolved);
        }
        assert_eq!(Recorded.for_operation(Assignment), AssignmentRecorded);
        assert_eq!(
            Revoked.for_operation(Assignment),
            AssignmentRecordedAndRevoked
        );
        assert_eq!(Recorded.for_operation(Revocation), Resolution::Unresolved);
        assert_eq!(Revoked.for_operation(Revocation), ReceiptRevoked);
    }
    #[test]
    fn missing_and_revoked_receipts_never_appear_recorded() {
        assert_eq!(classify_receipt(None), Reconciliation::Unresolved);
        assert_eq!(
            classify_receipt(Some(Receipt::Recorded)),
            Reconciliation::Recorded
        );
        assert_eq!(
            classify_receipt(Some(Receipt::Revoked)),
            Reconciliation::Revoked
        );
    }
    #[test]
    fn native_accounting_time_rejects_overflow() {
        assert_eq!(
            native_time(Duration::from_secs(i64::MAX as u64)),
            Ok(i64::MAX)
        );
        assert_eq!(
            native_time(Duration::from_secs(i64::MAX as u64 + 1)),
            Err(Error::Clock)
        );
    }
    #[test]
    fn revoked_reply_is_unknown_after_a_clock_or_authority_failure() {
        let t = |seconds| Duration::from_secs(seconds);
        for failed in [Ok(t(9)), Err(Error::Clock)] {
            let guard = LiveGuard::new(t(10));
            assert!(!guard.check(failed, |_| true));
            let later = guard.check(Ok(t(11)), |_| true);
            assert_eq!(
                outcome(Ok(Receipt::Revoked), later),
                Err(Error::MutationUnknown)
            );
        }
        let guard = LiveGuard::new(t(10));
        assert!(!guard.check(Ok(t(11)), |_| false));
        assert!(!guard.check(Ok(t(12)), |_| true));
    }
    #[test]
    fn lost_or_expired_reply_needs_readback() {
        assert_eq!(
            outcome(Err(horizon_store::Error::MutationUnknown), true),
            Err(Error::MutationUnknown)
        );
        assert_eq!(
            outcome(Ok(Receipt::Recorded), false),
            Err(Error::MutationUnknown)
        );
        assert_eq!(outcome(Ok(Receipt::Revoked), true), Ok(Receipt::Revoked));
    }
}
