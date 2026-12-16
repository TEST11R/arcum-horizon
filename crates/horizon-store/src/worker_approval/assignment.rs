//! Operator-only lease accounting. Capacity and receipts are in the same
//! private table as approvals so a native Commit fences the whole change.
//! A receipt records accounting history only, never current execution rights.
use super::*;
use libssdb::client::Change;
use sha2::{Digest, Sha256};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Receipt {
    Recorded,
    Revoked,
}

/// Identity is permanent for this tenant, zone and worker. The commitment
/// binds the owner approval, request budget, principal, lease and deadline.
pub struct Assignment<'a> {
    pub scope: &'a Scope,
    pub lease: &'a Name,
    pub commitment: [u8; 32],
    pub expires: i64,
}

/// Separate pairs for approval, receipt, occupancy and worker, then one write ID.
/// Callers must allocate fresh IDs even for operations that stop early.
pub struct Attempt {
    pub ids: [[u8; 16]; 9],
    pub new_capacity_row: NonZeroU64,
    pub new_receipt_row: NonZeroU64,
}

impl Attempt {
    pub fn validate(&self) -> Result<(), Error> {
        if self.new_capacity_row == self.new_receipt_row
            || self.ids.contains(&[0; 16])
            || self
                .ids
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                != self.ids.len()
        {
            return Err(Error::Rejected);
        }
        Ok(())
    }
}

#[derive(Debug, Eq, PartialEq)]
struct Slot {
    lease: [u8; 32],
    workload: [u8; 32],
    expires: i64,
}

struct Keys {
    capacity: String,
    receipt: String,
    workload: [u8; 32],
}

fn keys(tenant: &Name, item: &Assignment<'_>) -> Result<Keys, Error> {
    key(tenant, item.scope)?;
    if item.commitment == [0; 32] || item.expires <= 0 {
        return Err(Error::InvalidManifest);
    }
    let s = item.scope;
    let worker = format!(
        "{}|{}|{}",
        tenant.as_str(),
        s.app.zone.zone.as_str(),
        s.worker.as_str()
    );
    let workload = format!(
        "{}|{}|{}",
        s.app.app.as_str(),
        s.app.deployment.as_str(),
        s.workload.legacy_label()
    );
    Ok(Keys {
        capacity: format!("|capacity|{worker}"),
        receipt: format!("|lease|{worker}|{}", item.lease.as_str()),
        workload: Sha256::digest(workload.as_bytes()).into(),
    })
}

fn slots(bytes: &[u8]) -> Result<Vec<Slot>, Error> {
    let (entries, tail) = bytes.as_chunks::<72>();
    if !tail.is_empty() || entries.len() > 3 {
        return Err(Error::Schema);
    }
    let mut result = Vec::new();
    for entry in entries {
        let slot = Slot {
            lease: entry[..32].try_into().unwrap(),
            workload: entry[32..64].try_into().unwrap(),
            expires: i64::from_be_bytes(entry[64..].try_into().unwrap()),
        };
        if slot.expires <= 0
            || slot.lease == [0; 32]
            || slot.workload == [0; 32]
            || result
                .iter()
                .any(|s: &Slot| s.lease == slot.lease || s.workload == slot.workload)
        {
            return Err(Error::Schema);
        }
        result.push(slot);
    }
    Ok(result)
}

fn transition(
    mut current: Vec<Slot>,
    next: Slot,
    now: i64,
    limit: Option<usize>,
) -> Result<Vec<u8>, Error> {
    if now <= 0 {
        return Err(Error::Rejected);
    }
    if let Some(max) = limit {
        current.retain(|s| s.expires > now);
        if next.expires <= now
            || current.len() >= max.min(3)
            || current
                .iter()
                .any(|s| s.workload == next.workload || s.lease == next.lease)
        {
            return Err(Error::Rejected);
        }
        current.push(next);
    } else if let Some(i) = current.iter().position(|s| s.lease == next.lease) {
        if current[i] != next {
            return Err(Error::Scope);
        }
        current.remove(i);
    } else if next.expires > now {
        return Err(Error::Schema);
    }
    let mut bytes = Vec::with_capacity(current.len() * 72);
    for s in current {
        bytes.extend(s.lease);
        bytes.extend(s.workload);
        bytes.extend(s.expires.to_be_bytes());
    }
    Ok(bytes)
}

fn receipt(values: &[Scalar], item: &Assignment<'_>) -> Result<Receipt, Error> {
    let [Scalar::Text(_), Scalar::Integer(expires), Scalar::Bytes(digest), Scalar::Boolean(revoked)] =
        values
    else {
        return Err(Error::Schema);
    };
    if *expires != item.expires || digest.as_slice() != item.commitment {
        return Err(Error::Scope);
    }
    Ok(if *revoked {
        Receipt::Revoked
    } else {
        Receipt::Recorded
    })
}

/// Return an existing result only for the same logical operation.
/// A recorded assignment still requires an active approval check.
fn previous_result(assign: bool, prior: Option<Receipt>) -> Result<Option<Receipt>, Error> {
    match (assign, prior) {
        (true, Some(Receipt::Revoked)) => Err(Error::Withdrawn),
        (false, None) => Err(Error::Rejected),
        (true, Some(Receipt::Recorded)) | (false, Some(Receipt::Revoked)) => Ok(prior),
        _ => Ok(None),
    }
}

fn attempt_time(now: i64, expires: i64, assigning: bool) -> Result<(), Error> {
    if now <= 0 || (assigning && expires <= now) {
        return Err(Error::Rejected);
    }
    Ok(())
}

fn confirm_active_duplicate(current: &[Slot], requested: &Slot) -> Result<Receipt, Error> {
    if current.iter().any(|slot| slot == requested) {
        Ok(Receipt::Recorded)
    } else {
        Err(Error::Schema)
    }
}

impl Registry {
    pub fn receipt_while(
        &self,
        ids: [[u8; 16]; 2],
        item: &Assignment<'_>,
        allowed: &dyn Fn() -> bool,
    ) -> Result<Option<Receipt>, Error> {
        let k = keys(&self.tenant, item)?;
        self.lookup(ids, &k.receipt, allowed)?
            .map(|(_, _, v)| receipt(&v, item))
            .transpose()
    }

    /// Assignment requires the exact active approval and its current native
    /// row version. Revocation must remain possible after owner withdrawal.
    /// A lost response is never retried. Reconcile using receipt_while.
    pub fn account_while(
        &self,
        attempt: Attempt,
        item: &Assignment<'_>,
        now: i64,
        operation: OperationKind,
        allowed: &dyn Fn() -> bool,
    ) -> Result<Receipt, Error> {
        attempt.validate()?;
        let assigning = matches!(operation, OperationKind::Assign { .. });
        attempt_time(now, item.expires, assigning)?;
        let ids = attempt.ids;
        let k = keys(&self.tenant, item)?;
        let existing = self.lookup([ids[2], ids[3]], &k.receipt, allowed)?;
        let prior = existing
            .as_ref()
            .map(|(_, _, v)| receipt(v, item))
            .transpose()?;
        let duplicate = previous_result(assigning, prior)?;
        let (fence, worker, limit) = match operation {
            OperationKind::Assign {
                revision,
                approval,
                limit,
                expected_worker,
            } => {
                let f = self
                    .read_while([ids[0], ids[1]], item.scope, allowed)?
                    .ok_or(Error::Rejected)?;
                if !f.matches_active(revision, &approval) {
                    return Err(Error::Rejected);
                }
                let enrolled = self
                    .worker_while(
                        [ids[6], ids[7]],
                        &item.scope.app.zone,
                        &item.scope.worker,
                        allowed,
                    )?
                    .ok_or(Error::Rejected)?;
                if !enrolled.matches(expected_worker) {
                    return Err(Error::Rejected);
                }
                (Some(f), Some(enrolled), Some(limit))
            }
            OperationKind::Revoke => (None, None, None),
        };
        if duplicate == Some(Receipt::Revoked) {
            return if allowed() {
                Ok(Receipt::Revoked)
            } else {
                Err(Error::Rejected)
            };
        }
        let capacity = self.lookup([ids[4], ids[5]], &k.capacity, allowed)?;
        let (row, version, revision, current) = match capacity {
            Some((row, version, values)) => {
                let [_, Scalar::Integer(r), Scalar::Bytes(b), Scalar::Boolean(false)] =
                    values.as_slice()
                else {
                    return Err(Error::Schema);
                };
                if *r < 1 {
                    return Err(Error::Schema);
                }
                (
                    row,
                    Some(version),
                    r.checked_add(1).ok_or(Error::Schema)?,
                    slots(b)?,
                )
            }
            None if limit.is_some() && duplicate.is_none() => {
                (attempt.new_capacity_row, None, 1, Vec::new())
            }
            None => return Err(Error::Schema),
        };
        let requested = Slot {
            lease: item.commitment,
            workload: k.workload,
            expires: item.expires,
        };
        if duplicate == Some(Receipt::Recorded) {
            if !allowed() {
                return Err(Error::Rejected);
            }
            return confirm_active_duplicate(&current, &requested);
        }
        let bytes = transition(current, requested, now, limit)?;
        let occupancy = [
            ScalarRef::Text(&k.capacity),
            ScalarRef::Integer(revision),
            ScalarRef::Bytes(&bytes),
            ScalarRef::Boolean(false),
        ];
        let revoked = limit.is_none();
        let record = values(&k.receipt, item.expires, &item.commitment, revoked);
        let mut changes = vec![
            match version {
                Some(version) => Change::Update {
                    row: row.get(),
                    version,
                    values: &occupancy,
                },
                None => Change::Insert {
                    row: row.get(),
                    values: &occupancy,
                },
            },
            match existing {
                Some((row, version, _)) => Change::Update {
                    row: row.get(),
                    version,
                    values: &record,
                },
                None => Change::Insert {
                    row: attempt.new_receipt_row.get(),
                    values: &record,
                },
            },
        ];
        let checked;
        if let Some(ref f) = fence {
            checked = values(&f.key, f.revision, &f.digest, false);
            changes.push(Change::Update {
                row: f.row.get(),
                version: f.version.get(),
                values: &checked,
            });
        }
        let worker_bytes;
        let worker_values;
        if let Some(ref w) = worker {
            worker_bytes = w.bytes();
            worker_values = w.unchanged(&worker_bytes);
            changes.push(Change::Update {
                row: w.row.get(),
                version: w.version,
                values: &worker_values,
            });
        }
        let order = |c: &Change<'_>| match c {
            Change::Insert { row, .. }
            | Change::Update { row, .. }
            | Change::Remove { row, .. } => *row,
        };
        changes.sort_by_key(order);
        if changes.windows(2).any(|p| order(&p[0]) == order(&p[1])) || !allowed() {
            return Err(Error::Rejected);
        }
        mutation(
            self.session
                .submit(ids[8], &Operation::Commit { changes: &changes }),
        )?;
        Ok(if revoked {
            Receipt::Revoked
        } else {
            Receipt::Recorded
        })
    }
}

pub enum OperationKind {
    Assign {
        revision: u64,
        approval: [u8; 32],
        limit: usize,
        expected_worker: worker::ExpectedWorker,
    },
    Revoke,
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn idempotency_keeps_revocation_terminal_and_refuses_unrelated_receipts() {
        use Receipt::*;
        assert_eq!(previous_result(true, None), Ok(None));
        assert_eq!(previous_result(true, Some(Recorded)), Ok(Some(Recorded)));
        assert_eq!(previous_result(true, Some(Revoked)), Err(Error::Withdrawn));
        assert_eq!(previous_result(false, None), Err(Error::Rejected));
        assert_eq!(previous_result(false, Some(Recorded)), Ok(None));
        assert_eq!(previous_result(false, Some(Revoked)), Ok(Some(Revoked)));
        use horizon_core::{
            catalogue::{AppKey, ZoneKey},
            workforce::Workload,
        };
        let name = |s: &str| Name::parse(s).unwrap();
        let scope = Scope {
            app: AppKey {
                zone: ZoneKey {
                    tenant: name("tenant"),
                    zone: name("zone"),
                },
                app: name("app"),
                deployment: name("one"),
            },
            worker: name("worker"),
            workload: Workload::Request,
            capability: name("read"),
            package: [1; 32],
            external: false,
        };
        let item = Assignment {
            scope: &scope,
            lease: &name("lease"),
            commitment: [2; 32],
            expires: 200,
        };
        let k = keys(&name("tenant"), &item).unwrap();
        let mut values = [
            Scalar::Text(k.receipt),
            Scalar::Integer(200),
            Scalar::Bytes(vec![2; 32]),
            Scalar::Boolean(false),
        ];
        assert_eq!(receipt(&values, &item), Ok(Recorded));
        values[3] = Scalar::Boolean(true);
        assert_eq!(receipt(&values, &item), Ok(Revoked));
        values[1] = Scalar::Integer(199);
        assert_eq!(receipt(&values, &item), Err(Error::Scope));
        values[1] = Scalar::Integer(200);
        values[2] = Scalar::Bytes(vec![3; 32]);
        assert_eq!(receipt(&values, &item), Err(Error::Scope));
    }

    #[test]
    fn capacity_and_receipt_keys_are_isolated_across_workforce_scopes() {
        use horizon_core::{
            catalogue::{AppKey, ZoneKey},
            workforce::Workload,
        };
        let n = |s| Name::parse(s).unwrap();
        let scope = Scope {
            app: AppKey {
                zone: ZoneKey {
                    tenant: n("tenant"),
                    zone: n("zone"),
                },
                app: n("app"),
                deployment: n("deployment"),
            },
            worker: n("worker"),
            workload: Workload::Request,
            capability: n("read"),
            package: [1; 32],
            external: false,
        };
        let lease = n("lease");
        let make = |scope: &Scope| {
            let item = Assignment {
                scope,
                lease: &lease,
                commitment: [2; 32],
                expires: 200,
            };
            keys(&scope.app.zone.tenant, &item).unwrap()
        };
        let base = make(&scope);
        let mut changed = scope.clone();
        changed.app.zone.tenant = n("other-tenant");
        let other_tenant = make(&changed);
        assert_ne!(base.capacity, other_tenant.capacity);
        assert_ne!(base.receipt, other_tenant.receipt);
        let item = Assignment {
            scope: &changed,
            lease: &lease,
            commitment: [2; 32],
            expires: 200,
        };
        assert!(matches!(
            keys(&scope.app.zone.tenant, &item),
            Err(Error::Scope)
        ));
        for field in 0..2 {
            let mut changed = scope.clone();
            if field == 0 {
                changed.app.zone.zone = n("other-zone");
            } else {
                changed.worker = n("other-worker");
            }
            let other = make(&changed);
            assert_ne!(base.capacity, other.capacity);
            assert_ne!(base.receipt, other.receipt);
        }
        for field in 0..3 {
            let mut changed = scope.clone();
            match field {
                0 => changed.app.app = n("other-app"),
                1 => changed.app.deployment = n("other-deployment"),
                _ => changed.workload = Workload::Streaming,
            }
            let other = make(&changed);
            // Capacity and lease identity belong to the same worker, while
            // occupancy separately distinguishes application and workload.
            assert_eq!(base.capacity, other.capacity);
            assert_eq!(base.receipt, other.receipt);
            assert_ne!(base.workload, other.workload);
        }
    }

    fn slot(i: u8) -> Slot {
        Slot {
            lease: [i; 32],
            workload: [i; 32],
            expires: 200,
        }
    }
    #[test]
    fn existing_receipt_cannot_mask_expiration_or_missing_capacity() {
        assert_eq!(attempt_time(199, 200, true), Ok(()));
        assert_eq!(attempt_time(200, 200, true), Err(Error::Rejected));
        assert_eq!(attempt_time(200, 200, false), Ok(()));
        assert_eq!(attempt_time(0, 200, false), Err(Error::Rejected));
        assert_eq!(
            confirm_active_duplicate(&[slot(1)], &slot(1)),
            Ok(Receipt::Recorded)
        );
        assert_eq!(
            confirm_active_duplicate(&[slot(2)], &slot(1)),
            Err(Error::Schema)
        );
        assert_eq!(confirm_active_duplicate(&[], &slot(1)), Err(Error::Schema));
        let mut changed = slot(1);
        changed.expires += 1;
        assert_eq!(
            confirm_active_duplicate(&[changed], &slot(1)),
            Err(Error::Schema)
        );
    }
    #[test]
    fn strict_slot_codec_and_concurrent_limits() {
        let one = transition(Vec::new(), slot(1), 100, Some(3)).unwrap();
        assert_eq!(slots(&one).unwrap(), vec![slot(1)]);
        assert!(slots(&one[..71]).is_err());
        assert!(slots(&[0; 72]).is_err());
        assert!(slots(&one.repeat(2)).is_err());
        assert!(slots(&one.repeat(4)).is_err());
        assert!(transition(slots(&one).unwrap(), slot(2), 100, Some(1)).is_err());
        assert!(transition(vec![slot(1), slot(2), slot(3)], slot(4), 100, Some(8)).is_err());
        let mut duplicate = slot(2);
        duplicate.workload = [1; 32];
        assert!(transition(vec![slot(1)], duplicate, 100, Some(3)).is_err());
        assert!(transition(Vec::new(), slot(1), 200, Some(1)).is_err());
    }
    #[test]
    fn revocation_never_frees_a_replacement() {
        let mut second = slot(2);
        second.expires = 300;
        let refreshed = transition(vec![slot(1)], second, 200, Some(1)).unwrap();
        assert_eq!(
            transition(slots(&refreshed).unwrap(), slot(1), 200, None).unwrap(),
            refreshed
        );
        assert!(transition(Vec::new(), slot(1), 199, None).is_err());
        assert!(transition(vec![slot(1)], slot(1), 150, None)
            .unwrap()
            .is_empty());
    }
    #[test]
    fn reject_reused_ids_before_native_work() {
        let mut attempt = Attempt {
            ids: std::array::from_fn(|i| [i as u8 + 1; 16]),
            new_capacity_row: NonZeroU64::MIN,
            new_receipt_row: NonZeroU64::new(2).unwrap(),
        };
        assert!(attempt.validate().is_ok());
        attempt.ids[8] = attempt.ids[0];
        assert!(attempt.validate().is_err());
        attempt.ids[8] = [0; 16];
        assert!(attempt.validate().is_err());
        attempt.ids[8] = [9; 16];
        attempt.new_receipt_row = attempt.new_capacity_row;
        assert!(attempt.validate().is_err());
    }
}
