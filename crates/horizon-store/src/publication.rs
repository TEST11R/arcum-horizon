//! Same-table mutation and durable receipt for metadata publication.
//! Callers authenticate the signed object before passing its digest here.
use super::{
    encode_operations, ensure_origin, mutation, nonce::ReceiptState, read_error, scoped_key,
    successor, values, Error, Manifest, Store, Stored, COLUMNS,
};
use horizon_core::catalogue::{Name, ServiceKey};
use libssdb::client::{decode_scalars, Change, Operation, Outcome, Scalar, ScalarRef};
use std::{collections::BTreeSet, fmt::Write, num::NonZeroU64};

pub struct Publication<'a> {
    pub service: &'a ServiceKey,
    pub revision: i64,
    pub nonce: [u8; 16],
    /// SHA-256 of the exact signed announcement bytes.
    pub digest: [u8; 32],
}

#[derive(Clone, Copy)]
pub enum Target<'a> {
    Create(NonZeroU64),
    Revise(&'a Stored),
}

/// NSOE Commit accepts at most 16 changes; each publication takes two.
pub const MAX_PUBLICATIONS: usize = 8;

pub struct BatchEntry<'a> {
    pub target: Target<'a>,
    pub nonce_row: NonZeroU64,
    pub publication: &'a Publication<'a>,
    pub manifest: &'a Manifest,
}

struct PreparedEntry<'a> {
    entry: &'a BatchEntry<'a>,
    service: String,
    receipt: String,
    encoded: Vec<u8>,
    row: NonZeroU64,
    version: Option<NonZeroU64>,
}

impl Store {
    /// Atomically insert or revise the service and reserve its app-scoped
    /// nonce. Neither change can land without the other. Never retry an
    /// uncertain result: use the independent receipt read.
    pub fn commit_publication(
        &self,
        request_id: [u8; 16],
        target: Target<'_>,
        nonce_row: NonZeroU64,
        publication: &Publication<'_>,
        manifest: &Manifest,
    ) -> Result<u64, Error> {
        self.commit_publication_batch(
            request_id,
            &[BatchEntry {
                target,
                nonce_row,
                publication,
                manifest,
            }],
        )
    }

    /// Apply an explicit delta of one application's service rows and nonce
    /// receipts using one official NSOE Commit. Omission never withdraws a
    /// service. There is no chunking or retry, including on unknown outcome.
    pub fn commit_publication_batch(
        &self,
        request_id: [u8; 16],
        entries: &[BatchEntry<'_>],
    ) -> Result<u64, Error> {
        let prepared = prepare_batch(&self.tenant, &self.origin, entries)?;
        let pairs: Vec<_> = prepared
            .iter()
            .map(|entry| {
                (
                    values(
                        &entry.service,
                        entry.entry.publication.revision,
                        entry.entry.manifest,
                        &entry.encoded,
                        true,
                    ),
                    receipt_values(&entry.receipt, entry.entry.publication),
                )
            })
            .collect();
        let mut changes = Vec::with_capacity(pairs.len() * 2);
        for (entry, (service, receipt)) in prepared.iter().zip(&pairs) {
            changes.extend(ordered_changes(
                entry.row,
                entry.version,
                entry.entry.nonce_row,
                service,
                receipt,
            )?);
        }
        changes.sort_unstable_by_key(change_row);
        mutation(
            self.session
                .submit(request_id, &Operation::Commit { changes: &changes }),
        )
    }

    /// Atomically tombstone the exact active version and reserve the same
    /// app-wide nonce used by publication. Preserve the stored manifest.
    pub fn commit_withdrawal(
        &self,
        request_id: [u8; 16],
        current: &Stored,
        nonce_row: NonZeroU64,
        withdrawal: &Publication<'_>,
    ) -> Result<u64, Error> {
        let entry = BatchEntry {
            target: Target::Revise(current),
            nonce_row,
            publication: withdrawal,
            manifest: &current.manifest,
        };
        let entries = [entry];
        let prepared = prepare_batch(&self.tenant, &self.origin, &entries)?;
        let [row] = prepared.as_slice() else {
            return Err(Error::Rejected);
        };
        let tombstone = values(
            &row.service,
            withdrawal.revision,
            &current.manifest,
            &row.encoded,
            false,
        );
        let receipt = receipt_values(&row.receipt, withdrawal);
        let changes = ordered_changes(row.row, row.version, nonce_row, &tombstone, &receipt)?;
        mutation(
            self.session
                .submit(request_id, &Operation::Commit { changes: &changes }),
        )
    }

    /// Independent read only. A result does not grant permission to replay
    /// or establish that the service is still active at that revision.
    pub fn inspect_publication(
        &self,
        locate_id: [u8; 16],
        read_id: [u8; 16],
        publication: &Publication<'_>,
    ) -> Result<ReceiptState, Error> {
        let key = receipt_key(&self.tenant, publication)?;
        let Some(row) = self
            .session
            .locate(locate_id, 0, ScalarRef::Text(&key))
            .map_err(read_error)?
        else {
            return Ok(ReceiptState::NotFound);
        };
        let Outcome::Data { version, bytes } = self
            .session
            .read(read_id, row, &COLUMNS)
            .map_err(read_error)?
        else {
            return Err(Error::UnexpectedReply);
        };
        if row == 0 || version == 0 {
            return Err(Error::UnexpectedReply);
        }
        compare_receipt(
            &key,
            publication,
            &decode_scalars(&bytes).map_err(read_error)?,
        )
    }
}

fn prepare_batch<'a>(
    tenant: &Name,
    origin: &std::sync::Arc<()>,
    entries: &'a [BatchEntry<'a>],
) -> Result<Vec<PreparedEntry<'a>>, Error> {
    if !(1..=MAX_PUBLICATIONS).contains(&entries.len()) {
        return Err(Error::Rejected);
    }
    let app = &entries[0].publication.service.app;
    let mut service_keys = BTreeSet::new();
    let mut nonces = BTreeSet::new();
    let mut rows = BTreeSet::new();
    let mut prepared = Vec::with_capacity(entries.len());
    for entry in entries {
        if &entry.publication.service.app != app {
            return Err(Error::Scope);
        }
        let service = scoped_key(tenant, entry.publication.service)?;
        let receipt = receipt_key(tenant, entry.publication)?;
        let encoded = encode_operations(entry.manifest)?;
        let (row, version) = match entry.target {
            Target::Create(row) if entry.publication.revision == 1 => (row, None),
            Target::Create(_) => return Err(Error::Rejected),
            Target::Revise(current) => {
                ensure_origin(origin, &current.origin)?;
                if current.key != *entry.publication.service {
                    return Err(Error::Scope);
                }
                if successor(current.revision, current.active)? != entry.publication.revision {
                    return Err(Error::Rejected);
                }
                (current.row, Some(current.row_version))
            }
        };
        if !service_keys.insert(entry.publication.service.service.as_str())
            || !nonces.insert(entry.publication.nonce)
            || !rows.insert(row)
            || !rows.insert(entry.nonce_row)
        {
            return Err(Error::Rejected);
        }
        prepared.push(PreparedEntry {
            entry,
            service,
            receipt,
            encoded,
            row,
            version,
        });
    }
    Ok(prepared)
}

fn change_row(change: &Change<'_>) -> u64 {
    match change {
        Change::Insert { row, .. } | Change::Update { row, .. } | Change::Remove { row, .. } => {
            *row
        }
    }
}

fn receipt_key(tenant: &Name, publication: &Publication<'_>) -> Result<String, Error> {
    let _ = scoped_key(tenant, publication.service)?;
    if publication.nonce == [0; 16] || publication.digest == [0; 32] || publication.revision < 1 {
        return Err(Error::InvalidManifest);
    }
    let app = &publication.service.app;
    // Only this metadata species starts with '|'; names reject that byte.
    // The service is not part of the key: replay is fenced across an app.
    let mut key = format!(
        "|publication|{}|{}|{}|{}|",
        tenant.as_str(),
        app.zone.zone.as_str(),
        app.app.as_str(),
        app.deployment.as_str()
    );
    for byte in publication.nonce {
        write!(key, "{byte:02x}").map_err(|_| Error::InvalidManifest)?;
    }
    Ok(key)
}

fn receipt_values<'a>(key: &'a str, entry: &'a Publication<'_>) -> [ScalarRef<'a>; 6] {
    [
        ScalarRef::Text(key),
        ScalarRef::Integer(entry.revision),
        ScalarRef::Integer(0),
        ScalarRef::Bytes(&entry.digest),
        ScalarRef::Integer(0),
        ScalarRef::Boolean(false),
    ]
}

fn compare_receipt(
    key: &str,
    entry: &Publication<'_>,
    values: &[Scalar],
) -> Result<ReceiptState, Error> {
    let [Scalar::Text(found), Scalar::Integer(revision), Scalar::Integer(0), Scalar::Bytes(digest), Scalar::Integer(0), Scalar::Boolean(false)] =
        values
    else {
        return Err(Error::Schema);
    };
    if found != key || *revision < 1 || digest.len() != 32 || digest.iter().all(|byte| *byte == 0) {
        return Err(Error::Schema);
    }
    if *revision == entry.revision && digest.as_slice() == entry.digest {
        Ok(ReceiptState::Exact)
    } else {
        Ok(ReceiptState::Conflicting)
    }
}

fn ordered_changes<'a>(
    service_row: NonZeroU64,
    version: Option<NonZeroU64>,
    nonce_row: NonZeroU64,
    service: &'a [ScalarRef<'a>],
    receipt: &'a [ScalarRef<'a>],
) -> Result<[Change<'a>; 2], Error> {
    if service_row == nonce_row {
        return Err(Error::Rejected);
    }
    let change = match version {
        Some(version) => Change::Update {
            row: service_row.get(),
            version: version.get(),
            values: service,
        },
        None => Change::Insert {
            row: service_row.get(),
            values: service,
        },
    };
    let record = Change::Insert {
        row: nonce_row.get(),
        values: receipt,
    };
    Ok(if service_row < nonce_row {
        [change, record]
    } else {
        [record, change]
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use horizon_core::catalogue::{AppKey, ZoneKey};

    fn service() -> ServiceKey {
        let name = |n| Name::parse(n).unwrap();
        ServiceKey {
            app: AppKey {
                zone: ZoneKey {
                    tenant: name("owner"),
                    zone: name("EU1"),
                },
                app: name("shop"),
                deployment: name("one"),
            },
            service: name("items"),
        }
    }

    #[test]
    fn batch_precheck_rejects_duplicate_rows_nonces_and_other_apps() {
        use horizon_core::advisory::OperationName;
        let first_key = service();
        let mut second_key = first_key.clone();
        second_key.service = Name::parse("notes").unwrap();
        let mut outside_key = second_key.clone();
        outside_key.app.app = Name::parse("other").unwrap();
        let tenant = &first_key.app.zone.tenant;
        let a = Publication {
            service: &first_key,
            revision: 1,
            nonce: [1; 16],
            digest: [2; 32],
        };
        let b = Publication {
            service: &second_key,
            nonce: [2; 16],
            ..a
        };
        let repeated = Publication {
            nonce: a.nonce,
            ..b
        };
        let outside = Publication {
            service: &outside_key,
            ..b
        };
        let origin = std::sync::Arc::new(());
        let manifest = Manifest {
            protocol: horizon_core::catalogue::Protocol::Http,
            operations: BTreeSet::from([OperationName::parse("GET /").unwrap()]),
            max_payload_bytes: 64,
        };
        let row = |n| NonZeroU64::new(n).unwrap();
        let item = |publication, service, receipt| BatchEntry {
            target: Target::Create(row(service)),
            nonce_row: row(receipt),
            publication,
            manifest: &manifest,
        };
        assert!(prepare_batch(tenant, &origin, &[item(&a, 4, 1), item(&b, 3, 2)]).is_ok());
        assert!(matches!(
            prepare_batch(tenant, &origin, &[item(&a, 4, 1), item(&repeated, 3, 2)]),
            Err(Error::Rejected)
        ));
        assert!(matches!(
            prepare_batch(tenant, &origin, &[item(&a, 4, 1), item(&b, 3, 4)]),
            Err(Error::Rejected)
        ));
        assert!(matches!(
            prepare_batch(tenant, &origin, &[item(&a, 4, 1), item(&outside, 3, 2)]),
            Err(Error::Scope)
        ));
        assert!(matches!(
            prepare_batch(tenant, &origin, &[]),
            Err(Error::Rejected)
        ));
    }

    #[test]
    fn nonce_keys_are_app_scoped_and_disjoint_from_service_keys() {
        let service = service();
        let mut other = service.clone();
        other.service = Name::parse("notes").unwrap();
        let tenant = &service.app.zone.tenant;
        let first = Publication {
            service: &service,
            revision: 1,
            nonce: [1; 16],
            digest: [2; 32],
        };
        let alias = Publication {
            service: &other,
            ..first
        };
        assert_eq!(receipt_key(tenant, &first), receipt_key(tenant, &alias));
        assert_ne!(receipt_key(tenant, &first), scoped_key(tenant, &service));
        let other_app = ServiceKey {
            app: AppKey {
                app: Name::parse("other").unwrap(),
                ..service.app.clone()
            },
            service: service.service.clone(),
        };
        assert_ne!(
            receipt_key(tenant, &first),
            receipt_key(
                tenant,
                &Publication {
                    service: &other_app,
                    ..first
                }
            )
        );
        assert_eq!(
            receipt_key(&Name::parse("foreign").unwrap(), &first),
            Err(Error::Scope)
        );
    }

    #[test]
    fn changes_are_strictly_ordered_and_receipt_conflicts_fail_closed() {
        let service = service();
        let entry = Publication {
            service: &service,
            revision: 1,
            nonce: [1; 16],
            digest: [2; 32],
        };
        let key = receipt_key(&service.app.zone.tenant, &entry).unwrap();
        let one = NonZeroU64::MIN;
        let two = NonZeroU64::new(2).unwrap();
        let row = receipt_values(&key, &entry);
        assert!(matches!(
            ordered_changes(two, Some(one), one, &row, &row).unwrap(),
            [
                Change::Insert { row: 1, .. },
                Change::Update {
                    row: 2,
                    version: 1,
                    ..
                }
            ]
        ));
        assert!(matches!(
            ordered_changes(one, None, two, &row, &row).unwrap(),
            [Change::Insert { row: 1, .. }, Change::Insert { row: 2, .. }]
        ));
        assert_eq!(
            ordered_changes(one, None, one, &row, &row),
            Err(Error::Rejected)
        );
        let mut record = [
            Scalar::Text(key.clone()),
            Scalar::Integer(1),
            Scalar::Integer(0),
            Scalar::Bytes(vec![2; 32]),
            Scalar::Integer(0),
            Scalar::Boolean(false),
        ];
        assert_eq!(
            compare_receipt(&key, &entry, &record),
            Ok(ReceiptState::Exact)
        );
        record[3] = Scalar::Bytes(vec![3; 32]);
        assert_eq!(
            compare_receipt(&key, &entry, &record),
            Ok(ReceiptState::Conflicting)
        );
        record[2] = Scalar::Integer(1);
        assert_eq!(compare_receipt(&key, &entry, &record), Err(Error::Schema));
    }
}
