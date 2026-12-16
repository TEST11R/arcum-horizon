//! Same-table mutation and durable receipt for metadata publication.
//! Callers authenticate the signed object before passing its digest here.
use super::{
    encode_operations, ensure_origin, membership_key, mutation, nonce::ReceiptState, read_error,
    row_fields, scoped_key, successor, values, Error, Manifest, Store, Stored, COLUMNS,
};
use horizon_core::catalogue::{AppKey, Name, ServiceKey};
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

/// Reserve two additional changes for the app revision and its receipt.
pub const MAX_FENCED_PUBLICATIONS: usize = 7;

pub struct AppRevision<'a> {
    pub app: &'a AppKey,
    pub revision: i64,
    /// SHA-256 of the exact signed batch envelope.
    pub digest: [u8; 32],
}

pub struct StoredAppRevision {
    app: AppKey,
    origin: std::sync::Arc<()>,
    row: NonZeroU64,
    version: NonZeroU64,
    revision: i64,
}

pub enum RevisionTarget<'a> {
    Create(NonZeroU64),
    Advance(&'a StoredAppRevision),
}

pub struct RevisionWrite<'a> {
    pub target: RevisionTarget<'a>,
    pub receipt_row: NonZeroU64,
    pub revision: &'a AppRevision<'a>,
}

#[derive(Clone, Copy)]
pub struct BatchEntry<'a> {
    pub target: Target<'a>,
    pub nonce_row: NonZeroU64,
    pub publication: &'a Publication<'a>,
    pub manifest: &'a Manifest,
}

/// Each tombstone must come from an exact active row and preserve its manifest.
pub struct WithdrawalEntry<'a> {
    pub current: &'a Stored,
    pub nonce_row: NonZeroU64,
    pub withdrawal: &'a Publication<'a>,
}

impl<'a> WithdrawalEntry<'a> {
    fn as_change(&self) -> BatchEntry<'a> {
        BatchEntry {
            target: Target::Revise(self.current),
            nonce_row: self.nonce_row,
            publication: self.withdrawal,
            manifest: &self.current.manifest,
        }
    }
}

/// Explicit member kinds share one deployment fence and one native commit.
pub enum MixedEntry<'a> {
    Publish(BatchEntry<'a>),
    Withdraw(WithdrawalEntry<'a>),
}

#[derive(Clone, Copy)]
enum BatchEffect {
    Activate,
    Tombstone,
}

impl BatchEffect {
    fn active(self) -> bool {
        match self {
            Self::Activate => true,
            Self::Tombstone => false,
        }
    }
}

type RevisionRecord = (NonZeroU64, NonZeroU64, Vec<Scalar>);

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
        self.commit_batch(request_id, entries, None, |_| BatchEffect::Activate)
    }

    /// Advance a deployment-scoped fence, write its historical receipt,
    /// and apply all explicit updates in one official NSOE transaction.
    pub fn commit_fenced_batch(
        &self,
        request_id: [u8; 16],
        entries: &[BatchEntry<'_>],
        fence: &RevisionWrite<'_>,
    ) -> Result<u64, Error> {
        self.commit_batch(request_id, entries, Some(fence), |_| BatchEffect::Activate)
    }

    /// Tombstone only explicitly named services while advancing the same
    /// deployment fence used by publication. All receipts land atomically.
    pub fn commit_fenced_withdrawals(
        &self,
        request_id: [u8; 16],
        entries: &[WithdrawalEntry<'_>],
        fence: &RevisionWrite<'_>,
    ) -> Result<u64, Error> {
        if !(1..=MAX_FENCED_PUBLICATIONS).contains(&entries.len()) {
            return Err(Error::Rejected);
        }
        let changes: Vec<_> = entries.iter().map(WithdrawalEntry::as_change).collect();
        self.commit_batch(request_id, &changes, Some(fence), |_| {
            BatchEffect::Tombstone
        })
    }

    /// Publish and tombstone distinct services in one fenced commit.
    /// The existing row/proof origin checks, nonce uniqueness and ordered
    /// native CAS apply to the combined set, not independently per kind.
    pub fn commit_fenced_mixed(
        &self,
        request_id: [u8; 16],
        entries: &[MixedEntry<'_>],
        fence: &RevisionWrite<'_>,
    ) -> Result<u64, Error> {
        if !(2..=MAX_FENCED_PUBLICATIONS).contains(&entries.len())
            || !entries
                .iter()
                .any(|entry| matches!(entry, MixedEntry::Publish(_)))
            || !entries
                .iter()
                .any(|entry| matches!(entry, MixedEntry::Withdraw(_)))
        {
            return Err(Error::Rejected);
        }
        let changes: Vec<_> = entries
            .iter()
            .map(|entry| match entry {
                MixedEntry::Publish(entry) => *entry,
                MixedEntry::Withdraw(entry) => entry.as_change(),
            })
            .collect();
        self.commit_batch(request_id, &changes, Some(fence), |i| match &entries[i] {
            MixedEntry::Publish(_) => BatchEffect::Activate,
            MixedEntry::Withdraw(_) => BatchEffect::Tombstone,
        })
    }

    fn commit_batch(
        &self,
        request_id: [u8; 16],
        entries: &[BatchEntry<'_>],
        fence: Option<&RevisionWrite<'_>>,
        effect: impl Fn(usize) -> BatchEffect,
    ) -> Result<u64, Error> {
        let prepared = prepare_batch(&self.tenant, &self.origin, entries)?;
        let scope = membership_key(&self.tenant, &entries[0].publication.service.app)?;
        let pairs: Vec<_> = prepared
            .iter()
            .enumerate()
            .map(|(index, entry)| {
                let active = effect(index).active();
                (
                    row_fields(
                        self.membership_layout,
                        values(
                            &entry.service,
                            entry.entry.publication.revision,
                            entry.entry.manifest,
                            &entry.encoded,
                            active,
                        ),
                        active.then_some(scope.as_str()),
                    ),
                    row_fields(
                        self.membership_layout,
                        receipt_values(&entry.receipt, entry.entry.publication),
                        None,
                    ),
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
        let fence_keys;
        let fence_values;
        if let Some(fence) = fence {
            let (row, version) = prepare_revision(&self.tenant, &self.origin, &prepared, fence)?;
            fence_keys = revision_keys(&self.tenant, fence.revision)?;
            fence_values = (
                row_fields(
                    self.membership_layout,
                    revision_values(&fence_keys.0, fence.revision),
                    None,
                ),
                row_fields(
                    self.membership_layout,
                    revision_values(&fence_keys.1, fence.revision),
                    None,
                ),
            );
            changes.extend(ordered_changes(
                row,
                version,
                fence.receipt_row,
                &fence_values.0,
                &fence_values.1,
            )?);
        }
        changes.sort_unstable_by_key(change_row);
        mutation(
            self.session
                .submit(request_id, &Operation::Commit { changes: &changes }),
        )
    }

    /// Read the current fence as an opaque, session-bound CAS target.
    pub fn read_app_revision(
        &self,
        locate_id: [u8; 16],
        read_id: [u8; 16],
        app: &AppKey,
    ) -> Result<Option<StoredAppRevision>, Error> {
        let key = app_revision_key(&self.tenant, app)?;
        let Some((row, version, values)) = self.read_revision_record(locate_id, read_id, &key)?
        else {
            return Ok(None);
        };
        let (revision, _) = decode_revision(&key, &values)?;
        Ok(Some(StoredAppRevision {
            app: app.clone(),
            origin: self.origin.clone(),
            row,
            version,
            revision,
        }))
    }

    /// Read only the positive revision of the current opt-in batch fence.
    /// No fence is absence, not revision zero or an empty service catalogue.
    /// This is an exact private lookup; it never scans service/receipt rows.
    pub fn read_fenced_revision(
        &self,
        locate_id: [u8; 16],
        read_id: [u8; 16],
        app: &AppKey,
    ) -> Result<Option<i64>, Error> {
        self.read_app_revision(locate_id, read_id, app)
            .map(|stored| stored.map(|row| row.revision))
    }

    /// An immutable historical receipt does not prove that a fence is still
    /// current, and never authorizes mutation or replay.
    pub fn inspect_batch_revision(
        &self,
        locate_id: [u8; 16],
        read_id: [u8; 16],
        revision: &AppRevision<'_>,
    ) -> Result<ReceiptState, Error> {
        let (_, key) = revision_keys(&self.tenant, revision)?;
        let Some((_, _, values)) = self.read_revision_record(locate_id, read_id, &key)? else {
            return Ok(ReceiptState::NotFound);
        };
        let (found, digest) = decode_revision(&key, &values)?;
        if found != revision.revision {
            return Err(Error::Schema);
        }
        Ok(if digest == revision.digest {
            ReceiptState::Exact
        } else {
            ReceiptState::Conflicting
        })
    }

    fn read_revision_record(
        &self,
        locate_id: [u8; 16],
        read_id: [u8; 16],
        key: &str,
    ) -> Result<Option<RevisionRecord>, Error> {
        let Some(row) = self
            .session
            .locate(locate_id, 0, ScalarRef::Text(key))
            .map_err(read_error)?
        else {
            return Ok(None);
        };
        let row = NonZeroU64::new(row).ok_or(Error::UnexpectedReply)?;
        let Outcome::Data { version, bytes } = self
            .session
            .read(read_id, row.get(), &COLUMNS)
            .map_err(read_error)?
        else {
            return Err(Error::UnexpectedReply);
        };
        let version = NonZeroU64::new(version).ok_or(Error::UnexpectedReply)?;
        Ok(Some((
            row,
            version,
            decode_scalars(&bytes).map_err(read_error)?,
        )))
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
        let entry = WithdrawalEntry {
            current,
            nonce_row,
            withdrawal,
        };
        self.commit_batch(request_id, &[entry.as_change()], None, |_| {
            BatchEffect::Tombstone
        })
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

fn prepare_revision(
    tenant: &Name,
    origin: &std::sync::Arc<()>,
    entries: &[PreparedEntry<'_>],
    write: &RevisionWrite<'_>,
) -> Result<(NonZeroU64, Option<NonZeroU64>), Error> {
    if !(1..=MAX_FENCED_PUBLICATIONS).contains(&entries.len()) {
        return Err(Error::Rejected);
    }
    let _ = revision_keys(tenant, write.revision)?;
    if &entries[0].entry.publication.service.app != write.revision.app {
        return Err(Error::Scope);
    }
    let (row, version) = match write.target {
        RevisionTarget::Create(row) => (row, None),
        RevisionTarget::Advance(current) => {
            ensure_origin(origin, &current.origin)?;
            if &current.app != write.revision.app {
                return Err(Error::Scope);
            }
            if current.revision >= write.revision.revision {
                return Err(Error::Rejected);
            }
            (current.row, Some(current.version))
        }
    };
    if row == write.receipt_row
        || entries.iter().any(|entry| {
            [entry.row, entry.entry.nonce_row]
                .iter()
                .any(|&used| used == row || used == write.receipt_row)
        })
    {
        return Err(Error::Rejected);
    }
    Ok((row, version))
}

fn app_revision_key(tenant: &Name, app: &AppKey) -> Result<String, Error> {
    if tenant != &app.zone.tenant {
        return Err(Error::Scope);
    }
    Ok(format!(
        "|batch-revision|{}|{}|{}|{}",
        tenant.as_str(),
        app.zone.zone.as_str(),
        app.app.as_str(),
        app.deployment.as_str(),
    ))
}

fn revision_keys(tenant: &Name, revision: &AppRevision<'_>) -> Result<(String, String), Error> {
    if revision.revision < 1 || revision.digest == [0; 32] {
        return Err(Error::InvalidManifest);
    }
    let key = app_revision_key(tenant, revision.app)?;
    // The fence has a fixed number of fields; receipts add one revision.
    let receipt = format!("{key}|{}", revision.revision);
    Ok((key, receipt))
}

fn revision_values<'a>(key: &'a str, revision: &'a AppRevision<'_>) -> [ScalarRef<'a>; 6] {
    [
        ScalarRef::Text(key),
        ScalarRef::Integer(revision.revision),
        ScalarRef::Integer(0),
        ScalarRef::Bytes(&revision.digest),
        ScalarRef::Integer(0),
        ScalarRef::Boolean(false),
    ]
}

fn decode_revision(key: &str, values: &[Scalar]) -> Result<(i64, [u8; 32]), Error> {
    let [Scalar::Text(found), Scalar::Integer(revision), Scalar::Integer(0), Scalar::Bytes(digest), Scalar::Integer(0), Scalar::Boolean(false)] =
        values
    else {
        return Err(Error::Schema);
    };
    let digest: [u8; 32] = digest.as_slice().try_into().map_err(|_| Error::Schema)?;
    if found != key || *revision < 1 || digest == [0; 32] {
        return Err(Error::Schema);
    }
    Ok((*revision, digest))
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
    fn publication_and_tombstone_encode_distinct_native_active_flags() {
        use horizon_core::advisory::OperationName;
        let manifest = Manifest {
            protocol: horizon_core::catalogue::Protocol::Http,
            operations: BTreeSet::from([OperationName::parse("GET /").unwrap()]),
            max_payload_bytes: 64,
        };
        let encoded = encode_operations(&manifest).unwrap();
        for (effect, expected) in [
            (BatchEffect::Activate, true),
            (BatchEffect::Tombstone, false),
        ] {
            let row = values("key", 2, &manifest, &encoded, effect.active());
            assert!(matches!(row[5], ScalarRef::Boolean(value) if value == expected));
        }
    }

    #[test]
    fn current_revision_requires_exact_marker_key_and_valid_schema() {
        let service = service();
        let tenant = &service.app.zone.tenant;
        let revision = AppRevision {
            app: &service.app,
            revision: 17,
            digest: [8; 32],
        };
        let (key, receipt) = revision_keys(tenant, &revision).unwrap();
        let scalars = |value: &str, revision, digest: Vec<u8>| {
            [
                Scalar::Text(value.to_owned()),
                Scalar::Integer(revision),
                Scalar::Integer(0),
                Scalar::Bytes(digest),
                Scalar::Integer(0),
                Scalar::Boolean(false),
            ]
        };
        assert_eq!(
            decode_revision(&key, &scalars(&key, 17, vec![8; 32])),
            Ok((17, [8; 32]))
        );
        assert_eq!(
            decode_revision(&key, &scalars(&receipt, 17, vec![8; 32])),
            Err(Error::Schema)
        );
        assert_eq!(
            decode_revision(&key, &scalars(&key, 0, vec![8; 32])),
            Err(Error::Schema)
        );
        assert_eq!(
            decode_revision(&key, &scalars(&key, 17, vec![0; 32])),
            Err(Error::Schema)
        );
        assert_eq!(
            decode_revision(&key, &scalars(&key, 17, vec![8; 31])),
            Err(Error::Schema)
        );
        assert_eq!(
            app_revision_key(&Name::parse("other").unwrap(), &service.app),
            Err(Error::Scope)
        );
        let mut other = service.app.clone();
        other.deployment = Name::parse("new").unwrap();
        assert_ne!(app_revision_key(tenant, &other).unwrap(), key);
    }

    #[test]
    fn fence_rejects_rewinds_cross_scope_and_row_conflicts() {
        use horizon_core::advisory::OperationName;
        let key = service();
        let tenant = &key.app.zone.tenant;
        let origin = std::sync::Arc::new(());
        let n = |id| NonZeroU64::new(id).unwrap();
        let item = Publication {
            service: &key,
            revision: 1,
            nonce: [1; 16],
            digest: [2; 32],
        };
        let manifest = Manifest {
            protocol: horizon_core::catalogue::Protocol::Http,
            operations: BTreeSet::from([OperationName::parse("GET /").unwrap()]),
            max_payload_bytes: 64,
        };
        let entries = [BatchEntry {
            target: Target::Create(n(1)),
            nonce_row: n(2),
            publication: &item,
            manifest: &manifest,
        }];
        let prepared = prepare_batch(tenant, &origin, &entries).unwrap();
        let old = StoredAppRevision {
            app: key.app.clone(),
            origin: origin.clone(),
            row: n(3),
            version: n(1),
            revision: 4,
        };
        let revision = AppRevision {
            app: &key.app,
            revision: 5,
            digest: [3; 32],
        };
        let make = |target, receipt_row, revision| RevisionWrite {
            target,
            receipt_row,
            revision,
        };
        let advance = || RevisionTarget::Advance(&old);
        assert_eq!(
            prepare_revision(
                tenant,
                &origin,
                &prepared,
                &make(advance(), n(4), &revision)
            ),
            Ok((n(3), Some(n(1))))
        );
        for id in [1, 2, 3] {
            assert_eq!(
                prepare_revision(
                    tenant,
                    &origin,
                    &prepared,
                    &make(advance(), n(id), &revision)
                ),
                Err(Error::Rejected)
            );
        }
        let rewind = AppRevision {
            revision: 4,
            ..revision
        };
        assert_eq!(
            prepare_revision(tenant, &origin, &prepared, &make(advance(), n(4), &rewind)),
            Err(Error::Rejected)
        );
        let mut other_app = key.app.clone();
        other_app.deployment = Name::parse("other").unwrap();
        let other = AppRevision {
            app: &other_app,
            ..revision
        };
        assert_eq!(
            prepare_revision(
                tenant,
                &origin,
                &prepared,
                &make(RevisionTarget::Create(n(3)), n(4), &other)
            ),
            Err(Error::Scope)
        );
        assert_eq!(
            prepare_revision(
                tenant,
                &std::sync::Arc::new(()),
                &prepared,
                &make(advance(), n(4), &revision)
            ),
            Err(Error::Scope)
        );
        let (fence, receipt) = revision_keys(tenant, &revision).unwrap();
        assert_ne!(fence, receipt);
        assert_ne!(receipt, receipt_key(tenant, &item).unwrap());
        assert_ne!(fence, scoped_key(tenant, &key).unwrap());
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
