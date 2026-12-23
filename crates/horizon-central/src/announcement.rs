//! Authenticated, metadata-only publication into the existing native catalogue.
//! This is not a listener, ANP frame, route ticket or execution grant.
use crate::{auth_error, fresh_ids, Catalogue, ReadError};
use horizon_auth::{Proofs, PublishDecision, WithdrawDecision};
use horizon_core::catalogue::{AppKey, Name, Protocol, ServiceKey};
pub use horizon_store::nonce::ReceiptState;
use horizon_store::{
    publication::{
        BatchEntry, Publication, RevisionTarget, RevisionWrite, Target, MAX_FENCED_PUBLICATIONS,
        MAX_PUBLICATIONS,
    },
    Manifest,
};
use ring::{
    digest::{digest, SHA256},
    signature::{UnparsedPublicKey, ED25519},
};
use std::{
    collections::BTreeSet,
    num::NonZeroU64,
    time::{SystemTime, UNIX_EPOCH},
};

#[path = "announcement_batch.rs"]
mod batch_envelope;
pub use batch_envelope::BatchEnvelope;

#[path = "announcement_mixed.rs"]
mod mixed_delta;
pub use mixed_delta::MixedBatchItem;

#[path = "announcement_withdrawal_batch.rs"]
mod withdrawal_batch;
pub use withdrawal_batch::WithdrawalBatchItem;

#[path = "announcement_withdrawal.rs"]
mod withdrawal;
pub use withdrawal::Withdrawal;

const DOMAIN: &[u8; 8] = b"HZPUB001";
const MAX_AGE: u64 = 45;
const CLOCK_SKEW: u64 = 5;

#[derive(Debug, Eq, PartialEq)]
pub enum Error {
    Denied,
    Unavailable,
    RevisionConflict,
    MutationUnknown,
    ReceiptUnconfirmed,
}

/// Supplied only from Central's trusted app enrolment configuration.
pub struct PublisherBinding {
    pub app: AppKey,
    pub principal: Name,
    pub signing_key: [u8; 32],
}

pub struct Announcement<'a> {
    pub key: &'a ServiceKey,
    pub manifest: &'a Manifest,
    pub revision: i64,
    pub issued_at: u64,
    pub expires_at: u64,
    pub nonce: [u8; 16],
}

/// A metadata commit acknowledged by the engine and independently checked
/// by exact receipt readback. Not an authorization to take another action.
#[derive(Debug, Eq, PartialEq)]
pub struct Committed {
    pub revision: i64,
    pub generation: u64,
}

/// Trusted allocator inputs; neither row ID is chosen by a publisher.
pub struct PublicationRows {
    pub create_service: Option<NonZeroU64>,
    pub receipt: NonZeroU64,
}

/// Each signed entry requires its own exact publish decision.
pub struct BatchItem<'a> {
    pub announcement: &'a Announcement<'a>,
    pub signature: &'a [u8; 64],
    pub proofs: Proofs<'a>,
    pub rows: PublicationRows,
}

/// Signed envelope and allocator rows for the optional deployment fence.
pub struct FencedBatch<'a> {
    pub envelope: &'a BatchEnvelope<'a>,
    pub signature: &'a [u8; 64],
    pub create_revision: Option<NonZeroU64>,
    pub revision_receipt: NonZeroU64,
}

#[derive(Debug, Eq, PartialEq)]
pub struct BatchCommitted {
    pub entries: usize,
    pub generation: u64,
}

impl Announcement<'_> {
    /// Deterministic bytes for a detached local publication signature. This
    /// is a typed artifact, not the historical JSON transport or a listener.
    pub fn signing_bytes(&self, principal: &Name) -> Result<Vec<u8>, Error> {
        if self.revision < 1
            || self.nonce == [0; 16]
            || self.issued_at == 0
            || !self
                .expires_at
                .checked_sub(self.issued_at)
                .is_some_and(|d| (1..=MAX_AGE).contains(&d))
            || !(64..=65_536).contains(&self.manifest.max_payload_bytes)
            || !(1..=16).contains(&self.manifest.operations.len())
        {
            return Err(Error::Denied);
        }
        let mut bytes = Vec::from(*DOMAIN);
        let app = &self.key.app;
        for name in [
            &app.zone.tenant,
            &app.zone.zone,
            &app.app,
            &app.deployment,
            &self.key.service,
            principal,
        ] {
            field(&mut bytes, name.as_str())?;
        }
        bytes.extend_from_slice(&self.revision.to_be_bytes());
        bytes.extend_from_slice(&self.issued_at.to_be_bytes());
        bytes.extend_from_slice(&self.expires_at.to_be_bytes());
        bytes.extend_from_slice(&self.nonce);
        bytes.push(match self.manifest.protocol {
            Protocol::Http => 1,
            Protocol::Mcp => 2,
            Protocol::Custom => 3,
        });
        bytes.extend_from_slice(&self.manifest.max_payload_bytes.to_be_bytes());
        bytes.push(self.manifest.operations.len() as u8);
        for operation in &self.manifest.operations {
            field(&mut bytes, operation.as_str())?;
        }
        Ok(bytes)
    }

    fn live_at(&self, now: u64) -> bool {
        now >= self.issued_at.saturating_sub(CLOCK_SKEW) && now < self.expires_at
    }

    fn verify(
        &self,
        tenant: &Name,
        publisher: &PublisherBinding,
        signature: &[u8; 64],
        now: u64,
    ) -> Result<Publication<'_>, Error> {
        if !self.live_at(now) {
            return Err(Error::Denied);
        }
        self.verify_signed(tenant, publisher, signature)
    }

    fn verify_signed(
        &self,
        tenant: &Name,
        publisher: &PublisherBinding,
        signature: &[u8; 64],
    ) -> Result<Publication<'_>, Error> {
        if &self.key.app.zone.tenant != tenant
            || self.key.app != publisher.app
            || publisher.signing_key == [0; 32]
        {
            return Err(Error::Denied);
        }
        let bytes = self.signing_bytes(&publisher.principal)?;
        UnparsedPublicKey::new(&ED25519, publisher.signing_key)
            .verify(&bytes, signature)
            .map_err(|_| Error::Denied)?;
        let digest = digest(&SHA256, &bytes)
            .as_ref()
            .try_into()
            .map_err(|_| Error::Unavailable)?;
        Ok(Publication {
            service: self.key,
            revision: self.revision,
            nonce: self.nonce,
            digest,
        })
    }
}

impl Catalogue {
    /// Commit the service row and app-scoped nonce together. Unknown writes
    /// and unconfirmed receipts are never turned into automatic retries.
    pub fn publish_metadata(
        &self,
        publisher: &PublisherBinding,
        token: &str,
        proofs: Proofs<'_>,
        announcement: &Announcement<'_>,
        signature: &[u8; 64],
        rows: PublicationRows,
    ) -> Result<Committed, Error> {
        let publication = announcement.verify(&self.tenant, publisher, signature, now()?)?;
        if (announcement.revision == 1) != rows.create_service.is_some()
            || rows.create_service == Some(rows.receipt)
        {
            return Err(Error::RevisionConflict);
        }
        let decision = self.authorize_publication(publisher, token, proofs, announcement.key)?;
        let current = || Ok(decision.is_unexpired() && announcement.live_at(now()?));
        require_live(current)?;
        let [locate, read, submit, find_receipt, read_receipt] = publication_ids()?;
        let current_row = if rows.create_service.is_none() {
            let row = self
                .store
                .read(locate, read, announcement.key)
                .map_err(storage_error)?;
            Some(
                row.filter(|stored| {
                    stored.active() && is_next(stored.revision(), announcement.revision)
                })
                .ok_or(Error::RevisionConflict)?,
            )
        } else {
            None
        };
        let target = match (rows.create_service, current_row.as_ref()) {
            (Some(row), None) => Target::Create(row),
            (None, Some(row)) => Target::Revise(row),
            _ => return Err(Error::RevisionConflict),
        };
        require_live(current)?;
        let generation = self
            .store
            .commit_publication(
                submit,
                target,
                rows.receipt,
                &publication,
                announcement.manifest,
            )
            .map_err(storage_error)?;
        confirm_receipt(
            self.store
                .inspect_publication(find_receipt, read_receipt, &publication),
            generation,
            announcement.revision,
        )
    }

    /// Publish a bounded, explicit same-app delta. All entries must verify
    /// and hold current individual publish decisions at submission. There is
    /// one native commit; a failed receipt read does not permit resubmission.
    pub fn publish_metadata_batch(
        &self,
        publisher: &PublisherBinding,
        token: &str,
        items: &[BatchItem<'_>],
    ) -> Result<BatchCommitted, Error> {
        self.publish_batch(publisher, token, items, None)
    }

    /// Add a signed monotonic fence for exactly these metadata updates.
    /// Native revision and receipt changes share the same atomic commit.
    pub fn publish_fenced_batch(
        &self,
        publisher: &PublisherBinding,
        token: &str,
        items: &[BatchItem<'_>],
        fence: &FencedBatch<'_>,
    ) -> Result<BatchCommitted, Error> {
        self.publish_batch(publisher, token, items, Some(fence))
    }

    fn publish_batch(
        &self,
        publisher: &PublisherBinding,
        token: &str,
        items: &[BatchItem<'_>],
        fence: Option<&FencedBatch<'_>>,
    ) -> Result<BatchCommitted, Error> {
        let observed = now()?;
        let publications = verify_batch(&self.tenant, publisher, items, observed)?;
        let revision = if let Some(fence) = fence {
            if items.len() > MAX_FENCED_PUBLICATIONS || !fence.envelope.live_at(observed) {
                return Err(Error::Denied);
            }
            let announcements: Vec<_> = items.iter().map(|item| item.announcement).collect();
            Some(
                fence
                    .envelope
                    .verify(&self.tenant, publisher, fence.signature, &announcements)?,
            )
        } else {
            None
        };
        let ids = allocate_batch_ids(items.len(), fence.is_some())?;
        let base = 4 * items.len();
        let mut permits = Vec::with_capacity(items.len());
        let mut current_rows = Vec::with_capacity(items.len());
        for (i, item) in items.iter().enumerate() {
            let announcement = item.announcement;
            let decision = self.authorize_publication(
                publisher,
                token,
                Proofs {
                    introspect: item.proofs.introspect,
                    authorize: item.proofs.authorize,
                },
                announcement.key,
            )?;
            require_live(|| Ok(decision.is_unexpired() && announcement.live_at(now()?)))?;
            let current_row = if item.rows.create_service.is_none() {
                self.store
                    .read(ids[4 * i], ids[4 * i + 1], announcement.key)
                    .map_err(storage_error)?
                    .filter(|row| row.active() && is_next(row.revision(), announcement.revision))
                    .ok_or(Error::RevisionConflict)
                    .map(Some)?
            } else {
                None
            };
            permits.push(decision);
            current_rows.push(current_row);
        }
        let entries = items
            .iter()
            .zip(&publications)
            .zip(&current_rows)
            .map(|((item, publication), row)| {
                let target = match (item.rows.create_service, row.as_ref()) {
                    (Some(id), None) => Target::Create(id),
                    (None, Some(row)) => Target::Revise(row),
                    _ => return Err(Error::RevisionConflict),
                };
                Ok(BatchEntry {
                    target,
                    nonce_row: item.rows.receipt,
                    publication,
                    manifest: item.announcement.manifest,
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let existing = if let Some(revision) = &revision {
            self.store
                .read_app_revision(ids[base + 1], ids[base + 2], revision.app)
                .map_err(storage_error)?
        } else {
            None
        };
        for (item, permit) in items.iter().zip(&permits) {
            require_live(|| Ok(permit.is_unexpired() && item.announcement.live_at(now()?)))?;
        }
        let generation = if let (Some(fence), Some(revision)) = (fence, &revision) {
            require_live(|| Ok(fence.envelope.live_at(now()?)))?;
            let target = match (fence.create_revision, existing.as_ref()) {
                (Some(row), None) => RevisionTarget::Create(row),
                (None, Some(row)) => RevisionTarget::Advance(row),
                _ => return Err(Error::RevisionConflict),
            };
            self.store
                .commit_fenced_batch(
                    ids[base],
                    &entries,
                    &RevisionWrite {
                        target,
                        receipt_row: fence.revision_receipt,
                        revision,
                    },
                )
                .map_err(storage_error)?
        } else {
            self.store
                .commit_publication_batch(ids[base], &entries)
                .map_err(storage_error)?
        };
        if let Some(revision) = &revision {
            confirm_receipt(
                self.store
                    .inspect_batch_revision(ids[base + 3], ids[base + 4], revision),
                generation,
                revision.revision,
            )?;
        }
        for (i, publication) in publications.iter().enumerate() {
            confirm_receipt(
                self.store
                    .inspect_publication(ids[4 * i + 2], ids[4 * i + 3], publication),
                generation,
                publication.revision,
            )?;
        }
        Ok(BatchCommitted {
            entries: items.len(),
            generation,
        })
    }

    /// Inspect the immutable receipt for an exact signed fenced delta.
    /// All item signatures and fresh exact Auth decisions are required.
    /// Allocator rows are not used. Expired signed windows do not block
    /// inspection, and no result permits replay or proves current service state.
    pub fn inspect_fenced_batch(
        &self,
        publisher: &PublisherBinding,
        token: &str,
        items: &[BatchItem<'_>],
        envelope: &BatchEnvelope<'_>,
        signature: &[u8; 64],
    ) -> Result<ReceiptState, Error> {
        if !(1..=MAX_FENCED_PUBLICATIONS).contains(&items.len()) {
            return Err(Error::Denied);
        }
        let announcements: Vec<_> = items.iter().map(|item| item.announcement).collect();
        let revision = envelope.verify(&self.tenant, publisher, signature, &announcements)?;
        let mut proofs = BTreeSet::new();
        for item in items {
            item.announcement
                .verify_signed(&self.tenant, publisher, item.signature)?;
            distinct_proofs(&mut proofs, &item.proofs)?;
        }
        let mut permits = Vec::with_capacity(items.len());
        for item in items {
            permits.push(self.authorize_publication(
                publisher,
                token,
                Proofs {
                    introspect: item.proofs.introspect,
                    authorize: item.proofs.authorize,
                },
                item.announcement.key,
            )?);
        }
        let live = || Ok(permits.iter().all(PublishDecision::is_unexpired));
        require_live(live)?;
        let [locate, read] = fresh_ids().map_err(|_| Error::Unavailable)?;
        let receipt = self.store.inspect_batch_revision(locate, read, &revision);
        require_live(live)?;
        receipt.map_err(storage_error)
    }

    /// Reconcile an exact historical signed object with a fresh Auth decision.
    /// The announcement no longer needs to be within its write window. No
    /// result of this read establishes current service state or allows replay.
    pub fn inspect_publication(
        &self,
        publisher: &PublisherBinding,
        token: &str,
        proofs: Proofs<'_>,
        announcement: &Announcement<'_>,
        signature: &[u8; 64],
    ) -> Result<ReceiptState, Error> {
        let publication = announcement.verify_signed(&self.tenant, publisher, signature)?;
        let decision = self.authorize_publication(publisher, token, proofs, announcement.key)?;
        require_live(|| Ok(decision.is_unexpired()))?;
        let [locate, read] = fresh_ids().map_err(|_| Error::Unavailable)?;
        let receipt = self.store.inspect_publication(locate, read, &publication);
        require_live(|| Ok(decision.is_unexpired()))?;
        receipt.map_err(storage_error)
    }

    /// Withdraw one exact service revision. No creation, omission, or
    /// read/publish grant can invoke this mutation.
    pub fn withdraw_metadata(
        &self,
        publisher: &PublisherBinding,
        token: &str,
        proofs: Proofs<'_>,
        withdrawal: &Withdrawal<'_>,
        signature: &[u8; 64],
        receipt_row: NonZeroU64,
    ) -> Result<Committed, Error> {
        require_live(|| Ok(withdrawal.live_at(now()?)))?;
        let publication = withdrawal.verify_signed(&self.tenant, publisher, signature)?;
        let permit = self.authorize_withdrawal(publisher, token, proofs, withdrawal.key)?;
        let live = || Ok(permit.is_unexpired() && withdrawal.live_at(now()?));
        require_live(live)?;
        let [locate, read, submit, find_receipt, read_receipt] = publication_ids()?;
        let current = self
            .store
            .read(locate, read, withdrawal.key)
            .map_err(storage_error)?
            .filter(|row| row.active() && is_next(row.revision(), withdrawal.revision))
            .ok_or(Error::RevisionConflict)?;
        require_live(live)?;
        let generation = self
            .store
            .commit_withdrawal(submit, &current, receipt_row, &publication)
            .map_err(storage_error)?;
        confirm_receipt(
            self.store
                .inspect_publication(find_receipt, read_receipt, &publication),
            generation,
            withdrawal.revision,
        )
    }

    /// Reconcile an exact historical withdrawal without mutating the row.
    /// This requires a fresh withdrawal decision, but not a new signature.
    pub fn inspect_withdrawal(
        &self,
        publisher: &PublisherBinding,
        token: &str,
        proofs: Proofs<'_>,
        withdrawal: &Withdrawal<'_>,
        signature: &[u8; 64],
    ) -> Result<ReceiptState, Error> {
        let publication = withdrawal.verify_signed(&self.tenant, publisher, signature)?;
        let permit = self.authorize_withdrawal(publisher, token, proofs, withdrawal.key)?;
        require_live(|| Ok(permit.is_unexpired()))?;
        let [locate, read] = fresh_ids().map_err(|_| Error::Unavailable)?;
        let result = self.store.inspect_publication(locate, read, &publication);
        require_live(|| Ok(permit.is_unexpired()))?;
        result.map_err(storage_error)
    }

    fn authorize_withdrawal(
        &self,
        publisher: &PublisherBinding,
        token: &str,
        proofs: Proofs<'_>,
        key: &ServiceKey,
    ) -> Result<WithdrawDecision, Error> {
        self.auth
            .catalogue_withdraw(token, &publisher.principal, key, proofs)
            .map_err(publication_auth_error)
    }

    fn authorize_publication(
        &self,
        publisher: &PublisherBinding,
        token: &str,
        proofs: Proofs<'_>,
        key: &ServiceKey,
    ) -> Result<PublishDecision, Error> {
        self.auth
            .catalogue_publish(token, &publisher.principal, key, proofs)
            .map_err(publication_auth_error)
    }
}

fn publication_auth_error(denial: horizon_auth::Denial) -> Error {
    match auth_error(denial) {
        ReadError::Denied => Error::Denied,
        ReadError::Unavailable => Error::Unavailable,
    }
}

fn confirm_receipt(
    state: Result<ReceiptState, horizon_store::Error>,
    generation: u64,
    revision: i64,
) -> Result<Committed, Error> {
    match state {
        Ok(ReceiptState::Exact) => Ok(Committed {
            revision,
            generation,
        }),
        _ => Err(Error::ReceiptUnconfirmed),
    }
}

fn publication_ids() -> Result<[[u8; 16]; 5], Error> {
    let [a, b] = fresh_ids().map_err(|_| Error::Unavailable)?;
    let [c, d] = fresh_ids().map_err(|_| Error::Unavailable)?;
    let [e, _] = fresh_ids().map_err(|_| Error::Unavailable)?;
    let ids = [a, b, c, d, e];
    if ids.iter().enumerate().any(|(i, id)| ids[..i].contains(id)) {
        return Err(Error::Unavailable);
    }
    Ok(ids)
}

fn verify_batch<'a>(
    tenant: &Name,
    publisher: &PublisherBinding,
    items: &'a [BatchItem<'a>],
    now: u64,
) -> Result<Vec<Publication<'a>>, Error> {
    if !(1..=MAX_PUBLICATIONS).contains(&items.len()) {
        return Err(Error::Denied);
    }
    let mut nonces = BTreeSet::new();
    let mut services = BTreeSet::new();
    let mut rows = BTreeSet::new();
    let mut proofs = BTreeSet::new();
    let mut publications = Vec::with_capacity(items.len());
    for item in items {
        let announcement = item.announcement;
        let publication = announcement.verify(tenant, publisher, item.signature, now)?;
        if !nonces.insert(publication.nonce)
            || !services.insert(publication.service.service.as_str())
            || (publication.revision == 1) != item.rows.create_service.is_some()
            || !rows.insert(item.rows.receipt)
            || item
                .rows
                .create_service
                .is_some_and(|row| !rows.insert(row))
        {
            return Err(Error::RevisionConflict);
        }
        distinct_proofs(&mut proofs, &item.proofs)?;
        publications.push(publication);
    }
    Ok(publications)
}

fn distinct_proofs<'a>(seen: &mut BTreeSet<&'a str>, proofs: &Proofs<'a>) -> Result<(), Error> {
    for proof in [proofs.introspect, proofs.authorize] {
        if !seen.insert(proof.ok_or(Error::Denied)?) {
            return Err(Error::Denied);
        }
    }
    Ok(())
}

fn allocate_batch_ids(entries: usize, fenced: bool) -> Result<Vec<[u8; 16]>, Error> {
    if !(1..=MAX_PUBLICATIONS).contains(&entries) {
        return Err(Error::Denied);
    }
    let count = entries * 4 + if fenced { 5 } else { 1 };
    let mut ids = Vec::with_capacity(count);
    for _ in 0..count {
        let mut id = [0; 16];
        getrandom::fill(&mut id).map_err(|_| Error::Unavailable)?;
        if id == [0; 16] || ids.contains(&id) {
            return Err(Error::Unavailable);
        }
        ids.push(id);
    }
    Ok(ids)
}

fn now() -> Result<u64, Error> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| Error::Unavailable)
}

fn field(bytes: &mut Vec<u8>, value: &str) -> Result<(), Error> {
    bytes.push(u8::try_from(value.len()).map_err(|_| Error::Denied)?);
    bytes.extend_from_slice(value.as_bytes());
    Ok(())
}

fn require_live(current: impl FnOnce() -> Result<bool, Error>) -> Result<(), Error> {
    if current()? {
        Ok(())
    } else {
        Err(Error::Denied)
    }
}

fn is_next(current: i64, proposed: i64) -> bool {
    current >= 1 && current.checked_add(1) == Some(proposed)
}

fn storage_error(error: horizon_store::Error) -> Error {
    use horizon_store::Error as Native;
    match error {
        Native::Scope | Native::InvalidManifest => Error::Denied,
        Native::Rejected | Native::Withdrawn => Error::RevisionConflict,
        Native::MutationUnknown => Error::MutationUnknown,
        _ => Error::Unavailable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use horizon_core::{advisory::OperationName, catalogue::ZoneKey};
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use std::collections::BTreeSet;

    #[test]
    fn legacy_snapshot_rehearses_only_a_fresh_scoped_read_publication() {
        use horizon_store::legacy_catalogue_review::ReviewedCatalogue;
        use std::{fs, path::PathBuf};
        let folder=std::env::temp_dir().join(format!("hz-publication-rehearsal-{}",std::process::id()));
        fs::create_dir(&folder).unwrap();
        struct Clean(PathBuf);
        impl Drop for Clean { fn drop(&mut self) { let _=fs::remove_dir_all(&self.0); } }
        let _clean=Clean(folder.clone());
        let path=folder.join("synthetic.db");
        let db=rusqlite::Connection::open(&path).unwrap();
        db.execute_batch("CREATE TABLE rm_apps(id TEXT PRIMARY KEY, namespace TEXT, status TEXT);
             INSERT INTO rm_apps VALUES('old-router','owner','approved');
             CREATE TABLE rm_service_catalogues(app_router_id TEXT PRIMARY KEY, tenant_id TEXT, revision INTEGER, entries_json TEXT);").unwrap();
        let json=r#"[{"serviceId":"items","kind":"http","operations":["GET /items","POST /items"],"writeOperations":["POST /items"],"maxPayloadBytes":512,"state":"LOCAL_ONLY","remoteAnpEnabled":false,"agpEnabled":false}]"#;
        db.execute("INSERT INTO rm_service_catalogues VALUES('old-router','owner',7,?1)",[json]).unwrap();
        drop(db);
        let n=|s|Name::parse(s).unwrap();
        let app=AppKey{zone:ZoneKey{tenant:n("owner"),zone:n("zone")}, app:n("app"),deployment:n("new")};
        let snapshot=ReviewedCatalogue::inspect(&path,&n("old-router"),&app).unwrap();
        assert!(snapshot.candidates([0;32]).is_err());
        let rows=snapshot.candidates(snapshot.fingerprint()).unwrap();
        assert_eq!(rows.len(),1);
        let c=&rows[0];
        assert_eq!(c.manifest().operations.iter().map(OperationName::as_str).collect::<Vec<_>>(),["GET /items"]);
        assert_eq!(snapshot.source_revision(),7);
        let key=Ed25519KeyPair::from_seed_unchecked(&[64;32]).unwrap(); // disposable test key only
        let publisher=PublisherBinding{app:app.clone(),principal:n("test-publisher"),signing_key:key.public_key().as_ref().try_into().unwrap()};
        let next=Announcement{key:c.key(),manifest:c.manifest(),revision:1,issued_at:100,expires_at:130,nonce:[9;16]};
        let signature=key.sign(&next.signing_bytes(&publisher.principal).unwrap());
        let sig=signature.as_ref().try_into().unwrap();
        assert!(next.verify(&app.zone.tenant,&publisher,sig,110).is_ok());
        assert!(next.verify(&app.zone.tenant,&publisher,sig,130).is_err());
        let other_tenant=n("wrong");
        assert!(next.verify(&other_tenant,&publisher,sig,110).is_err());
        let mut substituted=c.manifest().clone();
        substituted.operations.insert(OperationName::parse("POST /items").unwrap());
        let bad=Announcement{manifest:&substituted,..next};
        assert!(bad.verify(&app.zone.tenant,&publisher,sig,110).is_err());
        let db=rusqlite::Connection::open(&path).unwrap();
        db.execute("UPDATE rm_service_catalogues SET revision=8",[]).unwrap();
        let later=ReviewedCatalogue::inspect(&path,&n("old-router"),&app).unwrap();
        assert!(later.candidates(snapshot.fingerprint()).is_err());
        // Only the canonical signing/validation path ran. No SSDB mutation
        // or real publication authority was used.
    }

    #[test]
    fn signature_binds_exact_scope_version_window_and_metadata() {
        let n = |s| Name::parse(s).unwrap();
        let key = ServiceKey {
            app: AppKey {
                zone: ZoneKey {
                    tenant: n("owner"),
                    zone: n("EU1"),
                },
                app: n("shop"),
                deployment: n("one"),
            },
            service: n("items"),
        };
        let manifest = Manifest {
            protocol: Protocol::Http,
            operations: BTreeSet::from([OperationName::parse("GET /items").unwrap()]),
            max_payload_bytes: 64,
        };
        let sign = Ed25519KeyPair::from_seed_unchecked(&[13; 32]).unwrap();
        let mut publisher = PublisherBinding {
            app: key.app.clone(),
            principal: n("app-1"),
            signing_key: sign.public_key().as_ref().try_into().unwrap(),
        };
        let signed = Announcement {
            key: &key,
            manifest: &manifest,
            revision: 3,
            issued_at: 100,
            expires_at: 145,
            nonce: [1; 16],
        };
        let signature = sign.sign(&signed.signing_bytes(&publisher.principal).unwrap());
        let sig = signature.as_ref().try_into().unwrap();
        assert!(signed.verify(&n("owner"), &publisher, sig, 95).is_ok());
        for now in [94, 145] {
            assert_eq!(
                signed.verify(&n("owner"), &publisher, sig, now).err(),
                Some(Error::Denied)
            );
        }
        assert_eq!(
            signed.verify(&n("foreign"), &publisher, sig, 100).err(),
            Some(Error::Denied)
        );
        let mut other_manifest = manifest.clone();
        other_manifest.max_payload_bytes = 65;
        for modified in [
            Announcement {
                revision: 4,
                ..signed
            },
            Announcement {
                nonce: [2; 16],
                ..signed
            },
            Announcement {
                manifest: &other_manifest,
                ..signed
            },
            Announcement {
                expires_at: 146,
                ..signed
            },
        ] {
            assert_eq!(
                modified.verify(&n("owner"), &publisher, sig, 100).err(),
                Some(Error::Denied)
            );
        }
        publisher.principal = n("app-2");
        assert_eq!(
            signed.verify(&n("owner"), &publisher, sig, 100).err(),
            Some(Error::Denied)
        );
        publisher.app.deployment = n("different");
        assert_eq!(
            signed.verify(&n("owner"), &publisher, sig, 100).err(),
            Some(Error::Denied)
        );
    }

    #[test]
    fn batch_requires_distinct_proofs_receipts_and_signed_service_entries() {
        let n = |s| Name::parse(s).unwrap();
        let one = ServiceKey {
            app: AppKey {
                zone: ZoneKey {
                    tenant: n("owner"),
                    zone: n("EU1"),
                },
                app: n("shop"),
                deployment: n("one"),
            },
            service: n("a"),
        };
        let two = ServiceKey {
            service: n("b"),
            ..one.clone()
        };
        let manifest = Manifest {
            protocol: Protocol::Http,
            operations: BTreeSet::from([OperationName::parse("GET /").unwrap()]),
            max_payload_bytes: 64,
        };
        let sign = Ed25519KeyPair::from_seed_unchecked(&[13; 32]).unwrap();
        let publisher = PublisherBinding {
            app: one.app.clone(),
            principal: n("app-1"),
            signing_key: sign.public_key().as_ref().try_into().unwrap(),
        };
        let signed_one = Announcement {
            key: &one,
            manifest: &manifest,
            revision: 1,
            issued_at: 100,
            expires_at: 145,
            nonce: [1; 16],
        };
        let signed_two = Announcement {
            key: &two,
            nonce: [2; 16],
            ..signed_one
        };
        let a = sign.sign(&signed_one.signing_bytes(&publisher.principal).unwrap());
        let b = sign.sign(&signed_two.signing_bytes(&publisher.principal).unwrap());
        let item = |announcement, signature, i, p, q| BatchItem {
            announcement,
            signature,
            proofs: Proofs {
                introspect: Some(p),
                authorize: Some(q),
            },
            rows: PublicationRows {
                create_service: NonZeroU64::new(i),
                receipt: NonZeroU64::new(i + 1).unwrap(),
            },
        };
        let first = || item(&signed_one, a.as_ref().try_into().unwrap(), 1, "p1", "p2");
        let second = |row, p| item(&signed_two, b.as_ref().try_into().unwrap(), row, p, "p4");
        let owner = n("owner");
        assert!(verify_batch(&owner, &publisher, &[first(), second(3, "p3")], 100).is_ok());
        assert!(matches!(
            verify_batch(&owner, &publisher, &[first(), second(2, "p3")], 100),
            Err(Error::RevisionConflict)
        ));
        assert!(matches!(
            verify_batch(&owner, &publisher, &[first(), second(3, "p2")], 100),
            Err(Error::Denied)
        ));
        assert!(matches!(
            verify_batch(&owner, &publisher, &[first(), first()], 100),
            Err(Error::RevisionConflict)
        ));
        assert!(matches!(
            verify_batch(&owner, &publisher, &[first(), second(3, "p3")], 145),
            Err(Error::Denied)
        ));
        assert_eq!(
            allocate_batch_ids(MAX_PUBLICATIONS, false).unwrap().len(),
            33
        );
        assert_eq!(
            allocate_batch_ids(MAX_PUBLICATIONS + 1, false),
            Err(Error::Denied)
        );
    }

    #[test]
    fn acknowledgement_alone_never_reports_a_confirmed_publication() {
        assert_eq!(
            confirm_receipt(Ok(ReceiptState::Exact), 12, 3),
            Ok(Committed {
                generation: 12,
                revision: 3
            })
        );
        for outcome in [
            Ok(ReceiptState::NotFound),
            Ok(ReceiptState::Conflicting),
            Err(horizon_store::Error::Unavailable),
        ] {
            assert_eq!(
                confirm_receipt(outcome, 12, 3),
                Err(Error::ReceiptUnconfirmed)
            );
        }
        let ids = publication_ids().unwrap();
        for (i, id) in ids.iter().enumerate() {
            assert_ne!(*id, [0; 16]);
            assert!(!ids[..i].contains(id));
        }
    }

    #[test]
    fn revision_fence_and_unknown_result_do_not_invite_retries() {
        assert!(is_next(2, 3));
        for (current, requested) in [(2, 2), (2, 4), (0, 1), (i64::MAX, i64::MIN)] {
            assert!(!is_next(current, requested));
        }
        assert_eq!(require_live(|| Ok(false)), Err(Error::Denied));
        assert_eq!(
            storage_error(horizon_store::Error::MutationUnknown),
            Error::MutationUnknown
        );
        assert_eq!(
            storage_error(horizon_store::Error::Rejected),
            Error::RevisionConflict
        );
    }
}
