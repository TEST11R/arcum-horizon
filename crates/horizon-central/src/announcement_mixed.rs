//! Explicit operation-typed changes with a shared deployment revision.
use super::{
    allocate_batch_ids, confirm_receipt, distinct_proofs, fresh_ids, is_next, now, require_live,
    storage_error, BatchCommitted, BatchEnvelope, BatchItem, Catalogue, Error, FencedBatch, Name,
    Proofs, Publication, PublishDecision, PublisherBinding, RevisionTarget, RevisionWrite,
    WithdrawalBatchItem,
};
use horizon_auth::WithdrawDecision;
use horizon_store::nonce::ReceiptState;
use horizon_store::publication::{
    AppRevision, BatchEntry, MixedEntry, Target, WithdrawalEntry, MAX_FENCED_PUBLICATIONS,
};
use std::{collections::BTreeSet, num::NonZeroU64};

pub enum MixedBatchItem<'a> {
    Publish(&'a BatchItem<'a>),
    Withdraw(&'a WithdrawalBatchItem<'a>),
}

impl<'a> MixedBatchItem<'a> {
    fn proofs(&self) -> Proofs<'a> {
        let p = match self {
            Self::Publish(item) => &item.proofs,
            Self::Withdraw(item) => &item.proofs,
        };
        Proofs {
            introspect: p.introspect,
            authorize: p.authorize,
        }
    }

    fn live_at(&self, stamp: u64) -> bool {
        match self {
            Self::Publish(item) => item.announcement.live_at(stamp),
            Self::Withdraw(item) => item.withdrawal.live_at(stamp),
        }
    }
}

enum Permit {
    Publish(PublishDecision),
    Withdraw(WithdrawDecision),
}

impl Permit {
    fn is_unexpired(&self) -> bool {
        match self {
            Self::Publish(permit) => permit.is_unexpired(),
            Self::Withdraw(permit) => permit.is_unexpired(),
        }
    }
}

impl Catalogue {
    /// Publish and withdraw explicitly named services in one fenced commit.
    /// Every member requires the exact distinct grant for its own action.
    pub fn apply_fenced_mixed(
        &self,
        publisher: &PublisherBinding,
        token: &str,
        items: &[MixedBatchItem<'_>],
        fence: &FencedBatch<'_>,
    ) -> Result<BatchCommitted, Error> {
        let publications = verify_items(&self.tenant, publisher, items)?;
        require_live(|| batch_is_live(fence.envelope, items))?;
        let revision = verify_envelope(
            &self.tenant,
            publisher,
            items,
            fence.envelope,
            fence.signature,
        )?;
        check_allocator(items, fence.create_revision, fence.revision_receipt)?;
        let permits = self.authorize_mixed(publisher, token, items)?;
        require_live(|| Ok(permits.iter().all(Permit::is_unexpired)))?;
        let ids = allocate_batch_ids(items.len(), true)?;
        let base = 4 * items.len();
        let existing = self
            .store
            .read_app_revision(ids[base + 1], ids[base + 2], revision.app)
            .map_err(storage_error)?;
        let target = match (fence.create_revision, existing.as_ref()) {
            (Some(row), None) => RevisionTarget::Create(row),
            (None, Some(row)) => RevisionTarget::Advance(row),
            _ => return Err(Error::RevisionConflict),
        };
        let preceding = items.iter().zip(&publications).enumerate().map(|(i, (item, member))| {
            if matches!(item, MixedBatchItem::Publish(item) if item.rows.create_service.is_some()) {
                return Ok(None);
            }
            self.store.read(ids[4 * i], ids[4 * i + 1], member.service)
                .map_err(storage_error)?
                .filter(|row| row.active() && is_next(row.revision(), member.revision))
                .ok_or(Error::RevisionConflict)
                .map(Some)
        }).collect::<Result<Vec<_>, _>>()?;
        let changes = items
            .iter()
            .zip(&publications)
            .zip(&preceding)
            .map(|((item, member), current)| match item {
                MixedBatchItem::Publish(item) => {
                    let target = match (item.rows.create_service, current.as_ref()) {
                        (Some(row), None) => Target::Create(row),
                        (None, Some(row)) => Target::Revise(row),
                        _ => return Err(Error::RevisionConflict),
                    };
                    Ok(MixedEntry::Publish(BatchEntry {
                        target,
                        nonce_row: item.rows.receipt,
                        publication: member,
                        manifest: item.announcement.manifest,
                    }))
                }
                MixedBatchItem::Withdraw(item) => Ok(MixedEntry::Withdraw(WithdrawalEntry {
                    current: current.as_ref().ok_or(Error::RevisionConflict)?,
                    nonce_row: item.receipt_row,
                    withdrawal: member,
                })),
            })
            .collect::<Result<Vec<_>, _>>()?;
        require_live(|| {
            Ok(permits.iter().all(Permit::is_unexpired) && batch_is_live(fence.envelope, items)?)
        })?;
        let generation = self
            .store
            .commit_fenced_mixed(
                ids[base],
                &changes,
                &RevisionWrite {
                    target,
                    receipt_row: fence.revision_receipt,
                    revision: &revision,
                },
            )
            .map_err(storage_error)?;
        confirm_receipt(
            self.store
                .inspect_batch_revision(ids[base + 3], ids[base + 4], &revision),
            generation,
            revision.revision,
        )?;
        for (i, member) in publications.iter().enumerate() {
            confirm_receipt(
                self.store
                    .inspect_publication(ids[4 * i + 2], ids[4 * i + 3], member),
                generation,
                member.revision,
            )?;
        }
        Ok(BatchCommitted {
            entries: items.len(),
            generation,
        })
    }

    /// Inspect an exact historical mixed receipt with fresh action-specific
    /// grants. The public signing windows need not still be live; this never
    /// mutates data or reports the current membership of the app.
    pub fn inspect_fenced_mixed(
        &self,
        publisher: &PublisherBinding,
        token: &str,
        items: &[MixedBatchItem<'_>],
        envelope: &BatchEnvelope<'_>,
        signature: &[u8; 64],
    ) -> Result<ReceiptState, Error> {
        verify_items(&self.tenant, publisher, items)?;
        let revision = verify_envelope(&self.tenant, publisher, items, envelope, signature)?;
        let permits = self.authorize_mixed(publisher, token, items)?;
        let live = || Ok(permits.iter().all(Permit::is_unexpired));
        require_live(live)?;
        let [locate, read] = fresh_ids().map_err(|_| Error::Unavailable)?;
        let receipt = self.store.inspect_batch_revision(locate, read, &revision);
        require_live(live)?;
        receipt.map_err(storage_error)
    }

    fn authorize_mixed(
        &self,
        publisher: &PublisherBinding,
        token: &str,
        items: &[MixedBatchItem<'_>],
    ) -> Result<Vec<Permit>, Error> {
        items
            .iter()
            .map(|item| match item {
                MixedBatchItem::Publish(member) => self
                    .authorize_publication(publisher, token, item.proofs(), member.announcement.key)
                    .map(Permit::Publish),
                MixedBatchItem::Withdraw(member) => self
                    .authorize_withdrawal(publisher, token, item.proofs(), member.withdrawal.key)
                    .map(Permit::Withdraw),
            })
            .collect()
    }
}

fn verify_envelope<'a>(
    tenant: &Name,
    publisher: &PublisherBinding,
    items: &[MixedBatchItem<'_>],
    envelope: &'a BatchEnvelope<'_>,
    signature: &[u8; 64],
) -> Result<AppRevision<'a>, Error> {
    let mut announcements = Vec::new();
    let mut withdrawals = Vec::new();
    for item in items {
        match item {
            MixedBatchItem::Publish(item) => announcements.push(item.announcement),
            MixedBatchItem::Withdraw(item) => withdrawals.push(item.withdrawal),
        }
    }
    envelope.verify_mixed(tenant, publisher, signature, &announcements, &withdrawals)
}

fn batch_is_live(
    envelope: &BatchEnvelope<'_>,
    items: &[MixedBatchItem<'_>],
) -> Result<bool, Error> {
    let stamp = now()?;
    Ok(envelope.live_at(stamp) && items.iter().all(|item| item.live_at(stamp)))
}

fn verify_items<'a>(
    tenant: &Name,
    publisher: &PublisherBinding,
    items: &'a [MixedBatchItem<'a>],
) -> Result<Vec<Publication<'a>>, Error> {
    if !(2..=MAX_FENCED_PUBLICATIONS).contains(&items.len())
        || !items
            .iter()
            .any(|item| matches!(item, MixedBatchItem::Publish(_)))
        || !items
            .iter()
            .any(|item| matches!(item, MixedBatchItem::Withdraw(_)))
    {
        return Err(Error::Denied);
    }
    let mut names = BTreeSet::new();
    let mut nonces = BTreeSet::new();
    let mut proofs = BTreeSet::new();
    items
        .iter()
        .map(|item| {
            let member = match item {
                MixedBatchItem::Publish(item) => {
                    item.announcement
                        .verify_signed(tenant, publisher, item.signature)?
                }
                MixedBatchItem::Withdraw(item) => {
                    item.withdrawal
                        .verify_signed(tenant, publisher, item.signature)?
                }
            };
            distinct_proofs(&mut proofs, &item.proofs())?;
            if !names.insert(&member.service.service) || !nonces.insert(member.nonce) {
                return Err(Error::RevisionConflict);
            }
            Ok(member)
        })
        .collect()
}

fn check_allocator(
    items: &[MixedBatchItem<'_>],
    anchor: Option<NonZeroU64>,
    receipt: NonZeroU64,
) -> Result<(), Error> {
    let mut rows = BTreeSet::from([receipt]);
    if anchor.is_some_and(|row| !rows.insert(row)) {
        return Err(Error::RevisionConflict);
    }
    for item in items {
        let row = match item {
            MixedBatchItem::Publish(item) => {
                if (item.announcement.revision == 1) != item.rows.create_service.is_some()
                    || item
                        .rows
                        .create_service
                        .is_some_and(|row| !rows.insert(row))
                {
                    return Err(Error::RevisionConflict);
                }
                item.rows.receipt
            }
            MixedBatchItem::Withdraw(item) => item.receipt_row,
        };
        if !rows.insert(row) {
            return Err(Error::RevisionConflict);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::announcement::{Announcement, PublicationRows, Withdrawal};
    use horizon_core::{
        advisory::OperationName,
        catalogue::{AppKey, Protocol, ServiceKey, ZoneKey},
    };
    use horizon_store::Manifest;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    #[test]
    fn signed_mixed_delta_binds_both_actions_and_refuses_cross_kind_collisions() {
        let n = |s| Name::parse(s).unwrap();
        let key = ServiceKey {
            app: AppKey {
                zone: ZoneKey {
                    tenant: n("owner"),
                    zone: n("eu"),
                },
                app: n("shop"),
                deployment: n("one"),
            },
            service: n("published"),
        };
        let retired = ServiceKey {
            service: n("retired"),
            ..key.clone()
        };
        let manifest = Manifest {
            protocol: Protocol::Http,
            operations: [OperationName::parse("GET /").unwrap()].into(),
            max_payload_bytes: 64,
        };
        let a = Announcement {
            key: &key,
            manifest: &manifest,
            revision: 1,
            issued_at: 100,
            expires_at: 130,
            nonce: [1; 16],
        };
        let b = Withdrawal {
            key: &retired,
            revision: 2,
            issued_at: 100,
            expires_at: 130,
            nonce: [2; 16],
        };
        let same_name = Withdrawal { key: &key, ..b };
        let same_nonce = Withdrawal {
            nonce: a.nonce,
            ..b
        };
        let envelope = BatchEnvelope {
            app: &key.app,
            revision: 6,
            issued_at: 100,
            expires_at: 130,
        };
        let sign = Ed25519KeyPair::from_seed_unchecked(&[23; 32]).unwrap();
        let publisher = PublisherBinding {
            app: key.app.clone(),
            principal: n("publisher"),
            signing_key: sign.public_key().as_ref().try_into().unwrap(),
        };
        let digest = envelope
            .signing_mixed(&publisher.principal, &[&a], &[&b])
            .unwrap();
        let signature = sign.sign(&digest);
        let signature = signature.as_ref().try_into().unwrap();
        assert!(envelope
            .verify_mixed(&n("owner"), &publisher, signature, &[&a], &[&b])
            .is_ok());
        assert!(envelope
            .verify(&n("owner"), &publisher, signature, &[&a])
            .is_err());
        assert!(envelope
            .signing_mixed(&publisher.principal, &[&a], &[&same_name])
            .is_err());
        assert!(envelope
            .signing_mixed(&publisher.principal, &[&a], &[])
            .is_err());
        let sign_a = sign.sign(&a.signing_bytes(&publisher.principal).unwrap());
        let sign_b = sign.sign(&b.signing_bytes(&publisher.principal).unwrap());
        let sign_same = sign.sign(&same_nonce.signing_bytes(&publisher.principal).unwrap());
        let row = |n| NonZeroU64::new(n).unwrap();
        let publish = BatchItem {
            announcement: &a,
            signature: sign_a.as_ref().try_into().unwrap(),
            proofs: Proofs {
                introspect: Some("i1"),
                authorize: Some("a1"),
            },
            rows: PublicationRows {
                create_service: Some(row(1)),
                receipt: row(2),
            },
        };
        let withdraw = WithdrawalBatchItem {
            withdrawal: &b,
            signature: sign_b.as_ref().try_into().unwrap(),
            proofs: Proofs {
                introspect: Some("i2"),
                authorize: Some("a2"),
            },
            receipt_row: row(3),
        };
        let nonce_conflict = WithdrawalBatchItem {
            withdrawal: &same_nonce,
            signature: sign_same.as_ref().try_into().unwrap(),
            proofs: Proofs {
                introspect: Some("i2"),
                authorize: Some("a2"),
            },
            receipt_row: row(3),
        };
        let duplicate_proof = WithdrawalBatchItem {
            proofs: Proofs {
                introspect: Some("i2"),
                authorize: Some("a1"),
            },
            ..withdraw
        };
        let mixed = [
            MixedBatchItem::Withdraw(&withdraw),
            MixedBatchItem::Publish(&publish),
        ];
        assert!(verify_items(&n("owner"), &publisher, &mixed).is_ok());
        assert!(verify_envelope(&n("owner"), &publisher, &mixed, &envelope, signature).is_ok());
        assert_eq!(
            check_allocator(&mixed, Some(row(1)), row(4)),
            Err(Error::RevisionConflict)
        );
        assert_eq!(
            verify_items(
                &n("owner"),
                &publisher,
                &[
                    MixedBatchItem::Publish(&publish),
                    MixedBatchItem::Withdraw(&duplicate_proof)
                ]
            )
            .err(),
            Some(Error::Denied)
        );
        assert_eq!(
            verify_items(
                &n("owner"),
                &publisher,
                &[
                    MixedBatchItem::Publish(&publish),
                    MixedBatchItem::Withdraw(&nonce_conflict)
                ]
            )
            .err(),
            Some(Error::RevisionConflict)
        );
    }
}
