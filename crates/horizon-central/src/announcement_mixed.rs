//! Explicit operation-typed changes with a shared deployment revision.
use super::{
    allocate_batch_ids, confirm_receipt, distinct_proofs, is_next, now, require_live,
    storage_error, BatchCommitted, BatchEnvelope, BatchItem, Catalogue, Error, FencedBatch, Name,
    Proofs, Publication, PublishDecision, PublisherBinding, RevisionTarget, RevisionWrite,
    WithdrawalBatchItem,
};
use horizon_auth::WithdrawDecision;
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
