//! Atomic signed withdrawals under the same deployment fence as publication.
use super::{
    allocate_batch_ids, confirm_receipt, distinct_proofs, is_next, now, require_live,
    storage_error, BatchCommitted, Catalogue, Error, FencedBatch, Name, Proofs, Publication,
    PublisherBinding, ReceiptState, RevisionTarget, RevisionWrite, Withdrawal,
};
use horizon_auth::WithdrawDecision;
use horizon_store::publication::{WithdrawalEntry, MAX_FENCED_PUBLICATIONS};
use std::{collections::BTreeSet, num::NonZeroU64};

pub struct WithdrawalBatchItem<'a> {
    pub withdrawal: &'a Withdrawal<'a>,
    pub signature: &'a [u8; 64],
    pub proofs: Proofs<'a>,
    pub receipt_row: NonZeroU64,
}

impl Catalogue {
    /// Tombstone these exact services, never inferred from omitted names.
    /// Every service requires a fresh withdrawal grant, and all rows and
    /// receipts commit with the deployment fence or not at all.
    pub fn withdraw_fenced_batch(
        &self,
        publisher: &PublisherBinding,
        token: &str,
        items: &[WithdrawalBatchItem<'_>],
        fence: &FencedBatch<'_>,
    ) -> Result<BatchCommitted, Error> {
        let observed = now()?;
        if !fence.envelope.live_at(observed) {
            return Err(Error::Denied);
        }
        let publications = verify_items(&self.tenant, publisher, items)?;
        let withdrawals: Vec<_> = items.iter().map(|item| item.withdrawal).collect();
        let revision = fence.envelope.verify_withdrawals(
            &self.tenant,
            publisher,
            fence.signature,
            &withdrawals,
        )?;
        let mut reserved = BTreeSet::from([fence.revision_receipt]);
        if fence
            .create_revision
            .is_some_and(|row| !reserved.insert(row))
        {
            return Err(Error::RevisionConflict);
        }
        for item in items {
            if !item.withdrawal.live_at(observed) {
                return Err(Error::Denied);
            }
            if !reserved.insert(item.receipt_row) {
                return Err(Error::RevisionConflict);
            }
        }
        let permits = self.authorize_withdrawals(publisher, token, items)?;
        require_live(|| Ok(permits.iter().all(WithdrawDecision::is_unexpired)))?;
        let ids = allocate_batch_ids(items.len(), true)?;
        let base = 4 * items.len();
        let previous = self
            .store
            .read_app_revision(ids[base + 1], ids[base + 2], revision.app)
            .map_err(storage_error)?;
        let target = match (fence.create_revision, previous.as_ref()) {
            (Some(row), None) => RevisionTarget::Create(row),
            (None, Some(row)) => RevisionTarget::Advance(row),
            _ => return Err(Error::RevisionConflict),
        };
        let current = items
            .iter()
            .enumerate()
            .map(|(i, item)| {
                self.store
                    .read(ids[4 * i], ids[4 * i + 1], item.withdrawal.key)
                    .map_err(storage_error)?
                    .filter(|row| row.active() && is_next(row.revision(), item.withdrawal.revision))
                    .ok_or(Error::RevisionConflict)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let entries: Vec<_> = items
            .iter()
            .zip(&publications)
            .zip(&current)
            .map(|((item, withdrawal), current)| WithdrawalEntry {
                current,
                nonce_row: item.receipt_row,
                withdrawal,
            })
            .collect();
        require_live(|| {
            let stamp = now()?;
            Ok(fence.envelope.live_at(stamp)
                && items.iter().all(|item| item.withdrawal.live_at(stamp))
                && permits.iter().all(WithdrawDecision::is_unexpired))
        })?;
        let generation = self
            .store
            .commit_fenced_withdrawals(
                ids[base],
                &entries,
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
        for (i, item) in publications.iter().enumerate() {
            confirm_receipt(
                self.store
                    .inspect_publication(ids[4 * i + 2], ids[4 * i + 3], item),
                generation,
                item.revision,
            )?;
        }
        Ok(BatchCommitted {
            entries: items.len(),
            generation,
        })
    }

    fn authorize_withdrawals(
        &self,
        publisher: &PublisherBinding,
        token: &str,
        items: &[WithdrawalBatchItem<'_>],
    ) -> Result<Vec<WithdrawDecision>, Error> {
        items
            .iter()
            .map(|item| {
                self.authorize_withdrawal(
                    publisher,
                    token,
                    Proofs {
                        introspect: item.proofs.introspect,
                        authorize: item.proofs.authorize,
                    },
                    item.withdrawal.key,
                )
            })
            .collect()
    }
}

fn verify_items<'a>(
    tenant: &Name,
    publisher: &PublisherBinding,
    items: &'a [WithdrawalBatchItem<'a>],
) -> Result<Vec<Publication<'a>>, Error> {
    if !(1..=MAX_FENCED_PUBLICATIONS).contains(&items.len()) {
        return Err(Error::Denied);
    }
    let mut proofs = BTreeSet::new();
    let mut nonces = BTreeSet::new();
    let mut names = BTreeSet::new();
    let mut verified = Vec::with_capacity(items.len());
    for item in items {
        let withdrawal = item
            .withdrawal
            .verify_signed(tenant, publisher, item.signature)?;
        distinct_proofs(&mut proofs, &item.proofs)?;
        if !nonces.insert(withdrawal.nonce) || !names.insert(&withdrawal.service.service) {
            return Err(Error::RevisionConflict);
        }
        verified.push(withdrawal);
    }
    Ok(verified)
}
