//! Atomic signed withdrawals under the same deployment fence as publication.
use super::BatchEnvelope;
use super::{
    allocate_batch_ids, confirm_receipt, distinct_proofs, fresh_ids, is_next, now, require_live,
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

    /// Reconcile the exact original withdrawal batch under current grants.
    /// The signed write windows may have expired. No allocator rows are used,
    /// and an exact historical receipt neither changes state nor permits replay.
    pub fn inspect_fenced_withdrawals(
        &self,
        publisher: &PublisherBinding,
        token: &str,
        items: &[WithdrawalBatchItem<'_>],
        envelope: &BatchEnvelope<'_>,
        signature: &[u8; 64],
    ) -> Result<ReceiptState, Error> {
        verify_items(&self.tenant, publisher, items)?;
        let withdrawals: Vec<_> = items.iter().map(|item| item.withdrawal).collect();
        let revision =
            envelope.verify_withdrawals(&self.tenant, publisher, signature, &withdrawals)?;
        let permits = self.authorize_withdrawals(publisher, token, items)?;
        let live = || Ok(permits.iter().all(WithdrawDecision::is_unexpired));
        require_live(live)?;
        let [locate, read] = fresh_ids().map_err(|_| Error::Unavailable)?;
        let receipt = self.store.inspect_batch_revision(locate, read, &revision);
        require_live(live)?;
        receipt.map_err(storage_error)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::announcement::Announcement;
    use horizon_core::{
        advisory::OperationName,
        catalogue::{AppKey, Protocol, ServiceKey, ZoneKey},
    };
    use horizon_store::Manifest;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    #[test]
    fn withdrawals_require_distinct_proofs_and_cannot_be_signed_as_a_publication() {
        let n = |name| Name::parse(name).unwrap();
        let key = ServiceKey {
            app: AppKey {
                zone: ZoneKey {
                    tenant: n("owner"),
                    zone: n("eu"),
                },
                app: n("shop"),
                deployment: n("one"),
            },
            service: n("first"),
        };
        let second = ServiceKey {
            service: n("second"),
            ..key.clone()
        };
        let sign = Ed25519KeyPair::from_seed_unchecked(&[27; 32]).unwrap();
        let publisher = PublisherBinding {
            app: key.app.clone(),
            principal: n("publisher"),
            signing_key: sign.public_key().as_ref().try_into().unwrap(),
        };
        let envelope = BatchEnvelope {
            app: &key.app,
            revision: 10,
            issued_at: 100,
            expires_at: 130,
        };
        let a = Withdrawal {
            key: &key,
            revision: 2,
            nonce: [2; 16],
            issued_at: 100,
            expires_at: 130,
        };
        let b = Withdrawal {
            key: &second,
            nonce: [3; 16],
            ..a
        };
        let a_sig = sign.sign(&a.signing_bytes(&publisher.principal).unwrap());
        let b_sig = sign.sign(&b.signing_bytes(&publisher.principal).unwrap());
        let sig = sign.sign(
            &envelope
                .signing_withdrawals(&publisher.principal, &[&a, &b])
                .unwrap(),
        );
        let sig = sig.as_ref().try_into().unwrap();
        assert!(envelope
            .verify_withdrawals(&n("owner"), &publisher, sig, &[&b, &a])
            .is_ok());
        assert!(envelope
            .verify_withdrawals(&n("owner"), &publisher, sig, &[&a])
            .is_err());
        assert!(envelope
            .verify_withdrawals(&n("foreign"), &publisher, sig, &[&a, &b])
            .is_err());

        let a_item = WithdrawalBatchItem {
            withdrawal: &a,
            signature: a_sig.as_ref().try_into().unwrap(),
            receipt_row: NonZeroU64::MIN,
            proofs: Proofs {
                introspect: Some("i1"),
                authorize: Some("a1"),
            },
        };
        let b_item = WithdrawalBatchItem {
            withdrawal: &b,
            signature: b_sig.as_ref().try_into().unwrap(),
            receipt_row: NonZeroU64::new(2).unwrap(),
            proofs: Proofs {
                introspect: Some("i2"),
                authorize: Some("a2"),
            },
        };
        assert!(verify_items(&n("owner"), &publisher, &[a_item, b_item]).is_ok());
        let same_proof = |value| Proofs {
            introspect: Some(value),
            authorize: Some("same"),
        };
        assert_eq!(
            verify_items(
                &n("owner"),
                &publisher,
                &[
                    WithdrawalBatchItem {
                        withdrawal: &a,
                        signature: a_sig.as_ref().try_into().unwrap(),
                        receipt_row: NonZeroU64::MIN,
                        proofs: same_proof("i1")
                    },
                    WithdrawalBatchItem {
                        withdrawal: &b,
                        signature: b_sig.as_ref().try_into().unwrap(),
                        receipt_row: NonZeroU64::new(2).unwrap(),
                        proofs: same_proof("i2")
                    },
                ]
            )
            .err(),
            Some(Error::Denied)
        );
        let manifest = Manifest {
            protocol: Protocol::Http,
            operations: [OperationName::parse("GET /").unwrap()].into(),
            max_payload_bytes: 64,
        };
        let publish = Announcement {
            key: &key,
            manifest: &manifest,
            revision: 2,
            nonce: a.nonce,
            issued_at: 100,
            expires_at: 130,
        };
        let other = Announcement {
            key: &second,
            nonce: b.nonce,
            ..publish
        };
        let wrong = sign.sign(
            &envelope
                .signing_bytes(&publisher.principal, &[&publish, &other])
                .unwrap(),
        );
        assert!(envelope
            .verify_withdrawals(
                &n("owner"),
                &publisher,
                wrong.as_ref().try_into().unwrap(),
                &[&a, &b]
            )
            .is_err());
        assert!(envelope
            .verify(&n("owner"), &publisher, sig, &[&publish, &other])
            .is_err());
    }
}
