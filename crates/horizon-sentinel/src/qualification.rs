//! Opt-in, bounded lab exercise. Never mount this as a service or readiness
//! probe. Uses the real native ledger and independently admitted collector.
use crate::{
    durable::CommitIds,
    managed_collector::{self, ManagedOutcome},
    worker::{ConfirmedReceipt, TickIds, Worker},
    Placement, Verifier,
};
use horizon_central::{collector_package::CollectorPackage, components::NativeLabPaths};
use horizon_store::evidence::{Binding, Ledger};
use sentinel_core::{Enrollment, NodeId, TenantId};
use std::{io, num::NonZeroU64, time::Duration};

#[derive(Debug)]
pub enum Error {
    Rows,
    RequestIds,
    Configuration(crate::Denial),
    Ledger(horizon_store::Error),
    Paths(io::ErrorKind),
    UnexpectedCheckpoint,
    EnrollmentChanged,
    WrongScopeNotDenied,
    Worker(crate::worker::Error),
    Tick(managed_collector::Error),
    UnexpectedReceipt,
}

#[derive(Debug)]
pub struct Evidence {
    pub first: ConfirmedReceipt,
    pub reopened: ConfirmedReceipt,
}

pub struct Lab<'a> {
    pub binding: &'a Binding,
    pub paths: &'a NativeLabPaths,
    pub receipt_rows: [NonZeroU64; 2],
}

impl Lab<'_> {
    /// One initial tick and one tick after dropping and reopening the native
    /// client, worker and verifier. This does NOT restart the SSDB engine.
    /// Preconditions: exclusive disposable enrollment, active at sequence zero,
    /// and two empty rows reserved by its operator. On error do not rerun:
    /// inspect native state first. This routine does not enroll or retry.
    pub fn run(self, collector: &mut CollectorPackage) -> Result<Evidence, Error> {
        if self.receipt_rows[0] == self.receipt_rows[1] {
            return Err(Error::Rows);
        }
        self.paths
            .checked_collector_state()
            .map_err(|err| Error::Paths(err.kind()))?;
        let ids = fresh_ids::<18>()?;
        let ledger = self.open()?;
        let mut wrong = self.binding.clone();
        wrong.sentinel_tenant = if self.binding.sentinel_tenant == [1; 16] {
            [2; 16]
        } else {
            [1; 16]
        };
        if !matches!(
            ledger.checkpoint(ids[0], ids[1], &wrong),
            Err(horizon_store::Error::Scope)
        ) {
            return Err(Error::WrongScopeNotDenied);
        }
        let checkpoint = ledger
            .checkpoint(ids[2], ids[3], self.binding)
            .map_err(Error::Ledger)?;
        if !checkpoint.is_some_and(|c| c.active() && c.sequence() == 0) {
            return Err(Error::UnexpectedCheckpoint);
        }
        let first = self.once(&ledger, collector, ids[4..11].try_into().unwrap(), 0)?;
        let enrollment = ledger.enrollment_binding();
        drop(ledger);
        let ledger = self.open()?;
        if ledger.enrollment_binding() != enrollment {
            return Err(Error::EnrollmentChanged);
        }
        let reopened = self.once(&ledger, collector, ids[11..18].try_into().unwrap(), 1)?;
        if !ordered(
            first.sequence(),
            first.nonce(),
            reopened.sequence(),
            reopened.nonce(),
        ) {
            return Err(Error::UnexpectedReceipt);
        }
        Ok(Evidence { first, reopened })
    }

    fn open(&self) -> Result<Ledger, Error> {
        let ledger = Ledger::open(
            self.binding.zone.tenant.clone(),
            self.binding.sentinel_tenant,
            self.paths
                .checked_enrollment()
                .map_err(|err| Error::Paths(err.kind()))?,
        )
        .map_err(Error::Ledger)?;
        self.paths
            .check_opened_socket(ledger.socket_path())
            .map_err(|err| Error::Paths(err.kind()))?;
        Ok(ledger)
    }

    fn once(
        &self,
        ledger: &Ledger,
        collector: &mut CollectorPackage,
        ids: [[u8; 16]; 7],
        phase: usize,
    ) -> Result<ConfirmedReceipt, Error> {
        let b = self.binding;
        let tenant = TenantId(b.sentinel_tenant);
        let mut verifier = Verifier::new(
            &b.zone.tenant,
            tenant,
            vec![Placement {
                zone: b.zone.clone(),
                enrollment: Enrollment {
                    node: NodeId(b.node),
                    tenant,
                    public_key: b.verifying_key,
                    generation: b.generation,
                    revoked: false,
                },
            }],
            30_000,
        )
        .map_err(Error::Configuration)?;
        let mut worker = Worker::from_checkpoint(
            b.clone(),
            ledger,
            &mut verifier,
            ids[0],
            ids[1],
            Duration::from_secs(1),
        )
        .map_err(Error::Worker)?;
        if !worker.starts_at(phase as u64) {
            return Err(Error::UnexpectedCheckpoint);
        }
        let ids = TickIds::new(
            CommitIds {
                locate: ids[2],
                read: ids[3],
                commit: ids[4],
                receipt_row: self.receipt_rows[phase],
            },
            ids[5],
            ids[6],
        )
        .map_err(Error::Worker)?;
        match managed_collector::tick(
            &mut worker,
            collector,
            self.paths
                .checked_collector_state()
                .map_err(|err| Error::Paths(err.kind()))?,
            ids,
            Duration::from_secs(5),
        )
        .map_err(Error::Tick)?
        {
            ManagedOutcome::Confirmed(receipt)
                if receipt.generation() > 0 && receipt.sequence() == phase as u64 + 1 =>
            {
                Ok(receipt)
            }
            _ => Err(Error::UnexpectedReceipt),
        }
    }
}

fn fresh_ids<const N: usize>() -> Result<[[u8; 16]; N], Error> {
    let mut ids = [[0; 16]; N];
    for i in 0..N {
        getrandom::fill(&mut ids[i]).map_err(|_| Error::RequestIds)?;
        if ids[i] == [0; 16] || ids[..i].contains(&ids[i]) {
            return Err(Error::RequestIds);
        }
    }
    Ok(ids)
}

fn ordered(first: u64, first_nonce: [u8; 16], second: u64, second_nonce: [u8; 16]) -> bool {
    first == 1
        && second == 2
        && first_nonce != [0; 16]
        && second_nonce != [0; 16]
        && first_nonce != second_nonce
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qualification_requires_distinct_receipts_in_native_order() {
        assert!(ordered(1, [1; 16], 2, [2; 16]));
        assert!(!ordered(1, [1; 16], 3, [2; 16]));
        assert!(!ordered(1, [1; 16], 2, [1; 16]));
        assert!(!ordered(1, [1; 16], 2, [0; 16]));
    }
}
