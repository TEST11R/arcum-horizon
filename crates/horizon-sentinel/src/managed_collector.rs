//! Connects the admitted Central collector process to native Sentinel admission.
//! Neither a clean exit nor a valid sample without receipt readback is ready.
use crate::{
    collector_io,
    worker::{ConfirmedReceipt, Outcome, TickIds, Worker},
};
use horizon_central::{collector_package::CollectorPackage, collector_process};
use std::{io, path::Path, time::Duration};

#[derive(Debug)]
pub enum Error {
    Collector(collector_process::Error),
    Worker(crate::worker::Error),
    MissingReceipt,
}

#[derive(Debug, Eq, PartialEq)]
pub enum ManagedOutcome {
    NotDue,
    Confirmed(ConfirmedReceipt),
}

/// The caller retains the admitted process handle and independent provisioning.
/// No signing credentials are accepted or read by this adapter.
pub fn tick(
    worker: &mut Worker<'_>,
    collector: &mut CollectorPackage,
    operator_state: &Path,
    ids: TickIds,
    budget: Duration,
) -> Result<ManagedOutcome, Error> {
    let mut process_failure = None;
    let outcome = worker.tick_with_collector_io(ids, |request| {
        let request = request.request_wire()?;
        collector
            .collect(operator_state, &request, budget)
            .map_err(|failure| {
                let kind = process_error_kind(&failure);
                process_failure = Some(failure);
                collector_io::Error::Io(io::Error::from(kind))
            })
    });
    if let Some(failure) = process_failure {
        return Err(Error::Collector(failure));
    }
    match outcome.map_err(Error::Worker)? {
        Outcome::NotDue => Ok(ManagedOutcome::NotDue),
        Outcome::Confirmed(generation) => worker
            .latest_confirmed()
            .filter(|receipt| receipt.generation() == generation)
            .map(ManagedOutcome::Confirmed)
            .ok_or(Error::MissingReceipt),
    }
}

fn process_error_kind(failure: &collector_process::Error) -> io::ErrorKind {
    use collector_process::Error as C;
    match failure {
        C::Timeout => io::ErrorKind::TimedOut,
        C::OutstandingChild => io::ErrorKind::WouldBlock,
        C::Request => io::ErrorKind::InvalidInput,
        C::Framing => io::ErrorKind::InvalidData,
        C::Exit(_) => io::ErrorKind::BrokenPipe,
        C::Io(err) => err.kind(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timeout_busy_and_invalid_output_remain_transport_failures() {
        use collector_process::Error as C;
        for (error, kind) in [
            (C::Timeout, io::ErrorKind::TimedOut),
            (C::OutstandingChild, io::ErrorKind::WouldBlock),
            (C::Request, io::ErrorKind::InvalidInput),
            (C::Framing, io::ErrorKind::InvalidData),
            (
                C::Io(io::ErrorKind::PermissionDenied.into()),
                io::ErrorKind::PermissionDenied,
            ),
        ] {
            assert_eq!(process_error_kind(&error), kind);
        }
    }
}
