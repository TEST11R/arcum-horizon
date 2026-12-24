//! Reconnect classification. This does not mutate the link book and does
//! not replay a message that was in flight during the partition.
use crate::{
    catalogue::Name,
    federation::{LinkBook, LinkStatus},
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ZoneReport {
    pub zone: Name,
    pub generation: u64,
    pub identity: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Drift {
    Eligible,
    Partitioned,
    Unknown,
    Stale,
    Identity,
}

/// A higher generation with the same identity is eligible to reconnect.
/// The caller must still call `reconnect`. A partitioned peer is not
/// delivered to from this classification.
pub fn classify(book: &LinkBook, tenant: &Name, report: &ZoneReport) -> Drift {
    if report.generation == 0 || report.identity == [0; 32] {
        return Drift::Identity;
    }
    match book.status(tenant, &report.zone) {
        LinkStatus::Unknown => Drift::Unknown,
        LinkStatus::Partitioned => Drift::Partitioned,
        LinkStatus::Live => {
            // Live status does not expose the stored generation. The caller
            // passes the generation it last accepted. Eligibility here only
            // means the link is currently live and the report is well formed.
            Drift::Eligible
        }
    }
}

/// Compare a stored generation with an observed one. Older observations
/// are stale. This does not accept a nonce.
pub fn generation(stored: u64, observed: u64, same_identity: bool) -> Drift {
    if stored == 0 || observed == 0 || !same_identity {
        return Drift::Identity;
    }
    if observed < stored {
        Drift::Stale
    } else {
        Drift::Eligible
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::federation::{LinkBook, ZonePeer};

    fn name(value: &str) -> Name {
        Name::parse(value).unwrap()
    }

    #[test]
    fn partition_is_not_eligible_and_older_generation_is_stale() {
        let mut book = LinkBook::new();
        let tenant = name("owner");
        book.register(
            &tenant,
            ZonePeer {
                tenant: tenant.clone(),
                zone: name("lab"),
                mini_id: name("mini-era"),
                generation: 4,
                identity: [9; 32],
            },
        )
        .unwrap();
        let report = ZoneReport {
            zone: name("lab"),
            generation: 5,
            identity: [9; 32],
        };
        assert_eq!(classify(&book, &tenant, &report), Drift::Eligible);
        book.partition(&tenant, &name("lab")).unwrap();
        assert_eq!(classify(&book, &tenant, &report), Drift::Partitioned);
        assert_eq!(generation(4, 3, true), Drift::Stale);
        assert_eq!(generation(4, 4, false), Drift::Identity);
        assert_eq!(generation(4, 6, true), Drift::Eligible);
    }
}
