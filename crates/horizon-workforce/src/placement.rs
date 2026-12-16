//! Independent Central zone metadata, not a destination/worker execution permit.
use crate::Error;
use horizon_core::catalogue::Zone;
use horizon_store::zone::{Placement, Registry};
use std::collections::BTreeSet;

/// Native read IDs for a status observation on each side of an operation.
/// The registry is Central's trusted private zone enrollment, not supplied by a worker.
pub struct PlacementChecks<'a> {
    pub registry: &'a Registry,
    pub ids: [[u8; 16]; 4],
}

impl PlacementChecks<'_> {
    pub(crate) fn validate(&self, operation_ids: &[[u8; 16]]) -> Result<(), Error> {
        validate_ids(&self.ids, operation_ids)
    }

    pub(crate) fn before(
        &self,
        expected: &Zone,
        allowed: &dyn Fn() -> bool,
    ) -> Result<Placement, Error> {
        let found = self
            .registry
            .read_while(self.ids[0], self.ids[1], &expected.key, allowed)
            .map_err(|_| Error::Storage)?
            .ok_or(Error::Placement)?;
        if !active_matches(expected, found.active_zone()) {
            return Err(Error::Placement);
        }
        Ok(found)
    }

    pub(crate) fn unchanged(
        &self,
        expected: &Zone,
        before: &Placement,
        allowed: &dyn Fn() -> bool,
    ) -> bool {
        matches!(
            self.registry.read_while(self.ids[2], self.ids[3], &expected.key, allowed),
            Ok(Some(after)) if &after == before && active_matches(expected, after.active_zone())
        )
    }
}

fn validate_ids(placement_ids: &[[u8; 16]; 4], operation_ids: &[[u8; 16]]) -> Result<(), Error> {
    let all: BTreeSet<_> = placement_ids.iter().chain(operation_ids).collect();
    if all.len() != placement_ids.len() + operation_ids.len() || all.contains(&[0; 16]) {
        return Err(Error::InvalidRecord);
    }
    Ok(())
}

fn active_matches(expected: &Zone, observed: Option<&Zone>) -> bool {
    observed == Some(expected)
}

/// A prior native write may have succeeded even if later placement readback
/// fails. In that case do not issue a second write or disclose the receipt.
pub(crate) fn finish<T>(value: T, identical: bool, wrote: bool) -> Result<T, Error> {
    match (identical, wrote) {
        (true, _) => Ok(value),
        (false, true) => Err(Error::MutationUnknown),
        (false, false) => Err(Error::Placement),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_replaced_mini_or_retired_zone_cannot_match_an_enrollment() {
        use horizon_core::catalogue::{Name, ZoneKey};
        let name = |s| Name::parse(s).unwrap();
        let selected = Zone {
            key: ZoneKey {
                tenant: name("owner"),
                zone: name("work"),
            },
            zero_id: name("zero"),
            mini_id: name("original-mini"),
        };
        let mut replacement = selected.clone();
        replacement.mini_id = name("different-mini");
        assert!(active_matches(&selected, Some(&selected)));
        assert!(!active_matches(&selected, Some(&replacement)));
        assert!(!active_matches(&selected, None));
    }

    #[test]
    fn observation_ids_cannot_reuse_a_mutation_or_another_read_id() {
        let ids = [[1; 16], [2; 16], [3; 16], [4; 16]];
        assert_eq!(validate_ids(&ids, &[[5; 16], [6; 16]]), Ok(()));
        assert_eq!(validate_ids(&ids, &[[4; 16]]), Err(Error::InvalidRecord));
        assert_eq!(validate_ids(&ids, &[[5; 16]; 2]), Err(Error::InvalidRecord));
        assert_eq!(validate_ids(&ids, &[[0; 16]]), Err(Error::InvalidRecord));
    }

    #[test]
    fn unresolved_placement_hides_write_receipts_without_authorizing_retry() {
        assert_eq!(finish(7, true, true), Ok(7));
        assert_eq!(finish(7, false, true), Err(Error::MutationUnknown));
        assert_eq!(finish(7, false, false), Err(Error::Placement));
    }
}
