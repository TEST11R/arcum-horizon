//! Match independent zone placement and installed host observations. This
//! metadata decision never supplies app identity, an operation grant, or a route.

use crate::catalogue::Zone;
use std::num::NonZeroU64;

pub struct HostPin<'a> {
    pub zone: &'a Zone,
    pub placement_revision: NonZeroU64,
    pub native_host_id: &'a str,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Mismatch {
    InactivePlacement,
    PlacementChanged,
    HostUnobserved,
    HostChanged,
}

impl HostPin<'_> {
    /// Pass an independently configured exact pin and observations from
    /// trusted readers, never values inferred from a caller or from each other.
    pub fn compare(
        &self,
        placement: Option<(&Zone, NonZeroU64)>,
        installed_native_host: Option<&str>,
    ) -> Result<(), Mismatch> {
        self.compare_placement(placement)?;
        let host = installed_native_host.ok_or(Mismatch::HostUnobserved)?;
        if host.is_empty() || host != self.native_host_id {
            return Err(Mismatch::HostChanged);
        }
        Ok(())
    }
    /// Check placement before and after asking the separate host reader.
    /// Readers must provide fresh observations; this is not a lease and
    /// does not authorize use after either source changes again.
    pub fn observe<'zone, 'host>(
        &self,
        mut placement: impl FnMut() -> Option<(&'zone Zone, NonZeroU64)>,
        host: impl FnOnce() -> Option<&'host str>,
    ) -> Result<(), Mismatch> {
        let before = placement();
        self.compare_placement(before)?;
        self.compare(before, host())?;
        self.compare_placement(placement())
    }

    fn compare_placement(&self, placement: Option<(&Zone, NonZeroU64)>) -> Result<(), Mismatch> {
        let (observed, revision) = placement.ok_or(Mismatch::InactivePlacement)?;
        if observed != self.zone || revision != self.placement_revision {
            return Err(Mismatch::PlacementChanged);
        }
        Ok(())
    }
}
