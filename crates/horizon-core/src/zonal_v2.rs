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
        let (observed, revision) = placement.ok_or(Mismatch::InactivePlacement)?;
        if observed != self.zone || revision != self.placement_revision {
            return Err(Mismatch::PlacementChanged);
        }
        let host = installed_native_host.ok_or(Mismatch::HostUnobserved)?;
        if host.is_empty() || host != self.native_host_id {
            return Err(Mismatch::HostChanged);
        }
        Ok(())
    }
}
