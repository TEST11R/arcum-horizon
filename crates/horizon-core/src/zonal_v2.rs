//! Match independent zone placement and installed host observations. This
//! metadata decision never supplies app identity, an operation grant, or a route.

use crate::catalogue::Zone;
use std::{num::NonZeroU64, time::Duration};

pub struct HostPin<'a> {
    pub zone: &'a Zone,
    pub placement_revision: NonZeroU64,
    pub native_host_id: &'a str,
}

/// The trusted reader supplies its own observation time, not a value
/// reported by the host under inspection.
pub struct TimedHostObservation<'a> {
    pub native_host_id: &'a str,
    pub observed_at: Duration,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Mismatch {
    InactivePlacement,
    PlacementChanged,
    HostUnobserved,
    HostChanged,
    HostOutsideWindow,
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

    /// Confirm separate placement and installed-host readbacks twice.
    /// The final placement is checked after the second host observation.
    /// This fences a changed observation, but is not a lease, an atomic
    /// snapshot, or a claim that the installed host is serving requests.
    pub fn observe_confirmed<'zone, 'host>(
        &self,
        mut placement: impl FnMut() -> Option<(&'zone Zone, NonZeroU64)>,
        mut host: impl FnMut() -> Option<&'host str>,
    ) -> Result<(), Mismatch> {
        for _ in 0..2 {
            let observed = placement();
            self.compare_placement(observed)?;
            self.compare(observed, host())?;
        }
        self.compare_placement(placement())
    }

    /// Check the same pins and also bound each readback's age with the
    /// reader's clock domain. A future observation or backward sample
    /// cannot qualify. This does not establish service readiness.
    pub fn observe_confirmed_fresh<'zone, 'host>(
        &self,
        mut placement: impl FnMut() -> Option<(&'zone Zone, NonZeroU64)>,
        mut host: impl FnMut() -> Option<TimedHostObservation<'host>>,
        mut clock: impl FnMut() -> Duration,
        max_age: Duration,
    ) -> Result<(), Mismatch> {
        let mut last = None;
        for _ in 0..2 {
            let zone = placement();
            self.compare_placement(zone)?;
            let observation = host().ok_or(Mismatch::HostUnobserved)?;
            self.compare(zone, Some(observation.native_host_id))?;
            let sampled = clock();
            if last.is_some_and(|(at, prior)| observation.observed_at < at || sampled < prior)
                || sampled
                    .checked_sub(observation.observed_at)
                    .is_none_or(|age| age > max_age)
            {
                return Err(Mismatch::HostOutsideWindow);
            }
            last = Some((observation.observed_at, sampled));
        }
        self.compare_placement(placement())?;
        let (read_at, sampled) = last.ok_or(Mismatch::HostUnobserved)?;
        let now = clock();
        if now < sampled || now.checked_sub(read_at).is_none_or(|age| age > max_age) {
            return Err(Mismatch::HostOutsideWindow);
        }
        Ok(())
    }

    fn compare_placement(&self, placement: Option<(&Zone, NonZeroU64)>) -> Result<(), Mismatch> {
        let (observed, revision) = placement.ok_or(Mismatch::InactivePlacement)?;
        if observed != self.zone || revision != self.placement_revision {
            return Err(Mismatch::PlacementChanged);
        }
        Ok(())
    }
}
