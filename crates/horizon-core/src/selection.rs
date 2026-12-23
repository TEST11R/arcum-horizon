//! Provider selection. Sentinel freshness and Auth audience are inputs from
//! trusted observers. This function does not collect telemetry or place work.
use crate::catalogue::Name;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProviderOffer {
    pub id: Name,
    pub capacity: u16,
    pub sentinel_fresh: bool,
    pub trust_failed: bool,
    pub isolation_ok: bool,
    pub audience_ok: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SelectError {
    TrustFailed,
    NoneEligible,
}

/// Any critical trust failure rejects the whole selection. A stale or
/// isolated provider is skipped. Absence of an eligible provider is not a
/// fallback to an unchecked provider.
pub fn select(offers: &[ProviderOffer]) -> Result<&Name, SelectError> {
    if offers.iter().any(|offer| offer.trust_failed) {
        return Err(SelectError::TrustFailed);
    }
    offers
        .iter()
        .find(|offer| {
            offer.capacity > 0 && offer.sentinel_fresh && offer.isolation_ok && offer.audience_ok
        })
        .map(|offer| &offer.id)
        .ok_or(SelectError::NoneEligible)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(value: &str) -> Name {
        Name::parse(value).unwrap()
    }

    fn offer(id: &str, fresh: bool, trust_failed: bool, capacity: u16) -> ProviderOffer {
        ProviderOffer {
            id: name(id),
            capacity,
            sentinel_fresh: fresh,
            trust_failed,
            isolation_ok: true,
            audience_ok: true,
        }
    }

    #[test]
    fn trust_failure_blocks_even_when_another_provider_looks_healthy() {
        let offers = [
            offer("broken", true, true, 2),
            offer("healthy", true, false, 2),
        ];
        assert_eq!(select(&offers), Err(SelectError::TrustFailed));
    }

    #[test]
    fn skips_stale_and_empty_capacity() {
        let offers = [
            offer("stale", false, false, 2),
            offer("empty", true, false, 0),
        ];
        assert_eq!(select(&offers), Err(SelectError::NoneEligible));
        let offers = [
            offer("stale", false, false, 2),
            offer("ready", true, false, 1),
        ];
        assert_eq!(select(&offers).unwrap().as_str(), "ready");
    }
}
