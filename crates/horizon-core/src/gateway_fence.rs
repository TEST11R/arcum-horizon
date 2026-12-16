//! Durable gateway metadata model. It records ownership and exact route
//! commitments, not proofs, proxy destinations, or permission to serve.
use crate::{
    catalogue::Name,
    gateway::{PublicHost, PublicMethod, PublicPath},
};
use std::collections::BTreeMap;

pub const MAX_ROUTE_FENCES: usize = 4;
pub const MAX_FENCE_PATH: usize = 512;
const MAX_REVISION: u64 = i64::MAX as u64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Invalid,
    Stale,
    Inactive,
    Duplicate,
    Capacity,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct RouteKey {
    pub method: PublicMethod,
    pub path: PublicPath,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RouteFence {
    pub key: RouteKey,
    pub revision: u64,
    /// Digest of the independently approved exact route configuration.
    pub config_digest: [u8; 32],
    pub revoked: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Claim {
    pub host: PublicHost,
    pub owner: Name,
    pub revision: u64,
    pub proof_revision: u64,
    pub verified_until_ms: u64,
    pub revoked: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GatewayFence {
    claim: Claim,
    routes: BTreeMap<RouteKey, RouteFence>,
}

impl GatewayFence {
    pub fn reserve(
        host: PublicHost,
        owner: Name,
        proof_revision: u64,
        verified_until_ms: u64,
        now_ms: u64,
    ) -> Result<Self, Error> {
        if verified_until_ms <= now_ms {
            return Err(Error::Inactive);
        }
        Self::restore(
            Claim {
                host,
                owner,
                revision: 1,
                proof_revision,
                verified_until_ms,
                revoked: false,
            },
            &[],
        )
    }

    /// Decode a persisted image structurally; this does not attest which
    /// transaction stored it, validate DNS, or make any route eligible.
    pub fn restore(claim: Claim, routes: &[RouteFence]) -> Result<Self, Error> {
        if !valid_revision(claim.revision)
            || !valid_revision(claim.proof_revision)
            || claim.verified_until_ms == 0
            || claim.verified_until_ms > MAX_REVISION
        {
            return Err(Error::Invalid);
        }
        if routes.len() > MAX_ROUTE_FENCES {
            return Err(Error::Capacity);
        }
        let mut contents = BTreeMap::new();
        for route in routes {
            if !valid_revision(route.revision)
                || route.config_digest == [0; 32]
                || route.revision >= claim.revision
                || route.key.path.as_str().len() > MAX_FENCE_PATH
            {
                return Err(Error::Invalid);
            }
            if contents.insert(route.key.clone(), route.clone()).is_some() {
                return Err(Error::Duplicate);
            }
        }
        Ok(Self {
            claim,
            routes: contents,
        })
    }

    pub fn claim(&self) -> &Claim {
        &self.claim
    }

    pub fn routes(&self) -> impl ExactSizeIterator<Item = &RouteFence> {
        self.routes.values()
    }

    /// Trusted policy code supplies an independently approved configuration
    /// digest and next per-route revision. No implied route authorization.
    pub fn publish(
        &self,
        key: RouteKey,
        revision: u64,
        config_digest: [u8; 32],
        now_ms: u64,
    ) -> Result<Self, Error> {
        self.check_active(now_ms)?;
        if !valid_revision(revision)
            || config_digest == [0; 32]
            || key.path.as_str().len() > MAX_FENCE_PATH
        {
            return Err(Error::Invalid);
        }
        match self.routes.get(&key) {
            Some(route) if route.revoked => return Err(Error::Inactive),
            Some(route) if successor(route.revision)? != revision => return Err(Error::Stale),
            None if revision != 1 => return Err(Error::Stale),
            None if self.routes.len() == MAX_ROUTE_FENCES => return Err(Error::Capacity),
            _ => (),
        }
        let mut next = self.advanced()?;
        next.routes.insert(
            key.clone(),
            RouteFence {
                key,
                revision,
                config_digest,
                revoked: false,
            },
        );
        Ok(next)
    }

    pub fn withdraw(&self, key: &RouteKey, revision: u64, now_ms: u64) -> Result<Self, Error> {
        self.check_active(now_ms)?;
        let mut next = self.advanced()?;
        let route = next.routes.get_mut(key).ok_or(Error::Inactive)?;
        if route.revoked {
            return Err(Error::Inactive);
        }
        if revision != successor(route.revision)? {
            return Err(Error::Stale);
        }
        route.revision = revision;
        route.revoked = true;
        Ok(next)
    }

    /// Requires independently verified later proof for the same host/owner.
    /// Do not revive an expired or revoked claim.
    pub fn renew(
        &self,
        proof_revision: u64,
        verified_until_ms: u64,
        now_ms: u64,
    ) -> Result<Self, Error> {
        self.check_active(now_ms)?;
        if !valid_revision(proof_revision) || verified_until_ms > MAX_REVISION {
            return Err(Error::Invalid);
        }
        if proof_revision <= self.claim.proof_revision
            || verified_until_ms <= self.claim.verified_until_ms
        {
            return Err(Error::Stale);
        }
        let mut next = self.advanced()?;
        next.claim.proof_revision = proof_revision;
        next.claim.verified_until_ms = verified_until_ms;
        Ok(next)
    }

    /// Keep the globally unique hostname and prior route evidence; every route
    /// becomes ineligible with this single domain update.
    pub fn revoke(&self) -> Result<Self, Error> {
        if self.claim.revoked {
            return Err(Error::Inactive);
        }
        let mut next = self.advanced()?;
        next.claim.revoked = true;
        Ok(next)
    }

    fn check_active(&self, now_ms: u64) -> Result<(), Error> {
        if self.claim.revoked || now_ms >= self.claim.verified_until_ms {
            Err(Error::Inactive)
        } else {
            Ok(())
        }
    }

    fn advanced(&self) -> Result<Self, Error> {
        let mut next = self.clone();
        next.claim.revision = successor(self.claim.revision)?;
        Ok(next)
    }

    pub fn active_route(&self, key: &RouteKey, now_ms: u64) -> Option<&RouteFence> {
        if self.claim.revoked || now_ms >= self.claim.verified_until_ms {
            return None;
        }
        self.routes.get(key).filter(|route| !route.revoked)
    }
}

fn valid_revision(revision: u64) -> bool {
    (1..=MAX_REVISION).contains(&revision)
}

fn successor(revision: u64) -> Result<u64, Error> {
    revision
        .checked_add(1)
        .filter(|next| valid_revision(*next))
        .ok_or(Error::Stale)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(path: &str) -> RouteKey {
        RouteKey {
            method: PublicMethod::Get,
            path: PublicPath::parse(path).unwrap(),
        }
    }

    fn fence() -> GatewayFence {
        GatewayFence::reserve(
            PublicHost::parse("shop.example.test").unwrap(),
            Name::parse("a").unwrap(),
            1,
            100,
            10,
        )
        .unwrap()
    }

    #[test]
    fn exact_publication_tombstones_and_domain_revocation_keep_history() {
        let a = key("/a");
        let b = key("/b");
        let state = fence().publish(a.clone(), 1, [1; 32], 10).unwrap();
        assert_eq!(state.publish(a.clone(), 1, [2; 32], 12), Err(Error::Stale));
        let state = state.publish(b.clone(), 1, [3; 32], 12).unwrap();
        let state = state.withdraw(&a, 2, 14).unwrap();
        assert_eq!(state.active_route(&a, 14), None);
        assert!(state.active_route(&b, 14).is_some());
        assert_eq!(state.publish(a, 3, [2; 32], 15), Err(Error::Inactive));
        let state = state.revoke().unwrap();
        assert_eq!(state.active_route(&b, 15), None);
        assert_eq!(state.routes().len(), 2);
        assert!(state.claim().revoked);
        assert_eq!(state.renew(2, 101, 15), Err(Error::Inactive));
    }

    #[test]
    fn expiry_renewal_and_revision_ceiling_fail_closed() {
        let state = fence();
        assert_eq!(state.renew(2, 150, 100), Err(Error::Inactive));
        assert_eq!(state.renew(1, 150, 99), Err(Error::Stale));
        assert_eq!(state.renew(2, 100, 99), Err(Error::Stale));
        let state = state.renew(2, 150, 99).unwrap();
        assert_eq!(state.claim().revision, 2);
        assert_eq!(state.claim().proof_revision, 2);
        assert_eq!(
            state.publish(key("/a"), 1, [1; 32], 150),
            Err(Error::Inactive)
        );
        let capped = GatewayFence::restore(
            Claim {
                revision: MAX_REVISION,
                ..state.claim().clone()
            },
            &[],
        )
        .unwrap();
        assert_eq!(capped.revoke(), Err(Error::Stale));
    }
}
