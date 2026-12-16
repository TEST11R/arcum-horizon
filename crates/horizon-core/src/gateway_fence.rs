//! Durable gateway metadata model. It records ownership and exact route
//! commitments, not proofs, proxy destinations, or permission to serve.
use crate::{
    catalogue::Name,
    gateway::{PublicHost, PublicMethod, PublicPath},
};
use std::collections::BTreeMap;

pub const MAX_ROUTE_FENCES: usize = 4;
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
