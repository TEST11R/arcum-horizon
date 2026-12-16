//! Bounded, process-local gateway admission budgets. Not an application
//! grant, forwarding operation, or distributed production rate limit.
use std::collections::VecDeque;

const WINDOW_MS: u64 = 60_000;
const MAX_PER_MINUTE: u16 = 10_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Clock,
    Configuration,
    Rate,
    Busy,
    Capacity,
    WrongRevision,
    Policy,
    Unavailable,
}

#[derive(Default)]
pub struct RateWindow {
    recent: VecDeque<u64>,
    latest_ms: u64,
}

impl RateWindow {
    /// Record a locally admitted attempt. At the precise 60s boundary
    /// an old admission expires; a rewound clock cannot refill the queue.
    pub fn admit(&mut self, now_ms: u64, limit: u16) -> Result<(), Error> {
        if !(1..=MAX_PER_MINUTE).contains(&limit) {
            return Err(Error::Configuration);
        }
        if now_ms == 0 || now_ms < self.latest_ms {
            return Err(Error::Clock);
        }
        self.latest_ms = now_ms;
        while self
            .recent
            .front()
            .is_some_and(|old| now_ms - old >= WINDOW_MS)
        {
            self.recent.pop_front();
        }
        if self.recent.len() >= usize::from(limit) {
            return Err(Error::Rate);
        }
        self.recent.push_back(now_ms);
        Ok(())
    }
}

use crate::gateway_manifest::RouteManifest;
use horizon_core::{catalogue::Name, gateway::RequestKey};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

const MAX_ROUTE_BUCKETS: usize = 128;

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Scope {
    owner: Name,
    request: RequestKey,
}

struct Bucket {
    latest_revision: u64,
    digest: [u8; 32],
    rate: RateWindow,
    in_flight: u16,
}

/// One controller must be shared by the local worker pool. Creating another
/// controller or restarting does not preserve these local counters.
#[derive(Default)]
pub struct GatewayBudget {
    buckets: Mutex<BTreeMap<Scope, Arc<Mutex<Bucket>>>>,
}

/// Non-cloneable slot for local accounting across completion or cancellation.
/// It grants neither application access nor permission to send a packet.
pub struct BudgetSlot {
    bucket: Arc<Mutex<Bucket>>,
}

impl Drop for BudgetSlot {
    fn drop(&mut self) {
        // Poisoned state already denies new attempts. Never reopen it.
        if let Ok(mut bucket) = self.bucket.lock() {
            bucket.in_flight = bucket.in_flight.saturating_sub(1);
        }
    }
}

impl GatewayBudget {
    /// Reserve one local accounting slot only after exact checked native
    /// publication. The slot must remain alive during any later operation.
    pub fn admit_checked(
        &self,
        request: &crate::gateway_ingress::PublishedRequest<'_>,
        now_ms: u64,
    ) -> Result<BudgetSlot, Error> {
        let (publication, _, _) = request.selection(now_ms).map_err(|_| Error::Policy)?;
        self.account(publication.manifest(), now_ms)
    }

    /// Local accounting under caller-provided manifest shape only. Route
    /// attestation and request checks are independent prerequisites.
    fn account(&self, manifest: &RouteManifest, now_ms: u64) -> Result<BudgetSlot, Error> {
        if now_ms == 0 {
            return Err(Error::Clock);
        }
        let digest = manifest.digest().map_err(|_| Error::Configuration)?;
        let route = &manifest.route;
        let scope = Scope {
            owner: route.owner.clone(),
            request: route.request.clone(),
        };
        let bucket = {
            let mut buckets = self.buckets.lock().map_err(|_| Error::Unavailable)?;
            if let Some(existing) = buckets.get(&scope) {
                Arc::clone(existing)
            } else {
                if buckets.len() >= MAX_ROUTE_BUCKETS {
                    return Err(Error::Capacity);
                }
                let new = Arc::new(Mutex::new(Bucket {
                    latest_revision: route.revision,
                    digest,
                    rate: RateWindow::default(),
                    in_flight: 0,
                }));
                buckets.insert(scope, Arc::clone(&new));
                new
            }
        };
        {
            let mut state = bucket.lock().map_err(|_| Error::Unavailable)?;
            if now_ms < state.rate.latest_ms {
                return Err(Error::Clock);
            }
            if route.revision < state.latest_revision
                || (route.revision == state.latest_revision && digest != state.digest)
            {
                return Err(Error::WrongRevision);
            }
            // A newer configuration is pinned on observation, even if its
            // tighter limits deny admission. A rollout cannot reset usage.
            state.latest_revision = route.revision;
            state.digest = digest;
            // Concurrency denial is not a rate charge, but this checked
            // revision was already observed at this time.
            state.rate.latest_ms = now_ms;
            if state.in_flight >= manifest.limits.in_flight {
                return Err(Error::Busy);
            }
            state
                .rate
                .admit(now_ms, manifest.limits.requests_per_minute)?;
            state.in_flight += 1;
        }
        Ok(BudgetSlot { bucket })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gateway_manifest::{Exposure, Limits};
    use horizon_core::{
        catalogue::{AppKey, Protocol, ServiceKey, ZoneKey},
        gateway::{PublicHost, PublicMethod, PublicPath, RouteSpec, RouteState},
    };

    fn fixture() -> RouteManifest {
        let n = |value| Name::parse(value).unwrap();
        let owner = n("a");
        RouteManifest {
            route: RouteSpec {
                request: RequestKey {
                    host: PublicHost::parse("shop.example.test").unwrap(),
                    path: PublicPath::parse("/items").unwrap(),
                    method: PublicMethod::Get,
                },
                owner: owner.clone(),
                revision: 1,
                state: RouteState::Published,
                expires_at_ms: 100_000,
                ingress: n("edge"),
                protocol: Protocol::Http,
                service_revision: 1,
                primary: ServiceKey {
                    app: AppKey {
                        zone: ZoneKey {
                            tenant: owner,
                            zone: n("eu"),
                        },
                        app: n("shop"),
                        deployment: n("one"),
                    },
                    service: n("items"),
                },
                read_replicas: vec![],
                max_body_bytes: 0,
            },
            exposure: Exposure::AnonymousReadOnly,
            limits: Limits {
                header_bytes: 100,
                timeout_ms: 100,
                in_flight: 1,
                requests_per_minute: 2,
            },
        }
    }

    #[test]
    fn slot_release_does_not_refund_rate_and_rollout_does_not_reset_usage() {
        let quota = GatewayBudget::default();
        let initial = fixture();
        let first = quota.account(&initial, 10).unwrap();
        assert_eq!(quota.account(&initial, 11).err(), Some(Error::Busy));
        drop(first);
        drop(quota.account(&initial, 12).unwrap());
        let mut revised = initial.clone();
        revised.route.revision = 2;
        revised.limits.timeout_ms += 1;
        assert_eq!(quota.account(&revised, 13).err(), Some(Error::Rate));
        assert_eq!(
            quota.account(&initial, 14).err(),
            Some(Error::WrongRevision)
        );
        assert_eq!(quota.account(&revised, 12).err(), Some(Error::Clock));
        assert_eq!(quota.account(&revised, 60_009).err(), Some(Error::Rate));
        assert!(quota.account(&revised, 60_010).is_ok());
    }

    #[test]
    fn busy_new_revision_fences_rewound_clock_without_charging_rate() {
        let quota = GatewayBudget::default();
        let initial = fixture();
        let slot = quota.account(&initial, 100).unwrap();
        let mut next = initial.clone();
        next.route.revision = 2;
        assert_eq!(quota.account(&next, 300).err(), Some(Error::Busy));
        drop(slot);
        assert_eq!(quota.account(&next, 299).err(), Some(Error::Clock));
        // The Busy denial did not consume the remaining rate admission.
        assert!(quota.account(&next, 300).is_ok());
    }

    #[test]
    fn clock_rewind_and_same_revision_digest_replacement_fail_closed() {
        let quota = GatewayBudget::default();
        let initial = fixture();
        drop(quota.account(&initial, 10).unwrap());
        let mut changed = initial.clone();
        changed.limits.in_flight = 2;
        assert_eq!(
            quota.account(&changed, 12).err(),
            Some(Error::WrongRevision)
        );
        assert_eq!(quota.account(&initial, 9).err(), Some(Error::Clock));
        assert!(quota.account(&initial, 13).is_ok());
    }
}
