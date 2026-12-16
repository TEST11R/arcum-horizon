//! Narrow Sentinel application readiness, distinct from host telemetry.
//! No health endpoint, network probe execution, or routing authorization.
use horizon_core::catalogue::ServiceKey;
use sentinel_core::NodeId;
use std::time::{Duration, Instant};

const DOMAIN: &[u8; 8] = b"HZHTTP01";
const MAX_AGE_MS: u64 = 30_000;

#[derive(Debug, Eq, PartialEq)]
pub enum Error {
    Configuration,
    WrongProducer,
    WrongPayload,
    Verification(crate::Denial),
    Stale,
    WrongManifest,
    NotEligible,
}

/// Trusted producer enrollment for precisely one deployed service.
pub struct ProbeProducer {
    pub node: NodeId,
    pub key: [u8; 32],
    pub generation: u64,
}

/// Local configuration binds service, version and exact approved manifest.
/// Host memory or another app's status cannot substitute for this kind.
pub struct ProbeBinding {
    service: ServiceKey,
    service_revision: u64,
    manifest_digest: [u8; 32],
    producer: ProbeProducer,
    max_age_ms: u64,
}

impl ProbeBinding {
    pub fn new(
        service: ServiceKey,
        service_revision: u64,
        manifest_digest: [u8; 32],
        producer: ProbeProducer,
        max_age_ms: u64,
    ) -> Result<Self, Error> {
        if !(1..=i64::MAX as u64).contains(&service_revision)
            || !(1..=MAX_AGE_MS).contains(&max_age_ms)
            || manifest_digest == [0; 32]
            || producer.node.0 == [0; 16]
            || producer.key == [0; 32]
            || producer.generation == 0
        {
            return Err(Error::Configuration);
        }
        Ok(Self {
            service,
            service_revision,
            manifest_digest,
            producer,
            max_age_ms,
        })
    }

    /// Exact payload for the existing canonical Sentinel signed-frame API.
    /// The configured producer must independently observe the service.
    pub fn payload(&self, ready: bool) -> Vec<u8> {
        let mut out = Vec::with_capacity(702);
        out.extend_from_slice(DOMAIN);
        for term in [
            &self.service.app.zone.tenant,
            &self.service.app.zone.zone,
            &self.service.app.app,
            &self.service.app.deployment,
            &self.service.service,
        ] {
            let term = term.as_str().as_bytes();
            out.push(term.len() as u8); // Name permits at most 128 ASCII bytes.
            out.extend_from_slice(term);
        }
        out.extend_from_slice(&self.service_revision.to_be_bytes());
        out.extend_from_slice(&self.manifest_digest);
        // Producer is enrolled separately; this epoch prevents a historical
        // stamp from crossing a re-enrollment with the same local address.
        out.extend_from_slice(&self.producer.generation.to_be_bytes());
        out.push(u8::from(ready));
        out
    }

    pub fn max_age_ms(&self) -> u64 {
        self.max_age_ms
    }

    pub fn producer(&self) -> &ProbeProducer {
        &self.producer
    }
}

/// Evidence holds the canonical verifier's borrow. It cannot be copied or
/// accumulated as a durable admission decision.
pub struct GatewayHealth<'a> {
    binding: &'a ProbeBinding,
    observation: crate::AuthenticObservation<'a>,
    ready: bool,
    verified_at_ms: u64,
    lifetime: Duration,
    max_age_ms: u64,
    verified_clock: Instant,
}

pub fn verify<'a>(
    verifier: &'a mut crate::Verifier,
    expected: &'a ProbeBinding,
    header: sentinel_verify::EvidenceHeader,
    payload: &'a [u8],
    signature: &[u8; 64],
    now_ms: u64,
) -> Result<GatewayHealth<'a>, Error> {
    let verified_clock = Instant::now();
    let role = &expected.producer;
    // Check deployment-role enrollment before consuming the canonical replay
    // admission. Merely being enrolled in this zone is not a probe role.
    if header.node != role.node
        || !verifier.zones.get(&role.node).is_some_and(|entry| {
            entry.zone == expected.service.app.zone
                && entry.verifying_key == role.key
                && entry.generation == role.generation
        })
    {
        return Err(Error::WrongProducer);
    }
    let age = now_ms
        .checked_sub(header.observed_unix_ms)
        .ok_or(Error::Stale)?;
    // Probe policy can tighten the verifier's limit, but it cannot extend it
    // once the signed observation has been admitted to local advice.
    let max_age_ms = expected.max_age_ms.min(verifier.max_age_ms);
    let remaining_ms = max_age_ms.checked_sub(age).ok_or(Error::Stale)?;
    // Preserve the inclusive wall-clock boundary (the last millisecond).
    let lifetime = Duration::from_millis(remaining_ms + 1);
    let ready = if payload == expected.payload(true) {
        true
    } else if payload == expected.payload(false) {
        false
    } else {
        return Err(Error::WrongPayload);
    };
    let observation = verifier
        .observe(
            &expected.service.app.zone,
            header,
            payload,
            signature,
            now_ms,
        )
        .map_err(Error::Verification)?;
    Ok(GatewayHealth {
        binding: expected,
        observation,
        ready,
        verified_at_ms: now_ms,
        lifetime,
        max_age_ms,
        verified_clock,
    })
}

impl GatewayHealth<'_> {
    pub fn observed_ms(&self) -> u64 {
        self.observation.header().observed_unix_ms
    }

    pub fn ready(&self) -> bool {
        self.ready
    }

    pub fn binding(&self) -> &ProbeBinding {
        self.binding
    }
}

impl GatewayHealth<'_> {
    /// Re-check the exact config and freshness before projecting into pure
    /// gateway policy. A signed negative report stays negative.
    pub fn for_manifest(
        &self,
        manifest_digest: [u8; 32],
        now_ms: u64,
    ) -> Result<horizon_core::gateway::HealthSample<'_>, Error> {
        if manifest_digest != self.binding.manifest_digest {
            return Err(Error::WrongManifest);
        }
        let observed_at_ms = self.observed_ms();
        if now_ms < self.verified_at_ms
            || self.verified_clock.elapsed() >= self.lifetime
            || now_ms
                .checked_sub(observed_at_ms)
                .is_none_or(|age| age > self.max_age_ms)
        {
            return Err(Error::Stale);
        }
        Ok(horizon_core::gateway::HealthSample {
            service: &self.binding.service,
            service_revision: self.binding.service_revision,
            observed_at_ms,
            ready: self.ready,
        })
    }
}

/// Pure advisory composition over verified publication and exact canonical
/// producer reports. No later forwarding, retry or application access follows.
#[cfg(all(feature = "managed-collector", target_os = "linux"))]
fn advise(
    published: &horizon_central::gateway_manifest::PublishedConfig<'_>,
    request: &horizon_core::gateway::RequestKey,
    ingress: horizon_core::gateway::IngressFacts<'_>,
    evidence: &[&GatewayHealth<'_>],
    now_ms: u64,
) -> Result<GatewayAdvice, Error> {
    if evidence.is_empty() || evidence.len() > 8 {
        return Err(Error::NotEligible);
    }
    let snapshot = published
        .gateway_snapshot(now_ms)
        .map_err(|_| Error::NotEligible)?;
    let health = evidence
        .iter()
        .map(|item| item.for_manifest(published.digest(), now_ms))
        .collect::<Result<Vec<_>, _>>()?;
    let chosen = snapshot
        .candidate(request, ingress, &health, now_ms)
        .map_err(|_| Error::NotEligible)?;
    Ok(GatewayAdvice {
        destination: chosen.destination.clone(),
        route_revision: chosen.route_revision,
        exposure: published.manifest().exposure.clone(),
        limits: published.manifest().limits,
    })
}

/// Consume checked native publication plus exact HTTP request metadata and
/// signed service observations. This returns only local routing advice.
#[cfg(all(feature = "managed-collector", target_os = "linux"))]
pub fn advise_checked(
    request: &horizon_central::gateway_ingress::PublishedRequest<'_>,
    evidence: &[&GatewayHealth<'_>],
    now_ms: u64,
) -> Result<GatewayAdvice, Error> {
    let (published, target, ingress) = request.selection(now_ms).map_err(|_| Error::NotEligible)?;
    advise(published, target, ingress, evidence, now_ms)
}

/// An advisory and the accounting slot for its checked route. Dropping it
/// (including on cancellation) releases the slot, not its rate charge.
#[cfg(all(feature = "managed-collector", target_os = "linux"))]
pub struct BudgetedAdvice {
    pub advice: GatewayAdvice,
    _slot: horizon_central::gateway_budget::BudgetSlot,
}

/// No slot is acquired for an ineligible route. Accounting never turns
/// advisory output into forwarding or an application authorization.
#[cfg(all(feature = "managed-collector", target_os = "linux"))]
fn advise_budgeted(
    budget: &horizon_central::gateway_budget::GatewayBudget,
    request: &horizon_central::gateway_ingress::PublishedRequest<'_>,
    evidence: &[&GatewayHealth<'_>],
    now_ms: u64,
) -> Result<BudgetedAdvice, Error> {
    let advice = advise_checked(request, evidence, now_ms)?;
    let slot = budget
        .admit_checked(request, now_ms)
        .map_err(|_| Error::NotEligible)?;
    Ok(BudgetedAdvice {
        advice,
        _slot: slot,
    })
}

/// Checked local advice holding its slot and the access class. It still does
/// not authorize an application-side resource or dispatch a network request.
#[cfg(all(feature = "managed-collector", target_os = "linux"))]
pub struct AuthorizedAdvice {
    budgeted: BudgetedAdvice,
    class: horizon_central::gateway_access::AccessClass,
}

#[cfg(all(feature = "managed-collector", target_os = "linux"))]
impl AuthorizedAdvice {
    pub fn advice(&self) -> &GatewayAdvice {
        &self.budgeted.advice
    }
    pub fn access_class(&self) -> horizon_central::gateway_access::AccessClass {
        self.class
    }
}

/// Consume management-independent access for the exact request, check route
/// and health, reserve the local budget, then recheck access before disclosure.
#[cfg(all(feature = "managed-collector", target_os = "linux"))]
pub fn advise_authorized(
    budget: &horizon_central::gateway_budget::GatewayBudget,
    access: horizon_central::gateway_access::RequestAccess<'_>,
    evidence: &[&GatewayHealth<'_>],
) -> Result<AuthorizedAdvice, Error> {
    let now = access.current().map_err(|_| Error::NotEligible)?;
    let budgeted = advise_budgeted(budget, access.request(), evidence, now)?;
    let final_now = access.current().map_err(|_| Error::NotEligible)?;
    if final_now < now {
        return Err(Error::NotEligible);
    }
    // Accounting can block on the shared budget. Route and Auth freshness
    // alone do not imply the selected Sentinel observation is still current.
    // Never silently switch destination or disclose expired advice.
    if advise_checked(access.request(), evidence, final_now)? != budgeted.advice {
        return Err(Error::NotEligible);
    }
    Ok(AuthorizedAdvice {
        budgeted,
        class: access.class(),
    })
}

#[cfg(all(feature = "managed-collector", target_os = "linux"))]
#[derive(Debug, Eq, PartialEq)]
pub struct GatewayAdvice {
    pub destination: ServiceKey,
    pub route_revision: u64,
    pub exposure: horizon_central::gateway_manifest::Exposure,
    pub limits: horizon_central::gateway_manifest::Limits,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Placement;
    use horizon_core::catalogue::{AppKey, Name, ZoneKey};
    use sentinel_core::{IdentityMaterial, TenantId};
    use sentinel_verify::{canonical_message, EvidenceError, EvidenceHeader};

    struct Fixture {
        binding: ProbeBinding,
        signer: IdentityMaterial,
        verifier: crate::Verifier,
        header: EvidenceHeader,
    }

    fn fixture() -> Fixture {
        let name = |value: &str| Name::parse(value).unwrap();
        let zone = ZoneKey {
            tenant: name("tenant-a"),
            zone: name("eu"),
        };
        let service = ServiceKey {
            app: AppKey {
                zone: zone.clone(),
                app: name("shop"),
                deployment: name("one"),
            },
            service: name("items"),
        };
        let node = NodeId([1; 16]);
        let tenant = TenantId([2; 16]);
        let signer = IdentityMaterial::generate(node, tenant, 3);
        let binding = ProbeBinding::new(
            service,
            4,
            [8; 32],
            ProbeProducer {
                node,
                key: signer.enrollment.public_key,
                generation: 3,
            },
            1_000,
        )
        .unwrap();
        let verifier = crate::Verifier::new(
            &zone.tenant.clone(),
            tenant,
            vec![Placement {
                zone,
                enrollment: signer.enrollment.clone(),
            }],
            1_000,
        )
        .unwrap();
        let header = EvidenceHeader {
            node,
            tenant,
            sequence: 1,
            nonce: [4; 16],
            observed_unix_ms: 100,
        };
        Fixture {
            binding,
            signer,
            verifier,
            header,
        }
    }

    #[test]
    fn exact_sentinel_frame_produces_current_health_but_never_replays() {
        let Fixture {
            binding,
            signer,
            mut verifier,
            header,
        } = fixture();
        let payload = binding.payload(true);
        let signature = signer.sign(&canonical_message(&header, &payload));
        {
            let evidence =
                verify(&mut verifier, &binding, header, &payload, &signature, 120).unwrap();
            let sample = evidence.for_manifest([8; 32], 130).unwrap();
            assert!(sample.ready);
            assert_eq!(sample.service, &binding.service);
            assert_eq!(sample.service_revision, 4);
            assert_eq!(sample.observed_at_ms, 100);
            assert_eq!(
                evidence.for_manifest([9; 32], 130).err(),
                Some(Error::WrongManifest)
            );
            assert_eq!(
                evidence.for_manifest([8; 32], 1_101).err(),
                Some(Error::Stale)
            );
        }
        assert_eq!(
            verify(&mut verifier, &binding, header, &payload, &signature, 130).err(),
            Some(Error::Verification(crate::Denial::Sentinel(
                EvidenceError::Replay
            )))
        );
    }

    #[test]
    fn readiness_cannot_outlive_the_shorter_health_or_verifier_window() {
        for (probe_window, verifier_window) in [(1_000, 700), (700, 1_000)] {
            let Fixture {
                mut binding,
                signer,
                mut verifier,
                header,
            } = fixture();
            binding.max_age_ms = probe_window;
            verifier.max_age_ms = verifier_window;
            let payload = binding.payload(true);
            let signature = signer.sign(&canonical_message(&header, &payload));
            let report =
                verify(&mut verifier, &binding, header, &payload, &signature, 120).unwrap();
            assert!(report.for_manifest([8; 32], 799).is_ok());
            assert_eq!(report.for_manifest([8; 32], 801).err(), Some(Error::Stale));
        }
    }

    #[test]
    fn authentic_evidence_cannot_be_revived_by_a_frozen_or_rewound_wall_clock() {
        let Fixture {
            binding,
            signer,
            mut verifier,
            header,
        } = fixture();
        let payload = binding.payload(true);
        let signature = signer.sign(&canonical_message(&header, &payload));
        let mut report =
            verify(&mut verifier, &binding, header, &payload, &signature, 120).unwrap();
        assert_eq!(report.for_manifest([8; 32], 119).err(), Some(Error::Stale));
        report.lifetime = Duration::ZERO;
        assert_eq!(report.for_manifest([8; 32], 120).err(), Some(Error::Stale));
    }

    #[test]
    fn signed_host_metrics_wrong_generation_and_negative_service_report_do_not_promote() {
        let Fixture {
            mut binding,
            signer,
            mut verifier,
            header,
        } = fixture();
        let metric = b"memory=1";
        let signature = signer.sign(&canonical_message(&header, metric));
        assert_eq!(
            verify(&mut verifier, &binding, header, metric, &signature, 120).err(),
            Some(Error::WrongPayload)
        );
        binding.producer.generation += 1;
        let payload = binding.payload(true);
        let signature = signer.sign(&canonical_message(&header, &payload));
        assert_eq!(
            verify(&mut verifier, &binding, header, &payload, &signature, 120).err(),
            Some(Error::WrongProducer)
        );
        binding.producer.generation -= 1;
        let payload = binding.payload(false);
        let signature = signer.sign(&canonical_message(&header, &payload));
        let report = verify(&mut verifier, &binding, header, &payload, &signature, 120).unwrap();
        assert!(!report.for_manifest([8; 32], 130).unwrap().ready);
    }
}
