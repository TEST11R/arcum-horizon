#![forbid(unsafe_code)]
//! Central scope checks for the upstream Sentinel signed-evidence verifier.
//! A successful check authenticates an observation. It does not grant routing,
//! execute actions, or prove that an independently trusted observer vouched for it.
use horizon_core::catalogue::{Name, ZoneKey};
use sentinel_core::{
    classify, EnrollError, Enrollment, EnrollmentBook, Freshness, NodeId, Observation, TenantId,
};
use sentinel_verify::{accept_signed, EvidenceError, EvidenceHeader, ReplayGuard};
use std::collections::{HashMap, HashSet};

pub mod collector;
pub mod collector_io;
#[cfg(all(target_os = "linux", feature = "collector-companion"))]
pub mod companion;
#[cfg(feature = "native-ledger")]
pub mod durable;
pub mod gateway_health;
#[cfg(all(target_os = "linux", feature = "managed-collector"))]
pub mod managed_collector;
#[cfg(all(target_os = "linux", feature = "managed-collector"))]
pub mod qualification;
pub mod request;
#[cfg(feature = "native-ledger")]
pub mod worker;

const MAX_NODES: usize = 1024;
const MAX_BYTES: usize = 16_384;
const MAX_AGE_MS: u64 = 60_000;

#[derive(Debug, Eq, PartialEq)]
pub enum Denial {
    Configuration,
    WrongScope,
    Freshness,
    BadEnvelope,
    Sentinel(EvidenceError),
}

/// Trusted configuration, not elements supplied with observation requests.
pub struct Placement {
    pub zone: ZoneKey,
    pub enrollment: Enrollment,
}

struct TrustedPlacement {
    zone: ZoneKey,
    verifying_key: [u8; 32],
    generation: u64,
}

/// Tenant-scoped verifier. Replay protection is process-local; this must not
/// be mounted as a durable admission or route authority.
pub struct Verifier {
    tenant: TenantId,
    zones: HashMap<NodeId, TrustedPlacement>,
    book: EnrollmentBook,
    guard: ReplayGuard,
    max_age_ms: u64,
}

#[derive(Debug, Eq, PartialEq)]
pub struct AuthenticObservation<'a> {
    zone: &'a ZoneKey,
    header: EvidenceHeader,
    payload: &'a [u8],
    verifying_key: [u8; 32],
    generation: u64,
    signature: [u8; 64],
}

impl<'a> AuthenticObservation<'a> {
    pub fn zone(&self) -> &ZoneKey {
        self.zone
    }
    pub fn verifying_key(&self) -> [u8; 32] {
        self.verifying_key
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn signature(&self) -> [u8; 64] {
        self.signature
    }
    pub fn header(&self) -> EvidenceHeader {
        self.header
    }
    pub fn payload(&self) -> &'a [u8] {
        self.payload
    }
}

impl Verifier {
    /// Called only from a trusted enrollment/configuration boundary.
    pub fn new(
        horizon_tenant: &Name,
        tenant: TenantId,
        placements: Vec<Placement>,
        max_age_ms: u64,
    ) -> Result<Self, Denial> {
        if !(1..=MAX_AGE_MS).contains(&max_age_ms)
            || placements.is_empty()
            || placements.len() > MAX_NODES
            || tenant.0 == [0; 16]
        {
            return Err(Denial::Configuration);
        }
        let mut book = EnrollmentBook::default();
        let mut zones = HashMap::new();
        let mut keys = HashSet::new();
        for Placement { zone, enrollment } in placements {
            if &zone.tenant != horizon_tenant
                || tenant != enrollment.tenant
                || enrollment.node.0 == [0; 16]
                || enrollment.public_key == [0; 32]
                || enrollment.generation == 0
                || !keys.insert(enrollment.public_key)
            {
                return Err(Denial::Configuration);
            }
            let node = enrollment.node;
            let placement = TrustedPlacement {
                zone,
                verifying_key: enrollment.public_key,
                generation: enrollment.generation,
            };
            book.enroll(enrollment).map_err(|_| Denial::Configuration)?;
            zones.insert(node, placement);
        }
        Ok(Self {
            tenant,
            zones,
            book,
            guard: ReplayGuard::new(MAX_NODES * 4),
            max_age_ms,
        })
    }

    /// Apply an already-authorized local revocation. No network privilege here.
    pub fn apply_revocation(&mut self, node: NodeId) -> Result<(), EnrollError> {
        self.book.revoke(node)
    }

    /// Always checks the configured zone, not a caller-asserted node placement.
    /// Freshness uses the verifier's clock; timestamp and payload are signed
    /// by Sentinel's canonical frame. Unsupported evidence remains unavailable.
    pub fn observe<'a>(
        &'a mut self,
        expected_zone: &ZoneKey,
        header: EvidenceHeader,
        payload: &'a [u8],
        signature: &[u8; 64],
        now_unix_ms: u64,
    ) -> Result<AuthenticObservation<'a>, Denial> {
        let placement = self
            .zones
            .get(&header.node)
            .filter(|placement| &placement.zone == expected_zone && header.tenant == self.tenant)
            .ok_or(Denial::WrongScope)?;
        if payload.is_empty()
            || payload.len() > MAX_BYTES
            || header.sequence == 0
            || header.nonce == [0; 16]
            || header.observed_unix_ms == 0
        {
            return Err(Denial::BadEnvelope);
        }
        let fresh = classify(
            Observation {
                node: header.node,
                tenant: header.tenant,
                observed_unix_ms: header.observed_unix_ms,
                value: (),
            },
            now_unix_ms,
            self.max_age_ms,
        );
        if !matches!(fresh, Freshness::Live(())) {
            return Err(Denial::Freshness);
        }
        accept_signed(
            &self.book,
            &mut self.guard,
            header,
            payload,
            signature,
            now_unix_ms,
            self.max_age_ms,
        )
        .map_err(Denial::Sentinel)?;
        Ok(AuthenticObservation {
            zone: &placement.zone,
            header,
            payload,
            verifying_key: placement.verifying_key,
            generation: placement.generation,
            signature: *signature,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentinel_core::IdentityMaterial;
    use sentinel_verify::canonical_message;

    fn zone(tenant: &str, zone: &str) -> ZoneKey {
        ZoneKey {
            tenant: Name::parse(tenant).unwrap(),
            zone: Name::parse(zone).unwrap(),
        }
    }

    pub(super) struct Fixture {
        pub(super) verifier: Verifier,
        pub(super) key: IdentityMaterial,
        pub(super) zone: ZoneKey,
        pub(super) header: EvidenceHeader,
    }

    impl Fixture {
        pub(super) fn new() -> Self {
            let tenant = TenantId([1; 16]);
            let node = NodeId([2; 16]);
            let key = IdentityMaterial::generate(node, tenant, 1);
            let zone = zone("owner", "EU1");
            let verifier = Verifier::new(
                &zone.tenant,
                tenant,
                vec![Placement {
                    zone: zone.clone(),
                    enrollment: key.enrollment.clone(),
                }],
                500,
            )
            .unwrap();
            Self {
                verifier,
                key,
                zone,
                header: EvidenceHeader {
                    node,
                    tenant,
                    sequence: 1,
                    nonce: [3; 16],
                    observed_unix_ms: 1_000,
                },
            }
        }
        pub(super) fn sign(&self, header: EvidenceHeader, payload: &[u8]) -> [u8; 64] {
            self.key.sign(&canonical_message(&header, payload))
        }
    }

    #[test]
    fn canonical_signature_and_exact_freshness_boundary() {
        let mut f = Fixture::new();
        let payload = b"cpu=1";
        let sig = f.sign(f.header, payload);
        assert_eq!(
            f.verifier.observe(&f.zone, f.header, payload, &sig, 999),
            Err(Denial::Freshness)
        );
        assert_eq!(
            f.verifier.observe(&f.zone, f.header, payload, &sig, 1501),
            Err(Denial::Freshness)
        );
        let observed = f
            .verifier
            .observe(&f.zone, f.header, payload, &sig, 1500)
            .unwrap();
        assert_eq!(observed.zone(), &f.zone);
        assert_eq!(observed.header(), f.header);
        assert_eq!(observed.payload(), payload);
    }

    #[test]
    fn cross_zone_and_tenant_denials_do_not_consume_valid_evidence() {
        let mut f = Fixture::new();
        let payload = b"cpu=1";
        let sig = f.sign(f.header, payload);
        for incorrect in [zone("owner", "US1"), zone("other", "EU1")] {
            assert_eq!(
                f.verifier
                    .observe(&incorrect, f.header, payload, &sig, 1000),
                Err(Denial::WrongScope)
            );
        }
        let other = EvidenceHeader {
            tenant: TenantId([4; 16]),
            ..f.header
        };
        let falsely_scoped = f.sign(other, payload);
        assert_eq!(
            f.verifier
                .observe(&f.zone, other, payload, &falsely_scoped, 1000),
            Err(Denial::WrongScope)
        );
        assert!(f
            .verifier
            .observe(&f.zone, f.header, payload, &sig, 1000)
            .is_ok());
    }

    #[test]
    fn rejects_tampering_replay_and_sequence_rewind() {
        let mut f = Fixture::new();
        let payload = b"cpu=1";
        let sig = f.sign(f.header, payload);
        assert_eq!(
            f.verifier.observe(&f.zone, f.header, b"cpu=9", &sig, 1000),
            Err(Denial::Sentinel(EvidenceError::Identity(
                EnrollError::BadSignature
            )))
        );
        assert!(f
            .verifier
            .observe(&f.zone, f.header, payload, &sig, 1000)
            .is_ok());
        assert_eq!(
            f.verifier.observe(&f.zone, f.header, payload, &sig, 1000),
            Err(Denial::Sentinel(EvidenceError::Replay))
        );
        let rewind = EvidenceHeader {
            nonce: [4; 16],
            ..f.header
        };
        let fresh_nonce = f.sign(rewind, payload);
        assert_eq!(
            f.verifier
                .observe(&f.zone, rewind, payload, &fresh_nonce, 1000),
            Err(Denial::Sentinel(EvidenceError::Sequence))
        );
    }

    #[test]
    fn revoked_signer_and_oversized_payload_fail_closed() {
        let mut f = Fixture::new();
        assert_eq!(
            f.verifier
                .observe(&f.zone, f.header, &[1; MAX_BYTES + 1], &[0; 64], 1000),
            Err(Denial::BadEnvelope)
        );
        f.verifier.apply_revocation(f.header.node).unwrap();
        let sig = f.sign(f.header, b"cpu=1");
        assert_eq!(
            f.verifier.observe(&f.zone, f.header, b"cpu=1", &sig, 1000),
            Err(Denial::Sentinel(EvidenceError::Identity(
                EnrollError::Revoked
            )))
        );
    }

    #[test]
    fn refuses_aliasing_signers_across_zones() {
        let f = Fixture::new();
        let copied = Enrollment {
            node: NodeId([4; 16]),
            ..f.key.enrollment.clone()
        };
        let config = vec![
            Placement {
                zone: f.zone.clone(),
                enrollment: f.key.enrollment,
            },
            Placement {
                zone: zone("owner", "US1"),
                enrollment: copied,
            },
        ];
        assert!(matches!(
            Verifier::new(&f.zone.tenant, f.header.tenant, config, 500),
            Err(Denial::Configuration)
        ));
    }
}
