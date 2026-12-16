//! Narrow Sentinel application readiness, distinct from host telemetry.
//! No health endpoint, network probe execution, or routing authorization.
use horizon_core::catalogue::ServiceKey;
use sentinel_core::NodeId;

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
