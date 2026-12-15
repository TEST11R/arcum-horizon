//! One bounded host-memory sampling iteration. A trusted Sentinel signer
//! owns the private key; Central supplies canonical bytes, not key material.
use sentinel_core::{NodeId, TenantId};
use sentinel_verify::{canonical_message, EvidenceHeader};
use std::{
    num::NonZeroU64,
    time::{SystemTime, UNIX_EPOCH},
};

pub const SIGNED_MEMORY_LEN: usize = 149;
const TAG: &[u8; 5] = b"HZMM\x01";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CaptureError {
    UnknownSample,
    InvalidIdentity,
    Clock,
    Nonce,
    Signer,
    Frame,
}

pub struct SignedMemory {
    header: EvidenceHeader,
    payload: [u8; 21],
    signature: [u8; 64],
}

/// Exact identity and sequence allocated by the collection supervisor.
#[derive(Clone, Copy)]
pub struct SampleRequest {
    pub node: NodeId,
    pub tenant: TenantId,
    pub sequence: NonZeroU64,
}

impl SampleRequest {
    pub fn capture(
        self,
        sign: impl FnOnce(&[u8]) -> Result<[u8; 64], CaptureError>,
    ) -> Result<SignedMemory, CaptureError> {
        capture_host_memory(self.node, self.tenant, self.sequence, sign)
    }

    /// Parse a bounded local handoff and check the allocated identity.
    /// This is not signature authentication or permission to persist.
    pub fn decode_response(self, bytes: &[u8]) -> Result<SignedMemory, CaptureError> {
        let sample = SignedMemory::decode(bytes)?;
        let header = sample.header();
        if header.node != self.node
            || header.tenant != self.tenant
            || header.sequence != self.sequence.get()
        {
            return Err(CaptureError::InvalidIdentity);
        }
        Ok(sample)
    }
}

impl SignedMemory {
    /// Fixed-width local handoff of the original signed fields. Signature
    /// verification still uses Sentinel's canonical message, not this envelope.
    pub fn to_wire(&self) -> [u8; SIGNED_MEMORY_LEN] {
        let mut out = [0; SIGNED_MEMORY_LEN];
        out[..16].copy_from_slice(&self.header.node.0);
        out[16..32].copy_from_slice(&self.header.tenant.0);
        out[32..40].copy_from_slice(&self.header.sequence.to_be_bytes());
        out[40..56].copy_from_slice(&self.header.nonce);
        out[56..64].copy_from_slice(&self.header.observed_unix_ms.to_be_bytes());
        out[64..85].copy_from_slice(&self.payload);
        out[85..].copy_from_slice(&self.signature);
        out
    }

    fn decode(bytes: &[u8]) -> Result<Self, CaptureError> {
        let bytes: &[u8; SIGNED_MEMORY_LEN] = bytes.try_into().map_err(|_| CaptureError::Frame)?;
        let header = EvidenceHeader {
            node: NodeId(bytes[..16].try_into().unwrap()),
            tenant: TenantId(bytes[16..32].try_into().unwrap()),
            sequence: u64::from_be_bytes(bytes[32..40].try_into().unwrap()),
            nonce: bytes[40..56].try_into().unwrap(),
            observed_unix_ms: u64::from_be_bytes(bytes[56..64].try_into().unwrap()),
        };
        if header.node.0 == [0; 16]
            || header.tenant.0 == [0; 16]
            || !(1..=i64::MAX as u64).contains(&header.sequence)
        {
            return Err(CaptureError::InvalidIdentity);
        }
        if header.nonce == [0; 16] {
            return Err(CaptureError::Nonce);
        }
        if !(1..=i64::MAX as u64).contains(&header.observed_unix_ms) {
            return Err(CaptureError::Clock);
        }
        let payload: [u8; 21] = bytes[64..85].try_into().unwrap();
        if &payload[..5] != TAG {
            return Err(CaptureError::Frame);
        }
        let total = u64::from_be_bytes(payload[5..13].try_into().unwrap());
        let available = u64::from_be_bytes(payload[13..].try_into().unwrap());
        encode(total, available)?;
        let signature = bytes[85..].try_into().unwrap();
        if signature == [0; 64] {
            return Err(CaptureError::Signer);
        }
        Ok(Self {
            header,
            payload,
            signature,
        })
    }

    pub fn header(&self) -> EvidenceHeader {
        self.header
    }
    pub fn payload(&self) -> &[u8; 21] {
        &self.payload
    }
    pub fn signature(&self) -> &[u8; 64] {
        &self.signature
    }
}

/// Caller allocates a monotone sequence for this enrolled node. A failed
/// iteration may skip a value; never retry an ambiguous durable write.
pub fn capture_host_memory(
    node: NodeId,
    tenant: TenantId,
    sequence: NonZeroU64,
    sign: impl FnOnce(&[u8]) -> Result<[u8; 64], CaptureError>,
) -> Result<SignedMemory, CaptureError> {
    if node.0 == [0; 16] || tenant.0 == [0; 16] || sequence.get() > i64::MAX as u64 {
        return Err(CaptureError::InvalidIdentity);
    }
    let sample = sentinel_collect::read_host_meminfo().ok_or(CaptureError::UnknownSample)?;
    let payload = encode(sample.total_kib, sample.available_kib)?;
    let observed_unix_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .filter(|ms| (1..=i64::MAX as u64).contains(ms))
        .ok_or(CaptureError::Clock)?;
    let mut nonce = [0; 16];
    getrandom::fill(&mut nonce).map_err(|_| CaptureError::Nonce)?;
    if nonce == [0; 16] {
        return Err(CaptureError::Nonce);
    }
    let header = EvidenceHeader {
        node,
        tenant,
        sequence: sequence.get(),
        nonce,
        observed_unix_ms,
    };
    let signature = sign(&canonical_message(&header, &payload))?;
    if signature == [0; 64] {
        return Err(CaptureError::Signer);
    }
    Ok(SignedMemory {
        header,
        payload,
        signature,
    })
}

fn encode(total_kib: u64, available_kib: u64) -> Result<[u8; 21], CaptureError> {
    if total_kib == 0 || available_kib > total_kib {
        return Err(CaptureError::UnknownSample);
    }
    let mut payload = [0; 21];
    payload[..5].copy_from_slice(TAG);
    payload[5..13].copy_from_slice(&total_kib.to_be_bytes());
    payload[13..].copy_from_slice(&available_kib.to_be_bytes());
    Ok(payload)
}

#[cfg(feature = "native-ledger")]
pub fn record_host_memory(
    verifier: &mut crate::Verifier,
    ledger: &horizon_store::evidence::Ledger,
    zone: &horizon_core::catalogue::ZoneKey,
    sample: &SignedMemory,
    now_unix_ms: u64,
    ids: crate::durable::CommitIds,
) -> Result<u64, crate::durable::AdmissionError> {
    verifier.record_observation(
        ledger,
        zone,
        crate::durable::SignedFrame {
            header: sample.header(),
            payload: sample.payload(),
            signature: sample.signature(),
        },
        now_unix_ms,
        ids,
    )
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::tests::Fixture;

    #[test]
    fn actual_kernel_sample_is_signed_and_verified_in_its_exact_scope() {
        let mut f = Fixture::new();
        let sample =
            capture_host_memory(f.header.node, f.header.tenant, NonZeroU64::MIN, |bytes| {
                Ok(f.key.sign(bytes))
            })
            .unwrap();
        let moment = sample.header().observed_unix_ms;
        let mut changed = *sample.payload();
        changed[20] ^= 1;
        assert!(f
            .verifier
            .observe(
                &f.zone,
                sample.header(),
                &changed,
                sample.signature(),
                moment
            )
            .is_err());
        let accepted = f
            .verifier
            .observe(
                &f.zone,
                sample.header(),
                sample.payload(),
                sample.signature(),
                moment,
            )
            .unwrap();
        assert_eq!(&accepted.payload()[..5], TAG);
        let total = u64::from_be_bytes(accepted.payload()[5..13].try_into().unwrap());
        let available = u64::from_be_bytes(accepted.payload()[13..21].try_into().unwrap());
        assert!(total > 0 && available <= total);
    }

    #[test]
    fn handoff_preserves_real_sample_and_denies_scope_or_signature_changes() {
        let mut f = Fixture::new();
        let request = SampleRequest {
            node: f.header.node,
            tenant: f.header.tenant,
            sequence: NonZeroU64::MIN,
        };
        let wire = request
            .capture(|bytes| Ok(f.key.sign(bytes)))
            .unwrap()
            .to_wire();
        for offset in [0, 16, 39] {
            let mut changed = wire;
            changed[offset] ^= 2;
            assert!(matches!(
                request.decode_response(&changed),
                Err(CaptureError::InvalidIdentity)
            ));
        }
        let mut extra = wire.to_vec();
        extra.push(0);
        for bytes in [&wire[..148], &extra[..]] {
            assert!(matches!(
                request.decode_response(bytes),
                Err(CaptureError::Frame)
            ));
        }
        let mut changed = wire;
        changed[85] ^= 1;
        let bad = request.decode_response(&changed).unwrap();
        let moment = bad.header().observed_unix_ms;
        assert!(f
            .verifier
            .observe(
                &f.zone,
                bad.header(),
                bad.payload(),
                bad.signature(),
                moment
            )
            .is_err());
        let good = request.decode_response(&wire).unwrap();
        assert_eq!(good.to_wire(), wire);
        assert!(f
            .verifier
            .observe(
                &f.zone,
                good.header(),
                good.payload(),
                good.signature(),
                moment
            )
            .is_ok());
    }

    #[test]
    fn rejects_impossible_samples_and_missing_signatures() {
        assert_eq!(encode(0, 0), Err(CaptureError::UnknownSample));
        assert_eq!(encode(1, 2), Err(CaptureError::UnknownSample));
        let f = Fixture::new();
        assert!(matches!(
            capture_host_memory(f.header.node, f.header.tenant, NonZeroU64::MIN, |_| Ok(
                [0; 64]
            )),
            Err(CaptureError::Signer)
        ));
    }
}
