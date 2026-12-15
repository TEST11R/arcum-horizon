//! Fixed, versioned local collector request; never an authorization grant.
use crate::collector::{CaptureError, SampleRequest};
use sentinel_core::{NodeId, TenantId};
use std::num::NonZeroU64;

const TAG: &[u8; 8] = b"HZCOL001";
pub const REQUEST_LEN: usize = 48;

impl SampleRequest {
    pub fn request_wire(self) -> Result<[u8; REQUEST_LEN], CaptureError> {
        self.validate_request()?;
        let mut wire = [0; REQUEST_LEN];
        wire[..8].copy_from_slice(TAG);
        wire[8..24].copy_from_slice(&self.node.0);
        wire[24..40].copy_from_slice(&self.tenant.0);
        wire[40..].copy_from_slice(&self.sequence.get().to_be_bytes());
        Ok(wire)
    }

    pub fn from_request_wire(bytes: &[u8]) -> Result<Self, CaptureError> {
        let wire: &[u8; REQUEST_LEN] = bytes.try_into().map_err(|_| CaptureError::Frame)?;
        if &wire[..8] != TAG {
            return Err(CaptureError::Frame);
        }
        let request = Self {
            node: NodeId(wire[8..24].try_into().unwrap()),
            tenant: TenantId(wire[24..40].try_into().unwrap()),
            sequence: NonZeroU64::new(u64::from_be_bytes(wire[40..].try_into().unwrap()))
                .ok_or(CaptureError::InvalidIdentity)?,
        };
        request.validate_request()?;
        Ok(request)
    }

    fn validate_request(self) -> Result<(), CaptureError> {
        if self.node.0 == [0; 16]
            || self.tenant.0 == [0; 16]
            || self.sequence.get() > i64::MAX as u64
        {
            return Err(CaptureError::InvalidIdentity);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_denies_invalid_tags_lengths_reserved_ids_and_sequence() {
        let req = SampleRequest {
            node: NodeId([2; 16]),
            tenant: TenantId([1; 16]),
            sequence: NonZeroU64::MIN,
        };
        let wire = req.request_wire().unwrap();
        assert_eq!(
            SampleRequest::from_request_wire(&wire)
                .unwrap()
                .request_wire()
                .unwrap(),
            wire
        );
        let mut changed = wire;
        changed[0] ^= 1;
        assert!(matches!(
            SampleRequest::from_request_wire(&changed),
            Err(CaptureError::Frame)
        ));
        assert!(matches!(
            SampleRequest::from_request_wire(&wire[..47]),
            Err(CaptureError::Frame)
        ));
        for range in [8..24, 24..40, 40..48] {
            let mut changed = wire;
            changed[range].fill(0);
            assert!(matches!(
                SampleRequest::from_request_wire(&changed),
                Err(CaptureError::InvalidIdentity)
            ));
        }
        let mut changed = wire;
        changed[40] = 128;
        assert!(matches!(
            SampleRequest::from_request_wire(&changed),
            Err(CaptureError::InvalidIdentity)
        ));
    }
}
