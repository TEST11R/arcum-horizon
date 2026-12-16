//! A Sentinel-owned companion explicitly bound to one Central release.
use crate::release::{PackageRole, VerifiedRelease};
use ring::signature::{UnparsedPublicKey, ED25519};

const TAG: &[u8; 8] = b"HZSCOL01";
pub const COLLECTOR_MANIFEST_LEN: usize = 72;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidManifest,
    WrongCentralRelease,
    SharedAuthority,
    InvalidSignature,
    RoleReuse,
}

/// Prepare the separate Sentinel signing payload for an already verified
/// base. No signer or release capability is returned.
pub fn unsigned_companion(
    central: &VerifiedRelease,
    pinned_sentinel_key: &[u8; 32],
    collector_digest: [u8; 32],
) -> Result<[u8; COLLECTOR_MANIFEST_LEN], Error> {
    if *pinned_sentinel_key == [0; 32] {
        return Err(Error::InvalidManifest);
    }
    require_independent_key(central, pinned_sentinel_key)?;
    require_collector_role(central, collector_digest)?;
    let mut record = [0; COLLECTOR_MANIFEST_LEN];
    record[..8].copy_from_slice(TAG);
    record[8..40].copy_from_slice(&central.manifest_digest());
    record[40..].copy_from_slice(&collector_digest);
    Ok(record)
}

fn require_independent_key(central: &VerifiedRelease, sentinel: &[u8; 32]) -> Result<(), Error> {
    if *sentinel == central.authority() {
        return Err(Error::SharedAuthority);
    }
    Ok(())
}

fn require_collector_role(central: &VerifiedRelease, digest: [u8; 32]) -> Result<(), Error> {
    if digest == [0; 32]
        || digest == central.digest(PackageRole::Ssdb)
        || digest == central.digest(PackageRole::Auth)
    {
        return Err(Error::RoleReuse);
    }
    Ok(())
}

pub struct VerifiedCollectorRelease {
    digest: [u8; 32],
}

impl VerifiedCollectorRelease {
    pub fn verify(
        central: &VerifiedRelease,
        manifest: &[u8],
        signature: &[u8],
        pinned_sentinel_key: &[u8; 32],
    ) -> Result<Self, Error> {
        let manifest: &[u8; COLLECTOR_MANIFEST_LEN] =
            manifest.try_into().map_err(|_| Error::InvalidManifest)?;
        if &manifest[..8] != TAG {
            return Err(Error::InvalidManifest);
        }
        require_independent_key(central, pinned_sentinel_key)?;
        UnparsedPublicKey::new(&ED25519, pinned_sentinel_key)
            .verify(manifest, signature)
            .map_err(|_| Error::InvalidSignature)?;
        if manifest[8..40] != central.manifest_digest() {
            return Err(Error::WrongCentralRelease);
        }
        let digest = manifest[40..].try_into().unwrap();
        require_collector_role(central, digest)?;
        Ok(Self { digest })
    }

    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::release::fixture_release;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    #[test]
    fn prepares_only_for_independent_signer_and_distinct_bytes() {
        let (manifest, signature, key) = fixture_release(12, [1; 32], [2; 32]);
        let base = VerifiedRelease::verify(&manifest, &signature, &key, 12).unwrap();
        let signer = Ed25519KeyPair::from_seed_unchecked(&[55; 32]).unwrap();
        let pin = signer.public_key().as_ref().try_into().unwrap();
        let payload = unsigned_companion(&base, &pin, [3; 32]).unwrap();
        assert_eq!(&payload[..8], b"HZSCOL01");
        assert_eq!(&payload[8..40], &base.manifest_digest());
        assert_eq!(
            VerifiedCollectorRelease::verify(&base, &payload, signer.sign(&payload).as_ref(), &pin)
                .unwrap()
                .digest(),
            [3; 32]
        );
        assert_eq!(
            unsigned_companion(&base, &key, [3; 32]),
            Err(Error::SharedAuthority)
        );
        assert_eq!(
            unsigned_companion(&base, &[0; 32], [3; 32]),
            Err(Error::InvalidManifest)
        );
        for value in [[0; 32], [1; 32], [2; 32]] {
            assert_eq!(
                unsigned_companion(&base, &pin, value),
                Err(Error::RoleReuse)
            );
        }
    }

    #[test]
    fn binds_exact_base_bytes_independent_authority_and_collector_role() {
        let (manifest, sig, key) = fixture_release(12, [1; 32], [2; 32]);
        let central = VerifiedRelease::verify(&manifest, &sig, &key, 12).unwrap();
        let (other, other_sig, _) = fixture_release(12, [1; 32], [9; 32]);
        let other = VerifiedRelease::verify(&other, &other_sig, &key, 12).unwrap();
        let signer = Ed25519KeyPair::from_seed_unchecked(&[55; 32]).unwrap();
        let pinned = signer.public_key().as_ref().try_into().unwrap();
        let mut record = [0; COLLECTOR_MANIFEST_LEN];
        record[..8].copy_from_slice(TAG);
        record[8..40].copy_from_slice(&central.manifest_digest());
        record[40..].copy_from_slice(&[3; 32]);
        let sig = signer.sign(&record);
        let check =
            |base, bytes, signature, k| VerifiedCollectorRelease::verify(base, bytes, signature, k);
        assert_eq!(
            check(&central, &record, sig.as_ref(), &pinned)
                .unwrap()
                .digest(),
            [3; 32]
        );
        assert_eq!(
            check(&other, &record, sig.as_ref(), &pinned).err(),
            Some(Error::WrongCentralRelease)
        );
        assert_eq!(
            check(&central, &record, sig.as_ref(), &key).err(),
            Some(Error::SharedAuthority)
        );
        assert_eq!(
            check(&central, &record[..71], sig.as_ref(), &pinned).err(),
            Some(Error::InvalidManifest)
        );
        let mut changed = record;
        changed[71] ^= 1;
        assert_eq!(
            check(&central, &changed, sig.as_ref(), &pinned).err(),
            Some(Error::InvalidSignature)
        );
        for digest in [[0; 32], [1; 32], [2; 32]] {
            record[40..].copy_from_slice(&digest);
            assert_eq!(
                VerifiedCollectorRelease::verify(
                    &central,
                    &record,
                    signer.sign(&record).as_ref(),
                    &pinned
                )
                .err(),
                Some(Error::RoleReuse)
            );
        }
    }
}
