//! Operator-pinned signature admission for Central's managed Linux binaries.
//! This is not SSDB's engine release transition or an installer.
use ring::signature::{UnparsedPublicKey, ED25519};

const DOMAIN: &[u8; 8] = b"AHZREL01";
pub const MANIFEST_LEN: usize = 80;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PackageRole {
    Ssdb,
    Auth,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReleaseError {
    InvalidManifest,
    WrongSequence,
    InvalidSignature,
}

/// Prepare the exact existing detached-signature payload from independently
/// obtained role digests. This neither reads binaries nor grants approval.
pub fn unsigned_manifest(
    sequence: u64,
    ssdb: [u8; 32],
    auth: [u8; 32],
) -> Result<[u8; MANIFEST_LEN], ReleaseError> {
    check_fields(sequence, ssdb, auth)?;
    Ok(encode_manifest(sequence, ssdb, auth))
}

fn check_fields(sequence: u64, ssdb: [u8; 32], auth: [u8; 32]) -> Result<(), ReleaseError> {
    if sequence == 0 || ssdb == [0; 32] || auth == [0; 32] || ssdb == auth {
        return Err(ReleaseError::InvalidManifest);
    }
    Ok(())
}

fn encode_manifest(sequence: u64, ssdb: [u8; 32], auth: [u8; 32]) -> [u8; MANIFEST_LEN] {
    let mut manifest = [0; MANIFEST_LEN];
    manifest[..8].copy_from_slice(DOMAIN);
    manifest[8..16].copy_from_slice(&sequence.to_be_bytes());
    manifest[16..48].copy_from_slice(&ssdb);
    manifest[48..80].copy_from_slice(&auth);
    manifest
}

/// A receipt for one operator-pinned release. The key and expected sequence
/// must be provisioned independently of the package and request input.
pub struct VerifiedRelease {
    sequence: u64,
    ssdb: [u8; 32],
    auth: [u8; 32],
    authority: [u8; 32],
    binding: [u8; 32],
}

impl VerifiedRelease {
    /// Verify the exact canonical bytes before providing any package digest.
    /// Expected sequence is an exact pin, not a durable update/rollback fence.
    pub fn verify(
        manifest: &[u8],
        signature: &[u8],
        pinned_key: &[u8; 32],
        expected_sequence: u64,
    ) -> Result<Self, ReleaseError> {
        let manifest: &[u8; MANIFEST_LEN] = manifest
            .try_into()
            .map_err(|_| ReleaseError::InvalidManifest)?;
        if &manifest[..8] != DOMAIN {
            return Err(ReleaseError::InvalidManifest);
        }
        UnparsedPublicKey::new(&ED25519, pinned_key)
            .verify(manifest, signature)
            .map_err(|_| ReleaseError::InvalidSignature)?;
        let sequence = u64::from_be_bytes(manifest[8..16].try_into().unwrap());
        let ssdb: [u8; 32] = manifest[16..48].try_into().unwrap();
        let auth: [u8; 32] = manifest[48..80].try_into().unwrap();
        check_fields(sequence, ssdb, auth)?;
        if sequence != expected_sequence {
            return Err(ReleaseError::WrongSequence);
        }
        Ok(Self {
            sequence,
            ssdb,
            auth,
            authority: *pinned_key,
            binding: ring::digest::digest(&ring::digest::SHA256, manifest)
                .as_ref()
                .try_into()
                .unwrap(),
        })
    }

    pub fn sequence(&self) -> u64 {
        self.sequence
    }

    pub fn manifest_digest(&self) -> [u8; 32] {
        self.binding
    }

    /// Compare the verified release with an independently pinned authority.
    pub fn is_from(&self, pinned_key: &[u8; 32]) -> bool {
        &self.authority == pinned_key
    }

    pub(crate) fn authority(&self) -> [u8; 32] {
        self.authority
    }

    pub(crate) fn digest(&self, role: PackageRole) -> [u8; 32] {
        match role {
            PackageRole::Ssdb => self.ssdb,
            PackageRole::Auth => self.auth,
        }
    }
}

#[cfg(test)]
pub(crate) fn fixture_release(
    sequence: u64,
    ssdb: [u8; 32],
    auth: [u8; 32],
) -> ([u8; MANIFEST_LEN], [u8; 64], [u8; 32]) {
    use ring::signature::{Ed25519KeyPair, KeyPair};
    let key = Ed25519KeyPair::from_seed_unchecked(&[31; 32]).unwrap();
    let manifest = encode_manifest(sequence, ssdb, auth);
    (
        manifest,
        key.sign(&manifest).as_ref().try_into().unwrap(),
        key.public_key().as_ref().try_into().unwrap(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pinned_signature_admits_exact_sequence_and_role_digests() {
        let (manifest, signature, key) = fixture_release(17, [1; 32], [2; 32]);
        let verified = VerifiedRelease::verify(&manifest, &signature, &key, 17).unwrap();
        assert_eq!(verified.sequence(), 17);
        assert_eq!(verified.digest(PackageRole::Ssdb), [1; 32]);
        assert_eq!(verified.digest(PackageRole::Auth), [2; 32]);
        for sequence in [0, 16, 18] {
            assert_eq!(
                VerifiedRelease::verify(&manifest, &signature, &key, sequence).err(),
                Some(ReleaseError::WrongSequence)
            );
        }
    }

    #[test]
    fn corrupted_signature_manifest_roles_and_wrong_trust_root_are_denied() {
        let (manifest, signature, key) = fixture_release(17, [1; 32], [2; 32]);
        let mut corrupted = signature;
        corrupted[0] ^= 1;
        let wrong_key = key.map(|b| b ^ 1);
        for (sig, signer) in [(corrupted, key), (signature, wrong_key)] {
            assert_eq!(
                VerifiedRelease::verify(&manifest, &sig, &signer, 17).err(),
                Some(ReleaseError::InvalidSignature)
            );
        }
        for offset in [8, 16, 48, 79] {
            let mut changed = manifest;
            changed[offset] ^= 1;
            assert_eq!(
                VerifiedRelease::verify(&changed, &signature, &key, 17).err(),
                Some(ReleaseError::InvalidSignature)
            );
        }
        let mut swapped = manifest;
        swapped[16..48].copy_from_slice(&manifest[48..80]);
        swapped[48..80].copy_from_slice(&manifest[16..48]);
        assert_eq!(
            VerifiedRelease::verify(&swapped, &signature, &key, 17).err(),
            Some(ReleaseError::InvalidSignature)
        );
    }

    #[test]
    fn malformed_and_ambiguous_manifests_are_denied_even_if_signed() {
        let (manifest, signature, key) = fixture_release(17, [1; 32], [2; 32]);
        let mut tail = manifest.to_vec();
        tail.push(0);
        let mut wrong_domain = manifest;
        wrong_domain[0] ^= 1;
        for bytes in [&manifest[..79], &tail[..], &wrong_domain[..]] {
            assert_eq!(
                VerifiedRelease::verify(bytes, &signature, &key, 17).err(),
                Some(ReleaseError::InvalidManifest)
            );
        }
        for (sequence, ssdb, auth) in [
            (0, [1; 32], [2; 32]),
            (17, [0; 32], [2; 32]),
            (17, [1; 32], [0; 32]),
            (17, [1; 32], [1; 32]),
        ] {
            let (manifest, signature, key) = fixture_release(sequence, ssdb, auth);
            assert_eq!(
                VerifiedRelease::verify(&manifest, &signature, &key, sequence).err(),
                Some(ReleaseError::InvalidManifest)
            );
        }
    }
}
