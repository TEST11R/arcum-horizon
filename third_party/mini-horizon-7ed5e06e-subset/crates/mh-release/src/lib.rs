#![forbid(unsafe_code)]

//! Release signing uses aws-lc ML-DSA-65. Unsigned manifests are still
//! rejected. `Upgrade::apply` does not write bytes; `LaboratoryInstall`
//! writes only after a verified signature. aws-lc contains C and assembly.

use std::fs;
use std::io::Write;
use std::path::Path;

use aws_lc_rs::digest::{digest, SHA256};
use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::signature::{
    KeyPair, PqdsaKeyPair, UnparsedPublicKey, ML_DSA_65, ML_DSA_65_SIGNING,
};
use mh_contracts::{BoundedName, ContractError};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignatureAlgorithm {
    Unsigned,
    /// Mandatory target. Not linked and not implemented in this crate.
    MlDsa65Unwired,
    OtherUnwired,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Manifest {
    pub version: BoundedName,
    pub digest_hex: String,
    pub algorithm: SignatureAlgorithm,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReleaseError {
    Unsigned,
    AlgorithmUnwired,
    DigestMalformed,
    DigestMismatch,
    InvalidVersion,
    Signature,
    NotApplied,
}

impl From<ContractError> for ReleaseError {
    fn from(value: ContractError) -> Self {
        match value {
            ContractError::InvalidName => Self::InvalidVersion,
        }
    }
}

pub fn verify(manifest: &Manifest) -> Result<(), ReleaseError> {
    if manifest.digest_hex.len() != 64
        || !manifest
            .digest_hex
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(ReleaseError::DigestMalformed);
    }
    match manifest.algorithm {
        SignatureAlgorithm::Unsigned => Err(ReleaseError::Unsigned),
        SignatureAlgorithm::MlDsa65Unwired | SignatureAlgorithm::OtherUnwired => {
            Err(ReleaseError::AlgorithmUnwired)
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Upgrade {
    version: String,
}

impl Upgrade {
    pub fn plan(manifest: &Manifest) -> Result<Self, ReleaseError> {
        verify(manifest)?;
        Ok(Self {
            version: manifest.version.as_str().to_owned(),
        })
    }

    pub fn apply(&self) -> Result<(), ReleaseError> {
        let _ = &self.version;
        Err(ReleaseError::NotApplied)
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Rollback {
    requested: Vec<String>,
}

impl Rollback {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn request(&mut self, version: &str) -> Result<(), ReleaseError> {
        BoundedName::parse(version)?;
        self.requested.push(version.to_owned());
        Err(ReleaseError::NotApplied)
    }

    #[must_use]
    pub fn requests(&self) -> usize {
        self.requested.len()
    }

    #[must_use]
    pub const fn applied_bytes(&self) -> usize {
        0
    }
}

/// aws-lc ML-DSA-65 signer. This is not a homemade signature.
pub struct ReleaseSigner {
    key: PqdsaKeyPair,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedRelease {
    pub version: BoundedName,
    pub digest_hex: String,
    pub signature: Vec<u8>,
}

impl ReleaseSigner {
    /// Reconstruct the ML-DSA-65 keypair from a caller-held 32-byte seed.
    /// The seed is never retained outside the underlying key object or logged.
    pub fn from_seed(seed: &[u8]) -> Result<Self, ReleaseError> {
        let key = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, seed)
            .map_err(|_| ReleaseError::Signature)?;
        Ok(Self { key })
    }

    pub fn generate() -> Result<Self, ReleaseError> {
        let key =
            PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).map_err(|_| ReleaseError::Signature)?;
        Ok(Self { key })
    }

    pub fn public_der(&self) -> Result<Vec<u8>, ReleaseError> {
        let der = self
            .key
            .public_key()
            .as_der()
            .map_err(|_| ReleaseError::Signature)?;
        Ok(der.as_ref().to_vec())
    }

    pub fn sign(&self, version: &str, artifact: &[u8]) -> Result<SignedRelease, ReleaseError> {
        let version = BoundedName::parse(version)?;
        let digest_hex = sha256_hex(artifact);
        let message = signed_message(version.as_str(), &digest_hex);
        let mut signature = vec![0_u8; ML_DSA_65_SIGNING.signature_len()];
        let written = self
            .key
            .sign(message.as_bytes(), &mut signature)
            .map_err(|_| ReleaseError::Signature)?;
        if written != signature.len() {
            return Err(ReleaseError::Signature);
        }
        Ok(SignedRelease {
            version,
            digest_hex,
            signature,
        })
    }
}

pub fn verify_signed(
    release: &SignedRelease,
    public_der: &[u8],
    artifact: &[u8],
) -> Result<(), ReleaseError> {
    let digest_hex = sha256_hex(artifact);
    if digest_hex != release.digest_hex {
        return Err(ReleaseError::DigestMismatch);
    }
    let message = signed_message(release.version.as_str(), &digest_hex);
    let key = UnparsedPublicKey::new(&ML_DSA_65, public_der);
    key.verify(message.as_bytes(), &release.signature)
        .map_err(|_| ReleaseError::Signature)
}

pub struct LaboratoryInstall {
    root: std::path::PathBuf,
}

struct InstallStage(std::path::PathBuf);

impl Drop for InstallStage {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.0.join("artifact"));
        let _ = fs::remove_file(self.0.join("backup"));
        let _ = fs::remove_dir(&self.0);
    }
}

impl LaboratoryInstall {
    fn stage(&self) -> Result<InstallStage, ReleaseError> {
        let path = self.root.join(".install-stage");
        fs::create_dir(&path).map_err(|_| ReleaseError::NotApplied)?;
        Ok(InstallStage(path))
    }

    pub fn create(root: impl AsRef<Path>) -> Result<Self, ReleaseError> {
        let root = root.as_ref().to_path_buf();
        fs::create_dir_all(&root).map_err(|_| ReleaseError::NotApplied)?;
        Ok(Self { root })
    }

    pub fn apply(
        &self,
        release: &SignedRelease,
        public_der: &[u8],
        artifact: &[u8],
    ) -> Result<(), ReleaseError> {
        verify_signed(release, public_der, artifact)?;
        let stage = self.stage()?;
        let current = self.root.join("current.bin");
        let previous = self.root.join("previous.bin");
        let candidate = stage.0.join("artifact");
        let mut output = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
            .map_err(|_| ReleaseError::NotApplied)?;
        output
            .write_all(artifact)
            .and_then(|()| output.sync_all())
            .map_err(|_| ReleaseError::NotApplied)?;
        drop(output);
        match fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.is_file() => {
                let backup = stage.0.join("backup");
                fs::hard_link(&current, &backup).map_err(|_| ReleaseError::NotApplied)?;
                fs::rename(&backup, &previous).map_err(|_| ReleaseError::NotApplied)?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            _ => return Err(ReleaseError::NotApplied),
        }
        fs::rename(candidate, current).map_err(|_| ReleaseError::NotApplied)?;
        Ok(())
    }

    pub fn rollback(&self) -> Result<(), ReleaseError> {
        let _stage = self.stage()?;
        let current = self.root.join("current.bin");
        let previous = self.root.join("previous.bin");
        if !fs::symlink_metadata(&previous).is_ok_and(|metadata| metadata.is_file()) {
            return Err(ReleaseError::NotApplied);
        }
        fs::rename(&previous, &current).map_err(|_| ReleaseError::NotApplied)?;
        Ok(())
    }

    pub fn current(&self) -> Result<Vec<u8>, ReleaseError> {
        fs::read(self.root.join("current.bin")).map_err(|_| ReleaseError::NotApplied)
    }
}

fn signed_message(version: &str, digest_hex: &str) -> String {
    format!("MHREL1\n{version}\n{digest_hex}\n")
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = digest(&SHA256, bytes);
    let mut out = String::with_capacity(digest.as_ref().len() * 2);
    for byte in digest.as_ref() {
        out.push(char::from(b"0123456789abcdef"[(byte >> 4) as usize]));
        out.push(char::from(b"0123456789abcdef"[(byte & 0x0f) as usize]));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest(algorithm: SignatureAlgorithm, digest: &str) -> Manifest {
        Manifest {
            version: BoundedName::parse("0.1.0").unwrap(),
            digest_hex: digest.to_owned(),
            algorithm,
        }
    }

    #[test]
    fn unsigned_and_unwired_signatures_are_rejected() {
        let digest = "ab".repeat(32);
        assert_eq!(
            verify(&manifest(SignatureAlgorithm::Unsigned, &digest)),
            Err(ReleaseError::Unsigned)
        );
        assert_eq!(
            verify(&manifest(SignatureAlgorithm::MlDsa65Unwired, &digest)),
            Err(ReleaseError::AlgorithmUnwired)
        );
        assert_eq!(
            verify(&manifest(SignatureAlgorithm::OtherUnwired, "abc")),
            Err(ReleaseError::DigestMalformed)
        );
        assert!(Upgrade::plan(&manifest(SignatureAlgorithm::Unsigned, &digest)).is_err());
    }

    #[test]
    fn rollback_records_intent_and_applies_nothing() {
        let mut journal = Rollback::new();
        assert_eq!(journal.request("0.1.0"), Err(ReleaseError::NotApplied));
        assert_eq!(journal.requests(), 1);
        assert_eq!(journal.applied_bytes(), 0);
        assert_eq!(journal.request(""), Err(ReleaseError::InvalidVersion));
        assert_eq!(journal.requests(), 1);
    }

    #[test]
    fn ml_dsa_65_installs_only_a_verified_artifact_and_rolls_back() {
        let signer = ReleaseSigner::generate().unwrap();
        let public = signer.public_der().unwrap();
        let first = signer.sign("0.1.0", b"alpha").unwrap();
        let second = signer.sign("0.2.0", b"beta").unwrap();
        assert!(verify_signed(&first, &public, b"alpha").is_ok());
        assert_eq!(
            verify_signed(&first, &public, b"tamper"),
            Err(ReleaseError::DigestMismatch)
        );
        let mut forged = first.clone();
        forged.signature[0] ^= 0x01;
        assert_eq!(
            verify_signed(&forged, &public, b"alpha"),
            Err(ReleaseError::Signature)
        );
        let root = std::env::temp_dir().join(format!("mh-rel-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let install = LaboratoryInstall::create(&root).unwrap();
        install.apply(&first, &public, b"alpha").unwrap();
        let held = install.stage().unwrap();
        assert_eq!(
            install.apply(&second, &public, b"beta"),
            Err(ReleaseError::NotApplied)
        );
        assert_eq!(install.rollback(), Err(ReleaseError::NotApplied));
        assert_eq!(install.current().unwrap(), b"alpha");
        drop(held);
        fs::create_dir(root.join("previous.bin")).unwrap();
        assert_eq!(
            install.apply(&second, &public, b"beta"),
            Err(ReleaseError::NotApplied)
        );
        assert_eq!(install.current().unwrap(), b"alpha");
        fs::remove_dir(root.join("previous.bin")).unwrap();
        install.apply(&second, &public, b"beta").unwrap();
        assert_eq!(install.current().unwrap(), b"beta");
        install.rollback().unwrap();
        assert_eq!(install.current().unwrap(), b"alpha");
        assert!(install.rollback().is_err());
        let _ = fs::remove_dir_all(&root);
    }
}
