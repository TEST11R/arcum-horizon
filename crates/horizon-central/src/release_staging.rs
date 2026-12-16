//! A private, non-executable copy of the signed Central base. No activation.
use crate::{
    components,
    deployment::{OpenError, ReleasePaths},
    release::{PackageRole, VerifiedRelease, MANIFEST_LEN},
};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

const ELF_LIMIT: u64 = 128 * 1024 * 1024;
const FILES: [&str; 4] = ["base.manifest", "base.sig", "ssdb.elf", "auth.elf"];

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Verify(OpenError),
    Manifest,
}

pub struct StagedBase {
    directory: PathBuf,
    manifest: [u8; 32],
}

impl StagedBase {
    pub fn directory(&self) -> &Path {
        &self.directory
    }

    pub fn manifest_digest(&self) -> [u8; 32] {
        self.manifest
    }
}

fn check_inert_elf(path: &Path, expected: [u8; 32]) -> Result<(), Error> {
    let mut file = components::open_operator_staging(path).map_err(Error::Io)?;
    let info = file.metadata().map_err(Error::Io)?;
    if info.mode() & 0o7111 != 0 || !(4..=ELF_LIMIT).contains(&info.len()) {
        return Err(Error::Manifest);
    }
    let mut magic = [0; 4];
    file.read_exact(&mut magic).map_err(Error::Io)?;
    if magic != *b"\x7fELF" {
        return Err(Error::Manifest);
    }
    let mut hasher = Sha256::new();
    hasher.update(magic);
    let rest = io::copy(&mut file.take(ELF_LIMIT), &mut hasher).map_err(Error::Io)?;
    if rest + 4 != info.len() || <[u8; 32]>::from(hasher.finalize()) != expected {
        return Err(Error::Manifest);
    }
    Ok(())
}

/// Copy into a fresh private sandbox staging directory and verify the copy.
/// No executable permission, package installation, selector, or service
/// change results. On failure an incomplete private directory may remain.
pub fn stage_base(
    input: ReleasePaths<'_>,
    root: &Path,
    signer: &[u8; 32],
    sequence: u64,
    expected_manifest: [u8; 32],
) -> Result<StagedBase, Error> {
    let root = components::private(root, true).map_err(Error::Io)?;
    if fs::metadata(&root).map_err(Error::Io)?.uid() != rustix::process::geteuid().as_raw() {
        return Err(Error::Manifest);
    }
    let sources = [
        input.manifest,
        input.signature,
        input.ssdb_binary,
        input.auth_binary,
    ];
    if input
        .check_staging(signer, sequence)
        .map_err(Error::Verify)?
        != expected_manifest
    {
        return Err(Error::Manifest);
    }
    let id = crate::fresh_ids().map_err(|_| Error::Io(io::Error::other("random unavailable")))?[0];
    let directory = root.join(format!("base-{:032x}", u128::from_ne_bytes(id)));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&directory)
        .map_err(Error::Io)?;
    let copies = FILES.map(|name| directory.join(name));
    for ((src, dst), limit) in
        sources
            .into_iter()
            .zip(&copies)
            .zip([MANIFEST_LEN as u64, 64, ELF_LIMIT, ELF_LIMIT])
    {
        let source = components::open_operator_staging(src).map_err(Error::Io)?;
        let mut out = OpenOptions::new()
            .mode(0o600)
            .write(true)
            .create_new(true)
            .open(dst)
            .map_err(Error::Io)?;
        if io::copy(&mut source.take(limit + 1), &mut out).map_err(Error::Io)? > limit {
            return Err(Error::Manifest);
        }
        out.flush().map_err(Error::Io)?;
        out.sync_all().map_err(Error::Io)?;
    }
    verify_staged_base(&directory, signer, sequence, expected_manifest)?;
    File::open(&directory)
        .and_then(|f| f.sync_all())
        .map_err(Error::Io)?;
    File::open(root)
        .and_then(|f| f.sync_all())
        .map_err(Error::Io)?;
    Ok(StagedBase {
        directory,
        manifest: expected_manifest,
    })
}

/// Reopen the fixed-layout inert candidate and verify its current bytes.
/// The result is suitable for comparison, not execution or activation.
pub fn verify_staged_base(
    directory: &Path,
    signer: &[u8; 32],
    sequence: u64,
    expected_manifest: [u8; 32],
) -> Result<VerifiedRelease, Error> {
    let directory = components::private(directory, true).map_err(Error::Io)?;
    if fs::metadata(&directory).map_err(Error::Io)?.uid() != rustix::process::geteuid().as_raw() {
        return Err(Error::Manifest);
    }
    let copies = FILES.map(|name| directory.join(name));
    let manifest = crate::deployment::record::<MANIFEST_LEN>(
        components::open_operator_staging(&copies[0]).map_err(Error::Io)?,
    )
    .map_err(Error::Io)?;
    let signature = crate::deployment::record::<64>(
        components::open_operator_staging(&copies[1]).map_err(Error::Io)?,
    )
    .map_err(Error::Io)?;
    let observed = VerifiedRelease::verify(&manifest, &signature, signer, sequence)
        .map_err(|e| Error::Verify(OpenError::Release(e)))?;
    if observed.manifest_digest() != expected_manifest {
        return Err(Error::Manifest);
    }
    check_inert_elf(&copies[2], observed.digest(PackageRole::Ssdb))?;
    check_inert_elf(&copies[3], observed.digest(PackageRole::Auth))?;
    Ok(observed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::release::unsigned_manifest;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use std::os::unix::fs::PermissionsExt;

    fn paths(p: &[PathBuf; 4]) -> ReleasePaths<'_> {
        ReleasePaths {
            manifest: &p[0],
            signature: &p[1],
            ssdb_binary: &p[2],
            auth_binary: &p[3],
        }
    }

    #[test]
    fn stages_matching_signed_bytes_without_activation_and_refuses_wrong_pin() {
        let id = u128::from_ne_bytes(crate::fresh_ids().unwrap()[0]);
        let root = std::env::temp_dir().join(format!("hz-staging-{id:032x}"));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let p = FILES.map(|name| root.join(name));
        let ssdb = b"\x7fELFtest-ssdb";
        let auth = b"\x7fELFtest-auth";
        let payload =
            unsigned_manifest(3, Sha256::digest(ssdb).into(), Sha256::digest(auth).into()).unwrap();
        let key = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        let signer: &[u8; 32] = key.public_key().as_ref().try_into().unwrap();
        for (f, bytes) in
            p.iter()
                .zip([payload.as_slice(), key.sign(&payload).as_ref(), ssdb, auth])
        {
            OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(f)
                .unwrap()
                .write_all(bytes)
                .unwrap();
        }
        for binary in &p[2..] {
            fs::set_permissions(binary, fs::Permissions::from_mode(0o700)).unwrap();
        }
        assert!(matches!(
            stage_base(paths(&p), &root, signer, 3, [1; 32]),
            Err(Error::Manifest)
        ));
        assert_eq!(fs::read_dir(&root).unwrap().count(), 4);
        let exact = Sha256::digest(payload).into();
        let staged = stage_base(paths(&p), &root, signer, 3, exact).unwrap();
        assert_eq!(staged.manifest_digest(), exact);
        for (original, name) in p.iter().zip(FILES) {
            let copy = staged.directory().join(name);
            assert_eq!(fs::read(original).unwrap(), fs::read(&copy).unwrap());
            assert_eq!(fs::metadata(copy).unwrap().mode() & 0o177, 0);
        }
        assert!(!root.join("current").exists());
        let received = verify_staged_base(staged.directory(), signer, 3, exact).unwrap();
        assert_eq!(received.manifest_digest(), exact);
        fs::write(staged.directory().join("auth.elf"), b"\x7fELFchanged").unwrap();
        assert!(matches!(
            verify_staged_base(staged.directory(), signer, 3, exact),
            Err(Error::Manifest)
        ));

        fs::remove_dir_all(root).unwrap();
    }
}
