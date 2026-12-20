//! Root-controlled Sentinel companion preflight and bounded local exchange.
use crate::{
    collector_process::{self, Exchange, REQUEST_LEN, RESPONSE_LEN},
    collector_release::{self, VerifiedCollectorRelease, COLLECTOR_MANIFEST_LEN},
    components::{open_controlled, private, VerifiedElf},
    deployment::record,
    release::VerifiedRelease,
};
use horizon_core::managed::Instance;
use std::{
    io,
    num::NonZeroU128,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    process::ExitStatus,
    time::Duration,
};

pub struct CollectorPaths<'a> {
    pub manifest: &'a Path,
    pub signature: &'a Path,
    pub binary: &'a Path,
}

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Release(collector_release::Error),
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Prepare a signing handoff for an independently built, private staged
/// companion. The bytes are checked against the approved digest, not
/// executed and not qualified for the collector protocol.
pub fn staged_companion_payload(
    central: &VerifiedRelease,
    staged_elf: &Path,
    pinned_sentinel_key: &[u8; 32],
    collector_digest: [u8; 32],
) -> Result<[u8; COLLECTOR_MANIFEST_LEN], Error> {
    let payload =
        collector_release::unsigned_companion(central, pinned_sentinel_key, collector_digest)
            .map_err(Error::Release)?;
    VerifiedElf::check_staged(staged_elf, collector_digest)?;
    Ok(payload)
}

/// Digest-only report of two detached signatures and three private ELF
/// files. Cannot be used as an installed or executable receipt.
#[derive(Debug, Eq, PartialEq)]
pub struct StagedBundleDigest {
    pub base_manifest: [u8; 32],
    pub companion_elf: [u8; 32],
}

#[derive(Debug)]
pub enum StagedBundleError {
    Base(crate::deployment::OpenError),
    Companion(Error),
}

pub fn check_staged_bundle(
    base: crate::deployment::ReleasePaths<'_>,
    base_key: &[u8; 32],
    sequence: u64,
    companion: CollectorPaths<'_>,
    companion_key: &[u8; 32],
) -> Result<StagedBundleDigest, StagedBundleError> {
    let base = base
        .verify_private_staging(base_key, sequence)
        .map_err(StagedBundleError::Base)?;
    let checked = (|| -> Result<_, Error> {
        use crate::components::open_operator_staging;
        let bytes = record::<COLLECTOR_MANIFEST_LEN>(open_operator_staging(companion.manifest)?)?;
        let signature = record::<64>(open_operator_staging(companion.signature)?)?;
        let proof = VerifiedCollectorRelease::verify(&base, &bytes, &signature, companion_key)
            .map_err(Error::Release)?;
        VerifiedElf::check_staged(companion.binary, proof.digest())?;
        Ok(StagedBundleDigest {
            base_manifest: base.manifest_digest(),
            companion_elf: proof.digest(),
        })
    })();
    checked.map_err(StagedBundleError::Companion)
}

pub struct CollectorPackage {
    executable: VerifiedElf,
    exchange: Exchange,
}

impl CollectorPackage {
    /// The Sentinel release key and paths must come from trusted local
    /// configuration, never from the companion package or from a request.
    pub fn open(
        central: &VerifiedRelease,
        paths: CollectorPaths<'_>,
        pinned_sentinel_key: &[u8; 32],
    ) -> Result<Self, Error> {
        let proof = VerifiedCollectorRelease::verify(
            central,
            &record::<COLLECTOR_MANIFEST_LEN>(open_controlled(paths.manifest)?)?,
            &record::<64>(open_controlled(paths.signature)?)?,
            pinned_sentinel_key,
        )
        .map_err(Error::Release)?;
        Ok(Self {
            executable: VerifiedElf::open(paths.binary, proof.digest())?,
            exchange: Exchange::default(),
        })
    }

    /// Operate only the held verified binary with fixed empty arguments and
    /// a service-account-owned private working directory. The response is framed,
    /// not authenticated or committed; send it to the existing Sentinel verifier.
    pub fn collect(
        &mut self,
        state: &Path,
        request: &[u8; REQUEST_LEN],
        deadline: Duration,
    ) -> Result<[u8; RESPONSE_LEN], collector_process::Error> {
        let [id, _] =
            crate::fresh_ids().map_err(|_| io::Error::other("collector identity unavailable"))?;
        let run_id = NonZeroU128::new(u128::from_ne_bytes(id))
            .ok_or(io::Error::other("collector identity unavailable"))?;
        with_collector_state(state, |cwd| {
            let command = self.executable.command(
                Instance {
                    digest: self.digest(),
                    run_id,
                },
                cwd,
            )?;
            self.exchange.run(command, request, deadline)
        })
    }

    /// Observe actual exit after a failed exchange before attempting a new
    /// collection. This is local exit evidence, not a replay authorization.
    pub fn reap_failed_exchange(&mut self) -> io::Result<Option<ExitStatus>> {
        self.exchange.reap()
    }

    pub fn digest(&self) -> [u8; 32] {
        self.executable.digest()
    }
}

/// Refuse a successful reply if the private working-directory name no
/// longer refers to the held directory. This is not proof against an
/// intermediate replacement that restores the original name before the check.
fn with_collector_state<T>(
    state: &Path,
    run: impl FnOnce(&Path) -> Result<T, collector_process::Error>,
) -> Result<T, collector_process::Error> {
    use rustix::fs::{open, Mode, OFlags};
    let cwd = collector_state(state)?;
    let handle = std::fs::File::from(
        open(
            &cwd,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(io::Error::from)?,
    );
    let confirm = || -> io::Result<()> {
        let held = handle.metadata()?;
        let current = std::fs::symlink_metadata(collector_state(&cwd)?)?;
        if !owned_private_directory(&held, rustix::process::geteuid().as_raw())
            || (held.dev(), held.ino()) != (current.dev(), current.ino())
        {
            return Err(io::Error::other("collector state changed during exchange"));
        }
        Ok(())
    };
    confirm()?;
    let result = run(&cwd)?;
    confirm()?;
    Ok(result)
}

/// A managed companion may use only state owned by its own service user.
pub(crate) fn collector_state(path: &Path) -> io::Result<PathBuf> {
    let path = private(path, true)?;
    let metadata = std::fs::symlink_metadata(&path)?;
    if !owned_private_directory(&metadata, rustix::process::geteuid().as_raw()) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "collector state is not private to the service account",
        ));
    }
    Ok(path)
}

fn owned_private_directory(metadata: &std::fs::Metadata, uid: u32) -> bool {
    metadata.is_dir() && metadata.mode() & 0o077 == 0 && metadata.uid() == uid
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::DirBuilderExt};

    #[test]
    fn staged_companion_checks_exact_bytes_without_running_an_elf() {
        use crate::release::fixture_release;
        use sha2::{Digest, Sha256};
        use std::os::unix::fs::PermissionsExt;

        let id = crate::fresh_ids().unwrap()[0];
        let root = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "hz-companion-staging-{:032x}",
            u128::from_ne_bytes(id)
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let path = root.join("test-elf");
        fs::copy(std::env::current_exe().unwrap(), &path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        let digest = Sha256::digest(fs::read(&path).unwrap()).into();
        let (manifest, signature, key) = fixture_release(7, [1; 32], [2; 32]);
        let base = VerifiedRelease::verify(&manifest, &signature, &key, 7).unwrap();
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let fixture_signer = Ed25519KeyPair::from_seed_unchecked(&[8; 32]).unwrap();
        let chosen_key = fixture_signer.public_key().as_ref().try_into().unwrap();
        assert_eq!(
            &staged_companion_payload(&base, &path, &chosen_key, digest).unwrap()[40..],
            &digest
        );
        fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(4)
            .unwrap();
        assert!(staged_companion_payload(&base, &path, &chosen_key, digest).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn private_collector_exchange_drops_reply_if_state_directory_is_replaced() {
        let id = crate::fresh_ids().unwrap()[0];
        let root = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "hz-collector-state-{:032x}",
            u128::from_ne_bytes(id)
        ));
        let cwd = root.join("state");
        for path in [&root, &cwd] {
            fs::DirBuilder::new().mode(0o700).create(path).unwrap();
        }
        let reply = [0x44; RESPONSE_LEN];
        assert_eq!(with_collector_state(&cwd, |_| Ok(reply)).unwrap(), reply);
        let stale = with_collector_state(&cwd, |current| {
            fs::rename(current, root.join("previous"))?;
            fs::DirBuilder::new().mode(0o700).create(current)?;
            Ok(reply)
        });
        assert!(matches!(stale, Err(collector_process::Error::Io(_))));
        assert!(matches!(
            with_collector_state::<()>(&cwd, |_| Err(collector_process::Error::Framing)),
            Err(collector_process::Error::Framing)
        ));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn requires_private_state_owned_by_the_service_uid() {
        let [id, _] = crate::fresh_ids().unwrap();
        let path = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("hz-collector-owner-{}", u128::from_ne_bytes(id)));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        let result = collector_state(&path);
        let md = fs::symlink_metadata(&path).unwrap();
        fs::remove_dir(path).unwrap();
        assert!(result.is_ok());
        let uid = rustix::process::geteuid().as_raw();
        assert!(owned_private_directory(&md, uid));
        assert!(!owned_private_directory(&md, uid ^ 1));
    }
}
