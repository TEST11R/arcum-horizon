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
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

const ELF_LIMIT: u64 = 128 * 1024 * 1024;
const FILES: [&str; 4] = ["base.manifest", "base.sig", "ssdb.elf", "auth.elf"];

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Verify(OpenError),
    Manifest,
    SyncUnknown {
        source: io::Error,
        attempt: SandboxPlacementAttempt,
    },
    ObservationUnknown {
        attempt: SandboxPlacementAttempt,
    },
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
    copy_artifacts(sources, &copies, [0o600; 4])?;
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

fn copy_artifacts(
    sources: [&Path; 4],
    copies: &[PathBuf; 4],
    modes: [u32; 4],
) -> Result<(), Error> {
    for (((src, dst), limit), mode) in sources
        .into_iter()
        .zip(copies)
        .zip([MANIFEST_LEN as u64, 64, ELF_LIMIT, ELF_LIMIT])
        .zip(modes)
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
        out.set_permissions(fs::Permissions::from_mode(mode))
            .map_err(Error::Io)?;
        out.flush().map_err(Error::Io)?;
        out.sync_all().map_err(Error::Io)?;
    }
    Ok(())
}

/// An executable-mode package copy in a disposable root. No selector or
/// runtime is connected to it and no privileges are installed.
pub struct SandboxInstalledBase {
    directory: PathBuf,
    release: VerifiedRelease,
}

impl SandboxInstalledBase {
    pub fn directory(&self) -> &Path {
        &self.directory
    }
    pub fn release(&self) -> &VerifiedRelease {
        &self.release
    }
}

/// Materialize a previously inert package into a fresh sandbox directory.
/// Verify both copies, use only private modes, and fsync before returning.
pub fn materialize_sandbox_base(
    source: &Path,
    sandbox_root: &Path,
    signer: &[u8; 32],
    sequence: u64,
    manifest: [u8; 32],
) -> Result<SandboxInstalledBase, Error> {
    let release = verify_staged_base(source, signer, sequence, manifest)?;
    let root = components::private(sandbox_root, true).map_err(Error::Io)?;
    if fs::metadata(&root).map_err(Error::Io)?.uid() != rustix::process::geteuid().as_raw() {
        return Err(Error::Manifest);
    }
    let id = crate::fresh_ids().map_err(|_| Error::Io(io::Error::other("random unavailable")))?[0];
    let directory = root.join(format!("install-{:032x}", u128::from_ne_bytes(id)));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&directory)
        .map_err(Error::Io)?;
    let sources = FILES.map(|name| source.join(name));
    let copies = FILES.map(|name| directory.join(name));
    copy_artifacts(
        sources.each_ref().map(PathBuf::as_path),
        &copies,
        [0o400, 0o400, 0o500, 0o500],
    )?;
    let paths = ReleasePaths {
        manifest: &copies[0],
        signature: &copies[1],
        ssdb_binary: &copies[2],
        auth_binary: &copies[3],
    };
    if paths
        .check_staging(signer, sequence)
        .map_err(Error::Verify)?
        != manifest
    {
        return Err(Error::Manifest);
    }
    File::open(&directory)
        .and_then(|f| f.sync_all())
        .map_err(Error::Io)?;
    File::open(root)
        .and_then(|f| f.sync_all())
        .map_err(Error::Io)?;
    Ok(SandboxInstalledBase { directory, release })
}

pub(crate) fn sandbox_slot_name(manifest: &[u8; 32]) -> String {
    use std::fmt::Write as _;
    let mut name = String::from("release-");
    for byte in manifest {
        write!(&mut name, "{byte:02x}").expect("String writes succeed");
    }
    name
}

/// Exact identity of a sandbox rename whose post-rename sync failed.
/// This is only usable to inspect that attempt; it is not an install grant.
#[derive(Debug)]
pub struct SandboxPlacementAttempt {
    root: File,
    directory: File,
    signer: [u8; 32],
    sequence: u64,
    manifest: [u8; 32],
}

fn identity(metadata: fs::Metadata) -> (u64, u64) {
    (metadata.dev(), metadata.ino())
}

/// Require the exact directory from the attempted rename, not a separately
/// installed copy with the same manifest. No fsync, write or retry occurs.
pub fn observe_sandbox_placement(
    root: &Path,
    attempt: &SandboxPlacementAttempt,
) -> Result<(), Error> {
    verify_placement(root, attempt).map(|_| ())
}

fn verify_placement(
    root: &Path,
    attempt: &SandboxPlacementAttempt,
) -> Result<SandboxInstalledBase, Error> {
    let root = components::private(root, true).map_err(Error::Io)?;
    let destination = root.join(sandbox_slot_name(&attempt.manifest));
    let matches = || -> Result<bool, Error> {
        Ok(identity(fs::symlink_metadata(&root).map_err(Error::Io)?)
            == identity(attempt.root.metadata().map_err(Error::Io)?)
            && identity(fs::symlink_metadata(&destination).map_err(Error::Io)?)
                == identity(attempt.directory.metadata().map_err(Error::Io)?))
    };
    if !matches()? {
        return Err(Error::Manifest);
    }
    let base = verify_sandbox_slot(&root, &attempt.signer, attempt.sequence, attempt.manifest)?;
    if !matches()? {
        return Err(Error::Manifest);
    }
    Ok(base)
}

/// Publish the prepared sandbox directory into a single content-addressed
/// slot. Never overwrite an occupied slot; do not update the selector.
pub fn place_sandbox_slot(
    inert: &Path,
    sandbox_root: &Path,
    signer: &[u8; 32],
    sequence: u64,
    manifest: [u8; 32],
) -> Result<SandboxInstalledBase, Error> {
    place_sandbox_slot_and_sync(
        inert,
        sandbox_root,
        signer,
        sequence,
        manifest,
        File::sync_all,
    )
}

fn place_sandbox_slot_and_sync(
    inert: &Path,
    sandbox_root: &Path,
    signer: &[u8; 32],
    sequence: u64,
    manifest: [u8; 32],
    sync_parent: impl FnOnce(&File) -> io::Result<()>,
) -> Result<SandboxInstalledBase, Error> {
    use rustix::fs::{open, openat, renameat_with, Mode, OFlags, RenameFlags};
    let root = components::private(sandbox_root, true).map_err(Error::Io)?;
    let parent = File::from(
        open(
            &root,
            OFlags::DIRECTORY | OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(io::Error::from)
        .map_err(Error::Io)?,
    );
    let prepared = materialize_sandbox_base(inert, &root, signer, sequence, manifest)?;
    let root_identity = identity(parent.metadata().map_err(Error::Io)?);
    if root_identity != identity(fs::symlink_metadata(&root).map_err(Error::Io)?) {
        return Err(Error::Manifest);
    }
    let slot = sandbox_slot_name(&manifest);
    let temporary = prepared.directory.file_name().ok_or(Error::Manifest)?;
    let attempt = SandboxPlacementAttempt {
        root: parent.try_clone().map_err(Error::Io)?,
        directory: File::from(
            openat(
                &parent,
                temporary,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(io::Error::from)
            .map_err(Error::Io)?,
        ),
        signer: *signer,
        sequence,
        manifest,
    };
    renameat_with(
        &parent,
        temporary,
        &parent,
        slot.as_str(),
        RenameFlags::NOREPLACE,
    )
    .map_err(io::Error::from)
    .map_err(Error::Io)?;
    if let Err(source) = sync_parent(&parent) {
        return Err(Error::SyncUnknown { source, attempt });
    }
    verify_placement(&root, &attempt).map_err(|_| Error::ObservationUnknown { attempt })
}

/// Resolve the fixed sandbox slot from an independent manifest pin and
/// re-verify its current owner-only file modes and signed bytes.
pub fn verify_sandbox_slot(
    root: &Path,
    signer: &[u8; 32],
    sequence: u64,
    manifest: [u8; 32],
) -> Result<SandboxInstalledBase, Error> {
    verify_sandbox_package(
        root,
        &sandbox_slot_name(&manifest),
        signer,
        sequence,
        manifest,
    )
}

/// A read-only report of the exact package preparation observed.
#[derive(Debug, Eq, PartialEq)]
pub struct SandboxPreparationObservation {
    pub id: u128,
    pub sequence: u64,
    pub manifest: [u8; 32],
}

/// Inspect a specific interrupted preparation under its original private
/// root and an independent package pin. This neither adopts nor removes it.
pub fn inspect_sandbox_preparation(
    root: &Path,
    preparation_id: u128,
    signer: &[u8; 32],
    sequence: u64,
    manifest: [u8; 32],
) -> Result<SandboxPreparationObservation, Error> {
    let package = verify_sandbox_package(
        root,
        &format!("install-{preparation_id:032x}"),
        signer,
        sequence,
        manifest,
    )?;
    Ok(SandboxPreparationObservation {
        id: preparation_id,
        sequence: package.release().sequence(),
        manifest: package.release().manifest_digest(),
    })
}

fn verify_sandbox_package(
    root: &Path,
    name: &str,
    signer: &[u8; 32],
    sequence: u64,
    manifest: [u8; 32],
) -> Result<SandboxInstalledBase, Error> {
    let root = components::private(root, true).map_err(Error::Io)?;
    let owner = rustix::process::geteuid().as_raw();
    let root_before = fs::symlink_metadata(&root).map_err(Error::Io)?;
    if !root_before.is_dir() || root_before.uid() != owner || root_before.mode() & 0o077 != 0 {
        return Err(Error::Manifest);
    }
    let directory = components::private(&root.join(name), true).map_err(Error::Io)?;
    let before = fs::symlink_metadata(&directory).map_err(Error::Io)?;
    if !before.is_dir() || before.uid() != owner || before.mode() & 0o7777 != 0o700 {
        return Err(Error::Manifest);
    }
    check_package_entries(&directory)?;
    let files = FILES.map(|name| directory.join(name));
    let release = with_sandbox_artifacts(&files, [0o400, 0o400, 0o500, 0o500], || {
        let paths = ReleasePaths {
            manifest: &files[0],
            signature: &files[1],
            ssdb_binary: &files[2],
            auth_binary: &files[3],
        };
        paths
            .verify_private_staging(signer, sequence)
            .map_err(Error::Verify)
    })?;
    if release.manifest_digest() != manifest {
        return Err(Error::Manifest);
    }
    check_package_entries(&directory)?;
    for (path, prior) in [(&root, root_before), (&directory, before)] {
        let now = fs::symlink_metadata(path).map_err(Error::Io)?;
        if (now.dev(), now.ino(), now.uid(), now.mode())
            != (prior.dev(), prior.ino(), prior.uid(), prior.mode())
        {
            return Err(Error::Manifest);
        }
    }
    Ok(SandboxInstalledBase { directory, release })
}

fn with_sandbox_artifacts<T>(
    files: &[PathBuf; 4],
    modes: [u32; 4],
    verify: impl FnOnce() -> Result<T, Error>,
) -> Result<T, Error> {
    let mut held = Vec::with_capacity(files.len());
    for (path, expected_mode) in files.iter().zip(modes) {
        let file = components::open_operator_staging(path).map_err(Error::Io)?;
        let before = file.metadata().map_err(Error::Io)?;
        if before.mode() & 0o7777 != expected_mode || before.nlink() != 1 {
            return Err(Error::Manifest);
        }
        held.push((file, before));
    }
    let result = verify()?;
    for (path, (file, before)) in files.iter().zip(held) {
        let after = file.metadata().map_err(Error::Io)?;
        let current = components::open_operator_staging(path).map_err(Error::Io)?;
        let current = current.metadata().map_err(Error::Io)?;
        if !same_sandbox_artifact(&before, &after) || !same_sandbox_artifact(&before, &current) {
            return Err(Error::Manifest);
        }
    }
    Ok(result)
}

fn same_sandbox_artifact(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    (
        a.dev(),
        a.ino(),
        a.uid(),
        a.mode(),
        a.nlink(),
        a.len(),
        a.ctime(),
        a.ctime_nsec(),
    ) == (
        b.dev(),
        b.ino(),
        b.uid(),
        b.mode(),
        b.nlink(),
        b.len(),
        b.ctime(),
        b.ctime_nsec(),
    )
}

fn check_package_entries(directory: &Path) -> Result<(), Error> {
    let mut count = 0;
    for entry in fs::read_dir(directory).map_err(Error::Io)? {
        let name = entry.map_err(Error::Io)?.file_name();
        if !FILES.iter().any(|expected| name == *expected) {
            return Err(Error::Manifest);
        }
        count += 1;
    }
    if count != FILES.len() {
        return Err(Error::Manifest);
    }
    Ok(())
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
    let before = fs::symlink_metadata(&directory).map_err(Error::Io)?;
    if !before.is_dir()
        || before.uid() != rustix::process::geteuid().as_raw()
        || before.mode() & 0o7777 != 0o700
    {
        return Err(Error::Manifest);
    }
    check_package_entries(&directory)?;
    let copies = FILES.map(|name| directory.join(name));
    let observed = with_sandbox_artifacts(&copies, [0o600; 4], || {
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
    })?;
    check_package_entries(&directory)?;
    let after = fs::symlink_metadata(&directory).map_err(Error::Io)?;
    if !same_sandbox_artifact(&before, &after) {
        return Err(Error::Manifest);
    }
    Ok(observed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::release::unsigned_manifest;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    fn paths(p: &[PathBuf; 4]) -> ReleasePaths<'_> {
        ReleasePaths {
            manifest: &p[0],
            signature: &p[1],
            ssdb_binary: &p[2],
            auth_binary: &p[3],
        }
    }

    #[test]
    fn sandbox_custody_refuses_a_byte_identical_replacement_during_verification() {
        let id = u128::from_ne_bytes(crate::fresh_ids().unwrap()[0]);
        let root = std::env::temp_dir().join(format!("hz-package-custody-{id:032x}"));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let files = FILES.map(|name| root.join(name));
        for (path, mode) in files.iter().zip([0o400, 0o400, 0o500, 0o500]) {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(mode)
                .open(path)
                .unwrap()
                .write_all(b"opaque sandbox evidence")
                .unwrap();
        }
        assert_eq!(
            with_sandbox_artifacts(&files, [0o400, 0o400, 0o500, 0o500], || Ok(17)).unwrap(),
            17
        );
        let before = fs::read(&files[2]).unwrap();
        let replacement = root.join("replacement");
        assert!(matches!(
            with_sandbox_artifacts(&files, [0o400, 0o400, 0o500, 0o500], || {
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o500)
                    .open(&replacement)
                    .unwrap()
                    .write_all(&before)
                    .unwrap();
                fs::rename(&replacement, &files[2]).unwrap();
                Ok(())
            }),
            Err(Error::Manifest)
        ));
        assert_eq!(fs::read(&files[2]).unwrap(), before);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn installed_slots_switch_reopen_and_rollback_without_launching() {
        use crate::release_transition::{
            compare, BasePin, RollbackPin, SandboxSelector, SelectionObservation, SelectorError,
        };
        let id = u128::from_ne_bytes(crate::fresh_ids().unwrap()[0]);
        let root = std::env::temp_dir().join(format!("hz-install-{id:032x}"));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let key = Ed25519KeyPair::from_seed_unchecked(&[8; 32]).unwrap();
        let signer: &[u8; 32] = key.public_key().as_ref().try_into().unwrap();
        let make_slot = |sequence, tag| {
            let source = root.join(format!("signed-{sequence}"));
            fs::DirBuilder::new().mode(0o700).create(&source).unwrap();
            let p = FILES.map(|name| source.join(name));
            let ssdb = [0x7f, b'E', b'L', b'F', tag];
            let auth = [0x7f, b'E', b'L', b'F', tag + 1];
            let manifest = unsigned_manifest(
                sequence,
                Sha256::digest(ssdb).into(),
                Sha256::digest(auth).into(),
            )
            .unwrap();
            for (i, (file, bytes)) in p
                .iter()
                .zip([
                    manifest.as_slice(),
                    key.sign(&manifest).as_ref(),
                    &ssdb,
                    &auth,
                ])
                .enumerate()
            {
                let mode = if i < 2 { 0o600 } else { 0o700 };
                OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .mode(mode)
                    .open(file)
                    .unwrap()
                    .write_all(bytes)
                    .unwrap();
            }
            let digest = Sha256::digest(manifest).into();
            let staged = stage_base(paths(&p), &root, signer, sequence, digest).unwrap();
            place_sandbox_slot(staged.directory(), &root, signer, sequence, digest).unwrap();
            BasePin {
                signer,
                sequence,
                manifest: digest,
            }
        };
        let first = make_slot(4, 10);
        let next = make_slot(5, 20);
        let mut selector = SandboxSelector::open(&root).unwrap();
        assert!(matches!(
            selector.initialize_installed(BasePin {
                manifest: [0xcc; 32],
                ..first
            }),
            Err(SelectorError::Installed(_))
        ));
        let previous = selector.initialize_installed(first).unwrap();
        let (record, selected_base) = selector.observe_selected().unwrap();
        assert_eq!(record, previous);
        assert_eq!(record.generation(), 1);
        assert_eq!(selected_base.release().sequence(), first.sequence);
        assert_eq!(selected_base.release().manifest_digest(), first.manifest);
        let installed_source =
            verify_sandbox_slot(&root, signer, first.sequence, first.manifest).unwrap();
        let installed_next =
            verify_sandbox_slot(&root, signer, next.sequence, next.manifest).unwrap();
        let transition =
            compare(installed_source.release(), installed_next.release(), None).unwrap();
        assert_eq!(
            selector.observe_transition(previous, &transition).unwrap(),
            SelectionObservation::PreviousVisible
        );
        assert_eq!(selector.inspect().unwrap(), previous);
        let unplaced = BasePin {
            sequence: 55,
            manifest: [55; 32],
            ..next
        };
        assert!(matches!(
            selector.select_installed(42, unplaced, None),
            Err(SelectorError::Policy(
                crate::release_transition::SelectionError::Stale
            ))
        ));
        assert_eq!(selector.inspect().unwrap(), previous);
        assert_eq!(
            selector
                .select_installed(1, next, None)
                .unwrap()
                .generation(),
            2
        );
        drop(selector);
        let mut selector = SandboxSelector::open(&root).unwrap();
        let (record, selected) = selector.observe_selected().unwrap();
        assert_eq!(record.generation(), 2);
        assert_eq!(selected.release().sequence(), next.sequence);
        assert_eq!(selected.release().manifest_digest(), next.manifest);
        assert_eq!(
            selector.observe_transition(previous, &transition).unwrap(),
            SelectionObservation::ExpectedVisible
        );
        let suspect = selected.directory().join("auth.elf");
        fs::set_permissions(&suspect, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(selector.observe_selected().is_err());
        assert_eq!(
            selector.observe_transition(previous, &transition).unwrap(),
            SelectionObservation::Indeterminate
        );
        fs::set_permissions(&suspect, fs::Permissions::from_mode(0o500)).unwrap();
        let rollback = RollbackPin {
            current_manifest: next.manifest,
            target_manifest: first.manifest,
            minimum_sequence: 4,
        };
        assert_eq!(
            selector
                .select_installed(2, first, Some(rollback))
                .unwrap()
                .generation(),
            3
        );
        let (record, selected) = selector.observe_selected().unwrap();
        assert_eq!(record.generation(), 3);
        assert_eq!(selected.release().sequence(), first.sequence);
        assert_eq!(selected.release().manifest_digest(), first.manifest);
        assert_eq!(
            selector.observe_transition(previous, &transition).unwrap(),
            SelectionObservation::Indeterminate
        );
        assert_eq!(selector.inspect().unwrap().generation(), 3);
        assert!(!root.join("current").exists());
        drop(selector);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn stages_matching_signed_bytes_without_activation_and_refuses_wrong_pin() {
        let id = u128::from_ne_bytes(crate::fresh_ids().unwrap()[0]);
        let root = std::env::temp_dir().join(format!("hz-staging-{id:032x}"));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let p = FILES.map(|name| root.join(name));
        let sequence = u64::MAX;
        let ssdb = b"\x7fELFtest-ssdb";
        let auth = b"\x7fELFtest-auth";
        let payload = unsigned_manifest(
            sequence,
            Sha256::digest(ssdb).into(),
            Sha256::digest(auth).into(),
        )
        .unwrap();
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
            stage_base(paths(&p), &root, signer, sequence, [1; 32]),
            Err(Error::Manifest)
        ));
        assert_eq!(fs::read_dir(&root).unwrap().count(), 4);
        let exact = Sha256::digest(payload).into();
        let staged = stage_base(paths(&p), &root, signer, sequence, exact).unwrap();
        assert_eq!(staged.manifest_digest(), exact);
        for (original, name) in p.iter().zip(FILES) {
            let copy = staged.directory().join(name);
            assert_eq!(fs::read(original).unwrap(), fs::read(&copy).unwrap());
            assert_eq!(fs::metadata(copy).unwrap().mode() & 0o177, 0);
        }
        assert!(!root.join("current").exists());
        let installed =
            materialize_sandbox_base(staged.directory(), &root, signer, sequence, exact).unwrap();
        assert_eq!(installed.release().manifest_digest(), exact);
        let name = installed.directory().file_name().unwrap().to_str().unwrap();
        let id = u128::from_str_radix(name.strip_prefix("install-").unwrap(), 16).unwrap();
        assert_eq!(
            inspect_sandbox_preparation(&root, id, signer, sequence, exact).unwrap(),
            SandboxPreparationObservation {
                id,
                sequence,
                manifest: exact
            }
        );
        assert!(inspect_sandbox_preparation(&root, id, signer, sequence, [9; 32]).is_err());
        assert!(inspect_sandbox_preparation(&root, id ^ 1, signer, sequence, exact).is_err());
        if let Some(checker) = std::env::var_os("HZ_PREPARATION_CHECK_BIN") {
            let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
            let second =
                materialize_sandbox_base(staged.directory(), &root, signer, sequence, exact)
                    .unwrap();
            let second_id = second
                .directory()
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap()
                .strip_prefix("install-")
                .unwrap();
            let key_hex = hex(signer);
            let digest_hex = hex(&exact);
            let run = |mode: &str, candidate: &str, digest: &str| {
                std::process::Command::new(&checker)
                    .arg(mode)
                    .arg(&root)
                    .args([candidate, &sequence.to_string(), &key_hex, digest])
                    .output()
                    .unwrap()
            };
            let first_id = format!("{id:032x}");
            assert_ne!(first_id, second_id);
            for candidate in [first_id.as_str(), second_id] {
                let checked = run("--sandbox-preparation-check", candidate, &digest_hex);
                assert_eq!(checked.status.code(), Some(0));
                assert!(checked.stderr.is_empty());
                assert_eq!(checked.stdout, format!(
                    "SANDBOX_PREPARATION_VISIBLE sequence={sequence} manifest_sha256={digest_hex} preparation_id={candidate}; NO ADOPTION, ACTIVATION OR DURABILITY CLAIM\n"
                ).as_bytes());
                let json = run("--sandbox-preparation-check-json", candidate, &digest_hex);
                assert_eq!(json.status.code(), Some(0));
                assert!(json.stderr.is_empty());
                assert_eq!(json.stdout, format!(
                    "{{\"format\":\"horizon.sandbox-preparation.v1\",\"sequence\":\"{sequence}\",\"manifest_sha256\":\"{digest_hex}\",\"preparation_id\":\"{candidate}\",\"observation\":\"visible_only\"}}\n"
                ).as_bytes());
                // Validate interoperability independently of Rust's format
                // string. The expected fields come from the fixture pins,
                // not from any field returned by the checker.
                use std::process::{Command, Stdio};
                let mut consumer = Command::new("python3")
                    .args([
                        "-c",
                        r#"
import json, sys
expected_id, expected_sequence, expected_digest = sys.argv[1:]
data = json.load(sys.stdin)
assert data == {
    'format': 'horizon.sandbox-preparation.v1',
    'sequence': expected_sequence,
    'manifest_sha256': expected_digest,
    'preparation_id': expected_id,
    'observation': 'visible_only',
}
assert int(data['sequence']) == (1 << 64) - 1
"#,
                        candidate,
                        &sequence.to_string(),
                        &digest_hex,
                    ])
                    .stdin(Stdio::piped())
                    .spawn()
                    .unwrap();
                consumer
                    .stdin
                    .take()
                    .unwrap()
                    .write_all(&json.stdout)
                    .unwrap();
                assert!(consumer.wait().unwrap().success());
            }
            let refused = run(
                "--sandbox-preparation-check-json",
                &first_id,
                &"5a".repeat(32),
            );
            assert_eq!(refused.status.code(), Some(1));
            assert!(refused.stdout.is_empty());
            fs::remove_file(second.directory().join("auth.elf")).unwrap();
            let incomplete = run("--sandbox-preparation-check-json", second_id, &digest_hex);
            assert_eq!(incomplete.status.code(), Some(1));
            assert!(incomplete.stdout.is_empty());
            assert!(
                run("--sandbox-preparation-check-json", &first_id, &digest_hex)
                    .status
                    .success()
            );
            assert!(!root.join("sandbox-selection.record").exists());
        }
        let extra = installed.directory().join("partial.payload");
        fs::write(&extra, b"unexpected bytes").unwrap();
        assert!(matches!(
            inspect_sandbox_preparation(&root, id, signer, sequence, exact),
            Err(Error::Manifest)
        ));
        assert_eq!(fs::read(&extra).unwrap(), b"unexpected bytes");
        fs::remove_file(extra).unwrap();
        assert_eq!(
            fs::metadata(installed.directory().join("ssdb.elf"))
                .unwrap()
                .mode()
                & 0o777,
            0o500
        );
        assert_eq!(
            fs::metadata(installed.directory().join("base.sig"))
                .unwrap()
                .mode()
                & 0o777,
            0o400
        );
        fs::remove_file(installed.directory().join("auth.elf")).unwrap();
        assert!(matches!(
            inspect_sandbox_preparation(&root, id, signer, sequence, exact),
            Err(Error::Manifest)
        ));
        assert!(installed.directory().exists());
        assert!(!root.join("sandbox-selection.record").exists());
        let attempt = match place_sandbox_slot_and_sync(
            staged.directory(),
            &root,
            signer,
            sequence,
            exact,
            |_| Err(io::Error::other("injected after real rename")),
        ) {
            Err(Error::SyncUnknown { attempt, .. }) => attempt,
            _ => panic!("lost sync observation must be unknown"),
        };
        assert!(observe_sandbox_placement(&root, &attempt).is_ok());
        let placed = verify_sandbox_slot(&root, signer, sequence, exact).unwrap();
        let retired = root.join("first-placement");
        fs::rename(placed.directory(), &retired).unwrap();
        let placed =
            place_sandbox_slot(staged.directory(), &root, signer, sequence, exact).unwrap();
        assert!(matches!(
            observe_sandbox_placement(&root, &attempt),
            Err(Error::Manifest)
        ));

        assert_eq!(
            placed.directory().file_name().unwrap().to_str().unwrap(),
            sandbox_slot_name(&exact)
        );
        let before = fs::metadata(placed.directory()).unwrap().ino();
        assert!(place_sandbox_slot(staged.directory(), &root, signer, sequence, exact).is_err());
        assert_eq!(fs::metadata(placed.directory()).unwrap().ino(), before);
        assert!(!root.join("sandbox-selection.record").exists());
        assert!(verify_sandbox_slot(&root, signer, sequence, exact).is_ok());
        let second_retired = root.join("second-placement");
        fs::rename(placed.directory(), &second_retired).unwrap();
        let auth = root.join(sandbox_slot_name(&exact)).join("auth.elf");
        match place_sandbox_slot_and_sync(
            staged.directory(),
            &root,
            signer,
            sequence,
            exact,
            |parent| {
                parent.sync_all()?;
                fs::set_permissions(&auth, fs::Permissions::from_mode(0o700))
            },
        ) {
            Err(Error::ObservationUnknown { attempt }) => {
                assert!(observe_sandbox_placement(&root, &attempt).is_err());
                fs::set_permissions(&auth, fs::Permissions::from_mode(0o500)).unwrap();
                assert!(observe_sandbox_placement(&root, &attempt).is_ok());
            }
            _ => panic!("wrong installed policy cannot be reported as successful placement"),
        }
        let installed_auth = auth;
        fs::set_permissions(&installed_auth, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(matches!(
            verify_sandbox_slot(&root, signer, sequence, exact),
            Err(Error::Manifest)
        ));
        fs::set_permissions(&installed_auth, fs::Permissions::from_mode(0o500)).unwrap();
        let received = verify_staged_base(staged.directory(), signer, sequence, exact).unwrap();
        assert_eq!(received.manifest_digest(), exact);
        let extra = staged.directory().join("untracked");
        fs::write(&extra, b"untracked staging data").unwrap();
        assert!(matches!(
            verify_staged_base(staged.directory(), signer, sequence, exact),
            Err(Error::Manifest)
        ));
        fs::remove_file(extra).unwrap();
        let signature_link = root.join("staged-signature-link");
        fs::hard_link(staged.directory().join("base.sig"), &signature_link).unwrap();
        assert!(matches!(
            verify_staged_base(staged.directory(), signer, sequence, exact),
            Err(Error::Manifest)
        ));
        fs::remove_file(signature_link).unwrap();
        assert!(verify_staged_base(staged.directory(), signer, sequence, exact).is_ok());
        fs::write(staged.directory().join("auth.elf"), b"\x7fELFchanged").unwrap();
        assert!(matches!(
            verify_staged_base(staged.directory(), signer, sequence, exact),
            Err(Error::Manifest)
        ));

        fs::remove_dir_all(root).unwrap();
    }
}
