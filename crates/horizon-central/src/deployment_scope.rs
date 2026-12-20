//! Cooperative exclusion for operators opening the signed local deployment.
//! A live lock is not a persistent process journal or proof of empty state.
use crate::components::private;
use rustix::fs::{flock, open, FlockOperation, Mode, OFlags};
use std::{
    fs::{self, File},
    io,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

struct LockedDirectory {
    path: PathBuf,
    handle: File,
    owner: u32,
}

impl LockedDirectory {
    fn acquire(path: &Path) -> io::Result<Self> {
        let path = private(path, true)?;
        let handle = File::from(open(
            &path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        let owner = rustix::process::geteuid().as_raw();
        require_private_owner(&handle.metadata()?, owner)?;
        flock(&handle, FlockOperation::NonBlockingLockExclusive)?;
        let lease = Self {
            path,
            handle,
            owner,
        };
        lease.validate()?;
        Ok(lease)
    }

    fn validate(&self) -> io::Result<()> {
        validate_directory(&self.path, &self.handle, self.owner)
    }

    fn witness(&self) -> io::Result<DirectoryWitness> {
        self.validate()?;
        Ok(DirectoryWitness {
            path: self.path.clone(),
            hold: self.handle.try_clone()?,
            owner: self.owner,
        })
    }
}

struct DirectoryWitness {
    path: PathBuf,
    hold: File,
    owner: u32,
}

fn validate_directory(path: &Path, handle: &File, owner: u32) -> io::Result<()> {
    if owner != rustix::process::geteuid().as_raw() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "managed state belongs to a different service account",
        ));
    }
    private(path, true)?;
    let current = fs::symlink_metadata(path)?;
    let held = handle.metadata()?;
    require_private_owner(&current, owner)?;
    require_private_owner(&held, owner)?;
    if (current.dev(), current.ino()) != (held.dev(), held.ino()) {
        return Err(io::Error::other(
            "managed state no longer names the held directory",
        ));
    }
    Ok(())
}

/// Open descriptors keep the original inodes from being reused. They
/// confer no exclusive lock after the source Scope is dropped.
pub(crate) struct ScopeWitness {
    ssdb: DirectoryWitness,
    auth: DirectoryWitness,
}

impl ScopeWitness {
    pub(crate) fn check_original_paths(&self) -> io::Result<()> {
        validate_directory(&self.ssdb.path, &self.ssdb.hold, self.ssdb.owner)?;
        validate_directory(&self.auth.path, &self.auth.hold, self.auth.owner)
    }

    pub(crate) fn matches_acquired(&self, scope: &Scope) -> io::Result<()> {
        self.check_original_paths()?;
        scope.validate()?;
        for (old, new) in [(&self.ssdb, &scope.ssdb), (&self.auth, &scope.auth)] {
            let a = old.hold.metadata()?;
            let b = new.handle.metadata()?;
            if old.path != new.path || (a.dev(), a.ino()) != (b.dev(), b.ino()) {
                return Err(io::Error::other("reopen does not own the original state"));
            }
        }
        Ok(())
    }
}

fn require_private_owner(metadata: &fs::Metadata, owner: u32) -> io::Result<()> {
    if !metadata.is_dir() || metadata.uid() != owner || metadata.mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "managed state must be private to the service account",
        ));
    }
    Ok(())
}

impl Drop for LockedDirectory {
    fn drop(&mut self) {
        // A concurrent child may briefly inherit the open description between
        // fork and exec despite CLOEXEC. Scope ownership has ended: release the
        // lock explicitly so the inherited descriptor cannot keep it busy.
        let _ = flock(&self.handle, FlockOperation::Unlock);
    }
}

pub(crate) struct Scope {
    ssdb: LockedDirectory,
    auth: LockedDirectory,
}

impl Scope {
    pub(crate) fn acquire(ssdb: &Path, auth: &Path) -> io::Result<Self> {
        // Nonblocking acquisitions never deadlock. If the second acquisition
        // fails, Rust releases the first descriptor on the error path.
        let ssdb = LockedDirectory::acquire(ssdb)?;
        let auth = LockedDirectory::acquire(auth)?;
        let result = Self { ssdb, auth };
        result.validate()?;
        Ok(result)
    }

    /// Exact canonical state paths already held by the session.
    pub(crate) fn matches_paths(&self, ssdb: &Path, auth: &Path) -> bool {
        self.ssdb.path == ssdb && self.auth.path == auth
    }

    pub(crate) fn validate(&self) -> io::Result<()> {
        self.validate_ssdb()?;
        self.auth.validate()
    }

    pub(crate) fn witness(&self) -> io::Result<ScopeWitness> {
        let witness = ScopeWitness {
            ssdb: self.ssdb.witness()?,
            auth: self.auth.witness()?,
        };
        witness.check_original_paths()?;
        Ok(witness)
    }

    pub(crate) fn validate_ssdb(&self) -> io::Result<()> {
        self.ssdb.validate()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            let id = u128::from_ne_bytes(crate::fresh_ids().unwrap()[0]);
            let root = std::env::temp_dir().join(format!("hz-scope-{id:032x}"));
            Self::dir(&root);
            for name in ["ssdb", "auth", "ssdb-other", "auth-other"] {
                Self::dir(&root.join(name));
            }
            Self(root)
        }

        fn dir(path: &Path) {
            fs::DirBuilder::new().mode(0o700).create(path).unwrap();
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn rejects_either_shared_role_without_leaking_partial_locks() {
        let f = Fixture::new();
        let [a, b, c, d] = ["ssdb", "auth", "ssdb-other", "auth-other"].map(|n| f.0.join(n));
        let owner = Scope::acquire(&a, &b).unwrap();
        assert!(Scope::acquire(&a, &d).is_err());
        assert!(Scope::acquire(&c, &b).is_err());
        let independent = Scope::acquire(&c, &d).unwrap();
        assert!(Scope::acquire(&c, &c).is_err());
        owner.validate().unwrap();
        independent.validate().unwrap();
        drop(owner);
        assert!(Scope::acquire(&a, &b).is_ok());
    }

    #[test]
    fn releasing_scope_releases_locks_even_if_descriptors_are_still_duplicated() {
        let f = Fixture::new();
        let ssdb = f.0.join("ssdb");
        let auth = f.0.join("auth");
        let owner = Scope::acquire(&ssdb, &auth).unwrap();
        let inherited_ssdb = owner.ssdb.handle.try_clone().unwrap();
        let inherited_auth = owner.auth.handle.try_clone().unwrap();
        assert_eq!(
            Scope::acquire(&ssdb, &auth).err().unwrap().kind(),
            io::ErrorKind::WouldBlock
        );
        drop(owner);
        let next = Scope::acquire(&ssdb, &auth).unwrap();
        next.validate().unwrap();
        drop((inherited_ssdb, inherited_auth));
        assert_eq!(
            Scope::acquire(&ssdb, &auth).err().unwrap().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn closed_witness_pins_directories_without_reserving_the_lock() {
        let f = Fixture::new();
        let ssdb = f.0.join("ssdb");
        let auth = f.0.join("auth");
        let owner = Scope::acquire(&ssdb, &auth).unwrap();
        let witness = owner.witness().unwrap();
        drop(owner);
        let next = Scope::acquire(&ssdb, &auth).unwrap();
        witness.check_original_paths().unwrap();
        drop(next);

        fs::rename(&auth, f.0.join("auth-old")).unwrap();
        Fixture::dir(&auth);
        assert!(witness.check_original_paths().is_err());
        // The comparison refused a different inode, not the pathname
        // itself or some stale lock that prohibited acquiring it.
        assert!(Scope::acquire(&ssdb, &auth).is_ok());
    }

    #[test]
    fn reopen_witness_requires_the_exact_newly_acquired_role_pair() {
        let f = Fixture::new();
        let [a, b, c, d] = ["ssdb", "auth", "ssdb-other", "auth-other"].map(|n| f.0.join(n));
        let first = Scope::acquire(&a, &b).unwrap();
        let witness = first.witness().unwrap();
        drop(first);
        let reversed = Scope::acquire(&b, &a).unwrap();
        assert!(witness.matches_acquired(&reversed).is_err());
        drop(reversed);
        let other = Scope::acquire(&c, &d).unwrap();
        assert!(witness.matches_acquired(&other).is_err());
        let original = Scope::acquire(&a, &b).unwrap();
        witness.matches_acquired(&original).unwrap();
    }

    #[test]
    fn lock_is_exclusive_across_processes() {
        use std::process::Command;

        const SSDB: &str = "HZ_TEST_LOCK_SSDB";
        const AUTH: &str = "HZ_TEST_LOCK_AUTH";
        const EXPECT_BUSY: &str = "HZ_TEST_LOCK_EXPECT_BUSY";
        if let Some(ssdb) = std::env::var_os(SSDB) {
            let auth = std::env::var_os(AUTH).unwrap();
            let result = Scope::acquire(Path::new(&ssdb), Path::new(&auth));
            if std::env::var_os(EXPECT_BUSY).is_some() {
                let err = result
                    .err()
                    .expect("child unexpectedly acquired busy scope");
                assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
            } else {
                assert!(result.is_ok(), "child could not acquire released scope");
            }
            return;
        }
        let fixture = Fixture::new();
        let ssdb = fixture.0.join("ssdb");
        let auth = fixture.0.join("auth");
        let child = |expect_busy| {
            let mut command = Command::new(std::env::current_exe().unwrap());
            command
                .args([
                    "--exact",
                    "deployment_scope::tests::lock_is_exclusive_across_processes",
                ])
                .env_clear()
                .env(SSDB, &ssdb)
                .env(AUTH, &auth);
            if expect_busy {
                command.env(EXPECT_BUSY, "1");
            }
            let output = command.output().unwrap();
            assert!(
                output.status.success(),
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
        };
        let owner = Scope::acquire(&ssdb, &auth).unwrap();
        child(true);
        drop(owner);
        child(false);
    }

    #[test]
    fn an_existing_lock_does_not_admit_a_different_service_account() {
        let f = Fixture::new();
        let a = f.0.join("ssdb");
        let mut locked = LockedDirectory::acquire(&a).unwrap();
        let owner = rustix::process::geteuid().as_raw();
        let metadata = locked.handle.metadata().unwrap();
        assert!(require_private_owner(&metadata, owner).is_ok());
        assert_eq!(
            require_private_owner(&metadata, owner ^ 1)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        // The same directory and inode are no substitute for account custody.
        locked.owner = owner ^ 1;
        assert_eq!(
            locked.validate().unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn rejects_replaced_and_nonprivate_directories() {
        let f = Fixture::new();
        let a = f.0.join("ssdb");
        let b = f.0.join("auth");
        let owner = Scope::acquire(&a, &b).unwrap();
        fs::set_permissions(&b, fs::Permissions::from_mode(0o750)).unwrap();
        assert!(owner.validate().is_err());
        fs::set_permissions(&b, fs::Permissions::from_mode(0o700)).unwrap();
        owner.validate().unwrap();
        fs::rename(&a, f.0.join("moved")).unwrap();
        Fixture::dir(&a);
        assert!(owner.validate().is_err());
    }
}
