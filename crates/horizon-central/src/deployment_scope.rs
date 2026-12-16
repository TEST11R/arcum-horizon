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
}

impl LockedDirectory {
    fn acquire(path: &Path) -> io::Result<Self> {
        let path = private(path, true)?;
        let handle = File::from(open(
            &path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        flock(&handle, FlockOperation::NonBlockingLockExclusive)?;
        let lease = Self { path, handle };
        lease.validate()?;
        Ok(lease)
    }

    fn validate(&self) -> io::Result<()> {
        private(&self.path, true)?;
        let current = fs::symlink_metadata(&self.path)?;
        let held = self.handle.metadata()?;
        if !current.is_dir()
            || current.mode() & 0o077 != 0
            || (current.dev(), current.ino()) != (held.dev(), held.ino())
        {
            return Err(io::Error::other(
                "managed state no longer names the locked directory",
            ));
        }
        Ok(())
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

    pub(crate) fn validate(&self) -> io::Result<()> {
        self.validate_ssdb()?;
        self.auth.validate()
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
