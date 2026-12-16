//! Offline verification of opaque native SSDB backup bytes, not a restore
//! parser, installer, mutation authority, or persistence engine.
use sha2::{Digest, Sha256};
use std::{
    fs::Metadata,
    io::{self, Read},
    os::unix::fs::MetadataExt,
    path::Path,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BackupPin {
    pub bytes: u64,
    pub sha256: [u8; 32],
}

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    InvalidPin,
    Length,
    Digest,
    Changed,
}

/// Result of comparing one observed private artifact with its independent
/// pin. It does not authorize re-opening the path or invoking native restore.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerifiedBackup(BackupPin);

impl VerifiedBackup {
    pub fn pin(self) -> BackupPin {
        self.0
    }
}

fn file_identity(md: &Metadata) -> (u64, u64, u64, i64, i64) {
    (md.dev(), md.ino(), md.len(), md.ctime(), md.ctime_nsec())
}

pub fn verify_private_backup(path: &Path, expected: BackupPin) -> Result<VerifiedBackup, Error> {
    if expected.bytes == 0 || expected.bytes == u64::MAX || expected.sha256 == [0; 32] {
        return Err(Error::InvalidPin);
    }
    let mut file = crate::components::open_operator_staging(path).map_err(Error::Io)?;
    let before = file_identity(&file.metadata().map_err(Error::Io)?);
    if before.2 != expected.bytes {
        return Err(Error::Length);
    }
    let mut limited = (&mut file).take(expected.bytes + 1);
    let mut hasher = Sha256::new();
    let count = io::copy(&mut limited, &mut hasher).map_err(Error::Io)?;
    if count != expected.bytes {
        return Err(Error::Length);
    }
    let actual: [u8; 32] = hasher.finalize().into();
    if actual != expected.sha256 {
        return Err(Error::Digest);
    }
    let after = file_identity(&file.metadata().map_err(Error::Io)?);
    let current = crate::components::open_operator_staging(path).map_err(Error::Io)?;
    if before != after || before != file_identity(&current.metadata().map_err(Error::Io)?) {
        return Err(Error::Changed);
    }
    Ok(VerifiedBackup(expected))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, io::Write, os::unix::fs::OpenOptionsExt};

    #[test]
    fn backup_bytes_are_read_only_and_refuse_replacement_or_wrong_pin() {
        let id = u128::from_ne_bytes(crate::fresh_ids().unwrap()[0]);
        let path = std::env::temp_dir().join(format!("hz-backup-proof-{id:032x}"));
        let mut fixture = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        let bytes = b"opaque fixture bytes; not an engine backup";
        fixture.write_all(bytes).unwrap();
        drop(fixture);
        let exact = BackupPin {
            bytes: bytes.len() as u64,
            sha256: Sha256::digest(bytes).into(),
        };
        assert_eq!(verify_private_backup(&path, exact).unwrap().pin(), exact);
        assert!(matches!(
            verify_private_backup(
                &path,
                BackupPin {
                    bytes: exact.bytes + 1,
                    ..exact
                }
            ),
            Err(Error::Length)
        ));
        assert!(matches!(
            verify_private_backup(
                &path,
                BackupPin {
                    sha256: [7; 32],
                    ..exact
                }
            ),
            Err(Error::Digest)
        ));
        let alias = path.with_extension("symlink");
        std::os::unix::fs::symlink(&path, &alias).unwrap();
        assert!(matches!(
            verify_private_backup(&alias, exact),
            Err(Error::Io(_))
        ));
        assert_eq!(fs::read(&path).unwrap(), bytes);
        fs::remove_file(alias).unwrap();
        fs::remove_file(path).unwrap();
    }
}
