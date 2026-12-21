//! Offline verification of opaque native SSDB backup bytes, not a restore
//! parser, installer, mutation authority, or persistence engine.
use sha2::{Digest, Sha256};
use std::{
    fs::Metadata,
    io::{self, Read},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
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

#[derive(Debug)]
struct StorageIdentityPin {
    building: [u8; 16],
    flat: [u8; 16],
    epoch: u64,
}

#[derive(Debug)]
pub(crate) struct BackupExpectation {
    pub manifest: [u8; 32],
    pub tenant: horizon_core::catalogue::Name,
    pub schema: horizon_store::CatalogueSchemaWitness,
    pub artifact: PathBuf,
    pub pin: BackupPin,
    storage_identity: Option<StorageIdentityPin>,
}

impl BackupExpectation {
    pub(crate) fn read(mut source: impl Read) -> Result<Self, Error> {
        use crate::operator_plan::{hex32, path};
        use horizon_core::catalogue::Name;
        const LIMIT: usize = 4096;
        let mut bytes = Vec::new();
        (&mut source)
            .take((LIMIT + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(Error::Io)?;
        if bytes.len() > LIMIT {
            return Err(Error::InvalidPin);
        }
        let text = std::str::from_utf8(&bytes).map_err(|_| Error::InvalidPin)?;
        let mut lines = text
            .strip_suffix('\n')
            .ok_or(Error::InvalidPin)?
            .split('\n');
        let identity_required = match lines.next() {
            Some("HZBACK1") => false,
            Some("HZBACK2") => true,
            _ => return Err(Error::InvalidPin),
        };
        let mut field = |name| {
            lines
                .next()
                .and_then(|line| line.split_once('='))
                .filter(|(key, value)| {
                    *key == name
                        && !value.is_empty()
                        && value.bytes().all(|byte| byte.is_ascii_graphic())
                })
                .map(|(_, value)| value)
                .ok_or(Error::InvalidPin)
        };
        let number = |text: &str| -> Result<u64, Error> {
            let n: u64 = text.parse().map_err(|_| Error::InvalidPin)?;
            if n == 0 || n.to_string() != text {
                return Err(Error::InvalidPin);
            }
            Ok(n)
        };
        let manifest = hex32(field("manifest_sha256")?).map_err(|_| Error::InvalidPin)?;
        let tenant = Name::parse(field("tenant")?).map_err(|_| Error::InvalidPin)?;
        let (membership_layout, columns) = match field("layout")? {
            "classic" => (false, horizon_store::SCHEMA.len()),
            "membership" => (true, horizon_store::MEMBERSHIP_SCHEMA.len()),
            _ => return Err(Error::InvalidPin),
        };
        let schema = horizon_store::CatalogueSchemaWitness {
            table_id: number(field("table_id")?)?,
            columns: u8::try_from(columns).map_err(|_| Error::InvalidPin)?,
            revision: number(field("schema_revision")?)?,
            membership_layout,
        };
        let storage_identity = if identity_required {
            let identity = |value| {
                crate::intent_input::hex::<16>(value)
                    .filter(|id| *id != [0; 16])
                    .ok_or(Error::InvalidPin)
            };
            Some(StorageIdentityPin {
                building: identity(field("source_building")?)?,
                flat: identity(field("source_flat")?)?,
                epoch: number(field("source_epoch")?)?,
            })
        } else {
            None
        };
        let artifact = path(field("backup")?).map_err(|_| Error::InvalidPin)?;
        let pin = BackupPin {
            bytes: number(field("backup_bytes")?)?,
            sha256: hex32(field("backup_sha256")?).map_err(|_| Error::InvalidPin)?,
        };
        if pin.bytes == u64::MAX || lines.next().is_some() {
            return Err(Error::InvalidPin);
        }
        Ok(Self {
            manifest,
            tenant,
            schema,
            artifact,
            pin,
            storage_identity,
        })
    }

    pub(crate) fn has_storage_identity(&self) -> bool {
        self.storage_identity.is_some()
    }

    pub(crate) fn matches_source(
        &self,
        source: &crate::deployment::OfflineCatalogueWitness,
    ) -> bool {
        self.tenant == source.tenant && self.schema == source.schema
    }

    pub(crate) fn matches_held_source(
        &self,
        held: &crate::deployment::HeldCatalogueWitness,
    ) -> bool {
        self.matches_source(&held.source)
            && self.storage_identity.as_ref().is_none_or(|expected| {
                held.matches_storage_identity(expected.building, expected.flat, expected.epoch)
            })
    }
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

/// Scope actually compared during an offline Catalogue backup readback.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CatalogueBackupBinding {
    TenantAndSchema,
    NativeStorageIdentity {
        building: [u8; 16],
        flat: [u8; 16],
        epoch: u64,
    },
}

/// An observation only. Neither binding permits a restore or startup.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CatalogueBackupObservation {
    artifact: VerifiedBackup,
    binding: CatalogueBackupBinding,
}

impl CatalogueBackupObservation {
    pub(crate) fn observed(artifact: VerifiedBackup, expected: &BackupExpectation) -> Self {
        let binding = match &expected.storage_identity {
            Some(pin) => CatalogueBackupBinding::NativeStorageIdentity {
                building: pin.building,
                flat: pin.flat,
                epoch: pin.epoch,
            },
            None => CatalogueBackupBinding::TenantAndSchema,
        };
        Self { artifact, binding }
    }

    pub fn pin(self) -> BackupPin {
        self.artifact.pin()
    }

    pub fn binding(self) -> CatalogueBackupBinding {
        self.binding
    }

    /// Versioned observation for a consumer that has its own backup pin.
    /// This is not a restore instruction or a custody token.
    pub fn json_line(self) -> String {
        use std::fmt::Write;
        let pin = self.pin();
        let mut digest = String::with_capacity(64);
        for byte in pin.sha256 {
            write!(digest, "{byte:02x}").expect("writing into a string cannot fail");
        }
        let (binding, storage_identity) = match self.binding {
            CatalogueBackupBinding::TenantAndSchema => ("tenant_schema", String::from("null")),
            CatalogueBackupBinding::NativeStorageIdentity {
                building,
                flat,
                epoch,
            } => {
                let hex =
                    |bytes: [u8; 16]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
                (
                    "native_storage_identity",
                    format!(
                        r#"{{"building":"{}","flat":"{}","epoch":"{epoch}"}}"#,
                        hex(building),
                        hex(flat)
                    ),
                )
            }
        };
        format!(
            r#"{{"format":"horizon.catalogue-backup.v1","bytes":"{}","sha256":"{digest}","binding":"{binding}","observation":"visible_only","storage_identity":{storage_identity}}}"#,
            pin.bytes
        ) + "\n"
    }
}

fn file_identity(md: &Metadata) -> (u64, u64, u64, i64, i64) {
    (md.dev(), md.ino(), md.len(), md.ctime(), md.ctime_nsec())
}

/// Hold the same artifact open through the surrounding source witness
/// checks. Finishing rechecks the descriptor and its named path.
pub(crate) struct CheckedBackupArtifact<'a> {
    path: &'a Path,
    file: std::fs::File,
    identity: (u64, u64, u64, i64, i64),
    pin: BackupPin,
}

impl CheckedBackupArtifact<'_> {
    pub(crate) fn finish(self) -> Result<VerifiedBackup, Error> {
        let after = file_identity(&self.file.metadata().map_err(Error::Io)?);
        let current = crate::components::open_operator_staging(self.path).map_err(Error::Io)?;
        if self.identity != after
            || self.identity != file_identity(&current.metadata().map_err(Error::Io)?)
        {
            return Err(Error::Changed);
        }
        Ok(VerifiedBackup(self.pin))
    }
}

pub fn verify_private_backup(path: &Path, expected: BackupPin) -> Result<VerifiedBackup, Error> {
    read_private_backup(path, expected)?.finish()
}

pub(crate) fn read_private_backup(
    path: &Path,
    expected: BackupPin,
) -> Result<CheckedBackupArtifact<'_>, Error> {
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
    if file_identity(&file.metadata().map_err(Error::Io)?) != before {
        return Err(Error::Changed);
    }
    Ok(CheckedBackupArtifact {
        path,
        file,
        identity: before,
        pin: expected,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, io::Write, os::unix::fs::OpenOptionsExt};

    #[test]
    fn backup_plan_refuses_aliases_and_binds_exact_tenant_and_table_revision() {
        use crate::deployment::OfflineCatalogueWitness;
        use horizon_core::catalogue::Name;
        let text = format!("HZBACK1\nmanifest_sha256={}\ntenant=lab\nlayout=classic\ntable_id=7\nschema_revision=4\nbackup=/srv/catalogue.native\nbackup_bytes=9\nbackup_sha256={}\n", "01".repeat(32), "02".repeat(32));
        let exact = BackupExpectation::read(text.as_bytes()).unwrap();
        assert!(!exact.has_storage_identity());
        let native = text.replace("HZBACK1", "HZBACK2").replace(
            "backup=/srv/",
            &format!(
                "source_building={}\nsource_flat={}\nsource_epoch=8\nbackup=/srv/",
                "11".repeat(16),
                "22".repeat(16)
            ),
        );
        assert!(BackupExpectation::read(native.as_bytes())
            .unwrap()
            .has_storage_identity());
        assert!(matches!(
            BackupExpectation::read(
                native
                    .replace("source_epoch=8", "source_epoch=0")
                    .as_bytes()
            ),
            Err(Error::InvalidPin)
        ));

        let mut observed = OfflineCatalogueWitness {
            tenant: Name::parse("lab").unwrap(),
            schema: exact.schema,
        };
        assert!(exact.matches_source(&observed));
        observed.schema.revision += 1;
        assert!(!exact.matches_source(&observed));
        observed.schema = exact.schema;
        observed.tenant = Name::parse("foreign").unwrap();
        assert!(!exact.matches_source(&observed));
        for bad in [
            text.replace("table_id=7", "table_id=0"),
            text.replace("schema_revision=4", "schema_revision=04"),
            text.replace("/srv/", "/srv//"),
            text.clone() + "token=value\n",
        ] {
            assert!(matches!(
                BackupExpectation::read(bad.as_bytes()),
                Err(Error::InvalidPin)
            ));
        }
    }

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
        let checked = read_private_backup(&path, exact).unwrap();
        assert_eq!(checked.finish().unwrap().pin(), exact);
        let pending = read_private_backup(&path, exact).unwrap();
        // A normal archive move between the proof steps invalidates the
        // named observation; this test does not attach to the engine.
        let moved = path.with_extension("moved");
        fs::rename(&path, &moved).unwrap();
        assert!(matches!(pending.finish(), Err(Error::Io(_))));
        assert_eq!(fs::read(&moved).unwrap(), bytes);
        fs::rename(&moved, &path).unwrap();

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
