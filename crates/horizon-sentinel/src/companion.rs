//! Single-purpose collector identity custody. This is not an enrollment
//! authority, a key generator, a native SSDB client, or a listener.
use crate::{collector::CaptureError, collector_io};
use ed25519_dalek::{Signer, SigningKey};
use rustix::fs::{open, openat, Mode, OFlags};
use sentinel_core::{NodeId, TenantId};
use std::{
    fs::{File, Metadata},
    io::{self, Read, Write},
    os::unix::fs::MetadataExt,
    path::Path,
};
use zeroize::Zeroizing;

const IDENTITY_FILE: &str = "collector.identity";
const WIDTH: usize = 72;

fn rejected() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "collector identity refused",
    )
}

fn open_identity(state: &Path, uid: u32) -> io::Result<File> {
    let directory = File::from(open(
        state,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    let meta = directory.metadata()?;
    if !meta.is_dir() || meta.uid() != uid || meta.mode() & 0o7777 != 0o700 {
        return Err(rejected());
    }
    Ok(File::from(openat(
        &directory,
        IDENTITY_FILE,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )?))
}

fn private_record(meta: &Metadata, uid: u32) -> bool {
    meta.is_file()
        && meta.uid() == uid
        && meta.nlink() == 1
        && matches!(meta.mode() & 0o7777, 0o400 | 0o600)
        && meta.len() == WIDTH as u64
}

fn incarnation(meta: &Metadata) -> (i64, i64, i64, i64) {
    (
        meta.mtime(),
        meta.mtime_nsec(),
        meta.ctime(),
        meta.ctime_nsec(),
    )
}

struct Identity {
    node: NodeId,
    tenant: TenantId,
    signing: SigningKey,
}

fn load_identity(state: &Path, uid: u32) -> io::Result<Identity> {
    let mut file = open_identity(state, uid)?;
    let before = file.metadata()?;
    if !private_record(&before, uid) {
        return Err(rejected());
    }
    let mut bytes = Zeroizing::new([0; WIDTH]);
    file.read_exact(&mut bytes[..])?;
    let mut extra = [0];
    let after = file.metadata()?;
    if file.read(&mut extra)? != 0
        || !private_record(&after, uid)
        || incarnation(&before) != incarnation(&after)
        || &bytes[..8] != b"HZSCID01"
        || bytes[8..24] == [0; 16]
        || bytes[24..40] == [0; 16]
        || bytes[40..72] == [0; 32]
    {
        return Err(rejected());
    }
    let seed: &[u8; 32] = bytes[40..].try_into().map_err(|_| rejected())?;
    Ok(Identity {
        node: NodeId(bytes[8..24].try_into().map_err(|_| rejected())?),
        tenant: TenantId(bytes[24..40].try_into().map_err(|_| rejected())?),
        signing: SigningKey::from_bytes(seed),
    })
}

/// Only the existing bounded local memory request may reach the signer.
/// No output is produced before the request's exact identity and framing pass.
pub fn collect_once(
    state: &Path,
    input: impl Read,
    output: impl Write,
) -> Result<(), collector_io::Error> {
    let uid = rustix::process::geteuid();
    if uid.is_root() {
        return Err(rejected().into());
    }
    let identity = load_identity(state, uid.as_raw())?;
    collect(identity, input, output)
}

fn collect(
    identity: Identity,
    input: impl Read,
    output: impl Write,
) -> Result<(), collector_io::Error> {
    collector_io::serve_one(identity.node, identity.tenant, input, output, |message| {
        identity
            .signing
            .try_sign(message)
            .map(|s| s.to_bytes())
            .map_err(|_| CaptureError::InvalidIdentity)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collector::SampleRequest;
    use std::{
        fs,
        num::NonZeroU64,
        os::unix::fs::{symlink, DirBuilderExt, OpenOptionsExt, PermissionsExt},
    };

    #[test]
    fn protected_identity_refuses_aliases_permissions_and_cross_scope() {
        let temp = std::env::temp_dir().join(format!(
            "hz-collector-key-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::DirBuilder::new().mode(0o700).create(&temp).unwrap();
        let key = temp.join(IDENTITY_FILE);
        let mut record = [7; WIDTH];
        record[..8].copy_from_slice(b"HZSCID01");
        fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&key)
            .unwrap()
            .write_all(&record)
            .unwrap();
        let uid = rustix::process::geteuid().as_raw();
        let identity = load_identity(&temp, uid).unwrap();
        let mut input = Vec::new();
        let mut output = Vec::new();
        collector_io::write_request(
            SampleRequest {
                node: NodeId([8; 16]),
                tenant: TenantId([7; 16]),
                sequence: NonZeroU64::MIN,
            },
            &mut input,
        )
        .unwrap();
        assert!(collect(identity, &*input, &mut output).is_err());
        assert!(output.is_empty());
        assert!(load_identity(&temp, uid.wrapping_add(1)).is_err());
        fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load_identity(&temp, uid).is_err());
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
        let other = temp.join("spare");
        fs::hard_link(&key, &other).unwrap();
        assert!(load_identity(&temp, uid).is_err());
        fs::remove_file(&other).unwrap();
        fs::rename(&key, &other).unwrap();
        symlink(&other, &key).unwrap();
        assert!(load_identity(&temp, uid).is_err());
        fs::remove_dir_all(temp).unwrap();
    }
}
