//! A private, append-only local recovery record. Not the authoritative
//! intent store, a dispatch receipt, an Auth decision or a retry queue.
use crate::{intent_writer::OriginalAttemptIds, zone_catalogue::NativeId};
use rustix::fs::{open, openat, Dir, Mode, OFlags};
use std::{
    collections::BTreeSet,
    fs::File,
    io::{self, Read, Write},
    os::unix::fs::MetadataExt,
    path::Path,
};

const TAG: &[u8; 8] = b"HZIRCV01";
const SIZE: usize = 8 + 32 + 11 * 16;

pub const MAX_INVENTORY_PAGE: usize = 128;
const MAX_DIRECTORY_SCAN: usize = 65_536;

#[derive(Debug, Eq, PartialEq)]
pub struct RecoveryLocator {
    pub nonce: NativeId,
    /// Only an exact, locally valid file digest; never a native outcome.
    pub state: LocatorState,
}

#[derive(Debug, Eq, PartialEq)]
pub enum LocatorState {
    Reserved { digest: [u8; 32] },
    Unreadable,
}

pub struct RecoveryPage {
    pub entries: Vec<RecoveryLocator>,
    pub next_after: Option<NativeId>,
}

pub struct IntentRecovery {
    directory: File,
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid private intent recovery record",
    )
}

fn private_owner(metadata: &std::fs::Metadata) -> bool {
    metadata.uid() == rustix::process::geteuid().as_raw() && metadata.mode() & 0o077 == 0
}

// Track metadata that changes when entries or directory custody change.
// Ignore atime: scanning the directory can update it on its own.
#[derive(Debug, PartialEq, Eq)]
struct DirectoryStamp {
    identity: (u64, u64),
    layout: (u64, u64),
    permissions: u32,
    modified: (i64, i64),
    changed: (i64, i64),
}

impl DirectoryStamp {
    fn capture(directory: &File) -> io::Result<Self> {
        let md = directory.metadata()?;
        if !md.is_dir() || md.nlink() == 0 || !private_owner(&md) {
            return Err(invalid());
        }
        Ok(Self {
            identity: (md.dev(), md.ino()),
            layout: (md.len(), md.nlink()),
            permissions: md.mode(),
            modified: (md.mtime(), md.mtime_nsec()),
            changed: (md.ctime(), md.ctime_nsec()),
        })
    }

    fn confirm(&self, directory: &File) -> io::Result<()> {
        if *self != Self::capture(directory)? {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "private recovery inventory changed during scan",
            ));
        }
        Ok(())
    }
}

fn name(nonce: NativeId) -> io::Result<String> {
    if nonce == [0; 16] {
        return Err(invalid());
    }
    let mut name = String::from("intent-");
    for byte in nonce {
        use std::fmt::Write as _;
        write!(name, "{byte:02x}").expect("infallible String write");
    }
    Ok(name)
}

fn name_nonce(value: &[u8]) -> Option<NativeId> {
    let raw = value.strip_prefix(b"intent-")?;
    let nonce = crate::intent_input::hex::<16>(std::str::from_utf8(raw).ok()?)?;
    (name(nonce).ok()?.as_bytes() == value).then_some(nonce)
}

fn record_ids(ids: &OriginalAttemptIds) -> [NativeId; 11] {
    let [[p1, p2], [p3, p4]] = ids.policy_reads;
    let [o1, o2] = ids.placement_observation;
    let [b1, b2] = ids.placement_before;
    let [a1, a2] = ids.placement_after;
    [ids.submission, o1, o2, b1, b2, a1, a2, p1, p2, p3, p4]
}

fn validate(ids: &[NativeId; 11]) -> io::Result<()> {
    let unique: BTreeSet<_> = ids.iter().copied().collect();
    if unique.len() != 11 || unique.contains(&[0; 16]) {
        return Err(invalid());
    }
    Ok(())
}

impl IntentRecovery {
    /// Open a dedicated, already-provisioned private directory. Do not share
    /// it among independently administered applications or treat it as SSDB.
    pub fn open(directory: &Path) -> io::Result<Self> {
        if !directory.is_absolute() || directory.canonicalize()? != directory {
            return Err(invalid());
        }
        let directory = File::from(open(
            directory,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        if !private_owner(&directory.metadata()?) {
            return Err(invalid());
        }
        Ok(Self { directory })
    }

    /// Write only the immutable digest and original native IDs. Success
    /// requires file and held-directory synchronization before dispatch.
    /// An existing, interrupted or uncertain attempt is never overwritten.
    pub(crate) fn reserve(
        &self,
        nonce: NativeId,
        digest: [u8; 32],
        ids: &OriginalAttemptIds,
    ) -> io::Result<()> {
        let ids = record_ids(ids);
        validate(&ids)?;
        let file = openat(
            &self.directory,
            name(nonce)?.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )?;
        let mut file = File::from(file);
        let mut bytes = Vec::with_capacity(SIZE);
        bytes.extend_from_slice(TAG);
        bytes.extend_from_slice(&digest);
        for id in ids {
            bytes.extend_from_slice(&id);
        }
        file.write_all(&bytes)?;
        file.sync_all()?;
        self.directory.sync_all()
    }

    pub(crate) fn load(
        &self,
        nonce: NativeId,
        expected_digest: [u8; 32],
    ) -> io::Result<OriginalAttemptIds> {
        let (digest, ids) = self.read_locator(nonce)?;
        if digest != expected_digest {
            return Err(invalid());
        }
        Ok(ids)
    }

    /// Inspect one exact local nonce without scanning unrelated entries.
    /// None means not found under the held directory, not a native outcome.
    pub fn lookup(&self, nonce: NativeId) -> io::Result<Option<LocatorState>> {
        if nonce == [0; 16] {
            return Err(invalid());
        }
        let before = DirectoryStamp::capture(&self.directory)?;
        let result = match self.read_locator(nonce) {
            Ok((digest, _)) => Some(LocatorState::Reserved { digest }),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(_) => Some(LocatorState::Unreadable),
        };
        before.confirm(&self.directory)?;
        Ok(result)
    }

    /// Enumerate local recovery locators only. Pagination is lexicographic
    /// over nonce bytes, not chronological, and not a snapshot across pages.
    /// The held descriptor is used for listing and opens. A detectable
    /// change to its directory metadata invalidates this page, not just
    /// its continuation cursor. This is not protection against file-content
    /// changes or a guarantee of a coherent snapshot.
    pub fn inventory(&self, after: Option<NativeId>, limit: usize) -> io::Result<RecoveryPage> {
        if !(1..=MAX_INVENTORY_PAGE).contains(&limit) || after == Some([0; 16]) {
            return Err(invalid());
        }
        let before = DirectoryStamp::capture(&self.directory)?;
        let mut selected = BTreeSet::new();
        for (index, entry) in Dir::read_from(&self.directory)?.enumerate() {
            if index >= MAX_DIRECTORY_SCAN {
                return Err(io::Error::other(
                    "private recovery inventory exceeds scan limit",
                ));
            }
            let entry = entry?;
            let Some(nonce) = name_nonce(entry.file_name().to_bytes()) else {
                continue;
            };
            if after.is_none_or(|after| nonce > after) {
                selected.insert(nonce);
                if selected.len() > limit + 1 {
                    selected.pop_last();
                }
            }
        }
        let next_after = (selected.len() > limit).then(|| {
            selected.pop_last();
            *selected.last().expect("non-empty bounded page")
        });
        let entries = selected
            .into_iter()
            .map(|nonce| RecoveryLocator {
                nonce,
                state: match self.read_locator(nonce) {
                    Ok((digest, _)) => LocatorState::Reserved { digest },
                    Err(_) => LocatorState::Unreadable,
                },
            })
            .collect();
        before.confirm(&self.directory)?;
        Ok(RecoveryPage {
            entries,
            next_after,
        })
    }

    fn read_locator(&self, nonce: NativeId) -> io::Result<([u8; 32], OriginalAttemptIds)> {
        let file = File::from(openat(
            &self.directory,
            name(nonce)?.as_str(),
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        let metadata = file.metadata()?;
        if !metadata.is_file() || !private_owner(&metadata) || metadata.nlink() != 1 {
            return Err(invalid());
        }
        let mut bytes = Vec::with_capacity(SIZE + 1);
        file.take((SIZE + 1) as u64).read_to_end(&mut bytes)?;
        if bytes.len() != SIZE || &bytes[..8] != TAG {
            return Err(invalid());
        }
        let mut ids = [[0; 16]; 11];
        for (id, chunk) in ids.iter_mut().zip(bytes[40..].chunks_exact(16)) {
            id.copy_from_slice(chunk);
        }
        validate(&ids)?;
        let [submission, o1, o2, b1, b2, a1, a2, p1, p2, p3, p4] = ids;
        let digest = bytes[8..40].try_into().map_err(|_| invalid())?;
        Ok((
            digest,
            OriginalAttemptIds {
                submission,
                placement_observation: [o1, o2],
                placement_before: [b1, b2],
                placement_after: [a1, a2],
                policy_reads: [[p1, p2], [p3, p4]],
            },
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::DirBuilderExt;

    #[test]
    fn private_inventory_stamp_has_no_atime_dependency_and_refuses_changes() {
        use std::os::unix::fs::PermissionsExt as _;
        let mut random = [0_u8; 16];
        getrandom::fill(&mut random).unwrap();
        let directory = std::env::temp_dir().join(name(random).unwrap());
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .unwrap();
        let recovery = IntentRecovery::open(&directory).unwrap();
        let stamp = DirectoryStamp::capture(&recovery.directory).unwrap();
        assert!(recovery.inventory(None, 1).unwrap().entries.is_empty());
        stamp.confirm(&recovery.directory).unwrap();

        std::fs::create_dir(directory.join("new-entry")).unwrap();
        assert_eq!(
            stamp.confirm(&recovery.directory).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        let after_change = DirectoryStamp::capture(&recovery.directory).unwrap();
        after_change.confirm(&recovery.directory).unwrap();

        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            after_change
                .confirm(&recovery.directory)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        assert!(recovery.inventory(None, 1).is_err());
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn reopen_preserves_exact_ids_and_never_replaces_reserved_attempt() {
        let mut random = [0_u8; 16];
        getrandom::fill(&mut random).unwrap();
        let directory = std::env::temp_dir().join(name(random).unwrap());
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .unwrap();
        let ids = OriginalAttemptIds {
            submission: [1; 16],
            placement_observation: [[2; 16], [3; 16]],
            placement_before: [[4; 16], [5; 16]],
            placement_after: [[6; 16], [7; 16]],
            policy_reads: [[[8; 16], [9; 16]], [[10; 16], [11; 16]]],
        };
        let nonce = [13; 16];
        let digest = [14; 32];
        IntentRecovery::open(&directory)
            .unwrap()
            .reserve(nonce, digest, &ids)
            .unwrap();
        let reopened = IntentRecovery::open(&directory).unwrap();
        assert!(reopened.reserve(nonce, [15; 32], &ids).is_err());
        assert!(reopened.load(nonce, [15; 32]).is_err());
        assert_eq!(
            record_ids(&reopened.load(nonce, digest).unwrap()),
            record_ids(&ids)
        );
        std::fs::remove_dir_all(&directory).unwrap();
    }
}
