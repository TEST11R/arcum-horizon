//! Offline policy for exact signed release candidates; no activation.
use crate::release::VerifiedRelease;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransitionError {
    Signer,
    Sequence,
    RollbackPin,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Direction {
    Upgrade,
    Rollback,
}

/// An independent operator record. An older valid signature is not consent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RollbackPin {
    pub current_manifest: [u8; 32],
    pub target_manifest: [u8; 32],
    pub minimum_sequence: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Transition {
    direction: Direction,
    from_sequence: u64,
    to_sequence: u64,
    from_manifest: [u8; 32],
    to_manifest: [u8; 32],
    authority: [u8; 32],
}

impl Transition {
    pub fn direction(&self) -> Direction {
        self.direction
    }
    pub fn source(&self) -> (u64, [u8; 32]) {
        (self.from_sequence, self.from_manifest)
    }
    pub fn target(&self) -> (u64, [u8; 32]) {
        (self.to_sequence, self.to_manifest)
    }
}

/// Exact contents of an offline installation selector. The high water
/// survives an explicitly approved downgrade. None of this starts services.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Selection {
    generation: u64,
    current_sequence: u64,
    highest_sequence: u64,
    manifest: [u8; 32],
    authority: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SelectionError {
    Record,
    Stale,
    Replay,
}

const SELECTION_DOMAIN: &[u8; 8] = b"HZSEL001";
pub const SELECTION_LEN: usize = 96;

impl Selection {
    pub fn initial(release: &VerifiedRelease) -> Self {
        Self {
            generation: 1,
            current_sequence: release.sequence(),
            highest_sequence: release.sequence(),
            manifest: release.manifest_digest(),
            authority: release.authority(),
        }
    }
    pub fn generation(self) -> u64 {
        self.generation
    }
    /// Highest release sequence observed by this selector, including
    /// releases superseded by an authorized rollback.
    pub fn highest_sequence(self) -> u64 {
        self.highest_sequence
    }
    pub fn encode(self) -> [u8; SELECTION_LEN] {
        let mut out = [0; SELECTION_LEN];
        out[..8].copy_from_slice(SELECTION_DOMAIN);
        out[8..16].copy_from_slice(&self.generation.to_be_bytes());
        out[16..24].copy_from_slice(&self.current_sequence.to_be_bytes());
        out[24..32].copy_from_slice(&self.highest_sequence.to_be_bytes());
        out[32..64].copy_from_slice(&self.manifest);
        out[64..].copy_from_slice(&self.authority);
        out
    }
    pub fn parse(input: &[u8]) -> Result<Self, SelectionError> {
        if input.len() != SELECTION_LEN || &input[..8] != SELECTION_DOMAIN {
            return Err(SelectionError::Record);
        }
        let get = |offset| u64::from_be_bytes(input[offset..offset + 8].try_into().unwrap());
        let state = Self {
            generation: get(8),
            current_sequence: get(16),
            highest_sequence: get(24),
            manifest: input[32..64].try_into().unwrap(),
            authority: input[64..].try_into().unwrap(),
        };
        if state.generation == 0
            || state.current_sequence == 0
            || state.current_sequence > state.highest_sequence
            || (state.generation == 1 && state.highest_sequence != state.current_sequence)
            || state.manifest == [0; 32]
            || state.authority == [0; 32]
        {
            return Err(SelectionError::Record);
        }
        Ok(state)
    }
    /// The caller must compare against the actual current generation under
    /// exclusive custody before writing. Replays are not upgrade requests.
    pub fn advance(
        self,
        expected_generation: u64,
        transition: &Transition,
    ) -> Result<Self, SelectionError> {
        if self.generation != expected_generation
            || self.authority != transition.authority
            || transition.source() != (self.current_sequence, self.manifest)
        {
            return Err(SelectionError::Stale);
        }
        let (current_sequence, manifest) = transition.target();
        if transition.direction() == Direction::Upgrade && current_sequence <= self.highest_sequence
        {
            return Err(SelectionError::Replay);
        }
        Ok(Self {
            generation: self
                .generation
                .checked_add(1)
                .ok_or(SelectionError::Record)?,
            current_sequence,
            highest_sequence: self.highest_sequence.max(current_sequence),
            manifest,
            authority: self.authority,
        })
    }
}

#[derive(Debug)]
pub enum PreflightError {
    Current(crate::deployment::OpenError),
    CurrentPin,
    Candidate(crate::release_staging::Error),
    Policy(TransitionError),
}

#[derive(Clone, Copy)]
pub struct BasePin<'a> {
    pub signer: &'a [u8; 32],
    pub sequence: u64,
    pub manifest: [u8; 32],
}

/// Verify the installed source and an inert candidate independently before
/// comparing them. This does not change the selected release or scope.
pub fn preflight_transition(
    current: crate::deployment::ReleasePaths<'_>,
    current_pin: BasePin<'_>,
    candidate_directory: &std::path::Path,
    candidate_pin: BasePin<'_>,
    rollback: Option<RollbackPin>,
) -> Result<Transition, PreflightError> {
    let source = current
        .preflight(current_pin.signer, current_pin.sequence)
        .map_err(PreflightError::Current)?;
    if source.manifest_digest() != current_pin.manifest {
        return Err(PreflightError::CurrentPin);
    }
    let candidate = crate::release_staging::verify_staged_base(
        candidate_directory,
        candidate_pin.signer,
        candidate_pin.sequence,
        candidate_pin.manifest,
    )
    .map_err(PreflightError::Candidate)?;
    compare(&source, &candidate, rollback).map_err(PreflightError::Policy)
}

/// Compare only independently verified package manifests. This is not
/// a durable sequence fence, upgrade command, or compatibility proof.
pub fn compare(
    current: &VerifiedRelease,
    candidate: &VerifiedRelease,
    rollback: Option<RollbackPin>,
) -> Result<Transition, TransitionError> {
    if current.authority() != candidate.authority() {
        return Err(TransitionError::Signer);
    }
    let from_sequence = current.sequence();
    let to_sequence = candidate.sequence();
    let from_manifest = current.manifest_digest();
    let to_manifest = candidate.manifest_digest();
    let direction = match (to_sequence.cmp(&from_sequence), rollback) {
        (std::cmp::Ordering::Greater, None) => Direction::Upgrade,
        (std::cmp::Ordering::Less, Some(pin)) => {
            if pin.minimum_sequence == 0
                || to_sequence < pin.minimum_sequence
                || pin.current_manifest != from_manifest
                || pin.target_manifest != to_manifest
            {
                return Err(TransitionError::RollbackPin);
            }
            Direction::Rollback
        }
        _ => return Err(TransitionError::Sequence),
    };
    Ok(Transition {
        direction,
        from_sequence,
        to_sequence,
        from_manifest,
        to_manifest,
        authority: current.authority(),
    })
}

/// A filesystem rehearsal under an explicitly chosen private sandbox
/// directory. Nothing in the runtime consumes this selector.
pub struct SandboxSelector {
    root: std::fs::File,
    path: std::path::PathBuf,
}

#[derive(Debug)]
pub enum SelectorError {
    Io(std::io::Error),
    Policy(SelectionError),
    /// Rename completed; consult the observed record before trying again.
    SyncUnknown(std::io::Error),
    Installed(crate::release_staging::Error),
    Transition(TransitionError),
    ObservationUnknown,
}

/// What a read-only observation can establish after an uncertain write.
/// These are observations under the sandbox lock, not durability receipts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SelectionObservation {
    PreviousVisible,
    ExpectedVisible,
    Indeterminate,
}

const SELECTOR_NAME: &str = "sandbox-selection.record";

impl SandboxSelector {
    pub fn open(path: &std::path::Path) -> Result<Self, SelectorError> {
        use rustix::fs::{flock, open, FlockOperation, Mode, OFlags};
        use std::os::unix::fs::MetadataExt;
        let path = crate::components::private(path, true).map_err(SelectorError::Io)?;
        let root = std::fs::File::from(
            open(
                &path,
                OFlags::DIRECTORY | OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(std::io::Error::from)
            .map_err(SelectorError::Io)?,
        );
        let md = root.metadata().map_err(SelectorError::Io)?;
        if md.uid() != rustix::process::geteuid().as_raw() || md.mode() & 0o077 != 0 {
            return Err(SelectorError::Policy(SelectionError::Record));
        }
        flock(&root, FlockOperation::NonBlockingLockExclusive)
            .map_err(std::io::Error::from)
            .map_err(SelectorError::Io)?;
        Ok(Self { root, path })
    }

    pub fn inspect(&self) -> Result<Selection, SelectorError> {
        self.require_original_directory()?;
        let record = self.read_held_record()?;
        self.require_original_directory()?;
        Ok(record)
    }

    fn open_held_record(&self) -> Result<std::fs::File, SelectorError> {
        use rustix::fs::{openat, Mode, OFlags};
        use std::os::unix::fs::MetadataExt;
        let file = std::fs::File::from(
            openat(
                &self.root,
                SELECTOR_NAME,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(std::io::Error::from)
            .map_err(SelectorError::Io)?,
        );
        let md = file.metadata().map_err(SelectorError::Io)?;
        if !md.is_file()
            || md.uid() != rustix::process::geteuid().as_raw()
            || md.mode() & 0o077 != 0
            || md.nlink() != 1
        {
            return Err(SelectorError::Policy(SelectionError::Record));
        }
        Ok(file)
    }

    fn read_record(file: std::fs::File) -> Result<Selection, SelectorError> {
        let record = crate::deployment::record::<SELECTION_LEN>(file).map_err(SelectorError::Io)?;
        Selection::parse(&record).map_err(SelectorError::Policy)
    }

    fn read_held_record(&self) -> Result<Selection, SelectorError> {
        Self::read_record(self.open_held_record()?)
    }

    /// Explicitly sync the exact currently visible selection and its parent
    /// directory. This does not replay selection, start a package, sync all
    /// payload data, or establish cold-restart or power-loss durability.
    pub fn sync_exact_selection(
        &self,
        expected: BasePin<'_>,
        generation: u64,
        highest_sequence: u64,
    ) -> Result<Selection, SelectorError> {
        use std::os::unix::fs::MetadataExt;
        let (selected, base) = self.observe_selected_for(expected.signer)?;
        if selected.generation() != generation
            || selected.highest_sequence() != highest_sequence
            || base.release().sequence() != expected.sequence
            || base.release().manifest_digest() != expected.manifest
        {
            return Err(SelectorError::Policy(SelectionError::Stale));
        }
        let file = self.open_held_record()?;
        if Self::read_record(file.try_clone().map_err(SelectorError::Io)?)? != selected {
            return Err(SelectorError::Policy(SelectionError::Stale));
        }
        let md = file.metadata().map_err(SelectorError::Io)?;
        self.require_original_directory()?;
        file.sync_all().map_err(SelectorError::SyncUnknown)?;
        self.root.sync_all().map_err(SelectorError::SyncUnknown)?;
        let verified = self.confirm_written(selected)?;
        let named = self
            .open_held_record()
            .and_then(|record| record.metadata().map_err(SelectorError::Io))
            .map_err(|_| SelectorError::ObservationUnknown)?;
        if (named.dev(), named.ino(), named.ctime(), named.ctime_nsec())
            != (md.dev(), md.ino(), md.ctime(), md.ctime_nsec())
            || self.inspect().ok() != Some(verified)
        {
            return Err(SelectorError::ObservationUnknown);
        }
        Ok(verified)
    }

    fn require_original_directory(&self) -> Result<(), SelectorError> {
        use std::os::unix::fs::MetadataExt;
        let path = crate::components::private(&self.path, true).map_err(SelectorError::Io)?;
        let held = self.root.metadata().map_err(SelectorError::Io)?;
        let named = std::fs::symlink_metadata(path).map_err(SelectorError::Io)?;
        if (held.dev(), held.ino()) != (named.dev(), named.ino()) {
            return Err(SelectorError::Policy(SelectionError::Stale));
        }
        Ok(())
    }

    /// A selector pathname alone is not an installed package. Reopen the
    /// exact slot while the selector's cooperative lock is held.
    #[cfg(test)]
    pub(crate) fn observe_selected_base(
        &self,
    ) -> Result<crate::release_staging::SandboxInstalledBase, SelectorError> {
        self.observe_selected().map(|(_, base)| base)
    }

    /// Read one selector generation and the exact package it names.
    /// The pair is returned only after rechecking the selected record.
    #[cfg(test)]
    pub(crate) fn observe_selected(
        &self,
    ) -> Result<(Selection, crate::release_staging::SandboxInstalledBase), SelectorError> {
        let signer = self.inspect()?.authority;
        self.observe_selected_for(&signer)
    }

    /// Require an independent caller pin before resolving the slot. The
    /// selector's record supplies the sequence and slot, not signer trust.
    pub fn observe_selected_for(
        &self,
        signer: &[u8; 32],
    ) -> Result<(Selection, crate::release_staging::SandboxInstalledBase), SelectorError> {
        self.require_original_directory()?;
        let selection = self.inspect()?;
        if signer != &selection.authority {
            return Err(SelectorError::Policy(SelectionError::Record));
        }
        let base = crate::release_staging::verify_sandbox_slot(
            &self.path,
            signer,
            selection.current_sequence,
            selection.manifest,
        )
        .map_err(SelectorError::Installed)?;
        self.require_original_directory()?;
        if self.inspect()? != selection {
            return Err(SelectorError::Policy(SelectionError::Stale));
        }
        Ok((selection, base))
    }

    /// Reconcile only the exact previously observed record and the exact
    /// successor derived using the original independently validated transition.
    /// A missing, replaced, damaged, or later state is indeterminate. No
    /// write or service operation is performed.
    pub fn observe_transition(
        &self,
        previous: Selection,
        transition: &Transition,
    ) -> Result<SelectionObservation, SelectorError> {
        let expected = previous
            .advance(previous.generation, transition)
            .map_err(SelectorError::Policy)?;
        let observed = match self
            .require_original_directory()
            .and_then(|()| self.inspect())
        {
            Ok(record) if record == previous || record == expected => record,
            _ => return Ok(SelectionObservation::Indeterminate),
        };
        if self
            .observe_selected_for(&previous.authority)
            .map(|(record, _)| record)
            .ok()
            != Some(observed)
        {
            return Ok(SelectionObservation::Indeterminate);
        }
        Ok(if observed == expected {
            SelectionObservation::ExpectedVisible
        } else {
            SelectionObservation::PreviousVisible
        })
    }

    /// Initialize from a fresh verified installed slot, not a stage copy.
    pub fn initialize_installed(
        &mut self,
        target: BasePin<'_>,
    ) -> Result<Selection, SelectorError> {
        self.require_original_directory()?;
        let target = crate::release_staging::verify_sandbox_slot(
            &self.path,
            target.signer,
            target.sequence,
            target.manifest,
        )
        .map_err(SelectorError::Installed)?;
        self.require_original_directory()?;
        let written = self.write(Selection::initial(target.release()), true)?;
        self.confirm_written(written)
    }

    /// Select only verified installed source and target slots. A failed
    /// observation after the write is distinct from a refused transition.
    pub fn select_installed(
        &mut self,
        expected_generation: u64,
        target: BasePin<'_>,
        rollback: Option<RollbackPin>,
    ) -> Result<Selection, SelectorError> {
        let next = self.preview_installed_transition(expected_generation, target, rollback)?;
        let written = self.write(next, false)?;
        self.confirm_written(written)
    }

    /// Compare independently pinned installed slots without writing
    /// the proposed selection. A later write must repeat the checks.
    pub fn preview_installed_transition(
        &self,
        expected_generation: u64,
        target: BasePin<'_>,
        rollback: Option<RollbackPin>,
    ) -> Result<Selection, SelectorError> {
        let (observed, current) = self.observe_selected_for(target.signer)?;
        if observed.generation != expected_generation {
            return Err(SelectorError::Policy(SelectionError::Stale));
        }
        let next = crate::release_staging::verify_sandbox_slot(
            &self.path,
            target.signer,
            target.sequence,
            target.manifest,
        )
        .map_err(SelectorError::Installed)?;
        let transition = compare(current.release(), next.release(), rollback)
            .map_err(SelectorError::Transition)?;
        self.require_original_directory()?;
        if self.inspect()? != observed {
            return Err(SelectorError::Policy(SelectionError::Stale));
        }
        observed
            .advance(expected_generation, &transition)
            .map_err(SelectorError::Policy)
    }

    fn confirm_written(&self, written: Selection) -> Result<Selection, SelectorError> {
        if self
            .observe_selected_for(&written.authority)
            .map(|(record, _)| record)
            .ok()
            != Some(written)
        {
            return Err(SelectorError::ObservationUnknown);
        }
        Ok(written)
    }

    #[cfg(test)]
    fn initialize(&mut self, release: &VerifiedRelease) -> Result<Selection, SelectorError> {
        self.write(Selection::initial(release), true)
    }

    #[cfg(test)]
    fn select(
        &mut self,
        generation: u64,
        transition: &Transition,
    ) -> Result<Selection, SelectorError> {
        let next = self
            .inspect()?
            .advance(generation, transition)
            .map_err(SelectorError::Policy)?;
        self.write(next, false)
    }

    fn write(&self, next: Selection, first: bool) -> Result<Selection, SelectorError> {
        self.write_with_sync(
            next,
            first,
            std::fs::File::sync_all,
            std::fs::File::sync_all,
        )
    }

    fn write_with_sync(
        &self,
        next: Selection,
        first: bool,
        sync_record: impl FnOnce(&std::fs::File) -> std::io::Result<()>,
        sync_parent: impl FnOnce(&std::fs::File) -> std::io::Result<()>,
    ) -> Result<Selection, SelectorError> {
        use rustix::fs::{
            openat, renameat, renameat_with, unlinkat, AtFlags, Mode, OFlags, RenameFlags,
        };
        use std::io::Write;
        self.require_original_directory()?;
        let id = crate::fresh_ids()
            .map_err(|_| SelectorError::Io(std::io::Error::other("random unavailable")))?[0];
        let temp = format!(".hz-pending-{:032x}", u128::from_ne_bytes(id));
        let mut file = std::fs::File::from(
            openat(
                &self.root,
                &temp,
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::RUSR | Mode::WUSR,
            )
            .map_err(std::io::Error::from)
            .map_err(SelectorError::Io)?,
        );
        let commit = || -> std::io::Result<()> {
            file.write_all(&next.encode())?;
            sync_record(&file)?;
            if first {
                renameat_with(
                    &self.root,
                    &temp,
                    &self.root,
                    SELECTOR_NAME,
                    RenameFlags::NOREPLACE,
                )?;
            } else {
                renameat(&self.root, &temp, &self.root, SELECTOR_NAME)?;
            }
            Ok(())
        };
        if let Err(error) = commit() {
            let _ = unlinkat(&self.root, &temp, AtFlags::empty());
            return Err(SelectorError::Io(error));
        }
        sync_parent(&self.root).map_err(SelectorError::SyncUnknown)?;
        self.require_original_directory()
            .map_err(|_| SelectorError::ObservationUnknown)?;
        Ok(next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::release::unsigned_manifest;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    fn signed(seq: u64, seed: u8, version: u8) -> VerifiedRelease {
        let key = Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap();
        let bytes = unsigned_manifest(seq, [version; 32], [9; 32]).unwrap();
        VerifiedRelease::verify(
            &bytes,
            key.sign(&bytes).as_ref(),
            key.public_key().as_ref().try_into().unwrap(),
            seq,
        )
        .unwrap()
    }

    #[test]
    fn initial_selector_cannot_claim_a_preexisting_high_water_mark() {
        let first = Selection::initial(&signed(7, 7, 2));
        let advanced = signed(8, 7, 3);
        let upgraded = first
            .advance(1, &compare(&signed(7, 7, 2), &advanced, None).unwrap())
            .unwrap();
        let restored = upgraded
            .advance(
                2,
                &compare(
                    &advanced,
                    &signed(7, 7, 2),
                    Some(RollbackPin {
                        current_manifest: advanced.manifest_digest(),
                        target_manifest: first.manifest,
                        minimum_sequence: 7,
                    }),
                )
                .unwrap(),
            )
            .unwrap();
        assert_eq!(restored.highest_sequence(), 8);
        assert_eq!(Selection::parse(&restored.encode()), Ok(restored));
        let inconsistent = Selection {
            highest_sequence: 8,
            ..first
        }
        .encode();
        assert_eq!(Selection::parse(&inconsistent), Err(SelectionError::Record));
    }

    #[test]
    fn selector_reports_unknown_when_parent_sync_fails_after_rename() {
        use std::os::unix::fs::DirBuilderExt;
        let id = u128::from_ne_bytes(crate::fresh_ids().unwrap()[0]);
        let root = std::env::temp_dir().join(format!("hz-selector-sync-{id:032x}"));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .unwrap();
        let mut selector = SandboxSelector::open(&root).unwrap();
        let first = signed(7, 11, 2);
        let previous = selector.initialize(&first).unwrap();
        let next = signed(8, 11, 3);
        let upgrade = compare(&first, &next, None).unwrap();
        let expected = previous.advance(1, &upgrade).unwrap();

        let outcome = selector.write_with_sync(expected, false, std::fs::File::sync_all, |_| {
            assert_eq!(selector.inspect().unwrap(), expected);
            Err(std::io::Error::other("synthetic directory sync failure"))
        });
        assert!(matches!(outcome, Err(SelectorError::SyncUnknown(_))));
        assert_eq!(selector.inspect().unwrap(), expected);
        assert!(matches!(
            selector.select(1, &upgrade),
            Err(SelectorError::Policy(SelectionError::Stale))
        ));
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 1);
        drop(selector);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn staged_record_sync_failure_leaves_the_previous_selector_intact() {
        use std::os::unix::fs::DirBuilderExt;
        let id = u128::from_ne_bytes(crate::fresh_ids().unwrap()[0]);
        let root = std::env::temp_dir().join(format!("hz-selector-stage-sync-{id:032x}"));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .unwrap();
        let mut selector = SandboxSelector::open(&root).unwrap();
        let first = signed(7, 12, 2);
        let previous = selector.initialize(&first).unwrap();
        let upgrade = compare(&first, &signed(8, 12, 3), None).unwrap();
        let expected = previous.advance(1, &upgrade).unwrap();
        let before = std::fs::read(root.join(SELECTOR_NAME)).unwrap();
        let outcome = selector.write_with_sync(
            expected,
            false,
            |_| {
                assert_eq!(selector.inspect().unwrap(), previous);
                Err(std::io::Error::other(
                    "synthetic staged record sync failure",
                ))
            },
            |_| panic!("parent must not sync when the record was not published"),
        );
        assert!(matches!(outcome, Err(SelectorError::Io(_))));
        assert_eq!(selector.inspect().unwrap(), previous);
        assert_eq!(std::fs::read(root.join(SELECTOR_NAME)).unwrap(), before);
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 1);
        drop(selector);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    #[ignore = "requires the newly built official sandbox release CLI"]
    fn fresh_cli_distinguishes_selector_fault_visibility() {
        use crate::deployment::ReleasePaths;
        use crate::release_staging::{place_sandbox_slot, stage_base};
        use sha2::{Digest, Sha256};
        use std::{
            env, fs,
            io::Write,
            os::unix::fs::{DirBuilderExt, OpenOptionsExt},
            path::{Path, PathBuf},
            process::Command,
        };
        const TEST: &str =
            "release_transition::tests::fresh_cli_distinguishes_selector_fault_visibility";
        let hex = |bytes: &[u8]| -> String {
            use std::fmt::Write;
            bytes.iter().fold(String::new(), |mut out, byte| {
                write!(out, "{byte:02x}").unwrap();
                out
            })
        };
        let key = Ed25519KeyPair::from_seed_unchecked(&[61; 32]).unwrap();
        let signer: [u8; 32] = key.public_key().as_ref().try_into().unwrap();

        if let Some(dir) = env::var_os("HZ_SELECTOR_FIXTURE_CHILD") {
            let root = PathBuf::from(dir);
            assert!(root.parent() == Some(env::temp_dir().as_path()));
            assert!(root
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("hz-selector-fault-cli-"));
            let target =
                crate::intent_input::hex::<32>(&env::var("HZ_SELECTOR_FIXTURE_TARGET").unwrap())
                    .unwrap();
            let selector = SandboxSelector::open(&root).unwrap();
            let (prior, prior_slot) = selector.observe_selected_for(&signer).unwrap();
            assert_eq!(prior.generation(), 2);
            assert_eq!(prior.highest_sequence(), 8);
            let expected = selector
                .preview_installed_transition(
                    2,
                    BasePin {
                        signer: &signer,
                        sequence: 7,
                        manifest: target,
                    },
                    Some(RollbackPin {
                        current_manifest: prior_slot.release().manifest_digest(),
                        target_manifest: target,
                        minimum_sequence: 7,
                    }),
                )
                .unwrap();
            let failure = |_: &fs::File| Err(std::io::Error::other("synthetic sync fault"));
            let mode = env::var("HZ_SELECTOR_FIXTURE_FAULT").unwrap();
            let result = match mode.as_str() {
                "record" => selector.write_with_sync(expected, false, failure, |_| {
                    panic!("no parent sync after a staged-record fault")
                }),
                "parent" => selector.write_with_sync(expected, false, fs::File::sync_all, failure),
                _ => panic!("unknown fixture fault"),
            };
            assert!(match mode.as_str() {
                "record" => matches!(result, Err(SelectorError::Io(_))),
                "parent" => matches!(result, Err(SelectorError::SyncUnknown(_))),
                _ => false,
            });
            return;
        }

        let inspector = env::var_os("HZ_SANDBOX_RELEASE_INSPECTOR").unwrap();
        let id = u128::from_ne_bytes(crate::fresh_ids().unwrap()[0]);
        let root = env::temp_dir().join(format!("hz-selector-fault-cli-{id:032x}"));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(root.clone());
        let install = |sequence, marker: u8| {
            let source = root.join(format!("source-{sequence}"));
            fs::DirBuilder::new().mode(0o700).create(&source).unwrap();
            let paths = ["manifest", "sig", "ssdb", "auth"].map(|name| source.join(name));
            let ssdb = [0x7f, b'E', b'L', b'F', marker];
            let auth = [0x7f, b'E', b'L', b'F', marker + 1];
            let manifest = unsigned_manifest(
                sequence,
                Sha256::digest(ssdb).into(),
                Sha256::digest(auth).into(),
            )
            .unwrap();
            let signature = key.sign(&manifest);
            for ((path, bytes), mode) in paths
                .iter()
                .zip([manifest.as_slice(), signature.as_ref(), &ssdb, &auth])
                .zip([0o600, 0o600, 0o700, 0o700])
            {
                fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(mode)
                    .open(path)
                    .unwrap()
                    .write_all(bytes)
                    .unwrap();
            }
            let digest = Sha256::digest(manifest).into();
            let staged = stage_base(
                ReleasePaths {
                    manifest: &paths[0],
                    signature: &paths[1],
                    ssdb_binary: &paths[2],
                    auth_binary: &paths[3],
                },
                &root,
                &signer,
                sequence,
                digest,
            )
            .unwrap();
            place_sandbox_slot(staged.directory(), &root, &signer, sequence, digest).unwrap();
            digest
        };
        let target = install(7, 1);
        let prior = install(8, 3);
        {
            let mut selector = SandboxSelector::open(&root).unwrap();
            selector
                .initialize_installed(BasePin {
                    signer: &signer,
                    sequence: 7,
                    manifest: target,
                })
                .unwrap();
            selector
                .select_installed(
                    1,
                    BasePin {
                        signer: &signer,
                        sequence: 8,
                        manifest: prior,
                    },
                    None,
                )
                .unwrap();
        }

        let run_fault = |mode| {
            let out = Command::new(env::current_exe().unwrap())
                .args(["--ignored", "--exact", TEST])
                .env_clear()
                .env("HZ_SELECTOR_FIXTURE_CHILD", &root)
                .env("HZ_SELECTOR_FIXTURE_TARGET", hex(&target))
                .env("HZ_SELECTOR_FIXTURE_FAULT", mode)
                .output()
                .unwrap();
            assert!(out.status.success(), "{out:?}");
        };
        let inspect = |sequence: &str, manifest: &[u8; 32], generation: &str, floor: &str| {
            let before = fs::read(root.join(SELECTOR_NAME)).unwrap();
            let out = Command::new(Path::new(&inspector))
                .env_clear()
                .arg("inspect-exact")
                .arg(&root)
                .arg(hex(&signer))
                .args([sequence, &hex(manifest), generation, floor])
                .output()
                .unwrap();
            assert_eq!(fs::read(root.join(SELECTOR_NAME)).unwrap(), before);
            out.status.code()
        };
        let sync = |floor: &str| {
            let before = fs::read(root.join(SELECTOR_NAME)).unwrap();
            let out = Command::new(Path::new(&inspector))
                .env_clear()
                .arg("sync-exact")
                .arg(&root)
                .arg(hex(&signer))
                .args(["7", &hex(&target), "3", floor])
                .output()
                .unwrap();
            assert_eq!(fs::read(root.join(SELECTOR_NAME)).unwrap(), before);
            out
        };
        run_fault("record");
        assert_eq!(inspect("8", &prior, "2", "8"), Some(0));
        assert_eq!(inspect("7", &target, "3", "8"), Some(4));
        let missing = sync("8");
        assert_eq!(missing.status.code(), Some(1));
        assert!(missing.stdout.is_empty());
        run_fault("parent");
        assert_eq!(inspect("8", &prior, "2", "8"), Some(4));
        assert_eq!(inspect("7", &target, "3", "8"), Some(0));
        assert_eq!(inspect("7", &target, "3", "7"), Some(4));
        assert_eq!(sync("7").status.code(), Some(1));
        let ack = sync("8");
        assert!(ack.status.success(), "{ack:?}");
        assert_eq!(
            ack.stdout,
            b"SANDBOX_SELECTOR_SYNC_ACKNOWLEDGED generation=3; COLD DURABILITY NOT TESTED\n"
        );
        assert_eq!(inspect("7", &target, "3", "8"), Some(0));
    }

    #[test]
    fn pinned_observation_rejects_a_mismatched_record_before_slot_lookup() {
        use std::os::unix::fs::DirBuilderExt;
        let id = u128::from_ne_bytes(crate::fresh_ids().unwrap()[0]);
        let root = std::env::temp_dir().join(format!("hz-selector-pinned-{id:032x}"));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .unwrap();
        let mut selector = SandboxSelector::open(&root).unwrap();
        let release = signed(1, 7, 2);
        selector.initialize(&release).unwrap();
        assert!(matches!(
            selector.observe_selected_for(&[88; 32]),
            Err(SelectorError::Policy(SelectionError::Record))
        ));
        assert!(matches!(
            selector.observe_selected_for(&release.authority()),
            Err(SelectorError::Installed(_))
        ));
        drop(selector);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn sandbox_initialization_refuses_a_detached_root_without_writing_either_tree() {
        use std::os::unix::fs::DirBuilderExt;
        let id = u128::from_ne_bytes(crate::fresh_ids().unwrap()[0]);
        let parent = std::env::temp_dir().join(format!("hz-selector-detached-{id:032x}"));
        let root = parent.join("current");
        let retired = parent.join("retired");
        let mut dirs = std::fs::DirBuilder::new();
        dirs.mode(0o700);
        dirs.create(&parent).unwrap();
        dirs.create(&root).unwrap();
        let mut selector = SandboxSelector::open(&root).unwrap();
        std::fs::rename(&root, &retired).unwrap();
        dirs.create(&root).unwrap();
        assert!(matches!(
            selector.initialize(&signed(1, 7, 2)),
            Err(SelectorError::Policy(SelectionError::Stale))
        ));
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
        assert_eq!(std::fs::read_dir(&retired).unwrap().count(), 0);
        drop(selector);
        std::fs::remove_dir_all(parent).unwrap();
    }

    #[test]
    fn inspect_does_not_report_a_valid_record_from_a_detached_root() {
        use std::os::unix::fs::DirBuilderExt;
        let id = u128::from_ne_bytes(crate::fresh_ids().unwrap()[0]);
        let parent = std::env::temp_dir().join(format!("hz-selector-read-detached-{id:032x}"));
        let active = parent.join("active");
        let detached = parent.join("detached");
        let mut dirs = std::fs::DirBuilder::new();
        dirs.mode(0o700);
        dirs.create(&parent).unwrap();
        dirs.create(&active).unwrap();
        let mut selector = SandboxSelector::open(&active).unwrap();
        let expected = selector.initialize(&signed(1, 7, 2)).unwrap();
        assert_eq!(selector.inspect().unwrap(), expected);
        std::fs::rename(&active, &detached).unwrap();
        dirs.create(&active).unwrap();

        assert_eq!(selector.read_held_record().unwrap(), expected);
        assert!(matches!(
            selector.inspect(),
            Err(SelectorError::Policy(SelectionError::Stale))
        ));
        assert!(!active.join(SELECTOR_NAME).exists());
        assert!(detached.join(SELECTOR_NAME).exists());
        drop(selector);
        std::fs::remove_dir_all(parent).unwrap();
    }

    #[test]
    fn sandbox_selection_reopens_exact_state_and_rejects_competing_writer() {
        use std::os::unix::fs::DirBuilderExt;
        let id = u128::from_ne_bytes(crate::fresh_ids().unwrap()[0]);
        let root = std::env::temp_dir().join(format!("hz-selector-{id:032x}"));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .unwrap();
        let old = signed(4, 1, 4);
        let new = signed(5, 1, 5);
        let mut selector = SandboxSelector::open(&root).unwrap();
        assert!(SandboxSelector::open(&root).is_err());
        assert_eq!(selector.initialize(&old).unwrap().generation(), 1);
        assert!(selector.initialize(&new).is_err());
        let upgrade = compare(&old, &new, None).unwrap();
        assert!(matches!(
            selector.select(0, &upgrade),
            Err(SelectorError::Policy(SelectionError::Stale))
        ));
        let selected = selector.select(1, &upgrade).unwrap();
        drop(selector);
        let mut reopened = SandboxSelector::open(&root).unwrap();
        assert_eq!(reopened.inspect().unwrap(), selected);
        assert!(matches!(
            reopened.observe_selected_base(),
            Err(SelectorError::Installed(_))
        ));
        let pin = RollbackPin {
            current_manifest: new.manifest_digest(),
            target_manifest: old.manifest_digest(),
            minimum_sequence: 4,
        };
        let rolled_back = reopened
            .select(2, &compare(&new, &old, Some(pin)).unwrap())
            .unwrap();
        assert_eq!(rolled_back.highest_sequence, 5);
        assert!(matches!(
            reopened.select(3, &upgrade),
            Err(SelectorError::Policy(SelectionError::Replay))
        ));
        drop(reopened);
        assert!(!root.join("current").exists());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn selector_preserves_high_water_across_rollback_and_rejects_replay() {
        let old = signed(4, 1, 4);
        let new = signed(5, 1, 5);
        let latest = signed(6, 1, 6);
        let first = Selection::initial(&new);
        assert_eq!(Selection::parse(&first.encode()), Ok(first));
        assert_eq!(
            Selection::parse(&first.encode()[..95]),
            Err(SelectionError::Record)
        );
        let pin = RollbackPin {
            current_manifest: new.manifest_digest(),
            target_manifest: old.manifest_digest(),
            minimum_sequence: 4,
        };
        let rollback = compare(&new, &old, Some(pin)).unwrap();
        assert_eq!(first.advance(0, &rollback), Err(SelectionError::Stale));
        let other_signer = compare(&signed(5, 2, 5), &signed(6, 2, 6), None).unwrap();
        assert_eq!(first.advance(1, &other_signer), Err(SelectionError::Stale));
        let after = first.advance(1, &rollback).unwrap();
        assert_eq!(after.highest_sequence, 5);
        assert_eq!(
            after.advance(2, &compare(&old, &new, None).unwrap()),
            Err(SelectionError::Replay)
        );
        assert_eq!(
            after
                .advance(2, &compare(&old, &latest, None).unwrap())
                .unwrap()
                .generation(),
            3
        );
    }

    #[test]
    fn only_forward_or_exact_independent_rollback_is_eligible() {
        let old = signed(4, 1, 4);
        let new = signed(5, 1, 5);
        let fork = signed(4, 1, 6);
        let foreign = signed(6, 2, 6);
        assert_eq!(
            compare(&old, &new, None).unwrap().direction,
            Direction::Upgrade
        );
        assert_eq!(compare(&old, &fork, None), Err(TransitionError::Sequence));
        assert_eq!(compare(&new, &old, None), Err(TransitionError::Sequence));
        assert_eq!(compare(&new, &foreign, None), Err(TransitionError::Signer));
        let pin = RollbackPin {
            current_manifest: new.manifest_digest(),
            target_manifest: old.manifest_digest(),
            minimum_sequence: 4,
        };
        assert_eq!(
            compare(&new, &old, Some(pin)).unwrap().direction,
            Direction::Rollback
        );
        assert_eq!(
            compare(&new, &fork, Some(pin)),
            Err(TransitionError::RollbackPin)
        );
        assert_eq!(
            compare(
                &new,
                &old,
                Some(RollbackPin {
                    minimum_sequence: 5,
                    ..pin
                })
            ),
            Err(TransitionError::RollbackPin)
        );
    }
}
