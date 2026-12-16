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
