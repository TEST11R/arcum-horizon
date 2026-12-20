//! Central-owned registry metadata; not an authentication or routing layer.
//! One operator-managed private table arbitrates global Zero and Mini IDs.
use super::{
    ensure_origin, guarded_lookup, mutation, open_private_table, read_error, read_ids, request_id,
    Error,
};
use horizon_core::catalogue::{Name, Zone, ZoneKey};
use horizon_core::zonal_v2::HostPin;
use libssdb::client::{decode_scalars, Operation, Outcome, Scalar, ScalarRef, Session};
use std::{num::NonZeroU64, path::Path, sync::Arc, time::Instant};

pub const TABLE: &str = "horizon-zones";
pub const SCHEMA: [&str; 5] = ["!text", "!text", "!text", "integer", "boolean"];
const COLUMNS: [u8; 5] = [0, 1, 2, 3, 4];

pub struct Registry {
    tenant: Name,
    session: Session,
    origin: Arc<()>,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Placement {
    zone: Zone,
    row: NonZeroU64,
    row_version: NonZeroU64,
    revision: i64,
    active: bool,
    origin: Arc<()>,
}

impl Placement {
    pub fn active_zone(&self) -> Option<&Zone> {
        self.active.then_some(&self.zone)
    }

    pub fn revision(&self) -> i64 {
        self.revision
    }
}

/// A guarded observation of the exact active Zero/Mini placement. This is
/// registry evidence only: it does not authenticate either peer.
pub struct ActivePlacement {
    placement: Placement,
    ids: [[u8; 16]; 2],
}

impl ActivePlacement {
    pub fn observation_ids(&self) -> [[u8; 16]; 2] {
        self.ids
    }

    pub fn zone(&self) -> &Zone {
        &self.placement.zone
    }

    pub fn revision(&self) -> i64 {
        self.placement.revision
    }
}

/// Independently read current installed-host metadata. The source must
/// establish its own identity and freshness before returning this view.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InstalledV2Observation {
    pub zone: ZoneKey,
    pub native_host_id: String,
    pub installation_generation: NonZeroU64,
    /// Local monotonic times established by the authenticated read adapter,
    /// never supplied as unverified remote wall-clock values.
    pub observed_at: Instant,
    pub valid_until: Instant,
}

/// Fresh registry state after a retirement attempt. This is not a receipt
/// attributing the state to that attempt, and never authorizes retry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RetirementObservation {
    ExactTombstone,
    OriginalStillActive,
    Inconclusive,
}

impl Registry {
    /// All Central operator instances use the same registry enrollment. The
    /// tenant must come from trusted Central context, never the caller's path.
    /// Do not distribute the global registry enrollment to tenants or workers.
    pub fn open(tenant: Name, endpoint: impl AsRef<Path>) -> Result<Self, Error> {
        let session = open_private_table(endpoint, TABLE, SCHEMA.len())?;
        Ok(Self {
            tenant,
            session,
            origin: Arc::new(()),
        })
    }

    /// Socket of the bound private session, never its signing seed.
    pub fn socket_path(&self) -> &Path {
        &self.session.endpoint().socket
    }

    /// One insert reserves all three indexed identities in a single native
    /// row: exact tenant/zone, physical Zero, and zonal Mini. Not an upsert.
    pub fn register(&self, id: [u8; 16], row: NonZeroU64, zone: &Zone) -> Result<u64, Error> {
        request_id(id)?;
        let key = scoped(&self.tenant, &zone.key)?;
        mutation(self.session.submit(
            id,
            &Operation::Insert {
                row: row.get(),
                values: &values(&key, zone, 1, true),
            },
        ))
    }

    pub fn read(
        &self,
        locate_id: [u8; 16],
        read_id: [u8; 16],
        zone: &ZoneKey,
    ) -> Result<Option<Placement>, Error> {
        self.read_while(locate_id, read_id, zone, &|| true)
    }

    /// Check the caller's live authorization before and after each native read.
    pub fn read_while(
        &self,
        locate_id: [u8; 16],
        read_id: [u8; 16],
        zone: &ZoneKey,
        allowed: &dyn Fn() -> bool,
    ) -> Result<Option<Placement>, Error> {
        read_ids(locate_id, read_id)?;
        let key = scoped(&self.tenant, zone)?;
        let observed = guarded_lookup(
            allowed,
            || {
                self.session
                    .locate(locate_id, 0, ScalarRef::Text(&key))
                    .map_err(read_error)
            },
            |row| {
                let row = NonZeroU64::new(row).ok_or(Error::UnexpectedReply)?;
                let Outcome::Data { version, bytes } = self
                    .session
                    .read(read_id, row.get(), &COLUMNS)
                    .map_err(read_error)?
                else {
                    return Err(Error::UnexpectedReply);
                };
                Ok((row, version, bytes))
            },
        )?;
        let decoded = observed
            .map(|(row, version, bytes)| {
                decode(
                    self.origin.clone(),
                    zone,
                    &key,
                    row,
                    version,
                    &decode_scalars(&bytes).map_err(|_| Error::Schema)?,
                )
            })
            .transpose();
        if !allowed() {
            return Err(Error::Rejected);
        }
        decoded
    }

    /// Observe exact active placement in the operator's native enrollment.
    pub fn observe_active_while(
        &self,
        ids: [[u8; 16]; 2],
        expected: &Zone,
        allowed: &dyn Fn() -> bool,
    ) -> Result<ActivePlacement, Error> {
        let placement = self
            .read_while(ids[0], ids[1], &expected.key, allowed)?
            .ok_or(Error::Rejected)?;
        if placement.active_zone() != Some(expected) {
            return Err(Error::Rejected);
        }
        Ok(ActivePlacement { placement, ids })
    }

    /// Reject a witness from any other registry instance before Auth or
    /// database calls. This does not revalidate freshness.
    pub fn check_active_origin(&self, observed: &ActivePlacement) -> Result<(), Error> {
        ensure_origin(&self.origin, &observed.placement.origin)
    }

    /// Re-read with fresh IDs under the same registry instance. A retired,
    /// lost, or replaced row can never validate an older observation.
    pub fn confirm_active_while(
        &self,
        ids: [[u8; 16]; 2],
        expected: &ActivePlacement,
        allowed: &dyn Fn() -> bool,
    ) -> Result<(), Error> {
        self.check_active_origin(expected)?;
        fresh_confirmation_ids(ids, expected.ids)?;
        let current = self
            .read_while(ids[0], ids[1], &expected.zone().key, allowed)?
            .ok_or(Error::Rejected)?;
        match_active_placement(&expected.placement, &current)
    }

    /// Compare a pinned zone and host against freshly read metadata. Uses
    /// no writes, does not grant access, and is not an attestation or a lease.
    /// The host callback is operator-wired to an independently trusted source.
    pub fn check_installed_v2_while(
        &self,
        observe_ids: [[u8; 16]; 2],
        confirm_ids: [[u8; 16]; 2],
        pin: &HostPin<'_>,
        installation_generation: NonZeroU64,
        allowed: &dyn Fn() -> bool,
        read_installed: impl FnMut() -> Result<Option<InstalledV2Observation>, Error>,
    ) -> Result<(), Error> {
        fresh_confirmation_ids(confirm_ids, observe_ids)?;
        let observed = self.observe_active_while(observe_ids, pin.zone, allowed)?;
        join_installed_v2(
            &observed,
            pin,
            installation_generation,
            allowed,
            read_installed,
            || self.confirm_active_while(confirm_ids, &observed, allowed),
        )
    }

    /// Read fresh state after a retirement attempt or unknown outcome.
    /// A matching tombstone says nothing about process teardown or operation closure.
    pub fn observe_retirement_while(
        &self,
        ids: [[u8; 16]; 2],
        prior_read_ids: [[u8; 16]; 2],
        retirement_request: [u8; 16],
        expected: &Placement,
        allowed: &dyn Fn() -> bool,
    ) -> Result<RetirementObservation, Error> {
        ensure_origin(&self.origin, &expected.origin)?;
        scoped(&self.tenant, &expected.zone.key)?;
        if !expected.active || expected.revision != 1 || !allowed() {
            return Err(Error::Rejected);
        }
        retirement_read_ids(ids, prior_read_ids, retirement_request)?;
        let actual = self.read_while(ids[0], ids[1], &expected.zone.key, allowed)?;
        if !allowed() {
            return Err(Error::Rejected);
        }
        classify_retirement(expected, actual.as_ref())
    }

    /// Terminal tombstone keeps all identities reserved. It cannot be used to
    /// enroll a replacement runtime. Unknown writes are reconciled by reading.
    pub fn retire(&self, id: [u8; 16], placement: &Placement) -> Result<u64, Error> {
        request_id(id)?;
        ensure_origin(&self.origin, &placement.origin)?;
        let key = scoped(&self.tenant, &placement.zone.key)?;
        if !placement.active {
            return Err(Error::Withdrawn);
        }
        mutation(self.session.submit(
            id,
            &Operation::Update {
                row: placement.row.get(),
                version: placement.row_version.get(),
                values: &values(&key, &placement.zone, 2, false),
            },
        ))
    }
}

fn join_installed_v2(
    placement: &ActivePlacement,
    pin: &HostPin<'_>,
    generation: NonZeroU64,
    allowed: &dyn Fn() -> bool,
    mut read_installed: impl FnMut() -> Result<Option<InstalledV2Observation>, Error>,
    confirm: impl FnOnce() -> Result<(), Error>,
) -> Result<(), Error> {
    let revision = u64::try_from(placement.revision())
        .ok()
        .and_then(NonZeroU64::new)
        .ok_or(Error::Schema)?;
    if !allowed()
        || placement.placement.active_zone() != Some(pin.zone)
        || revision != pin.placement_revision
        || pin.native_host_id.is_empty()
    {
        return Err(Error::Rejected);
    }
    let mut check_host = || {
        if !allowed() {
            return Err(Error::Rejected);
        }
        let started = Instant::now();
        let current = read_installed()?;
        if !allowed() {
            return Err(Error::Rejected);
        }
        let finished = Instant::now();
        let current = current.ok_or(Error::Rejected)?;
        if current.zone != pin.zone.key
            || current.installation_generation != generation
            || current.observed_at < started
            || current.observed_at > finished
            || current.valid_until <= finished
        {
            return Err(Error::Rejected);
        }
        pin.compare(
            Some((placement.zone(), revision)),
            Some(&current.native_host_id),
        )
        .map_err(|_| Error::Rejected)?;
        Ok((current.observed_at, current.valid_until))
    };
    let (first_read, first_deadline) = check_host()?;
    confirm()?;
    if Instant::now() >= first_deadline {
        return Err(Error::Rejected);
    }
    let (second_read, second_deadline) = check_host()?;
    if !allowed()
        || second_read <= first_read
        || Instant::now() >= first_deadline.min(second_deadline)
    {
        return Err(Error::Rejected);
    }
    Ok(())
}

fn fresh_confirmation_ids(ids: [[u8; 16]; 2], original: [[u8; 16]; 2]) -> Result<(), Error> {
    read_ids(ids[0], ids[1])?;
    if ids.iter().any(|id| original.contains(id)) {
        return Err(Error::Rejected);
    }
    Ok(())
}

fn retirement_read_ids(
    ids: [[u8; 16]; 2],
    prior: [[u8; 16]; 2],
    attempt: [u8; 16],
) -> Result<(), Error> {
    read_ids(prior[0], prior[1])?;
    request_id(attempt)?;
    fresh_confirmation_ids(ids, prior)?;
    if prior.contains(&attempt) || ids.contains(&attempt) {
        return Err(Error::Rejected);
    }
    Ok(())
}

fn classify_retirement(
    expected: &Placement,
    actual: Option<&Placement>,
) -> Result<RetirementObservation, Error> {
    use RetirementObservation::{ExactTombstone, Inconclusive, OriginalStillActive};
    let Some(current) = actual else {
        return Ok(Inconclusive);
    };
    ensure_origin(&expected.origin, &current.origin)?;
    if current == expected {
        return Ok(OriginalStillActive);
    }
    if current.zone == expected.zone
        && current.row == expected.row
        && current.revision == 2
        && !current.active
        && current.row_version > expected.row_version
    {
        Ok(ExactTombstone)
    } else {
        Ok(Inconclusive)
    }
}

fn match_active_placement(expected: &Placement, actual: &Placement) -> Result<(), Error> {
    ensure_origin(&expected.origin, &actual.origin)?;
    if !actual.active || expected != actual {
        return Err(Error::Rejected);
    }
    Ok(())
}

fn scoped(tenant: &Name, key: &ZoneKey) -> Result<String, Error> {
    if tenant != &key.tenant {
        return Err(Error::Scope);
    }
    Ok(format!("{}|{}", tenant.as_str(), key.zone.as_str()))
}

fn values<'a>(key: &'a str, zone: &'a Zone, revision: i64, active: bool) -> [ScalarRef<'a>; 5] {
    [
        ScalarRef::Text(key),
        ScalarRef::Text(zone.zero_id.as_str()),
        ScalarRef::Text(zone.mini_id.as_str()),
        ScalarRef::Integer(revision),
        ScalarRef::Boolean(active),
    ]
}

fn decode(
    origin: Arc<()>,
    lookup: &ZoneKey,
    exact: &str,
    row: NonZeroU64,
    version: u64,
    columns: &[Scalar],
) -> Result<Placement, Error> {
    let [Scalar::Text(key), Scalar::Text(zero), Scalar::Text(mini), Scalar::Integer(revision), Scalar::Boolean(active)] =
        columns
    else {
        return Err(Error::Schema);
    };
    if key != exact {
        return Err(Error::Scope);
    }
    if !matches!((*revision, *active), (1, true) | (2, false)) {
        return Err(Error::Schema);
    }
    Ok(Placement {
        zone: Zone {
            key: lookup.clone(),
            zero_id: Name::parse(zero).map_err(|_| Error::Schema)?,
            mini_id: Name::parse(mini).map_err(|_| Error::Schema)?,
        },
        row,
        row_version: NonZeroU64::new(version).ok_or(Error::UnexpectedReply)?,
        revision: *revision,
        active: *active,
        origin,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn name(s: &str) -> Name {
        Name::parse(s).unwrap()
    }
    fn zone() -> Zone {
        Zone {
            key: ZoneKey {
                tenant: name("tenant-a"),
                zone: name("EU1"),
            },
            zero_id: name("zero-one"),
            mini_id: name("mini-one"),
        }
    }

    fn observation() -> ActivePlacement {
        ActivePlacement {
            placement: Placement {
                zone: zone(),
                row: NonZeroU64::MIN,
                row_version: NonZeroU64::MIN,
                revision: 1,
                active: true,
                origin: Arc::new(()),
            },
            ids: [[1; 16], [2; 16]],
        }
    }

    fn installed(generation: NonZeroU64) -> InstalledV2Observation {
        let observed_at = Instant::now();
        InstalledV2Observation {
            zone: zone().key,
            native_host_id: "fixture.native-one".into(),
            installation_generation: generation,
            observed_at,
            valid_until: observed_at + std::time::Duration::from_secs(30),
        }
    }

    #[test]
    fn installed_v2_join_brackets_real_registry_confirmation_with_host_reads() {
        use std::cell::Cell;
        let observation = observation();
        let pin = HostPin {
            zone: observation.zone(),
            placement_revision: NonZeroU64::MIN,
            native_host_id: "fixture.native-one",
        };
        let calls = Cell::new(0);
        let generation = NonZeroU64::new(5).unwrap();
        let read = || {
            let n = calls.get();
            assert!(n == 0 || n == 2);
            calls.set(n + 1);
            Ok(Some(installed(generation)))
        };
        let confirm = || {
            assert_eq!(calls.get(), 1);
            calls.set(2);
            let snapshot = &observation.placement;
            match_active_placement(snapshot, snapshot)
        };
        assert_eq!(
            join_installed_v2(&observation, &pin, generation, &|| true, read, confirm),
            Ok(())
        );
        assert_eq!(calls.get(), 3);
    }

    #[test]
    fn installed_v2_join_refuses_rotated_generation_or_loss_after_confirmation() {
        let observation = observation();
        let pin = HostPin {
            zone: observation.zone(),
            placement_revision: NonZeroU64::MIN,
            native_host_id: "fixture.native-one",
        };
        let generation = NonZeroU64::new(5).unwrap();
        let mut changed = installed(generation);
        changed.native_host_id = "fixture.replacement".into();
        let mut other_tenant = installed(generation);
        other_tenant.zone.tenant = name("tenant-b");
        for second in [
            None,
            Some(other_tenant),
            Some(installed(NonZeroU64::new(6).unwrap())),
            Some(changed),
        ] {
            let mut reads = [Some(installed(generation)), second].into_iter();
            assert_eq!(
                join_installed_v2(
                    &observation,
                    &pin,
                    generation,
                    &|| true,
                    || Ok(reads.next().unwrap().map(|mut current| {
                        current.observed_at = Instant::now();
                        current.valid_until =
                            current.observed_at + std::time::Duration::from_secs(30);
                        current
                    })),
                    || Ok(())
                ),
                Err(Error::Rejected)
            );
            assert_eq!(reads.next(), None);
        }
    }

    #[test]
    fn installed_v2_join_does_not_read_when_stale_or_after_revocation() {
        use std::cell::Cell;
        let observation = observation();
        let mut pin = HostPin {
            zone: observation.zone(),
            placement_revision: NonZeroU64::new(2).unwrap(),
            native_host_id: "fixture.native-one",
        };
        assert_eq!(
            join_installed_v2(
                &observation,
                &pin,
                NonZeroU64::MIN,
                &|| true,
                || panic!("stale placement must not fetch host"),
                || panic!("stale placement must not confirm"),
            ),
            Err(Error::Rejected)
        );
        pin.placement_revision = NonZeroU64::MIN;
        let valid = Cell::new(true);
        let reads = Cell::new(0);
        assert_eq!(
            join_installed_v2(
                &observation,
                &pin,
                NonZeroU64::MIN,
                &|| valid.get(),
                || {
                    reads.set(reads.get() + 1);
                    Ok(Some(installed(NonZeroU64::MIN)))
                },
                || {
                    valid.set(false);
                    Ok(())
                },
            ),
            Err(Error::Rejected)
        );
        assert_eq!(reads.get(), 1);
        assert_eq!(
            join_installed_v2(
                &observation,
                &pin,
                NonZeroU64::MIN,
                &|| true,
                || Ok(Some(installed(NonZeroU64::MIN))),
                || Err(Error::Unavailable),
            ),
            Err(Error::Unavailable)
        );
    }

    #[test]
    fn installed_v2_refuses_stale_expired_and_future_observations_before_confirmation() {
        use std::time::Duration;
        let observation = observation();
        let pin = HostPin {
            zone: observation.zone(),
            placement_revision: NonZeroU64::MIN,
            native_host_id: "fixture.native-one",
        };
        for mode in ["cached", "expired", "future"] {
            assert_eq!(
                join_installed_v2(
                    &observation,
                    &pin,
                    NonZeroU64::MIN,
                    &|| true,
                    || {
                        let mut current = installed(NonZeroU64::MIN);
                        match mode {
                            "cached" => current.observed_at -= Duration::from_secs(1),
                            "expired" => current.valid_until = current.observed_at,
                            "future" => current.observed_at += Duration::from_secs(1),
                            _ => unreachable!(),
                        }
                        Ok(Some(current))
                    },
                    || panic!("invalid host observation must not confirm"),
                ),
                Err(Error::Rejected)
            );
        }
    }

    #[test]
    fn installed_v2_refuses_the_first_observation_replayed_after_confirmation() {
        use std::cell::{Cell, RefCell};
        let observation = observation();
        let pin = HostPin {
            zone: observation.zone(),
            placement_revision: NonZeroU64::MIN,
            native_host_id: "fixture.native-one",
        };
        let cached = RefCell::new(None);
        let confirmed = Cell::new(false);
        assert_eq!(
            join_installed_v2(
                &observation,
                &pin,
                NonZeroU64::MIN,
                &|| true,
                || {
                    let mut cached = cached.borrow_mut();
                    if cached.is_none() {
                        *cached = Some(installed(NonZeroU64::MIN));
                    }
                    Ok(cached.clone())
                },
                || {
                    confirmed.set(true);
                    Ok(())
                },
            ),
            Err(Error::Rejected)
        );
        assert!(confirmed.get());
    }

    #[test]
    fn retirement_readback_requires_exact_newer_tombstone() {
        use RetirementObservation::{ExactTombstone, Inconclusive, OriginalStillActive};
        let observation = observation();
        let before = &observation.placement;
        let mut after = Placement {
            zone: before.zone.clone(),
            row: before.row,
            row_version: NonZeroU64::new(2).unwrap(),
            revision: 2,
            active: false,
            origin: before.origin.clone(),
        };
        assert_eq!(classify_retirement(before, None), Ok(Inconclusive));
        assert_eq!(
            classify_retirement(before, Some(before)),
            Ok(OriginalStillActive)
        );
        assert_eq!(
            classify_retirement(before, Some(&after)),
            Ok(ExactTombstone)
        );
        after.row_version = before.row_version;
        assert_eq!(classify_retirement(before, Some(&after)), Ok(Inconclusive));
        after.row_version = NonZeroU64::new(2).unwrap();
        after.zone.mini_id = name("mini-other");
        assert_eq!(classify_retirement(before, Some(&after)), Ok(Inconclusive));
        after.zone = before.zone.clone();
        after.row = NonZeroU64::new(3).unwrap();
        assert_eq!(classify_retirement(before, Some(&after)), Ok(Inconclusive));
        after.origin = Arc::new(());
        assert_eq!(classify_retirement(before, Some(&after)), Err(Error::Scope));
    }

    #[test]
    fn retirement_readback_cannot_reuse_attempt_or_lookup_ids() {
        let fresh = [[3; 16], [4; 16]];
        let prior = [[1; 16], [2; 16]];
        assert_eq!(retirement_read_ids(fresh, prior, [5; 16]), Ok(()));
        assert!(retirement_read_ids(fresh, prior, [0; 16]).is_err());
        assert_eq!(
            retirement_read_ids(fresh, prior, [1; 16]),
            Err(Error::Rejected)
        );
        assert_eq!(
            retirement_read_ids(fresh, prior, [3; 16]),
            Err(Error::Rejected)
        );
        assert_eq!(
            retirement_read_ids([[1; 16], [5; 16]], prior, [3; 16]),
            Err(Error::Rejected)
        );
        assert!(retirement_read_ids([[3; 16], [3; 16]], prior, [5; 16]).is_err());
    }

    #[test]
    fn confirmation_requires_disjoint_ids_and_exact_native_placement() {
        let placement = Placement {
            zone: zone(),
            row: NonZeroU64::MIN,
            row_version: NonZeroU64::MIN,
            revision: 1,
            active: true,
            origin: Arc::new(()),
        };
        let mut later = Placement {
            origin: placement.origin.clone(),
            zone: placement.zone.clone(),
            ..placement
        };
        assert_eq!(match_active_placement(&placement, &later), Ok(()));
        later.row_version = NonZeroU64::new(2).unwrap();
        assert_eq!(
            match_active_placement(&placement, &later),
            Err(Error::Rejected)
        );
        later.row_version = placement.row_version;
        later.zone.mini_id = name("different-mini");
        assert_eq!(
            match_active_placement(&placement, &later),
            Err(Error::Rejected)
        );
        later.zone = placement.zone.clone();
        later.active = false;
        assert_eq!(
            match_active_placement(&placement, &later),
            Err(Error::Rejected)
        );
        later.active = true;
        later.origin = Arc::new(());
        assert_eq!(
            match_active_placement(&placement, &later),
            Err(Error::Scope)
        );
        assert!(fresh_confirmation_ids([[3; 16], [4; 16]], [[1; 16], [2; 16]]).is_ok());
        for ids in [[[2; 16], [3; 16]], [[0; 16], [4; 16]], [[3; 16], [3; 16]]] {
            assert!(fresh_confirmation_ids(ids, [[1; 16], [2; 16]]).is_err());
        }
    }

    #[test]
    fn expiry_never_exposes_placement_or_starts_later_io() {
        use std::cell::Cell;
        for stop in 0..3 {
            let calls = Cell::new(0);
            let operations = Cell::new(0);
            let allowed = || {
                let n = calls.get();
                calls.set(n + 1);
                n < stop
            };
            let result = guarded_lookup(
                &allowed,
                || {
                    operations.set(operations.get() + 1);
                    Ok(Some(7))
                },
                |_| {
                    operations.set(operations.get() + 1);
                    Ok(99)
                },
            );
            assert_eq!(result, Err(Error::Rejected));
            assert_eq!(operations.get(), stop.min(2));
        }
        assert_eq!(guarded_lookup(&|| true, || Ok(Some(7)), Ok), Ok(Some(7)));
        assert_eq!(
            guarded_lookup(
                &|| true,
                || Ok(None),
                |_| -> Result<(), Error> { panic!("unexpected read") }
            ),
            Ok(None)
        );
        let checks = Cell::new(0);
        assert_eq!(
            guarded_lookup(
                &|| {
                    checks.set(checks.get() + 1);
                    checks.get() == 1
                },
                || Ok(None),
                |_| -> Result<(), Error> { panic!("unexpected read") }
            ),
            Err(Error::Rejected)
        );
    }

    #[test]
    fn tenant_and_zone_key_cannot_alias_and_are_checked_before_binding() {
        let z = zone();
        assert_eq!(scoped(&name("tenant-a"), &z.key).unwrap(), "tenant-a|EU1");
        assert_eq!(scoped(&name("tenant-b"), &z.key), Err(Error::Scope));
        assert!(Name::parse("tenant-a|EU1").is_err());
    }

    #[test]
    fn retirement_preserves_all_indexed_identifiers() {
        let z = zone();
        let ids = [
            ScalarRef::Text("tenant-a|EU1"),
            ScalarRef::Text("zero-one"),
            ScalarRef::Text("mini-one"),
        ];
        let current = values("tenant-a|EU1", &z, 1, true);
        let retired = values("tenant-a|EU1", &z, 2, false);
        assert_eq!(&current[..3], &ids);
        assert_eq!(&retired[..3], &ids);
        assert_eq!(SCHEMA, ["!text", "!text", "!text", "integer", "boolean"]);
    }

    #[test]
    fn retired_placement_no_longer_yields_active_zone_even_on_exact_read() {
        let z = zone();
        let r = |rev, active| {
            [
                Scalar::Text("tenant-a|EU1".into()),
                Scalar::Text("zero-one".into()),
                Scalar::Text("mini-one".into()),
                Scalar::Integer(rev),
                Scalar::Boolean(active),
            ]
        };
        let get = |version, columns: &[Scalar]| {
            decode(
                Arc::new(()),
                &z.key,
                "tenant-a|EU1",
                NonZeroU64::MIN,
                version,
                columns,
            )
        };
        assert_eq!(get(7, &r(1, true)).unwrap().active_zone(), Some(&z));
        let old = get(8, &r(2, false)).unwrap();
        assert_eq!(old.revision(), 2);
        assert_eq!(old.active_zone(), None);
        assert_eq!(get(8, &r(2, true)), Err(Error::Schema));
        assert_eq!(get(0, &r(1, true)), Err(Error::UnexpectedReply));
        let mut corrupt = r(1, true);
        corrupt[0] = Scalar::Text("tenant-b|EU1".into());
        assert_eq!(get(7, &corrupt), Err(Error::Scope));
        corrupt[0] = Scalar::Text("tenant-a|EU1".into());
        corrupt[2] = Scalar::Text("mini|bad".into());
        assert_eq!(get(7, &corrupt), Err(Error::Schema));
    }
}
