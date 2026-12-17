//! Operator-owned assembly for the existing Central application submission
//! path. Request data cannot choose an Auth issuer, native socket, seed,
//! recovery directory or policy producer. No listener or worker is started.
use crate::{
    application_submission::{
        ApplicationSubmission, Error as SubmissionError, Outcome, Submission,
    },
    components::{check_managed_enrollment, private},
    intent_recovery::IntentRecovery,
    intent_writer::{Attempt, Authorization, HistoricalRead, IntentWriter},
    operator_plan::pinned_auth_client,
    regional_advisory::read_window,
    zone_catalogue::NativeId,
    zone_policy::{PlacementFence, VerifiedZonePolicy},
    Catalogue,
};
use horizon_core::{advisory::RecordedIntent, catalogue::Name};
use horizon_store::{
    intent::{IntentObservation, Intents},
    nonce::fenced::Fence,
    zone::Registry,
};
use std::{collections::BTreeSet, fs, num::NonZeroU64, os::unix::fs::MetadataExt, path::Path};

/// All fields are trusted Central provisioning, never request parameters.
pub struct Config<'a> {
    pub tenant: Name,
    pub policy_producer: [u8; 32],
    pub issuer: &'a str,
    pub audience: &'a str,
    pub trust_domain: Name,
    pub ca: &'a Path,
    pub ca_sha256: [u8; 32],
    pub deployment: &'a Path,
    pub services: &'a Path,
    pub membership_services: bool,
    pub intents: &'a Path,
    pub zones: &'a Path,
    pub fence: &'a Path,
    pub recovery: &'a Path,
}

#[derive(Debug)]
pub enum Error {
    Configuration,
    Native(horizon_store::Error),
    Unavailable,
    Submission(SubmissionError),
}

/// Keeps the exact native sessions and recovery directory for this tenant.
/// The service supplies a continuing authorization check and trusted row
/// allocation at use time. Opening the assembly is not a readiness test.
pub struct ManagedSubmission {
    tenant: Name,
    producer: [u8; 32],
    catalogue: Catalogue,
    intents: Intents,
    registry: Registry,
    fence: Fence,
    recovery: IntentRecovery,
}

impl ManagedSubmission {
    pub fn open(config: Config<'_>) -> Result<Self, Error> {
        if config.policy_producer == [0; 32] {
            return Err(Error::Configuration);
        }
        let paths = [config.services, config.intents, config.zones, config.fence];
        let boundary = check_data_paths(config.deployment, paths, config.recovery)?;
        let recovery = IntentRecovery::open(config.recovery).map_err(|_| Error::Configuration)?;
        let auth = pinned_auth_client(
            config.issuer,
            config.audience,
            config.trust_domain,
            config.ca,
            &config.ca_sha256,
        )
        .map_err(|_| Error::Configuration)?;
        let tenant = config.tenant;
        let catalogue = if config.membership_services {
            Catalogue::open_membership(tenant.clone(), auth, config.services)
        } else {
            Catalogue::open(tenant.clone(), auth, config.services)
        }
        .map_err(|_| Error::Configuration)?;
        let intents = Intents::open(tenant.clone(), config.intents).map_err(Error::Native)?;
        let registry = Registry::open(tenant.clone(), config.zones).map_err(Error::Native)?;
        let fence = Fence::open(tenant.clone(), config.fence).map_err(Error::Native)?;
        let sockets = [
            catalogue.store.socket_path(),
            intents.socket_path(),
            registry.socket_path(),
            fence.socket_path(),
        ];
        if sockets
            .iter()
            .zip(paths)
            .any(|(socket, descriptor)| *socket != descriptor.with_file_name("nsoe.sock").as_path())
            || check_data_paths(config.deployment, paths, config.recovery)? != boundary
        {
            return Err(Error::Configuration);
        }
        Ok(Self {
            tenant,
            producer: config.policy_producer,
            catalogue,
            intents,
            registry,
            fence,
            recovery,
        })
    }

    fn writer(&self) -> IntentWriter<'_> {
        IntentWriter::new(
            &self.catalogue.auth,
            &self.intents,
            &self.registry,
            &self.fence,
            self.producer,
        )
    }

    /// Submit once using the actual native zone placement with fresh distinct
    /// IDs. The row must be allocated by trusted Central, never from app bytes.
    pub fn submit(
        &self,
        policy: &VerifiedZonePolicy,
        request: Submission<'_>,
        row: NonZeroU64,
    ) -> Result<Outcome, Error> {
        if policy.destination().tenant != self.tenant || !policy.is_from(&self.producer) {
            return Err(Error::Unavailable);
        }
        request.check_payload().map_err(Error::Submission)?;
        let original_clock = request.write_authorization.clock;
        let now = original_clock().ok_or(Error::Unavailable)?;
        let end = request
            .intent
            .expires_before()
            .map_err(|_| Error::Unavailable)?;
        let clock = || original_clock().filter(|&time| time < end && policy.is_current_at(time));
        let continuing = read_window(now, &clock, request.write_authorization.still_authoritative);
        if !continuing() {
            return Err(Error::Unavailable);
        }
        let writer = self.writer();
        let definition = writer
            .precheck(
                policy,
                request.intent,
                request.write_authorization.signature,
                now,
            )
            .map_err(|error| Error::Submission(SubmissionError::Writer(error)))?;
        if definition.protocol != request.protocol {
            return Err(Error::Submission(SubmissionError::NotListed));
        }
        let [a, b, c, d, e, f, g, h, i, j, k] = fresh_ids()?;
        let placement = self
            .registry
            .observe_active_while([a, b], &policy.expected_zone(), &continuing)
            .map_err(Error::Native)?;
        if !policy.matches_placement(&placement) {
            return Err(Error::Unavailable);
        }
        let request = Submission {
            write_authorization: Authorization {
                clock: &clock,
                still_authoritative: &continuing,
                ..request.write_authorization
            },
            ..request
        };
        ApplicationSubmission::new(&self.catalogue, &writer, &self.recovery)
            .submit(
                policy,
                request,
                Attempt {
                    request: k,
                    row,
                    policy_read_ids: [[g, h], [i, j]],
                    placement: PlacementFence {
                        evidence: &placement,
                        before: [c, d],
                        after: [e, f],
                    },
                },
            )
            .map_err(Error::Submission)
    }

    /// A fresh read under independently supplied historical read authority.
    /// This neither looks up a current placement nor replays a write.
    pub fn reconcile(
        &self,
        original: &RecordedIntent,
        authorization: HistoricalRead<'_>,
    ) -> Result<IntentObservation, Error> {
        let writer = self.writer();
        ApplicationSubmission::new(&self.catalogue, &writer, &self.recovery)
            .reconcile(original, fresh_ids()?, authorization)
            .map_err(Error::Submission)
    }
}

fn fresh_ids<const COUNT: usize>() -> Result<[NativeId; COUNT], Error> {
    let mut values = [[0; 16]; COUNT];
    let mut unique = BTreeSet::new();
    for value in &mut values {
        getrandom::fill(value).map_err(|_| Error::Unavailable)?;
        if *value == [0; 16] || !unique.insert(*value) {
            return Err(Error::Unavailable);
        }
    }
    Ok(values)
}

type Identity = (u64, u64, u64, i64, i64);
fn check_data_paths(
    deployment: &Path,
    connections: [&Path; 4],
    recovery: &Path,
) -> Result<Vec<Identity>, Error> {
    private(deployment, true).map_err(|_| Error::Configuration)?;
    private(recovery, true).map_err(|_| Error::Configuration)?;
    if recovery.starts_with(deployment) || deployment.starts_with(recovery) {
        return Err(Error::Configuration);
    }
    let mut identities = BTreeSet::new();
    let mut snapshot = Vec::with_capacity(8);
    let owner = rustix::process::geteuid().as_raw();
    for connection in connections {
        check_managed_enrollment(deployment, connection).map_err(|_| Error::Configuration)?;
        for path in [connection.to_owned(), connection.with_file_name("seed")] {
            let metadata = fs::symlink_metadata(path).map_err(|_| Error::Configuration)?;
            if !metadata.is_file()
                || metadata.uid() != owner
                || metadata.mode() & 0o077 != 0
                || metadata.nlink() != 1
                || !identities.insert((metadata.dev(), metadata.ino()))
            {
                return Err(Error::Configuration);
            }
            snapshot.push((
                metadata.dev(),
                metadata.ino(),
                metadata.len(),
                metadata.ctime(),
                metadata.ctime_nsec(),
            ));
        }
    }
    Ok(snapshot)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::Write,
        os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    };

    struct Temp(std::path::PathBuf);
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn directory(path: &Path) {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }

    fn file(path: &Path, bytes: &[u8]) {
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .unwrap()
            .write_all(bytes)
            .unwrap();
    }

    #[test]
    fn four_managed_descriptors_and_detached_recovery_are_required() {
        let [nonce] = fresh_ids().unwrap();
        let root = Temp(
            std::env::temp_dir().join(format!("hz-submit-{:032x}", u128::from_be_bytes(nonce),)),
        );
        let db = root.0.join("db");
        let recover = root.0.join("recovery");
        for path in [&root.0, &db, &db.join("apps"), &recover] {
            directory(path);
        }
        let paths = ["services", "intents", "zones", "fence"].map(|role| {
            let app = db.join("apps").join(role);
            directory(&app);
            let seed = app.join("seed");
            file(&seed, &fresh_ids::<2>().unwrap().concat());
            let connection = app.join("connection");
            let socket = app.join("nsoe.sock");
            let text = format!(
                "SSDBCONN1\nsocket={}\nuid=1000\ngid=1000\nkey={}\nreception={:032x}\nprincipal={:032x}\nread_delegation={:032x}\nwrite_delegation={:032x}\nbuilding={:032x}\nfloor={:032x}\nflat={:032x}\nepoch=1\npolicy_epoch=1\ntable=1\nrequest_bytes=4096\noutput_bytes=4096\nrecords=16\nprofile=private\n",
                socket.display(), seed.display(), 1, 2, 3, 4, 5, 6, 7,
            );
            file(&connection, text.as_bytes());
            connection
        });
        let refs = [&paths[0], &paths[1], &paths[2], &paths[3]].map(|p| p.as_path());
        assert_eq!(check_data_paths(&db, refs, &recover).unwrap().len(), 8);
        assert!(check_data_paths(&db, [refs[0], refs[0], refs[2], refs[3]], &recover).is_err());
        assert!(check_data_paths(&db, refs, &db.join("apps")).is_err());
        let seed_to_replace = paths[3].with_file_name("seed");
        fs::remove_file(&seed_to_replace).unwrap();
        fs::hard_link(paths[0].with_file_name("seed"), seed_to_replace).unwrap();
        assert!(check_data_paths(&db, refs, &recover).is_err());
    }
}
