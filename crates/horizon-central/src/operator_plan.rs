//! Bounded, non-secret operator configuration. Parsing performs no I/O
//! and is not authorization. Trusted file custody is checked separately.
use crate::deployment::{NativeCatalogueLayout, NativeProvisioning, ReleasePaths};
use horizon_core::catalogue::Name;
use std::{
    io::{self, Read},
    path::{Component, Path, PathBuf},
};

pub const MAX_PLAN_BYTES: usize = 8192;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlanError {
    Syntax,
}

#[derive(Debug)]
pub enum TrustedPlanError {
    Io(io::Error),
    Plan(PlanError),
    Preflight(crate::deployment::OpenError),
    CanaryScope,
    ExpectationSyntax,
    ExpectationRelease,
    Canary(horizon_store::Error),
    AuthPolicy,
    AuthProfileSyntax,
    CaPin,
    SubmissionProfileSyntax,
    SubmissionScope,
    HistoricalApproval,
    IntentWriteApproval,
    IntentSessionUnavailable,
    PolicyArtifact(crate::zone_policy::Error),
    Submission(crate::managed_submission::Error),
    BackupScope,
    Backup(crate::backup_preflight::Error),
}

/// Exact expectation held by the operator, not data returned by a canary.
pub struct CatalogueExpectation {
    pub key: horizon_core::catalogue::ServiceKey,
    pub revision: i64,
    pub manifest: horizon_store::Manifest,
}

/// Local Auth settings, kept outside the non-secret release plan.
pub struct OperatorAuthSettings {
    profile: AuthProfile,
    client: horizon_auth::Client,
    base_manifest: [u8; 32],
}

const MAX_CA_BYTES: usize = 16_384;

/// Independently enrolled TLS settings. These values are public pins, not
/// a bearer credential; a challenge supplies scoped credentials separately.
pub struct LocalAuthPin<'a> {
    /// Pin this TLS configuration to the exact authorized Central base.
    pub base_manifest: &'a [u8; 32],
    pub bind: std::net::SocketAddrV4,
    pub trust_domain: &'a str,
    pub tls_origin: &'a str,
    pub audience: &'a str,
    pub ca_pem: &'a Path,
    pub ca_digest: &'a [u8; 32],
    pub max_probe_age_ms: u64,
}

/// Build an Auth client only after verifying the exact protected CA. This
/// constructor does not call the network, relax TLS, or fall back to roots.
pub fn auth_from_pinned_ca(
    pin: LocalAuthPin<'_>,
) -> Result<OperatorAuthSettings, TrustedPlanError> {
    crate::components::validate_auth_network(pin.bind, pin.trust_domain)
        .map_err(|_| TrustedPlanError::AuthPolicy)?;
    if !(1..=60_000).contains(&pin.max_probe_age_ms) || *pin.base_manifest == [0; 32] {
        return Err(TrustedPlanError::AuthPolicy);
    }
    let trust = Name::parse(pin.trust_domain).map_err(|_| TrustedPlanError::AuthPolicy)?;
    let client = pinned_auth_client(
        pin.tls_origin,
        pin.audience,
        trust,
        pin.ca_pem,
        pin.ca_digest,
    )?;
    Ok(OperatorAuthSettings {
        profile: AuthProfile {
            bind: pin.bind,
            trust_domain: pin.trust_domain.to_owned(),
            origin: pin.tls_origin.to_owned(),
            audience: pin.audience.to_owned(),
            ca_path: pin.ca_pem.to_owned(),
            ca_digest: *pin.ca_digest,
            max_probe_age_ms: pin.max_probe_age_ms,
        },
        client,
        base_manifest: *pin.base_manifest,
    })
}

/// Construct an Auth client from separately configured HTTPS and CA pins.
/// The CA must be the exact protected file; there is no fallback trust root.
pub fn pinned_auth_client(
    origin: &str,
    audience: &str,
    trust_domain: Name,
    ca_path: &Path,
    ca_digest: &[u8; 32],
) -> Result<horizon_auth::Client, TrustedPlanError> {
    let file = crate::components::open_controlled(ca_path).map_err(TrustedPlanError::Io)?;
    let ca = read_pinned_ca(file, ca_digest)?;
    horizon_auth::Client::with_ca(origin, audience, trust_domain, &ca)
        .map_err(|_| TrustedPlanError::AuthPolicy)
}

fn read_pinned_ca(reader: impl Read, expected: &[u8; 32]) -> Result<Vec<u8>, TrustedPlanError> {
    use sha2::{Digest, Sha256};
    let mut bytes = Vec::new();
    reader
        .take((MAX_CA_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(TrustedPlanError::Io)?;
    let actual: [u8; 32] = Sha256::digest(&bytes).into();
    if bytes.is_empty() || bytes.len() > MAX_CA_BYTES || &actual != expected {
        return Err(TrustedPlanError::CaPin);
    }
    Ok(bytes)
}

/// File custody is distinct from syntactic admission or service readiness.
pub struct TrustedOperatorPlan(OperatorPlan);

/// One release-bound configuration for the operator. This has not acquired
/// process custody and cannot attest that a state scope is empty.
pub struct PreparedCommissioning {
    plan: TrustedOperatorPlan,
    auth: OperatorAuthSettings,
    expectation: CatalogueExpectation,
}

impl PreparedCommissioning {
    /// Identity of the independently configured native catalogue canary.
    pub fn catalogue_key(&self) -> &horizon_core::catalogue::ServiceKey {
        &self.expectation.key
    }

    pub fn preflight(&self) -> Result<(u64, [u8; 32]), TrustedPlanError> {
        self.plan.preflight()
    }

    /// Open the exact stopped release and state after the operator
    /// independently confirms empty scope. The baseline is consumed;
    /// no process launch or native recovery claim results from this check.
    pub fn reopen_confirmed_empty_session(
        self,
        baseline: crate::operator::ClosedBase,
    ) -> Result<crate::operator::OperatorSession, TrustedPlanError> {
        let previous = baseline.evidence();
        let (sequence, signer, manifest) = self.plan.0.release_pins();
        if !baseline.matches_release(sequence, signer, manifest) {
            return Err(TrustedPlanError::Preflight(
                crate::deployment::OpenError::ManifestMismatch,
            ));
        }
        baseline
            .check_original_state()
            .map_err(TrustedPlanError::Io)?;
        let session = self.open_confirmed_empty_session()?;
        baseline
            .check_reacquired(&session)
            .map_err(TrustedPlanError::Io)?;
        Ok(session.with_recovery_origin(previous))
    }

    /// Call only after independently confirming empty, exclusive custody.
    /// The existing session path repeats all signed and native scope checks.
    pub fn open_confirmed_empty_session(
        self,
    ) -> Result<crate::operator::OperatorSession, TrustedPlanError> {
        self.plan
            .open_confirmed_empty_session(self.auth, self.expectation)
    }
}

impl TrustedOperatorPlan {
    pub fn open(path: &Path) -> Result<Self, TrustedPlanError> {
        let file = crate::components::open_controlled(path).map_err(TrustedPlanError::Io)?;
        Ok(Self(read_bounded(file)?))
    }

    pub fn preflight(&self) -> Result<(u64, [u8; 32]), TrustedPlanError> {
        let (seq, key, expected) = self.0.release_pins();
        let digest = crate::deployment::verify_installed_native(
            self.0.release_paths(),
            key,
            seq,
            self.0.native(),
            Some(expected),
        )
        .map_err(TrustedPlanError::Preflight)?;
        Ok((seq, digest))
    }

    /// Read a protected expectation enrolled independently of live catalogue
    /// results. Verify its release and tenant before any native descriptor I/O.
    pub fn catalogue_expectation(
        &self,
        path: &Path,
    ) -> Result<CatalogueExpectation, TrustedPlanError> {
        let file = crate::components::open_controlled(path).map_err(TrustedPlanError::Io)?;
        read_expectation(file, &self.0)
    }

    /// Read a protected, non-secret Auth TLS profile. The enrolled CA is
    /// only opened after checking the profile against the planned release.
    pub fn auth_settings(&self, path: &Path) -> Result<OperatorAuthSettings, TrustedPlanError> {
        let file = crate::components::open_controlled(path).map_err(TrustedPlanError::Io)?;
        let profile = read_auth_profile(file, &self.0.manifest_digest)?;
        auth_from_pinned_ca(LocalAuthPin {
            base_manifest: &self.0.manifest_digest,
            bind: profile.bind,
            trust_domain: &profile.trust_domain,
            tls_origin: &profile.origin,
            audience: &profile.audience,
            ca_pem: &profile.ca_path,
            ca_digest: &profile.ca_digest,
            max_probe_age_ms: profile.max_probe_age_ms,
        })
    }

    /// Load both separately protected profiles before checking any live
    /// descriptor or accepting scoped credentials for an Auth probe.
    pub fn prepare_commissioning(
        self,
        auth_path: &Path,
        catalogue_path: &Path,
    ) -> Result<PreparedCommissioning, TrustedPlanError> {
        let expectation = self.catalogue_expectation(catalogue_path)?;
        let auth = self.auth_settings(auth_path)?;
        Ok(PreparedCommissioning {
            plan: self,
            auth,
            expectation,
        })
    }

    /// Assemble a native app submission dependency only from protected
    /// configuration tied to the planned and verified release. No request
    /// input controls endpoints, producer keys, recovery state or TLS.
    pub fn application_submission(
        &self,
        auth_path: &Path,
        submission_path: &Path,
    ) -> Result<crate::managed_submission::ManagedSubmission, TrustedPlanError> {
        let profile = self.read_operator_auth_profile(auth_path)?;
        self.application_submission_with_auth(&profile, submission_path)
    }

    fn read_operator_auth_profile(&self, path: &Path) -> Result<AuthProfile, TrustedPlanError> {
        let file = crate::components::open_controlled(path).map_err(TrustedPlanError::Io)?;
        read_auth_profile(file, &self.0.manifest_digest)
    }

    fn application_submission_with_auth(
        &self,
        auth: &AuthProfile,
        submission_path: &Path,
    ) -> Result<crate::managed_submission::ManagedSubmission, TrustedPlanError> {
        use crate::managed_submission::{Config, ManagedSubmission};
        let profile = read_submission_profile(
            crate::components::open_controlled(submission_path).map_err(TrustedPlanError::Io)?,
            &self.0,
        )?;
        self.preflight()?;
        ManagedSubmission::open(Config {
            tenant: self.0.tenant.clone(),
            policy_producer: profile.producer,
            issuer: &auth.origin,
            audience: &auth.audience,
            trust_domain: Name::parse(&auth.trust_domain)
                .map_err(|_| TrustedPlanError::AuthPolicy)?,
            ca: &auth.ca_path,
            ca_sha256: auth.ca_digest,
            deployment: &self.0.ssdb,
            services: &self.0.catalogue_enrollment,
            membership_services: self.0.layout == NativeCatalogueLayout::Membership,
            intents: &profile.intents,
            zones: &profile.zones,
            fence: &profile.fence,
            recovery: &profile.recovery,
        })
        .map_err(TrustedPlanError::Submission)
    }

    /// Load an independently signed policy from operator custody. A file
    /// cannot select the expected zone, producer key, or verification clock.
    /// This does not publish the policy or prove native activation.
    pub fn load_application_policy(
        &self,
        submission: &Path,
        artifact: &Path,
        destination: &horizon_core::catalogue::ZoneKey,
    ) -> Result<crate::zone_policy::VerifiedZonePolicy, TrustedPlanError> {
        use crate::zone_policy::{Error, VerifiedZonePolicy, MAX_POLICY_FILE_BYTES};
        use std::os::unix::fs::PermissionsExt;
        if destination.tenant != self.0.tenant {
            return Err(TrustedPlanError::PolicyArtifact(Error::Scope));
        }
        let profile = read_submission_profile(
            crate::components::open_controlled(submission).map_err(TrustedPlanError::Io)?,
            &self.0,
        )?;
        let file = crate::components::open_controlled(artifact).map_err(TrustedPlanError::Io)?;
        if file
            .metadata()
            .map_err(TrustedPlanError::Io)?
            .permissions()
            .mode()
            & 0o007
            != 0
        {
            return Err(TrustedPlanError::PolicyArtifact(Error::Scope));
        }
        let mut artifact = Vec::new();
        file.take((MAX_POLICY_FILE_BYTES + 1) as u64)
            .read_to_end(&mut artifact)
            .map_err(TrustedPlanError::Io)?;
        let now = unix_seconds().ok_or(TrustedPlanError::PolicyArtifact(Error::Time))?;
        VerifiedZonePolicy::from_signed_artifact(&artifact, destination, &profile.producer, now)
            .map_err(TrustedPlanError::PolicyArtifact)
    }

    /// Operator-owned live submission boundary. Require the exact ready
    /// SSDB/Auth pair held by the operator without starting either process.
    /// A root-controlled, short
    /// approval binds the original intent, exact signed policy, issuer
    /// subject, and Central-allocated row. App data never chooses the row.
    /// This additional gate never substitutes for Arcum Auth or the native
    /// policy/placement checks, and does not grant destination dispatch.
    pub fn submit_application_intent(
        &self,
        session: &mut crate::operator::OperatorSession,
        auth: &Path,
        submission: &Path,
        approval_path: &Path,
        policy: &crate::zone_policy::VerifiedZonePolicy,
        request: crate::application_submission::Submission<'_>,
    ) -> Result<crate::application_submission::Outcome, TrustedPlanError> {
        use crate::{application_submission::Submission, intent_writer::Authorization};
        let refused = || TrustedPlanError::IntentWriteApproval;
        request.check_payload().map_err(|err| {
            TrustedPlanError::Submission(crate::managed_submission::Error::Submission(err))
        })?;
        let app = &request.intent.binding.scope.service.app;
        if app.zone.tenant != self.0.tenant || policy.destination().tenant != self.0.tenant {
            return Err(refused());
        }
        let expected = WriteTarget {
            stamp: policy.stamp(),
            intent: horizon_store::intent::intent_digest(request.intent).map_err(|_| refused())?,
            principal: policy.application_subject(app).ok_or_else(refused)?,
        };
        let approval = load_write_approval(approval_path, &self.0, &expected)?;
        let start = unix_seconds().ok_or_else(refused)?;
        let profile = self.read_operator_auth_profile(auth)?;
        if !session.matches_app_auth_profile(&profile) {
            return Err(TrustedPlanError::IntentSessionUnavailable);
        }
        let (sequence, signer, manifest) = self.0.release_pins();
        let session = std::cell::RefCell::new(session);
        let observe_pair = || {
            session.try_borrow_mut().ok()?.application_pair(
                sequence,
                signer,
                manifest,
                &self.0.ssdb,
                &self.0.auth,
            )
        };
        let original_pair = observe_pair().ok_or(TrustedPlanError::IntentSessionUnavailable)?;
        let caller_authority = request.write_authorization.still_authoritative;
        let live = || {
            caller_authority()
                && observe_pair() == Some(original_pair)
                && self
                    .read_operator_auth_profile(auth)
                    .is_ok_and(|fresh| fresh == profile)
                && unix_seconds().is_some_and(|now| now >= start && approval.current(now))
                && load_write_approval(approval_path, &self.0, &expected)
                    .is_ok_and(|observed| observed == approval)
        };
        if !live() {
            return Err(refused());
        }
        let boundary = self.application_submission_with_auth(&profile, submission)?;
        if !live() {
            return Err(refused());
        }
        let request = Submission {
            write_authorization: Authorization {
                clock: &unix_seconds,
                still_authoritative: &live,
                ..request.write_authorization
            },
            ..request
        };
        boundary
            .submit(policy, request, approval.row)
            .map_err(TrustedPlanError::Submission)
    }

    /// Observe an uncertain app intent using an independent, protected
    /// short-lived historical approval. Only an exact scoped Auth read is
    /// allowed; request data never chooses the expected reviewer principal.
    pub fn reconcile_application_submission(
        &self,
        auth: &Path,
        submission: &Path,
        approval_path: &Path,
        expected: &horizon_core::advisory::RecordedIntent,
        token: &str,
        proofs: horizon_auth::Proofs<'_>,
    ) -> Result<horizon_store::intent::IntentObservation, TrustedPlanError> {
        let rejected = || TrustedPlanError::HistoricalApproval;
        let digest = horizon_store::intent::intent_digest(expected).map_err(|_| rejected())?;
        if expected.binding.scope.service.app.zone.tenant != self.0.tenant {
            return Err(rejected());
        }
        let approval = load_historical_approval(approval_path, &self.0, digest)?;
        let now = unix_seconds().ok_or_else(rejected)?;
        if !approval.current(now) || approval.not_after - now > 60 {
            return Err(rejected());
        }
        let still_authoritative = || {
            unix_seconds().is_some_and(|time| time >= now && approval.current(time))
                && load_historical_approval(approval_path, &self.0, digest)
                    .is_ok_and(|fresh| fresh == approval)
        };
        let boundary = self.application_submission(auth, submission)?;
        if !still_authoritative() {
            return Err(rejected());
        }
        boundary
            .reconcile(
                expected,
                crate::intent_writer::HistoricalRead {
                    principal: &approval.principal,
                    token,
                    proofs,
                    clock: &unix_seconds,
                    still_authoritative: &still_authoritative,
                },
            )
            .map_err(TrustedPlanError::Submission)
    }

    /// Compare an independently pinned backup with the exact signed base and
    /// stopped source schema. Separate custody checks are observations and
    /// do not give the caller a lock or authority for a later restore.
    pub fn backup_preflight(
        &self,
        pin_path: &Path,
    ) -> Result<crate::backup_preflight::CatalogueBackupObservation, TrustedPlanError> {
        self.backup_preflight_with_scope(pin_path, false)
    }

    /// Require the independent backup pin to bind native storage identity
    /// and epoch. Legacy tenant/schema-only pins cannot pass this check.
    /// A successful result is still an observation, not restore authority.
    pub fn identity_bound_backup_preflight(
        &self,
        pin_path: &Path,
    ) -> Result<crate::backup_preflight::CatalogueBackupObservation, TrustedPlanError> {
        self.backup_preflight_with_scope(pin_path, true)
    }

    fn backup_preflight_with_scope(
        &self,
        pin_path: &Path,
        require_identity: bool,
    ) -> Result<crate::backup_preflight::CatalogueBackupObservation, TrustedPlanError> {
        use crate::backup_preflight::BackupExpectation;
        let file = crate::components::open_controlled(pin_path).map_err(TrustedPlanError::Io)?;
        let expected = BackupExpectation::read(file).map_err(TrustedPlanError::Backup)?;
        if require_identity && !expected.has_storage_identity() {
            return Err(TrustedPlanError::BackupScope);
        }
        let membership = self.0.layout == NativeCatalogueLayout::Membership;
        if expected.tenant != self.0.tenant
            || expected.manifest != self.0.manifest_digest
            || expected.schema.membership_layout != membership
        {
            return Err(TrustedPlanError::BackupScope);
        }
        self.preflight()?;
        let held = self
            .0
            .native()
            .hold_catalogue()
            .map_err(TrustedPlanError::Preflight)?;
        verify_catalogue_backup_while_held(&held, &expected)
    }

    /// Operator explicitly confirms exclusive empty custody. Nothing is
    /// launched. The release digest is rechecked on the held signed files.
    pub fn open_confirmed_empty_session(
        &self,
        auth: OperatorAuthSettings,
        expectation: CatalogueExpectation,
    ) -> Result<crate::operator::OperatorSession, TrustedPlanError> {
        use crate::deployment::{DeploymentPaths, OperatorPolicy};
        let (release_sequence, release_key, expected_digest) = self.0.release_pins();
        match_auth_base(expected_digest, &auth.base_manifest)?;
        let canary = self.0.open_catalogue_canary(expectation)?;
        crate::operator::OperatorSession::open_pinned(
            DeploymentPaths {
                manifest: &self.0.manifest,
                signature: &self.0.signature,
                ssdb_binary: &self.0.ssdb_binary,
                ssdb_state: &self.0.ssdb,
                auth_binary: &self.0.auth_binary,
                auth_state: &self.0.auth,
                auth_connection: &self.0.auth_enrollment,
            },
            OperatorPolicy {
                release_key,
                release_sequence,
                max_probe_age_ms: auth.profile.max_probe_age_ms,
                auth_bind: auth.profile.bind,
                auth_trust_domain: &auth.profile.trust_domain,
                auth_canary_client: auth.client,
            },
            canary,
            Some(expected_digest),
        )
        .map(|session| session.with_app_auth_profile(auth.profile))
        .map_err(TrustedPlanError::Preflight)
    }
}

/// Compare staged backup bytes while holding the native catalogue scope.
/// The returned value is a point-in-time result, not restore authority.
pub(crate) fn verify_catalogue_backup_while_held(
    held: &crate::deployment::HeldCatalogue<'_>,
    expected: &crate::backup_preflight::BackupExpectation,
) -> Result<crate::backup_preflight::CatalogueBackupObservation, TrustedPlanError> {
    let source = || held.witness().map_err(TrustedPlanError::Preflight);
    let before = source()?;
    if !expected.matches_held_source(&before) {
        return Err(TrustedPlanError::BackupScope);
    }
    let artifact = crate::backup_preflight::read_private_backup(&expected.artifact, expected.pin)
        .map_err(TrustedPlanError::Backup)?;
    if source()? != before {
        return Err(TrustedPlanError::BackupScope);
    }
    let verified = artifact.finish().map_err(TrustedPlanError::Backup)?;
    Ok(crate::backup_preflight::CatalogueBackupObservation::observed(verified, expected))
}

fn match_auth_base(expected: &[u8; 32], configured: &[u8; 32]) -> Result<(), TrustedPlanError> {
    if expected != configured || *expected == [0; 32] {
        return Err(TrustedPlanError::AuthPolicy);
    }
    Ok(())
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct AuthProfile {
    bind: std::net::SocketAddrV4,
    trust_domain: String,
    origin: String,
    audience: String,
    ca_path: PathBuf,
    ca_digest: [u8; 32],
    max_probe_age_ms: u64,
}

fn read_auth_profile(
    reader: impl Read,
    release: &[u8; 32],
) -> Result<AuthProfile, TrustedPlanError> {
    const LIMIT: usize = 4096;
    let mut bytes = Vec::new();
    reader
        .take((LIMIT + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(TrustedPlanError::Io)?;
    let invalid = || TrustedPlanError::AuthProfileSyntax;
    if bytes.len() > LIMIT {
        return Err(invalid());
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| invalid())?;
    let mut lines = text.strip_suffix('\n').ok_or_else(invalid)?.split('\n');
    if lines.next() != Some("HZAUTH1") {
        return Err(invalid());
    }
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
            .ok_or_else(invalid)
    };
    let manifest = hex32(field("manifest_sha256")?).map_err(|_| invalid())?;
    match_auth_base(release, &manifest)?;
    let raw = field("bind")?;
    let bind = raw
        .parse::<std::net::SocketAddrV4>()
        .map_err(|_| invalid())?;
    if bind.to_string() != raw {
        return Err(invalid());
    }
    let trust_domain = field("trust_domain")?.to_owned();
    crate::components::validate_auth_network(bind, &trust_domain)
        .map_err(|_| TrustedPlanError::AuthPolicy)?;
    let origin = field("tls_origin")?.to_owned();
    let audience = field("audience")?.to_owned();
    let ca_path = path(field("ca_pem")?).map_err(|_| invalid())?;
    let ca_digest = hex32(field("ca_sha256")?).map_err(|_| invalid())?;
    let raw = field("max_probe_age_ms")?;
    let max_probe_age_ms: u64 = raw.parse().map_err(|_| invalid())?;
    if !(1..=60_000).contains(&max_probe_age_ms)
        || max_probe_age_ms.to_string() != raw
        || lines.next().is_some()
    {
        return Err(invalid());
    }
    Ok(AuthProfile {
        bind,
        trust_domain,
        origin,
        audience,
        ca_path,
        ca_digest,
        max_probe_age_ms,
    })
}

struct SubmissionProfile {
    producer: [u8; 32],
    intents: PathBuf,
    zones: PathBuf,
    fence: PathBuf,
    recovery: PathBuf,
}

fn read_submission_profile(
    reader: impl Read,
    plan: &OperatorPlan,
) -> Result<SubmissionProfile, TrustedPlanError> {
    const LIMIT: usize = 4096;
    let mut bytes = Vec::new();
    reader
        .take((LIMIT + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(TrustedPlanError::Io)?;
    let invalid = || TrustedPlanError::SubmissionProfileSyntax;
    if bytes.len() > LIMIT {
        return Err(invalid());
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| invalid())?;
    let mut lines = text.strip_suffix('\n').ok_or_else(invalid)?.split('\n');
    if lines.next() != Some("HZSUBMIT1") {
        return Err(invalid());
    }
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
            .ok_or_else(invalid)
    };
    let manifest = hex32(field("manifest_sha256")?).map_err(|_| invalid())?;
    let tenant = Name::parse(field("tenant")?).map_err(|_| invalid())?;
    let producer = hex32(field("policy_producer")?).map_err(|_| invalid())?;
    let intents = path(field("intent_connection")?).map_err(|_| invalid())?;
    let zones = path(field("zone_connection")?).map_err(|_| invalid())?;
    let fence = path(field("policy_fence_connection")?).map_err(|_| invalid())?;
    let recovery = path(field("recovery")?).map_err(|_| invalid())?;
    if lines.next().is_some() {
        return Err(invalid());
    }
    let distinct: std::collections::BTreeSet<&Path> = [
        &plan.auth_enrollment,
        &plan.catalogue_enrollment,
        &intents,
        &zones,
        &fence,
    ]
    .into_iter()
    .map(PathBuf::as_path)
    .collect();
    if manifest != plan.manifest_digest
        || tenant != plan.tenant
        || producer == plan.signer
        || distinct.len() != 5
        || [&plan.ssdb, &plan.auth]
            .into_iter()
            .any(|state| recovery.starts_with(state) || state.starts_with(&recovery))
    {
        return Err(TrustedPlanError::SubmissionScope);
    }
    Ok(SubmissionProfile {
        producer,
        intents,
        zones,
        fence,
        recovery,
    })
}

fn unix_seconds() -> Option<u64> {
    Some(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?
            .as_secs(),
    )
}

#[derive(Eq, PartialEq)]
struct HistoricalApproval {
    principal: Name,
    not_before: u64,
    not_after: u64,
}

impl HistoricalApproval {
    fn current(&self, now: u64) -> bool {
        self.not_before <= now && now < self.not_after
    }
}

struct WriteTarget<'a> {
    stamp: horizon_store::nonce::fenced::PolicyStamp,
    intent: [u8; 32],
    principal: &'a Name,
}

#[derive(Eq, PartialEq)]
struct WriteApproval {
    row: std::num::NonZeroU64,
    not_before: u64,
    not_after: u64,
}

impl WriteApproval {
    fn current(&self, now: u64) -> bool {
        self.not_before <= now && now < self.not_after
    }
}

fn load_write_approval(
    path: &Path,
    plan: &OperatorPlan,
    expected: &WriteTarget<'_>,
) -> Result<WriteApproval, TrustedPlanError> {
    let file = crate::components::open_controlled(path).map_err(TrustedPlanError::Io)?;
    read_write_approval(file, plan, expected)
}

fn read_write_approval(
    reader: impl Read,
    plan: &OperatorPlan,
    expected: &WriteTarget<'_>,
) -> Result<WriteApproval, TrustedPlanError> {
    let denied = || TrustedPlanError::IntentWriteApproval;
    const LIMIT: usize = 1024;
    let mut bytes = Vec::new();
    reader
        .take((LIMIT + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(TrustedPlanError::Io)?;
    if bytes.len() > LIMIT {
        return Err(denied());
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| denied())?;
    let mut lines = text.strip_suffix('\n').ok_or_else(denied)?.split('\n');
    if lines.next() != Some("HZIWRITE1") {
        return Err(denied());
    }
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
            .ok_or_else(denied)
    };
    let number = |raw| crate::intent_input::number(raw).ok_or_else(denied);
    if hex32(field("manifest_sha256")?).map_err(|_| denied())? != plan.manifest_digest
        || Name::parse(field("tenant")?).map_err(|_| denied())? != plan.tenant
        || hex32(field("intent_sha256")?).map_err(|_| denied())? != expected.intent
        || number(field("policy_revision")?)? != expected.stamp.revision.get()
        || hex32(field("policy_fingerprint")?).map_err(|_| denied())? != expected.stamp.fingerprint
        || Name::parse(field("principal")?).map_err(|_| denied())? != *expected.principal
    {
        return Err(denied());
    }
    let row = std::num::NonZeroU64::new(number(field("row")?)?).ok_or_else(denied)?;
    let not_before = number(field("not_before")?)?;
    let not_after = number(field("not_after")?)?;
    if lines.next().is_some() || not_after <= not_before || not_after - not_before > 45 {
        return Err(denied());
    }
    Ok(WriteApproval {
        row,
        not_before,
        not_after,
    })
}

fn load_historical_approval(
    path: &Path,
    plan: &OperatorPlan,
    digest: [u8; 32],
) -> Result<HistoricalApproval, TrustedPlanError> {
    let file = crate::components::open_controlled(path).map_err(TrustedPlanError::Io)?;
    read_historical_approval(file, plan, digest)
}

fn read_historical_approval(
    reader: impl Read,
    plan: &OperatorPlan,
    digest: [u8; 32],
) -> Result<HistoricalApproval, TrustedPlanError> {
    let denied = || TrustedPlanError::HistoricalApproval;
    const LIMIT: usize = 1024;
    let mut bytes = Vec::new();
    reader
        .take((LIMIT + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(TrustedPlanError::Io)?;
    if bytes.len() > LIMIT {
        return Err(denied());
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| denied())?;
    let mut lines = text.strip_suffix('\n').ok_or_else(denied)?.split('\n');
    if lines.next() != Some("HZIREAD1") {
        return Err(denied());
    }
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
            .ok_or_else(denied)
    };
    if hex32(field("manifest_sha256")?).map_err(|_| denied())? != plan.manifest_digest
        || Name::parse(field("tenant")?).map_err(|_| denied())? != plan.tenant
        || hex32(field("intent_sha256")?).map_err(|_| denied())? != digest
    {
        return Err(denied());
    }
    let principal = Name::parse(field("principal")?).map_err(|_| denied())?;
    let not_before = crate::intent_input::number(field("not_before")?).ok_or_else(denied)?;
    let not_after = crate::intent_input::number(field("not_after")?).ok_or_else(denied)?;
    if lines.next().is_some() || not_after <= not_before || not_after - not_before > 60 {
        return Err(denied());
    }
    Ok(HistoricalApproval {
        principal,
        not_before,
        not_after,
    })
}

fn read_expectation(
    reader: impl Read,
    plan: &OperatorPlan,
) -> Result<CatalogueExpectation, TrustedPlanError> {
    use horizon_core::{
        advisory::OperationName,
        catalogue::{AppKey, Protocol, ServiceKey, ZoneKey},
    };
    const LIMIT: usize = 4096;
    let mut bytes = Vec::new();
    reader
        .take((LIMIT + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(TrustedPlanError::Io)?;
    let invalid = || TrustedPlanError::ExpectationSyntax;
    if bytes.len() > LIMIT {
        return Err(invalid());
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| invalid())?;
    let mut lines = text.strip_suffix('\n').ok_or_else(invalid)?.split('\n');
    if lines.next() != Some("HZCAT1") {
        return Err(invalid());
    }
    let mut field = |name| {
        lines
            .next()
            .and_then(|line| line.split_once('='))
            .filter(|(key, _)| *key == name)
            .map(|(_, value)| value)
            .ok_or_else(invalid)
    };
    let release = hex32(field("manifest_sha256")?).map_err(|_| invalid())?;
    if release != plan.manifest_digest {
        return Err(TrustedPlanError::ExpectationRelease);
    }
    let name = |value| Name::parse(value).map_err(|_| invalid());
    let tenant = name(field("tenant")?)?;
    if tenant != plan.tenant {
        return Err(TrustedPlanError::CanaryScope);
    }
    let key = ServiceKey {
        app: AppKey {
            zone: ZoneKey {
                tenant,
                zone: name(field("zone")?)?,
            },
            app: name(field("application")?)?,
            deployment: name(field("deployment")?)?,
        },
        service: name(field("service")?)?,
    };
    let raw = field("revision")?;
    let revision: i64 = raw.parse().map_err(|_| invalid())?;
    if revision <= 0 || revision.to_string() != raw {
        return Err(invalid());
    }
    let protocol = match field("protocol")? {
        "mcp" => Protocol::Mcp,
        "http" => Protocol::Http,
        "custom" => Protocol::Custom,
        _ => return Err(invalid()),
    };
    let raw = field("max_payload_bytes")?;
    let max_payload_bytes: u32 = raw.parse().map_err(|_| invalid())?;
    if !(64..=65_536).contains(&max_payload_bytes) || max_payload_bytes.to_string() != raw {
        return Err(invalid());
    }
    let mut operations = std::collections::BTreeSet::new();
    for line in lines {
        let value = line.strip_prefix("operation=").ok_or_else(invalid)?;
        let operation = OperationName::parse(value).ok_or_else(invalid)?;
        if operations.len() == 16 || operations.last().is_some_and(|last| last >= &operation) {
            return Err(invalid());
        }
        operations.insert(operation);
    }
    if operations.is_empty() {
        return Err(invalid());
    }
    Ok(CatalogueExpectation {
        key,
        revision,
        manifest: horizon_store::Manifest {
            protocol,
            operations,
            max_payload_bytes,
        },
    })
}

fn read_bounded(reader: impl Read) -> Result<OperatorPlan, TrustedPlanError> {
    let mut bytes = Vec::new();
    reader
        .take((MAX_PLAN_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(TrustedPlanError::Io)?;
    let draft =
        std::str::from_utf8(&bytes).map_err(|_| TrustedPlanError::Plan(PlanError::Syntax))?;
    OperatorPlan::parse(draft).map_err(TrustedPlanError::Plan)
}

/// Exact proposed Base release and its two private native enrollments.
pub struct OperatorPlan {
    sequence: u64,
    signer: [u8; 32],
    manifest_digest: [u8; 32],
    manifest: PathBuf,
    signature: PathBuf,
    ssdb_binary: PathBuf,
    auth_binary: PathBuf,
    ssdb: PathBuf,
    auth: PathBuf,
    auth_enrollment: PathBuf,
    catalogue_enrollment: PathBuf,
    tenant: Name,
    layout: NativeCatalogueLayout,
}

impl OperatorPlan {
    pub fn parse(input: &str) -> Result<Self, PlanError> {
        if input.len() > MAX_PLAN_BYTES || !input.ends_with('\n') {
            return Err(PlanError::Syntax);
        }
        let mut lines = input[..input.len() - 1].split('\n');
        if lines.next() != Some("HZOPLAN1") {
            return Err(PlanError::Syntax);
        }
        let mut field = |key: &str| -> Result<&str, PlanError> {
            let (name, value) = lines
                .next()
                .and_then(|line| line.split_once('='))
                .ok_or(PlanError::Syntax)?;
            if name != key || value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_graphic())
            {
                return Err(PlanError::Syntax);
            }
            Ok(value)
        };
        let number = field("sequence")?;
        let sequence = number.parse::<u64>().map_err(|_| PlanError::Syntax)?;
        if sequence == 0 || sequence.to_string() != number {
            return Err(PlanError::Syntax);
        }
        let signer = hex32(field("release_key")?)?;
        let manifest_digest = hex32(field("manifest_sha256")?)?;
        let manifest = path(field("manifest")?)?;
        let signature = path(field("signature")?)?;
        let ssdb_binary = path(field("ssdb_binary")?)?;
        let auth_binary = path(field("auth_binary")?)?;
        let ssdb = path(field("ssdb_state")?)?;
        let auth = path(field("auth_state")?)?;
        let auth_enrollment = path(field("auth_connection")?)?;
        let catalogue_enrollment = path(field("catalogue_connection")?)?;
        let tenant = Name::parse(field("tenant")?).map_err(|_| PlanError::Syntax)?;
        let layout = match field("layout")? {
            "classic" => NativeCatalogueLayout::Classic,
            "membership" => NativeCatalogueLayout::Membership,
            _ => return Err(PlanError::Syntax),
        };
        if lines.next().is_some()
            || ssdb.starts_with(&auth)
            || auth.starts_with(&ssdb)
            || auth_enrollment == catalogue_enrollment
            || ssdb_binary == auth_binary
            || manifest == signature
        {
            return Err(PlanError::Syntax);
        }
        Ok(Self {
            sequence,
            signer,
            manifest_digest,
            manifest,
            signature,
            ssdb_binary,
            auth_binary,
            ssdb,
            auth,
            auth_enrollment,
            catalogue_enrollment,
            tenant,
            layout,
        })
    }

    fn open_catalogue_canary(
        &self,
        expected: CatalogueExpectation,
    ) -> Result<crate::components::NativeCanary, TrustedPlanError> {
        use crate::components::{check_auth_enrollment, NativeCanary};
        if self.tenant != expected.key.app.zone.tenant || expected.revision <= 0 {
            return Err(TrustedPlanError::CanaryScope);
        }
        check_auth_enrollment(&self.ssdb, &self.catalogue_enrollment)
            .map_err(TrustedPlanError::Io)?;
        let store = match self.layout {
            NativeCatalogueLayout::Classic => {
                horizon_store::Store::open(self.tenant.clone(), &self.catalogue_enrollment)
            }
            NativeCatalogueLayout::Membership => horizon_store::Store::open_membership(
                self.tenant.clone(),
                &self.catalogue_enrollment,
            ),
        }
        .map_err(TrustedPlanError::Canary)?;
        NativeCanary::new(store, expected.key, expected.revision, expected.manifest)
            .map_err(TrustedPlanError::Canary)
    }

    pub fn release_pins(&self) -> (u64, &[u8; 32], &[u8; 32]) {
        (self.sequence, &self.signer, &self.manifest_digest)
    }

    pub fn release_paths(&self) -> ReleasePaths<'_> {
        ReleasePaths {
            manifest: &self.manifest,
            signature: &self.signature,
            ssdb_binary: &self.ssdb_binary,
            auth_binary: &self.auth_binary,
        }
    }

    pub fn native(&self) -> NativeProvisioning<'_> {
        NativeProvisioning {
            ssdb: &self.ssdb,
            auth: &self.auth,
            auth_enrollment: &self.auth_enrollment,
            catalogue_enrollment: &self.catalogue_enrollment,
            tenant: self.tenant.clone(),
            layout: self.layout,
        }
    }
}

pub(crate) fn path(raw: &str) -> Result<PathBuf, PlanError> {
    let p = Path::new(raw);
    let normalized: PathBuf = p.components().collect();
    if !p.is_absolute()
        || p.parent().is_none()
        || normalized.as_os_str() != p.as_os_str()
        || p.components()
            .any(|part| matches!(part, Component::ParentDir))
    {
        return Err(PlanError::Syntax);
    }
    Ok(normalized)
}

pub(crate) fn hex32(raw: &str) -> Result<[u8; 32], PlanError> {
    let wire = raw.as_bytes();
    if wire.len() != 64 {
        return Err(PlanError::Syntax);
    }
    let hex = |digit| match digit {
        b'0'..=b'9' => Ok(digit - b'0'),
        b'a'..=b'f' => Ok(digit - b'a' + 10),
        _ => Err(PlanError::Syntax),
    };
    let mut value = [0; 32];
    for (out, pair) in value.iter_mut().zip(wire.as_chunks::<2>().0) {
        *out = hex(pair[0])? << 4 | hex(pair[1])?;
    }
    if value == [0; 32] {
        return Err(PlanError::Syntax);
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn draft() -> String {
        format!("HZOPLAN1\nsequence=5\nrelease_key={}\nmanifest_sha256={}\nmanifest=/srv/releases/base\nsignature=/srv/releases/proof\nssdb_binary=/srv/releases/ssdb\nauth_binary=/srv/releases/auth\nssdb_state=/var/lib/central-db\nauth_state=/var/lib/central-auth\nauth_connection=/var/lib/central-db/apps/auth/connection\ncatalogue_connection=/var/lib/central-db/apps/catalogue/connection\ntenant=example\nlayout=classic\n", "12".repeat(32), "34".repeat(32))
    }

    #[test]
    fn app_auth_profile_keeps_the_session_tls_identity_exact() {
        use std::net::SocketAddrV4;
        let pin = AuthProfile {
            bind: "127.0.0.1:8443".parse::<SocketAddrV4>().unwrap(),
            trust_domain: "auth.test".to_owned(),
            origin: "https://auth.test:8443".to_owned(),
            audience: "horizon".to_owned(),
            ca_path: PathBuf::from("/enrolled/auth-ca.pem"),
            ca_digest: [3; 32],
            max_probe_age_ms: 3000,
        };
        assert_eq!(pin.clone(), pin);
        let replacements = [
            AuthProfile {
                bind: "127.0.0.1:9443".parse().unwrap(),
                ..pin.clone()
            },
            AuthProfile {
                trust_domain: "other.test".to_owned(),
                ..pin.clone()
            },
            AuthProfile {
                origin: "https://other.test:8443".to_owned(),
                ..pin.clone()
            },
            AuthProfile {
                audience: "other".to_owned(),
                ..pin.clone()
            },
            AuthProfile {
                ca_path: PathBuf::from("/enrolled/other-ca.pem"),
                ..pin.clone()
            },
            AuthProfile {
                ca_digest: [4; 32],
                ..pin.clone()
            },
            AuthProfile {
                max_probe_age_ms: 4000,
                ..pin.clone()
            },
        ];
        assert!(replacements.iter().all(|observed| observed != &pin));
    }

    #[test]
    fn write_approval_pins_the_exact_row_subject_policy_and_intent() {
        use std::num::NonZeroU64;
        let plan = OperatorPlan::parse(&draft()).unwrap();
        let principal = Name::parse("shop").unwrap();
        let expected = WriteTarget {
            stamp: horizon_store::nonce::fenced::PolicyStamp {
                revision: NonZeroU64::new(5).unwrap(),
                fingerprint: [0x78; 32],
            },
            intent: [0x56; 32],
            principal: &principal,
        };
        let text = format!(
            "HZIWRITE1\nmanifest_sha256={}\ntenant=example\nintent_sha256={}\npolicy_revision=5\npolicy_fingerprint={}\nprincipal=shop\nrow=42\nnot_before=100\nnot_after=145\n",
            "34".repeat(32), "56".repeat(32), "78".repeat(32),
        );
        let approved = read_write_approval(text.as_bytes(), &plan, &expected).unwrap();
        assert_eq!(approved.row.get(), 42);
        assert!(!approved.current(99));
        assert!(approved.current(100));
        assert!(approved.current(144));
        assert!(!approved.current(145));
        let replacement = text.replace("row=42", "row=43");
        assert!(
            read_write_approval(replacement.as_bytes(), &plan, &expected)
                .is_ok_and(|new| new != approved)
        );
        for denied in [
            text.replace(&"34".repeat(32), &"ab".repeat(32)),
            text.replace(&"56".repeat(32), &"ab".repeat(32)),
            text.replace(&"78".repeat(32), &"ab".repeat(32)),
            text.replace("policy_revision=5", "policy_revision=6"),
            text.replace("principal=shop", "principal=other"),
            text.replace("tenant=example", "tenant=other"),
            text.replace("row=42", "row=0"),
            text.replace("row=42", "row=042"),
            text.replace("not_after=145", "not_after=146"),
            format!("{text}token=unexpected\n"),
        ] {
            assert!(read_write_approval(denied.as_bytes(), &plan, &expected).is_err());
        }
    }

    #[test]
    fn historical_approval_is_exact_and_short_lived() {
        let plan = OperatorPlan::parse(&draft()).unwrap();
        let input = format!(
            "HZIREAD1\nmanifest_sha256={}\ntenant=example\nintent_sha256={}\nprincipal=reviewer\nnot_before=100\nnot_after=160\n",
            "34".repeat(32), "56".repeat(32),
        );
        let approval = read_historical_approval(input.as_bytes(), &plan, [0x56; 32]).unwrap();
        assert_eq!(approval.principal, Name::parse("reviewer").unwrap());
        assert!(!approval.current(99));
        assert!(approval.current(100));
        assert!(approval.current(159));
        assert!(!approval.current(160));
        for wrong in [
            input.replace(&"34".repeat(32), &"78".repeat(32)),
            input.replace("tenant=example", "tenant=other"),
            input.replace(&"56".repeat(32), &"78".repeat(32)),
            input.replace("not_after=160", "not_after=161"),
            input.replace("not_after=160", "not_after=100"),
            format!("{input}token=unexpected\n"),
        ] {
            assert!(read_historical_approval(wrong.as_bytes(), &plan, [0x56; 32]).is_err());
        }
    }

    #[test]
    fn submission_profile_binds_release_tenant_and_separate_native_roles() {
        let plan = OperatorPlan::parse(&draft()).unwrap();
        let input = format!(
            "HZSUBMIT1\nmanifest_sha256={}\ntenant=example\npolicy_producer={}\nintent_connection=/var/lib/central-db/apps/intents/connection\nzone_connection=/var/lib/central-db/apps/zones/connection\npolicy_fence_connection=/var/lib/central-db/apps/fence/connection\nrecovery=/var/lib/central-recovery\n",
            "34".repeat(32), "56".repeat(32),
        );
        let confirmed = read_submission_profile(input.as_bytes(), &plan).unwrap();
        assert_eq!(confirmed.producer, [0x56; 32]);
        assert_eq!(confirmed.recovery, Path::new("/var/lib/central-recovery"));
        for denied in [
            input.replace(&"34".repeat(32), &"78".repeat(32)),
            input.replace("tenant=example", "tenant=other"),
            input.replace(&"56".repeat(32), &"12".repeat(32)),
            input.replace("/apps/intents/", "/apps/auth/"),
            input.replace("/apps/intents/", "/apps/zones/"),
            input.replace(
                "/var/lib/central-recovery",
                "/var/lib/central-auth/recovery",
            ),
            input.replace("/var/lib/central-recovery", "/var/lib/central-db/recovery"),
        ] {
            assert!(matches!(
                read_submission_profile(denied.as_bytes(), &plan),
                Err(TrustedPlanError::SubmissionScope)
            ));
        }
        for invalid in [
            input.trim_end().to_string(),
            format!("{input}token=unexpected\n"),
            input.replace("/apps/intents/", "/apps/../intents/"),
        ] {
            assert!(matches!(
                read_submission_profile(invalid.as_bytes(), &plan),
                Err(TrustedPlanError::SubmissionProfileSyntax)
            ));
        }
    }

    #[test]
    fn bounded_reader_never_interprets_partial_or_non_utf8_plans() {
        let draft = draft();
        assert!(read_bounded(draft.as_bytes()).is_ok());
        assert!(read_bounded(&draft.as_bytes()[..draft.len() - 1]).is_err());
        assert!(read_bounded(&[0xff, 0xfe][..]).is_err());
        assert!(read_bounded(io::repeat(b'A')).is_err());
    }

    #[test]
    fn auth_origin_pin_cannot_move_to_another_signed_base() {
        assert!(match_auth_base(&[4; 32], &[4; 32]).is_ok());
        assert!(matches!(
            match_auth_base(&[4; 32], &[5; 32]),
            Err(TrustedPlanError::AuthPolicy)
        ));
        assert!(matches!(
            match_auth_base(&[0; 32], &[0; 32]),
            Err(TrustedPlanError::AuthPolicy)
        ));
    }

    #[test]
    fn ca_reader_requires_exact_bytes_and_has_a_hard_cap() {
        use sha2::{Digest, Sha256};
        let material = b"disposable bytes, not a certificate";
        let hash: [u8; 32] = Sha256::digest(material).into();
        assert_eq!(read_pinned_ca(&material[..], &hash).unwrap(), material);
        assert!(matches!(
            read_pinned_ca(&material[..], &[1; 32]),
            Err(TrustedPlanError::CaPin)
        ));
        assert!(matches!(
            read_pinned_ca(io::repeat(b'X'), &hash),
            Err(TrustedPlanError::CaPin)
        ));
        assert!(matches!(
            read_pinned_ca(&b""[..], &hash),
            Err(TrustedPlanError::CaPin)
        ));
    }

    #[test]
    fn protected_auth_profile_has_exact_base_local_bind_and_bounded_fields() {
        let text = format!(
            "HZAUTH1\nmanifest_sha256={}\nbind=127.0.0.1:18080\ntrust_domain=arcum.local\ntls_origin=https://auth.arcum.local\naudience=https://central.arcum.local\nca_pem=/srv/central/ca.pem\nca_sha256={}\nmax_probe_age_ms=500\n",
            "34".repeat(32), "12".repeat(32)
        );
        let parse = |content: &str| read_auth_profile(content.as_bytes(), &[0x34; 32]);
        let parsed = parse(&text).unwrap();
        assert_eq!(parsed.bind.port(), 18080);
        assert_eq!(parsed.ca_digest, [0x12; 32]);
        assert_eq!(parsed.max_probe_age_ms, 500);
        assert!(matches!(
            parse(&text.replace("127.0.0.1", "0.0.0.0")),
            Err(TrustedPlanError::AuthPolicy)
        ));
        assert!(matches!(
            read_auth_profile(text.as_bytes(), &[0x35; 32]),
            Err(TrustedPlanError::AuthPolicy)
        ));
        for bad in [
            text.clone() + "token=fixture\n",
            text.replace("age_ms=500", "age_ms=0500"),
            text.replace("age_ms=500", "age_ms=60001"),
            text.replace("/srv/central/ca.pem", "/srv//central/ca.pem"),
            text.clone() + &"X".repeat(4097),
        ] {
            assert!(matches!(
                parse(&bad),
                Err(TrustedPlanError::AuthProfileSyntax)
            ));
        }
    }

    #[test]
    fn catalogue_expectation_requires_independent_exact_base_and_typed_record() {
        let plan = OperatorPlan::parse(&draft()).unwrap();
        let text = format!(
            "HZCAT1\nmanifest_sha256={}\ntenant=example\nzone=z1\napplication=central\ndeployment=b1\nservice=canary\nrevision=3\nprotocol=http\nmax_payload_bytes=64\noperation=GET /probe\n",
            "34".repeat(32)
        );
        let expected = read_expectation(text.as_bytes(), &plan).unwrap();
        assert_eq!(expected.revision, 3);
        assert_eq!(expected.key.service.as_str(), "canary");
        assert_eq!(
            expected.manifest.operations.first().unwrap().as_str(),
            "GET /probe"
        );
        assert!(matches!(
            read_expectation(
                text.replace(&"34".repeat(32), &"35".repeat(32)).as_bytes(),
                &plan
            ),
            Err(TrustedPlanError::ExpectationRelease)
        ));
        assert!(matches!(
            read_expectation(
                text.replace("tenant=example", "tenant=another").as_bytes(),
                &plan
            ),
            Err(TrustedPlanError::CanaryScope)
        ));
        for bad in [
            text.replace("revision=3", "revision=03"),
            text.replace("max_payload_bytes=64", "max_payload_bytes=0"),
            text.replace("operation=GET /probe\n", ""),
            text.clone() + "operation=GET /probe\n",
            text.clone() + "operation=GET /earlier\n",
            text.clone() + "token=not-a-field\n",
            text.clone() + &"a".repeat(4097),
        ] {
            assert!(matches!(
                read_expectation(bad.as_bytes(), &plan),
                Err(TrustedPlanError::ExpectationSyntax)
            ));
        }
    }

    #[test]
    fn wrong_tenant_cannot_be_used_to_open_the_planned_catalogue() {
        use horizon_core::catalogue::{AppKey, Protocol, ServiceKey, ZoneKey};
        let name = |s| Name::parse(s).unwrap();
        let plan = OperatorPlan::parse(&draft()).unwrap();
        let stale = CatalogueExpectation {
            key: ServiceKey {
                app: AppKey {
                    zone: ZoneKey {
                        tenant: name("other"),
                        zone: name("zone"),
                    },
                    app: name("catalogue"),
                    deployment: name("fixed"),
                },
                service: name("canary"),
            },
            revision: 1,
            manifest: horizon_store::Manifest {
                protocol: Protocol::Http,
                operations: Default::default(),
                max_payload_bytes: 64,
            },
        };
        assert!(matches!(
            plan.open_catalogue_canary(stale),
            Err(TrustedPlanError::CanaryScope)
        ));
    }

    #[test]
    fn strict_plan_has_no_room_for_extra_fields_or_aliased_paths() {
        let input = draft();
        let parsed = OperatorPlan::parse(&input).unwrap();
        assert_eq!(parsed.release_pins(), (5, &[0x12; 32], &[0x34; 32]));
        assert_eq!(parsed.native().layout, NativeCatalogueLayout::Classic);
        for bad in [
            input.replace("sequence=5", "sequence=05"),
            input.replace("/srv/releases/base", "/srv/releases/../base"),
            input.replace("/srv/releases/base", "/srv//releases/base"),
            input.replace("/var/lib/central-auth", "/var/lib/central-db/auth"),
            input.replace("apps/catalogue", "apps/auth"),
            input.replace("layout=classic", "layout=automatic"),
            input.replace('\n', "\r\n"),
            input.clone() + "token=fixture\n",
            input.clone() + &"A".repeat(MAX_PLAN_BYTES),
        ] {
            assert!(matches!(OperatorPlan::parse(&bad), Err(PlanError::Syntax)));
        }
    }
}
