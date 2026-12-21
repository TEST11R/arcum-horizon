//! Linux operator entry point for the currently signed two-component subset.
//! Deliberately no network listener, shell or arbitrary child adapter.
use crate::{
    components::{
        open_controlled, Auth, AuthProbeError, AuthReadiness, NativeCanary, PackageBinary, Ssdb,
        SsdbProbeError, VerifiedElf,
    },
    deployment_scope::Scope,
    release::{PackageRole, ReleaseError, VerifiedRelease, MANIFEST_LEN},
    supervisor::{self, Supervisor},
};
use horizon_auth::{Client, Proofs};
use horizon_core::{
    catalogue::{Name, ServiceKey},
    managed::{Action, Component, Goal, Instance, Managed, Process, Status},
};
use std::{
    io::{self, Read},
    net::SocketAddrV4,
    path::Path,
    process::ExitStatus,
};

pub use crate::supervisor::{ComponentInspection, ShutdownProgress};

/// A request sent by a trusted adapter is distinct from an observed exit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ShutdownAdvance {
    Observed(ShutdownProgress),
    Requested(Component, Instance),
}

/// The only launch targets in the current signed base release. An offer is
/// a local observation, not consent or proof that the component is ready.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LaunchTarget {
    Ssdb,
    Auth,
}

/// Local, read-only (except fail-closed custody latches) launch diagnostic.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LaunchPreflight {
    ScopeChanged,
    NotOffered,
    EnrollmentRefused,
    EndpointUnavailable,
    Eligible,
}

/// Readiness of the signed SSDB/Auth pair only. Sentinel and Horizon
/// application readiness are deliberately outside this result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BaseAvailability {
    ScopeLost,
    Waiting,
    ReadyBasePair,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BaseInspection {
    pub release_sequence: u64,
    pub manifest_digest: [u8; 32],
    pub availability: BaseAvailability,
    pub components: [ComponentInspection; 4],
}

/// A trusted local operator selects these paths, not the package or a caller.
pub struct DeploymentPaths<'a> {
    pub manifest: &'a Path,
    pub signature: &'a Path,
    pub ssdb_binary: &'a Path,
    pub ssdb_state: &'a Path,
    pub auth_binary: &'a Path,
    pub auth_state: &'a Path,
    pub auth_connection: &'a Path,
}

/// Read-only manifest and package verification. No state paths or processes.
pub struct ReleasePaths<'a> {
    pub manifest: &'a Path,
    pub signature: &'a Path,
    pub ssdb_binary: &'a Path,
    pub auth_binary: &'a Path,
}

struct CheckedPackages {
    release: VerifiedRelease,
    ssdb: PackageBinary,
    auth: PackageBinary,
}

impl ReleasePaths<'_> {
    /// Package verification only. This receipt does not authorize startup, pin
    /// the checked inodes after return, or certify runtime compatibility.
    pub fn preflight(
        self,
        release_key: &[u8; 32],
        sequence: u64,
    ) -> Result<VerifiedRelease, OpenError> {
        Ok(self.check(release_key, sequence)?.release)
    }

    /// Verify the detached signature and exact role bytes in private local
    /// staging. Return only a digest, never a receipt usable for startup.
    pub fn check_staging(
        self,
        release_key: &[u8; 32],
        sequence: u64,
    ) -> Result<[u8; 32], OpenError> {
        Ok(self
            .verify_private_staging(release_key, sequence)?
            .manifest_digest())
    }

    pub(crate) fn verify_private_staging(
        self,
        release_key: &[u8; 32],
        sequence: u64,
    ) -> Result<VerifiedRelease, OpenError> {
        use crate::components::open_operator_staging;
        let release = read_release(
            open_operator_staging(self.manifest)?,
            open_operator_staging(self.signature)?,
            release_key,
            sequence,
        )?;
        VerifiedElf::check_staged(self.ssdb_binary, release.digest(PackageRole::Ssdb))?;
        VerifiedElf::check_staged(self.auth_binary, release.digest(PackageRole::Auth))?;
        Ok(release)
    }

    fn check(self, release_key: &[u8; 32], sequence: u64) -> Result<CheckedPackages, OpenError> {
        let release = open_verified_release(self.manifest, self.signature, release_key, sequence)?;
        let ssdb = PackageBinary::open(self.ssdb_binary, &release, PackageRole::Ssdb)?;
        let auth = PackageBinary::open(self.auth_binary, &release, PackageRole::Auth)?;
        Ok(CheckedPackages {
            release,
            ssdb,
            auth,
        })
    }
}

/// Provision this independently of the signed distribution.
pub struct OperatorPolicy<'a> {
    pub release_key: &'a [u8; 32],
    pub release_sequence: u64,
    pub max_probe_age_ms: u64,
    pub auth_bind: SocketAddrV4,
    pub auth_trust_domain: &'a str,
    /// Dedicated operator client for this release's private TLS origin,
    /// audience and CA. No probe can override it once the scope is open.
    pub auth_canary_client: Client,
}

/// Exact authorization under the already selected dedicated Auth client.
pub struct AuthChallenge<'a> {
    pub token: &'a str,
    pub principal: &'a Name,
    pub key: &'a ServiceKey,
    pub proofs: Proofs<'a>,
}

impl OperatorPolicy<'_> {
    fn check_auth_client(&self) -> Result<(), OpenError> {
        if self.auth_canary_client.trust_domain().as_str() != self.auth_trust_domain {
            return Err(OpenError::InvalidPolicy);
        }
        Ok(())
    }
}

#[derive(Debug)]
pub enum OpenError {
    Io(io::Error),
    Release(ReleaseError),
    InvalidPolicy,
    ManifestMismatch,
    OverlappingState,
}

impl From<io::Error> for OpenError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// A single receipt determines both binaries and the supervisor's digests.
/// The supervisor stays private so callers cannot inject arbitrary commands or
/// assert readiness manually through this deployment entry point.
pub struct SignedDeployment {
    release: VerifiedRelease,
    supervisor: Supervisor,
    ssdb: Ssdb,
    ssdb_canary: NativeCanary,
    auth: Auth,
    auth_canary_client: Client,
    scope: Scope,
}

impl SignedDeployment {
    /// The operator must independently confirm this exclusive scope is empty.
    /// This does not run anything, adopt processes, or provision credentials.
    /// Holds nonblocking cooperative directory locks for both private states.
    /// A lock becoming available after a crash is not proof of an empty scope.
    pub fn open_confirmed_empty_scope(
        paths: DeploymentPaths<'_>,
        policy: OperatorPolicy<'_>,
        ssdb_canary: NativeCanary,
    ) -> Result<Self, OpenError> {
        Self::open_confirmed_empty_scope_pinned(paths, policy, ssdb_canary, None)
    }

    pub(crate) fn open_confirmed_empty_scope_pinned(
        paths: DeploymentPaths<'_>,
        policy: OperatorPolicy<'_>,
        ssdb_canary: NativeCanary,
        expected_manifest: Option<&[u8; 32]>,
    ) -> Result<Self, OpenError> {
        policy.check_auth_client()?;
        let CheckedPackages {
            release,
            ssdb: ssdb_binary,
            auth: auth_binary,
        } = ReleasePaths {
            manifest: paths.manifest,
            signature: paths.signature,
            ssdb_binary: paths.ssdb_binary,
            auth_binary: paths.auth_binary,
        }
        .check(policy.release_key, policy.release_sequence)?;
        if expected_manifest.is_some_and(|expected| expected != &release.manifest_digest()) {
            return Err(OpenError::ManifestMismatch);
        }
        let managed = policy_for_release(&release, policy.max_probe_age_ms)?;
        if paths.ssdb_state.starts_with(paths.auth_state)
            || paths.auth_state.starts_with(paths.ssdb_state)
        {
            return Err(OpenError::OverlappingState);
        }
        let scope = Scope::acquire(paths.ssdb_state, paths.auth_state)?;
        let ssdb = Ssdb::new(ssdb_binary, paths.ssdb_state)?;
        let auth = Auth::new(
            auth_binary,
            paths.auth_state,
            paths.auth_connection,
            paths.ssdb_state,
            policy.auth_bind,
            policy.auth_trust_domain,
        )?;
        auth.check_ssdb_canary(&ssdb_canary)?;
        scope.validate()?;
        Ok(Self {
            release,
            supervisor: Supervisor::for_confirmed_empty_scope(managed),
            ssdb,
            ssdb_canary,
            auth,
            auth_canary_client: policy.auth_canary_client,
            scope,
        })
    }

    pub(crate) fn matches_state_paths(&self, ssdb: &Path, auth: &Path) -> bool {
        self.scope.matches_paths(ssdb, auth)
    }

    pub(crate) fn scope_witness(&self) -> io::Result<crate::deployment_scope::ScopeWitness> {
        self.scope.witness()
    }

    pub(crate) fn catalogue_binding(&self) -> crate::components::NativeCanaryBinding {
        self.ssdb_canary.binding()
    }

    pub(crate) fn release_authority(&self) -> [u8; 32] {
        self.release.authority()
    }

    pub(crate) fn check_reopen(
        &self,
        witness: &crate::deployment_scope::ScopeWitness,
    ) -> io::Result<()> {
        witness.matches_acquired(&self.scope)?;
        self.ssdb.check_launch_paths()?;
        self.auth.require_workload_endpoint_absent()?;
        self.auth.validate_launch_enrollments(&self.ssdb_canary)?;
        witness.matches_acquired(&self.scope)
    }

    pub fn release_sequence(&self) -> u64 {
        self.release.sequence()
    }

    /// Check the companion for this exact opened Central deployment.
    /// Neither admission nor its digest enables the collector supervisor slot.
    pub fn prepare_collector(
        &self,
        paths: crate::collector_package::CollectorPaths<'_>,
        pinned_sentinel_key: &[u8; 32],
    ) -> Result<crate::collector_package::CollectorPackage, crate::collector_package::Error> {
        crate::collector_package::CollectorPackage::open(&self.release, paths, pinned_sentinel_key)
    }

    pub fn status(&mut self, now_ms: u64) -> [Status; 4] {
        let _ = self.check_scope();
        self.supervisor.status(now_ms)
    }

    /// Local operator view; it cannot start, stop or adopt a process.
    pub fn inspect_components(&mut self, now_ms: u64) -> [ComponentInspection; 4] {
        let _ = self.check_scope();
        self.supervisor.inspect(now_ms)
    }

    /// Bind the locally observed base status to the exact signed release.
    pub fn inspect_base(&mut self, now_ms: u64) -> BaseInspection {
        let scope_current = self.check_scope().is_ok();
        let components = self.supervisor.inspect(now_ms);
        BaseInspection {
            release_sequence: self.release.sequence(),
            manifest_digest: self.release.manifest_digest(),
            availability: base_availability(scope_current, &components),
            components,
        }
    }

    fn plan(&mut self, goal: Goal, now_ms: u64) -> Vec<Action> {
        let _ = self.check_scope();
        let helper_pending = self.ssdb.stop_helper_pending();
        self.supervisor
            .plan(goal, now_ms)
            .into_iter()
            .filter(|action| match action {
                Action::Start(Component::Ssdb) => !helper_pending,
                Action::Stop(Component::Ssdb, _) => self.scope.validate_ssdb().is_ok(),
                _ => true,
            })
            .collect()
    }

    /// Offer at most one component in dependency order. Only an explicit
    /// `launch_approved` call can apply an offer.
    pub fn next_launch(&mut self, now_ms: u64) -> Option<LaunchTarget> {
        match self.plan(Goal::Run, now_ms).as_slice() {
            [Action::Start(Component::Ssdb)] => Some(LaunchTarget::Ssdb),
            [Action::Start(Component::Auth)] => Some(LaunchTarget::Auth),
            _ => None,
        }
    }

    /// Explain a current refusal without revealing file names or starting
    /// a process. Approval is separate and repeats the checks.
    pub fn inspect_launch(&mut self, expected: LaunchTarget, now_ms: u64) -> LaunchPreflight {
        if self.check_scope().is_err() {
            return LaunchPreflight::ScopeChanged;
        }
        let current = self.next_launch(now_ms);
        diagnose_launch(
            current,
            expected,
            || {
                self.auth
                    .validate_launch_enrollments(&self.ssdb_canary)
                    .is_ok()
            },
            || match expected {
                LaunchTarget::Ssdb => self.ssdb.check_launch_paths().is_ok(),
                LaunchTarget::Auth => self.auth.require_workload_endpoint_absent().is_ok(),
            },
        )
    }

    /// Apply exactly the operator-selected component, never a replacement
    /// recommendation. The component adapter repeats its own checks and
    /// retains the actual invocation; success alone is not readiness.
    pub fn launch_approved(
        &mut self,
        expected: LaunchTarget,
        now_ms: u64,
    ) -> Result<Instance, supervisor::Error> {
        if self.inspect_launch(expected, now_ms) != LaunchPreflight::Eligible {
            return Err(supervisor::Error::NotAllowed);
        }
        match expected {
            LaunchTarget::Ssdb => self.start_ssdb(now_ms),
            LaunchTarget::Auth => self.start_auth(now_ms),
        }
    }

    fn start_ssdb(&mut self, now_ms: u64) -> Result<Instance, supervisor::Error> {
        self.check_scope()?;
        self.ssdb.start(&mut self.supervisor, now_ms)
    }

    pub fn probe_ssdb(
        &mut self,
        instance: Instance,
        measured_at_ms: u64,
    ) -> Result<(), SsdbProbeError> {
        scoped_probe(
            &self.scope,
            &mut self.supervisor,
            SsdbProbeError::Supervisor,
            |supervisor| {
                self.ssdb
                    .probe_readiness(supervisor, instance, measured_at_ms, &self.ssdb_canary)
            },
        )
    }

    fn start_auth(&mut self, now_ms: u64) -> Result<Instance, supervisor::Error> {
        self.check_scope()?;
        self.auth.start(&mut self.supervisor, now_ms)
    }

    pub fn probe_auth(
        &mut self,
        instance: Instance,
        measured_at_ms: u64,
        challenge: AuthChallenge<'_>,
    ) -> Result<(), AuthProbeError> {
        auth_challenge_tenant(self.ssdb_canary.tenant(), &challenge.key.app.zone.tenant)?;
        scoped_probe(
            &self.scope,
            &mut self.supervisor,
            AuthProbeError::Supervisor,
            |supervisor| {
                self.auth.probe_readiness(
                    supervisor,
                    instance,
                    measured_at_ms,
                    AuthReadiness {
                        client: &self.auth_canary_client,
                        token: challenge.token,
                        principal: challenge.principal,
                        key: challenge.key,
                        proofs: challenge.proofs,
                    },
                )
            },
        )
    }

    /// Close this in-memory deployment to new launches and probes. This
    /// method does not signal a process or count an exit.
    pub fn begin_shutdown(&mut self) {
        self.supervisor.begin_shutdown();
    }

    pub fn shutdown_progress(&mut self, now_ms: u64) -> ShutdownProgress {
        let scope_current = self.check_scope().is_ok();
        let progress = self.supervisor.shutdown_progress(now_ms);
        let helper_pending = self.ssdb.stop_helper_pending();
        let progress = complete_in_scope(
            progress,
            helper_pending,
            scope_current,
            || self.auth.require_workload_endpoint_absent().is_ok(),
            || self.ssdb.check_launch_paths().is_ok(),
        );
        if matches!(progress, ShutdownProgress::StopEligible(Component::Ssdb, _))
            && self.scope.validate_ssdb().is_err()
        {
            return ShutdownProgress::UnresolvedProcess(Component::Ssdb);
        }
        progress
    }

    /// Observe shutdown unless the operator selects one exact eligible
    /// instance. If eligibility changes, do not stop a different process.
    /// An ambiguous result cannot be retried automatically.
    pub fn advance_shutdown(
        &mut self,
        expected: Option<(Component, Instance)>,
        now_ms: u64,
    ) -> Result<ShutdownAdvance, supervisor::Error> {
        let progress = self.shutdown_progress(now_ms);
        dispatch_shutdown(progress, expected, |component, instance| match component {
            Component::Auth => self.request_auth_termination(instance, now_ms),
            Component::Ssdb => self.request_ssdb_stop(instance, now_ms),
            _ => Err(supervisor::Error::NotAllowed),
        })
    }

    /// Send SIGTERM only to the tracked Auth invocation after its dependents
    /// stop. It must be observed separately; this does not drain requests.
    fn request_auth_termination(
        &mut self,
        instance: Instance,
        now_ms: u64,
    ) -> Result<(), supervisor::Error> {
        self.auth
            .request_termination(&mut self.supervisor, instance, now_ms)
    }

    pub fn observed_exit(
        &mut self,
        component: Component,
        instance: Instance,
    ) -> Option<ExitStatus> {
        self.supervisor.observed_exit(component, instance)
    }

    /// Requests only SSDB's canonical stop. The supervisor refuses until
    /// the owned Auth process is confirmed stopped. The pinned Auth binary
    /// does not yet expose a qualified graceful shutdown adapter.
    fn request_ssdb_stop(
        &mut self,
        instance: Instance,
        now_ms: u64,
    ) -> Result<(), supervisor::Error> {
        if self.scope.validate_ssdb().is_err() {
            self.supervisor.begin_shutdown();
            return Err(supervisor::Error::NotAllowed);
        }
        self.ssdb
            .request_stop(&mut self.supervisor, instance, now_ms)
    }
    // This detects operator path changes, not a guarantee against a hostile
    // concurrent owner renaming an ancestor. A failed check revokes readiness
    // permanently for this supervisor but never loses tracked child handles.
    fn check_scope(&mut self) -> Result<(), supervisor::Error> {
        validate_or_close(&self.scope, &mut self.supervisor)
    }
}

fn validate_or_close(scope: &Scope, supervisor: &mut Supervisor) -> Result<(), supervisor::Error> {
    if scope.validate().is_ok() {
        return Ok(());
    }
    supervisor.begin_shutdown();
    Err(supervisor::Error::NotAllowed)
}

/// A probe can run long enough for an operator to move a state directory.
/// Never return success (or leave accepted readiness) after loss of custody.
fn scoped_probe<T, E>(
    scope: &Scope,
    supervisor: &mut Supervisor,
    denied: impl Fn(supervisor::Error) -> E,
    probe: impl FnOnce(&mut Supervisor) -> Result<T, E>,
) -> Result<T, E> {
    validate_or_close(scope, supervisor).map_err(&denied)?;
    let result = probe(supervisor);
    validate_or_close(scope, supervisor).map_err(denied)?;
    result
}

fn complete_in_scope(
    progress: ShutdownProgress,
    helper_pending: bool,
    scope_current: bool,
    auth_clear: impl FnOnce() -> bool,
    ssdb_clear: impl FnOnce() -> bool,
) -> ShutdownProgress {
    if progress != ShutdownProgress::Complete {
        return progress;
    }
    if helper_pending {
        return ShutdownProgress::UnresolvedProcess(Component::Ssdb);
    }
    if !scope_current {
        return ShutdownProgress::ScopeUnavailable;
    }
    if !auth_clear() {
        return ShutdownProgress::UnresolvedEndpoint(Component::Auth);
    }
    if !ssdb_clear() {
        return ShutdownProgress::UnresolvedEndpoint(Component::Ssdb);
    }
    ShutdownProgress::Complete
}

/// A native availability check may use a distinct resource, but a grant
/// for an unrelated tenant cannot prove this deployment is commissioned.
fn auth_challenge_tenant(enrolled: &Name, challenged: &Name) -> Result<(), AuthProbeError> {
    if enrolled == challenged {
        Ok(())
    } else {
        Err(AuthProbeError::WrongCanaryTenant)
    }
}

fn base_availability(
    scope_current: bool,
    components: &[ComponentInspection; 4],
) -> BaseAvailability {
    if !scope_current {
        return BaseAvailability::ScopeLost;
    }
    if [Component::Ssdb, Component::Auth]
        .into_iter()
        .all(|component| {
            let entry = &components[component as usize];
            entry.component == component
                && entry.status == Status::Ready
                && matches!(entry.process, Process::Owned(_))
        })
    {
        BaseAvailability::ReadyBasePair
    } else {
        BaseAvailability::Waiting
    }
}

fn diagnose_launch(
    offered: Option<LaunchTarget>,
    expected: LaunchTarget,
    enrollment_ok: impl FnOnce() -> bool,
    endpoint_ok: impl FnOnce() -> bool,
) -> LaunchPreflight {
    if require_launch_offer(offered, expected).is_err() {
        return LaunchPreflight::NotOffered;
    }
    if !enrollment_ok() {
        return LaunchPreflight::EnrollmentRefused;
    }
    if !endpoint_ok() {
        return LaunchPreflight::EndpointUnavailable;
    }
    LaunchPreflight::Eligible
}

fn require_launch_offer(
    current: Option<LaunchTarget>,
    expected: LaunchTarget,
) -> Result<(), supervisor::Error> {
    if current == Some(expected) {
        Ok(())
    } else {
        Err(supervisor::Error::NotAllowed)
    }
}

fn dispatch_shutdown(
    progress: ShutdownProgress,
    expected: Option<(Component, Instance)>,
    stop: impl FnOnce(Component, Instance) -> Result<(), supervisor::Error>,
) -> Result<ShutdownAdvance, supervisor::Error> {
    let Some((component, instance)) = expected else {
        return Ok(ShutdownAdvance::Observed(progress));
    };
    if progress != ShutdownProgress::StopEligible(component, instance) {
        return Err(supervisor::Error::StaleInstance);
    }
    match progress {
        ShutdownProgress::StopEligible(
            component @ (Component::Auth | Component::Ssdb),
            instance,
        ) => {
            stop(component, instance)?;
            Ok(ShutdownAdvance::Requested(component, instance))
        }
        ShutdownProgress::StopEligible(_, _) => Err(supervisor::Error::NotAllowed),
        observation => Ok(ShutdownAdvance::Observed(observation)),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeCatalogueLayout {
    Classic,
    Membership,
}

pub struct NativeProvisioning<'a> {
    pub ssdb: &'a Path,
    pub auth: &'a Path,
    pub auth_enrollment: &'a Path,
    pub catalogue_enrollment: &'a Path,
    pub tenant: Name,
    pub layout: NativeCatalogueLayout,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OfflineCatalogueWitness {
    /// Tenant selected by protected operator provisioning.
    pub tenant: Name,
    pub schema: horizon_store::CatalogueSchemaWitness,
}

impl<'a> NativeProvisioning<'a> {
    pub fn check(self) -> Result<(), OpenError> {
        self.catalogue_witness().map(|_| ())
    }

    /// Inspect the admitted descriptor while both temporary scope locks
    /// are held. Does not contact SSDB or claim that any row was restored.
    pub fn catalogue_witness(self) -> Result<OfflineCatalogueWitness, OpenError> {
        self.hold_catalogue()?
            .witness()
            .map(|witness| witness.source)
    }

    /// Hold both cooperative directory locks across an offline inspection.
    pub(crate) fn hold_catalogue(self) -> Result<HeldCatalogue<'a>, OpenError> {
        if self.ssdb.starts_with(self.auth)
            || self.auth.starts_with(self.ssdb)
            || self.catalogue_enrollment == self.auth_enrollment
        {
            return Err(OpenError::OverlappingState);
        }
        let scope = Scope::acquire(self.ssdb, self.auth)?;
        Ok(HeldCatalogue {
            provisioning: self,
            scope,
        })
    }
}

#[derive(Eq, PartialEq)]
pub(crate) struct HeldCatalogueWitness {
    pub(crate) source: OfflineCatalogueWitness,
    custody: horizon_store::CatalogueCustodyWitness,
}

impl HeldCatalogueWitness {
    pub(crate) fn matches_storage_identity(
        &self,
        building: [u8; 16],
        flat: [u8; 16],
        epoch: u64,
    ) -> bool {
        self.custody.matches_storage_identity(building, flat, epoch)
    }
}

pub(crate) struct HeldCatalogue<'a> {
    provisioning: NativeProvisioning<'a>,
    scope: Scope,
}

impl HeldCatalogue<'_> {
    pub(crate) fn witness(&self) -> Result<HeldCatalogueWitness, OpenError> {
        self.scope.validate()?;
        observe_held_native_scope(&self.provisioning, &self.scope)
    }
}

/// Package and provisioning evidence together, without a launch receipt.
/// The already verified ELF handles stay open while native scope is checked.
pub fn installed_native_preflight(
    paths: ReleasePaths<'_>,
    release_key: &[u8; 32],
    sequence: u64,
    provisioning: NativeProvisioning<'_>,
) -> Result<[u8; 32], OpenError> {
    verify_installed_native(paths, release_key, sequence, provisioning, None)
}

pub(crate) fn verify_installed_native(
    paths: ReleasePaths<'_>,
    release_key: &[u8; 32],
    sequence: u64,
    provisioning: NativeProvisioning<'_>,
    expected_digest: Option<&[u8; 32]>,
) -> Result<[u8; 32], OpenError> {
    let packages = paths.check(release_key, sequence)?;
    if expected_digest.is_some_and(|digest| digest != &packages.release.manifest_digest()) {
        return Err(OpenError::ManifestMismatch);
    }
    provisioning.check()?;
    packages.ssdb.check_unchanged()?;
    packages.auth.check_unchanged()?;
    Ok(packages.release.manifest_digest())
}

/// Check only native provisioning while holding temporary cooperative
/// scope locks. No signed package is admitted, no process is started and
/// no native request is sent. Absence of sockets is not proof of no process.
pub fn offline_native_scope(
    ssdb: &Path,
    auth: &Path,
    auth_enrollment: &Path,
    catalogue_enrollment: &Path,
    tenant: Name,
    layout: NativeCatalogueLayout,
) -> Result<(), OpenError> {
    NativeProvisioning {
        ssdb,
        auth,
        auth_enrollment,
        catalogue_enrollment,
        tenant,
        layout,
    }
    .check()
}

fn observe_held_native_scope(
    provisioning: &NativeProvisioning<'_>,
    scope: &Scope,
) -> Result<HeldCatalogueWitness, OpenError> {
    use crate::components::{
        check_auth_enrollment, require_absent_endpoint, require_ssdb_endpoints_absent,
    };
    let NativeProvisioning {
        ssdb,
        auth,
        auth_enrollment,
        catalogue_enrollment,
        tenant,
        layout,
    } = provisioning;
    check_auth_enrollment(ssdb, auth_enrollment)?;
    check_auth_enrollment(ssdb, catalogue_enrollment)?;
    let store = match layout {
        NativeCatalogueLayout::Classic => {
            horizon_store::Store::open(tenant.clone(), catalogue_enrollment)
        }
        NativeCatalogueLayout::Membership => {
            horizon_store::Store::open_membership(tenant.clone(), catalogue_enrollment)
        }
    }
    .map_err(|_| OpenError::InvalidPolicy)?;
    if store.socket_path() != catalogue_enrollment.with_file_name("nsoe.sock") {
        return Err(OpenError::InvalidPolicy);
    }
    require_ssdb_endpoints_absent(ssdb)?;
    require_absent_endpoint(&auth.join("workload.sock"))?;
    let schema = store
        .bound_catalogue_schema()
        .map_err(|_| OpenError::InvalidPolicy)?;
    scope.validate()?;
    Ok(HeldCatalogueWitness {
        source: OfflineCatalogueWitness {
            tenant: tenant.clone(),
            schema,
        },
        custody: store.bound_catalogue_custody(),
    })
}

/// Compare private staging bytes with independently recorded role digests
/// before returning an unsigned payload. No release receipt or child handle
/// is returned. Installation must still verify root-controlled package files.
pub fn staged_signing_payload(
    sequence: u64,
    ssdb: (&Path, [u8; 32]),
    auth: (&Path, [u8; 32]),
) -> Result<[u8; MANIFEST_LEN], OpenError> {
    let manifest =
        crate::release::unsigned_manifest(sequence, ssdb.1, auth.1).map_err(OpenError::Release)?;
    VerifiedElf::check_staged(ssdb.0, ssdb.1)?;
    VerifiedElf::check_staged(auth.0, auth.1)?;
    Ok(manifest)
}

pub(crate) fn record<const N: usize>(mut reader: impl Read) -> io::Result<[u8; N]> {
    let mut value = [0; N];
    reader.read_exact(&mut value)?;
    let mut tail = [0; 1];
    if reader.read(&mut tail)? != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "release record has trailing bytes",
        ));
    }
    Ok(value)
}

/// Load a signed Central base record without opening packages or state.
/// Both files obey the same Linux path policy as managed deployment.
pub fn open_verified_release(
    manifest: &Path,
    signature: &Path,
    release_key: &[u8; 32],
    sequence: u64,
) -> Result<VerifiedRelease, OpenError> {
    read_release(
        open_controlled(manifest)?,
        open_controlled(signature)?,
        release_key,
        sequence,
    )
}

fn read_release(
    manifest: impl Read,
    signature: impl Read,
    release_key: &[u8; 32],
    sequence: u64,
) -> Result<VerifiedRelease, OpenError> {
    VerifiedRelease::verify(
        &record::<MANIFEST_LEN>(manifest)?,
        &record::<64>(signature)?,
        release_key,
        sequence,
    )
    .map_err(OpenError::Release)
}

fn policy_for_release(
    release: &VerifiedRelease,
    max_probe_age_ms: u64,
) -> Result<Managed, OpenError> {
    Managed::for_ssdb_auth(
        release.digest(PackageRole::Ssdb),
        release.digest(PackageRole::Auth),
        max_probe_age_ms,
    )
    .ok_or(OpenError::InvalidPolicy)
}

#[cfg(test)]
mod tests {
    use super::*;
    use horizon_core::managed::Component;

    #[test]
    fn readiness_challenge_cannot_use_another_enrolled_tenant() {
        let enrolled = Name::parse("commissioning").unwrap();
        let foreign = Name::parse("other-tenant").unwrap();
        assert!(auth_challenge_tenant(&enrolled, &enrolled).is_ok());
        assert!(matches!(
            auth_challenge_tenant(&enrolled, &foreign),
            Err(AuthProbeError::WrongCanaryTenant)
        ));
    }

    fn policy(key: &[u8; 32]) -> OperatorPolicy<'_> {
        OperatorPolicy {
            release_key: key,
            release_sequence: 23,
            max_probe_age_ms: 500,
            auth_bind: "127.0.0.1:8080".parse().unwrap(),
            auth_trust_domain: "arcum.local",
            auth_canary_client: Client::new(
                "https://auth.example.invalid",
                "https://horizon.example.invalid",
                Name::parse("arcum.local").unwrap(),
            )
            .unwrap(),
        }
    }

    #[test]
    fn independently_selected_auth_client_must_match_managed_trust_domain() {
        let key = [1; 32];
        let mut chosen = policy(&key);
        assert!(chosen.check_auth_client().is_ok());
        chosen.auth_trust_domain = "different.local";
        assert!(matches!(
            chosen.check_auth_client(),
            Err(OpenError::InvalidPolicy)
        ));
    }

    #[test]
    fn shutdown_completion_requires_scope_and_unoccupied_endpoints() {
        use ShutdownProgress::*;
        assert_eq!(
            complete_in_scope(
                WaitingForExit,
                false,
                true,
                || panic!("child still tracked"),
                || panic!("child still tracked")
            ),
            WaitingForExit
        );
        assert_eq!(
            complete_in_scope(
                Complete,
                true,
                true,
                || panic!("helper pending"),
                || panic!("helper pending")
            ),
            UnresolvedProcess(Component::Ssdb)
        );
        assert_eq!(
            complete_in_scope(
                Complete,
                false,
                false,
                || panic!("lost scope"),
                || panic!("lost scope")
            ),
            ScopeUnavailable
        );
        assert_eq!(
            complete_in_scope(
                Complete,
                false,
                true,
                || false,
                || panic!("Auth must be resolved first")
            ),
            UnresolvedEndpoint(Component::Auth)
        );
        assert_eq!(
            complete_in_scope(Complete, false, true, || true, || false),
            UnresolvedEndpoint(Component::Ssdb)
        );
        assert_eq!(
            complete_in_scope(Complete, false, true, || true, || true),
            Complete
        );
    }

    #[test]
    fn base_report_never_accepts_custody_loss_or_an_unknown_process() {
        let run = Instance {
            digest: [7; 32],
            run_id: std::num::NonZeroU128::MIN,
        };
        let mut found = Component::ALL.map(|component| ComponentInspection {
            component,
            status: Status::NotConfigured,
            process: Process::Stopped,
            last_observed_exit: None,
        });
        assert_eq!(base_availability(true, &found), BaseAvailability::Waiting);
        for component in [Component::Ssdb, Component::Auth] {
            let slot = &mut found[component as usize];
            slot.status = Status::Ready;
            slot.process = Process::Owned(run);
        }
        assert_eq!(
            base_availability(true, &found),
            BaseAvailability::ReadyBasePair
        );
        assert_eq!(
            base_availability(false, &found),
            BaseAvailability::ScopeLost
        );
        found[Component::Auth as usize].process = Process::Unknown;
        assert_eq!(base_availability(true, &found), BaseAvailability::Waiting);
        assert_eq!(
            found[Component::Sentinel as usize].status,
            Status::NotConfigured
        );
    }

    #[test]
    fn preflight_reports_decisions_without_touching_ineligible_paths() {
        let ssdb = Some(LaunchTarget::Ssdb);
        assert_eq!(
            diagnose_launch(
                ssdb,
                LaunchTarget::Auth,
                || panic!("wrong offer"),
                || panic!("wrong offer")
            ),
            LaunchPreflight::NotOffered
        );
        assert_eq!(
            diagnose_launch(
                ssdb,
                LaunchTarget::Ssdb,
                || false,
                || panic!("bad enrollment")
            ),
            LaunchPreflight::EnrollmentRefused
        );
        assert_eq!(
            diagnose_launch(ssdb, LaunchTarget::Ssdb, || true, || false),
            LaunchPreflight::EndpointUnavailable
        );
        assert_eq!(
            diagnose_launch(ssdb, LaunchTarget::Ssdb, || true, || true),
            LaunchPreflight::Eligible
        );
    }

    #[test]
    fn launch_consent_does_not_transfer_to_another_offer() {
        for target in [LaunchTarget::Ssdb, LaunchTarget::Auth] {
            assert!(require_launch_offer(Some(target), target).is_ok());
            assert!(matches!(
                require_launch_offer(None, target),
                Err(supervisor::Error::NotAllowed)
            ));
        }
        assert!(matches!(
            require_launch_offer(Some(LaunchTarget::Ssdb), LaunchTarget::Auth),
            Err(supervisor::Error::NotAllowed)
        ));
        assert!(matches!(
            require_launch_offer(Some(LaunchTarget::Auth), LaunchTarget::Ssdb),
            Err(supervisor::Error::NotAllowed)
        ));
    }

    #[test]
    fn signed_shutdown_dispatch_distinguishes_request_from_observed_exit() {
        let instance = Instance {
            digest: [7; 32],
            run_id: std::num::NonZeroU128::MIN,
        };
        for observation in [
            ShutdownProgress::NotRequested,
            ShutdownProgress::WaitingForExit,
            ShutdownProgress::UnconfirmedStop(Component::Auth, instance),
            ShutdownProgress::UnresolvedProcess(Component::Auth),
            ShutdownProgress::Complete,
        ] {
            assert_eq!(
                dispatch_shutdown(observation, None, |_, _| panic!(
                    "observations do not signal a process"
                ))
                .unwrap(),
                ShutdownAdvance::Observed(observation)
            );
        }
        for component in [Component::Auth, Component::Ssdb] {
            assert_eq!(
                dispatch_shutdown(
                    ShutdownProgress::StopEligible(component, instance),
                    Some((component, instance)),
                    |got, owned| {
                        assert_eq!(got, component);
                        assert_eq!(owned, instance);
                        Ok(())
                    }
                )
                .unwrap(),
                ShutdownAdvance::Requested(component, instance)
            );
        }
        assert!(matches!(
            dispatch_shutdown(
                ShutdownProgress::StopEligible(Component::Sentinel, instance),
                Some((Component::Sentinel, instance)),
                |_, _| { panic!("the signed two-component deployment cannot stop Sentinel") }
            ),
            Err(supervisor::Error::NotAllowed)
        ));
        assert!(matches!(
            dispatch_shutdown(
                ShutdownProgress::StopEligible(Component::Auth, instance),
                Some((Component::Auth, instance)),
                |_, _| {
                    Err(supervisor::Error::ActionOutcomeUnknown(io::Error::other(
                        "ambiguous stop",
                    )))
                }
            ),
            Err(supervisor::Error::ActionOutcomeUnknown(_))
        ));
    }

    #[test]
    fn stop_consent_does_not_transfer_to_provider_or_replacement() {
        let old = Instance {
            digest: [7; 32],
            run_id: std::num::NonZeroU128::MIN,
        };
        let new = Instance {
            run_id: std::num::NonZeroU128::new(2).unwrap(),
            ..old
        };
        for progress in [
            ShutdownProgress::NotRequested,
            ShutdownProgress::ScopeUnavailable,
            ShutdownProgress::UnresolvedEndpoint(Component::Auth),
            ShutdownProgress::StopEligible(Component::Ssdb, old),
            ShutdownProgress::StopEligible(Component::Auth, new),
            ShutdownProgress::WaitingForExit,
            ShutdownProgress::Complete,
        ] {
            assert!(matches!(
                dispatch_shutdown(progress, Some((Component::Auth, old)), |_, _| {
                    panic!("stale consent must not signal")
                }),
                Err(supervisor::Error::StaleInstance)
            ));
            assert_eq!(
                dispatch_shutdown(progress, None, |_, _| panic!("observe must not signal"))
                    .unwrap(),
                ShutdownAdvance::Observed(progress)
            );
        }
    }

    #[test]
    fn held_catalogue_detects_reenrollment_with_identical_schema_offline() {
        use std::io::Write;
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        let id = u128::from_ne_bytes(crate::fresh_ids().unwrap()[0]);
        let root = std::env::temp_dir().join(format!("hz-witness-{id:032x}"));
        let ssdb = root.join("ssdb");
        let auth = root.join("auth");
        let apps = ssdb.join("apps");
        let auth_app = apps.join("auth");
        let catalogue = apps.join("catalogue");
        for path in [&root, &ssdb, &auth, &apps, &auth_app, &catalogue] {
            std::fs::DirBuilder::new().mode(0o700).create(path).unwrap();
        }
        let private_file = |path: &Path, data: &[u8]| {
            std::fs::OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .mode(0o600)
                .open(path)
                .unwrap()
                .write_all(data)
                .unwrap();
        };
        let descriptor = |dir: &Path, epoch, principal, read| {
            format!(
                "SSDBCONN1\nsocket={}\nuid=1000\ngid=1000\nkey={}\nreception={:032x}\nprincipal={:032x}\nread_delegation={:032x}\nwrite_delegation={:032x}\nbuilding={:032x}\nfloor={:032x}\nflat={:032x}\nepoch={}\npolicy_epoch=1\ntable=1\nrequest_bytes=4096\noutput_bytes=4096\nrecords=16\nprofile=private\ntable.horizon-services=7,{:032x},{:032x},6,4\n",
                dir.join("nsoe.sock").display(), dir.join("seed").display(),
                1, principal, 3, 4, 5, 6, 7, epoch, read, 9
            )
        };
        for dir in [&auth_app, &catalogue] {
            private_file(&dir.join("seed"), &[19; 32]);
            private_file(&dir.join("connection"), descriptor(dir, 1, 2, 8).as_bytes());
        }
        let auth_enrollment = auth_app.join("connection");
        let catalogue_enrollment = catalogue.join("connection");
        let held = NativeProvisioning {
            ssdb: &ssdb,
            auth: &auth,
            auth_enrollment: &auth_enrollment,
            catalogue_enrollment: &catalogue_enrollment,
            tenant: Name::parse("fixture").unwrap(),
            layout: NativeCatalogueLayout::Classic,
        }
        .hold_catalogue()
        .unwrap();
        let canary_binding = || {
            use horizon_core::{
                advisory::OperationName,
                catalogue::{AppKey, Name, Protocol, ServiceKey, ZoneKey},
            };
            let name = |s| Name::parse(s).unwrap();
            let store = horizon_store::Store::open(name("fixture"), &catalogue_enrollment).unwrap();
            crate::components::NativeCanary::new(
                store,
                ServiceKey {
                    app: AppKey {
                        zone: ZoneKey {
                            tenant: name("fixture"),
                            zone: name("z"),
                        },
                        app: name("catalogue"),
                        deployment: name("first"),
                    },
                    service: name("canary"),
                },
                4,
                horizon_store::Manifest {
                    protocol: Protocol::Http,
                    operations: [OperationName::parse("GET /probe").unwrap()].into(),
                    max_payload_bytes: 64,
                },
            )
            .unwrap()
            .binding()
        };
        let prior_canary = canary_binding();
        assert!(prior_canary == canary_binding());
        let before = held.witness().unwrap();
        assert!(before == held.witness().unwrap());
        use crate::operator_plan::{verify_catalogue_backup_while_held, TrustedPlanError};
        use sha2::{Digest, Sha256};
        let backup = root.join("candidate.backup");
        let bytes = b"disposable opaque backup proof";
        private_file(&backup, bytes);
        let digest = Sha256::digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let plan = format!(
            "HZBACK2\nmanifest_sha256={}\ntenant=fixture\nlayout=classic\ntable_id=7\nschema_revision=4\nsource_building={:032x}\nsource_flat={:032x}\nsource_epoch=1\nbackup={}\nbackup_bytes={}\nbackup_sha256={digest}\n",
            "01".repeat(32), 5, 7, backup.display(), bytes.len()
        );
        let expectation =
            crate::backup_preflight::BackupExpectation::read(plan.as_bytes()).unwrap();
        assert!(expectation.matches_held_source(&before));
        use crate::backup_preflight::CatalogueBackupBinding;
        let strict = verify_catalogue_backup_while_held(&held, &expectation).unwrap();
        assert_eq!(strict.pin(), expectation.pin);
        assert_eq!(
            strict.binding(),
            CatalogueBackupBinding::NativeStorageIdentity {
                building: 5_u128.to_be_bytes(),
                flat: 7_u128.to_be_bytes(),
                epoch: 1,
            }
        );
        let legacy = plan
            .lines()
            .filter(|line| !line.starts_with("source_"))
            .collect::<Vec<_>>()
            .join("\n")
            .replacen("HZBACK2", "HZBACK1", 1)
            + "\n";
        let legacy = crate::backup_preflight::BackupExpectation::read(legacy.as_bytes()).unwrap();
        let weaker = verify_catalogue_backup_while_held(&held, &legacy).unwrap();
        assert_eq!(weaker.pin(), strict.pin());
        assert_eq!(weaker.binding(), CatalogueBackupBinding::TenantAndSchema);
        let expected_report = |binding: &str, storage_identity: &str| {
            format!(
                r#"{{"format":"horizon.catalogue-backup.v1","bytes":"{}","sha256":"{digest}","binding":"{binding}","observation":"visible_only","storage_identity":{storage_identity}}}"#,
                bytes.len()
            ) + "\n"
        };
        let identity = format!(
            r#"{{"building":"{:032x}","flat":"{:032x}","epoch":"1"}}"#,
            5, 7
        );
        assert_eq!(
            strict.json_line(),
            expected_report("native_storage_identity", &identity)
        );
        assert_eq!(weaker.json_line(), expected_report("tenant_schema", "null"));
        if std::env::var_os("HZ_VERIFY_BACKUP_REPORT").is_some() {
            use std::io::Write;
            use std::process::{Command, Stdio};
            let mut reader = Command::new("python3")
                .args([
                    "-c",
                    r#"
import json, sys
expected_bytes, digest, building, flat, epoch = sys.argv[1:]
expected_identity = dict(building=building, flat=flat, epoch=epoch)
def accepts(report, expected):
    return report == dict(format="horizon.catalogue-backup.v1",
                          bytes=expected_bytes, sha256=digest,
                          binding="native_storage_identity",
                          observation="visible_only", storage_identity=expected)
strict, legacy = map(json.loads, sys.stdin)
assert accepts(strict, expected_identity)
assert not accepts(legacy, expected_identity)
assert not accepts(strict, dict(expected_identity, epoch=str(int(epoch) + 1)))
assert not accepts(strict, dict(expected_identity, flat="ff" * 16))
"#,
                    &bytes.len().to_string(),
                    &digest,
                    &format!("{:032x}", 5),
                    &format!("{:032x}", 7),
                    "1",
                ])
                .stdin(Stdio::piped())
                .spawn()
                .unwrap();
            let mut input = reader.stdin.take().unwrap();
            input.write_all(strict.json_line().as_bytes()).unwrap();
            input.write_all(weaker.json_line().as_bytes()).unwrap();
            drop(input);
            assert!(reader.wait().unwrap().success());
        }

        let wrong_bytes = plan.replace(&digest, &"09".repeat(32));
        let wrong_bytes =
            crate::backup_preflight::BackupExpectation::read(wrong_bytes.as_bytes()).unwrap();
        assert!(matches!(
            verify_catalogue_backup_while_held(&held, &wrong_bytes),
            Err(TrustedPlanError::Backup(
                crate::backup_preflight::Error::Digest
            ))
        ));
        assert_eq!(std::fs::read(&backup).unwrap(), bytes);

        for wrong in [
            plan.replace(
                &format!("source_building={:032x}", 5),
                &format!("source_building={:032x}", 6),
            ),
            plan.replace(
                &format!("source_flat={:032x}", 7),
                &format!("source_flat={:032x}", 8),
            ),
            plan.replace("source_epoch=1", "source_epoch=2"),
        ] {
            let wrong = crate::backup_preflight::BackupExpectation::read(wrong.as_bytes()).unwrap();
            assert!(wrong.matches_source(&before.source));
            assert!(!wrong.matches_held_source(&before));
            assert!(matches!(
                verify_catalogue_backup_while_held(&held, &wrong),
                Err(TrustedPlanError::BackupScope)
            ));
        }
        for invalid in [
            plan.replace(&format!("source_flat={:032x}", 7), "source_flat=00"),
            plan.replace("source_epoch=1", "source_epoch=01"),
            plan.replace("source_epoch=1\n", ""),
            plan.replacen("HZBACK2", "HZBACK1", 1),
        ] {
            assert!(crate::backup_preflight::BackupExpectation::read(invalid.as_bytes()).is_err());
        }
        for (epoch, principal, read) in [(2, 2, 8), (1, 10, 8), (1, 2, 11)] {
            private_file(
                &catalogue_enrollment,
                descriptor(&catalogue, epoch, principal, read).as_bytes(),
            );
            let after = held.witness().unwrap();
            assert_eq!(before.source, after.source);
            assert!(before != after);
            assert!(prior_canary != canary_binding());
            assert_eq!(expectation.matches_held_source(&after), epoch == 1);
        }
        let other_table = descriptor(&catalogue, 1, 2, 8)
            .replace("table.horizon-services=7,", "table.horizon-services=8,");
        private_file(&catalogue_enrollment, other_table.as_bytes());
        assert!(prior_canary != canary_binding());
        drop(held);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn offline_catalogue_lock_holds_during_real_backup_digest_verification() {
        use crate::backup_preflight::{verify_private_backup, BackupPin};
        use sha2::{Digest, Sha256};
        use std::io::Write;
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        let id = u128::from_ne_bytes(crate::fresh_ids().unwrap()[0]);
        let root = std::env::temp_dir().join(format!("hz-backup-lock-{id:032x}"));
        let ssdb = root.join("ssdb");
        let auth = root.join("auth");
        let old = root.join("ssdb-old");
        for path in [&root, &ssdb, &auth] {
            std::fs::DirBuilder::new().mode(0o700).create(path).unwrap();
        }
        let auth_descriptor = ssdb.join("auth-descriptor");
        let catalogue_descriptor = ssdb.join("catalogue-descriptor");
        let bytes = b"disposable backup artifact bytes";
        let backup = root.join("backup");
        std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&backup)
            .unwrap()
            .write_all(bytes)
            .unwrap();
        let held = NativeProvisioning {
            ssdb: &ssdb,
            auth: &auth,
            auth_enrollment: &auth_descriptor,
            catalogue_enrollment: &catalogue_descriptor,
            tenant: Name::parse("fixture").unwrap(),
            layout: NativeCatalogueLayout::Classic,
        }
        .hold_catalogue()
        .unwrap();
        assert!(Scope::acquire(&ssdb, &auth).is_err());
        let pin = BackupPin {
            bytes: bytes.len() as u64,
            sha256: Sha256::digest(bytes).into(),
        };
        assert_eq!(verify_private_backup(&backup, pin).unwrap().pin(), pin);
        assert!(Scope::acquire(&ssdb, &auth).is_err());
        std::fs::rename(&ssdb, &old).unwrap();
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&ssdb)
            .unwrap();
        assert!(matches!(held.witness(), Err(OpenError::Io(_))));
        drop(held);
        drop(Scope::acquire(&ssdb, &auth).unwrap());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn probe_result_cannot_escape_a_replaced_locked_scope() {
        use std::{fs, os::unix::fs::DirBuilderExt};
        let id = crate::fresh_ids().unwrap()[0];
        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("hz-probe-scope-{:032x}", u128::from_ne_bytes(id)));
        let create = |p: &Path| fs::DirBuilder::new().mode(0o700).create(p).unwrap();
        create(&root);
        let ssdb = root.join("ssdb");
        let auth = root.join("auth");
        create(&ssdb);
        create(&auth);
        let scope = Scope::acquire(&ssdb, &auth).unwrap();
        let managed = Managed::for_ssdb_auth([5; 32], [6; 32], 50).unwrap();
        let mut supervisor = Supervisor::for_confirmed_empty_scope(managed);
        assert_eq!(
            scoped_probe(&scope, &mut supervisor, |error| error, |_| Ok(5)).unwrap(),
            5
        );
        let outcome = scoped_probe(
            &scope,
            &mut supervisor,
            |error| error,
            |_| {
                fs::rename(&auth, root.join("auth.previous")).unwrap();
                create(&auth);
                Ok(7)
            },
        );
        assert!(matches!(outcome, Err(supervisor::Error::NotAllowed)));
        assert_eq!(supervisor.shutdown_progress(1), ShutdownProgress::Complete);
        assert!(supervisor.plan(Goal::Run, 1).is_empty());
        assert!(matches!(
            scoped_probe(
                &scope,
                &mut supervisor,
                |error| error,
                |_| -> Result<(), _> { panic!("lost custody must block probe before I/O") }
            ),
            Err(supervisor::Error::NotAllowed)
        ));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn exact_operator_pinned_release_drives_one_scoped_supervisor() {
        let (manifest, signature, key) = crate::release::fixture_release(23, [5; 32], [6; 32]);
        let policy = policy(&key);
        let release = read_release(
            &manifest[..],
            &signature[..],
            policy.release_key,
            policy.release_sequence,
        )
        .unwrap();
        assert_eq!(release.sequence(), 23);
        assert!(matches!(
            policy_for_release(&release, 0),
            Err(OpenError::InvalidPolicy)
        ));
        let managed = policy_for_release(&release, policy.max_probe_age_ms).unwrap();
        assert_eq!(managed.digest(Component::Auth), Some([6; 32]));
        assert_eq!(managed.digest(Component::Sentinel), None);
        let mut supervisor = Supervisor::for_confirmed_empty_scope(managed);
        assert_eq!(
            supervisor.plan(Goal::Run, 0),
            [Action::Start(Component::Ssdb)]
        );
        for component in [Component::Auth, Component::Sentinel, Component::Horizon] {
            assert!(matches!(
                supervisor.start_owned(component, 0, |_, _| panic!("must not launch")),
                Err(supervisor::Error::NotAllowed)
            ));
        }
        // The trusted launcher sees the exact digest chosen by the signature.
        let outcome = supervisor.start_owned(Component::Ssdb, 0, |_, instance| {
            assert_eq!(instance.digest, [5; 32]);
            Err(io::Error::other("deliberate unavailable fixture"))
        });
        assert!(matches!(
            outcome,
            Err(supervisor::Error::ActionOutcomeUnknown(_))
        ));
        assert!(supervisor.plan(Goal::Run, 1).is_empty());
    }

    #[test]
    fn even_valid_signed_records_do_not_waive_protected_path_custody() {
        use std::{
            fs,
            os::unix::fs::{DirBuilderExt, PermissionsExt},
        };
        let [id, _] = crate::fresh_ids().unwrap();
        let root = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "hz-release-records-{:032x}",
            u128::from_ne_bytes(id)
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let (manifest, signature, key) = crate::release::fixture_release(23, [5; 32], [6; 32]);
        let payload = root.join("manifest");
        let proof = root.join("signature");
        fs::write(&payload, manifest).unwrap();
        fs::write(&proof, signature).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o720)).unwrap();
        assert!(read_release(&manifest[..], &signature[..], &key, 23).is_ok());
        assert!(matches!(
            open_verified_release(&payload, &proof, &key, 23),
            Err(OpenError::Io(_))
        ));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn loader_rejects_partial_records_trailing_bytes_and_stale_sequence() {
        let (manifest, signature, key) = crate::release::fixture_release(23, [5; 32], [6; 32]);
        let mut policy = policy(&key);
        let signature_with_tail = [signature.as_slice(), &[0]].concat();
        for sig in [&signature[..63], &signature_with_tail] {
            assert!(matches!(
                read_release(
                    &manifest[..],
                    sig,
                    policy.release_key,
                    policy.release_sequence
                ),
                Err(OpenError::Io(_))
            ));
        }
        let manifest_with_tail = [manifest.as_slice(), &[0]].concat();
        for wire in [&manifest[..79], &manifest_with_tail] {
            assert!(matches!(
                read_release(
                    wire,
                    &signature[..],
                    policy.release_key,
                    policy.release_sequence
                ),
                Err(OpenError::Io(_))
            ));
        }
        policy.release_sequence = 24;
        assert!(matches!(
            read_release(
                &manifest[..],
                &signature[..],
                policy.release_key,
                policy.release_sequence
            ),
            Err(OpenError::Release(ReleaseError::WrongSequence))
        ));
    }
}
