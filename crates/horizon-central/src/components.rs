//! Linux-local adapters for Horizon's operator-controlled bundle. No API
//! caller chooses binaries, arguments, endpoints, ownership, or state paths.
use crate::{
    fresh_ids,
    release::{PackageRole, VerifiedRelease},
    supervisor,
};
use horizon_auth::{Client, Denial, Proofs};
use horizon_core::{
    catalogue::{Name, ServiceKey},
    managed::{Component, Evidence, Instance, Probe},
};
use horizon_store::{Manifest, Store};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{self, Read, Seek, SeekFrom},
    net::SocketAddrV4,
    os::unix::{
        fs::{FileTypeExt, MetadataExt},
        io::AsRawFd,
    },
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    time::{Duration, Instant},
};
use supervisor::Supervisor;

const MAX_BINARY: u64 = 128 * 1024 * 1024;
// Central's private managed components use only a small native table set.
// Local admission policy, not a limit of the public libssdb descriptor.
const MAX_MANAGED_DESCRIPTOR: u64 = 64 * 1024;
const NATIVE_SEED_BYTES: u64 = 32;
const STOP_DEADLINE: Duration = Duration::from_secs(2);

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

pub(crate) fn open_controlled(path: &Path) -> io::Result<File> {
    if !path.is_absolute() || path.canonicalize()? != path {
        return Err(invalid("not an exact canonical package path"));
    }
    for parent in path.ancestors().skip(1) {
        let md = fs::symlink_metadata(parent)?;
        if !md.is_dir() || md.uid() != 0 || md.mode() & 0o022 != 0 {
            return Err(invalid("package ancestor is not root controlled"));
        }
    }
    use rustix::fs::{open, Mode, OFlags};
    let file = File::from(open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    let md = file.metadata()?;
    if !md.is_file() || md.uid() != 0 || md.mode() & 0o022 != 0 {
        return Err(invalid("package file is not root controlled"));
    }
    Ok(file)
}

pub(crate) fn open_operator_staging(path: &Path) -> io::Result<File> {
    use rustix::fs::{open, Mode, OFlags};
    let path = private(path, false)?;
    let file = File::from(open(
        &path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != rustix::process::geteuid().as_raw()
        || metadata.mode() & 0o077 != 0
    {
        return Err(invalid("staged file must be private to the operator"));
    }
    Ok(file)
}

/// Holds the exact verified ELF file open for launch. The expected digest
/// comes from a trusted, independently verified release manifest.
/// Only root-controlled package paths are accepted; the release manager must
/// replace files atomically, never write to a running package inode in place.
pub struct PackageBinary {
    executable: VerifiedElf,
    role: PackageRole,
}

pub(crate) struct VerifiedElf {
    file: File,
    digest: [u8; 32],
    measured: ElfMetadata,
}

#[derive(Debug, Eq, PartialEq)]
struct ElfMetadata {
    len: u64,
    owner: u32,
    group: u32,
    mode: u32,
    changed_contents: std::time::SystemTime,
}

impl ElfMetadata {
    fn read(file: &File) -> io::Result<Self> {
        let md = file.metadata()?;
        if !md.is_file()
            || md.mode() & 0o6022 != 0
            || md.mode() & 0o111 == 0
            || md.len() < 4
            || md.len() > MAX_BINARY
        {
            return Err(invalid("binary owner, mode or size is not allowed"));
        }
        match rustix::fs::fgetxattr_query(file, "security.capability") {
            Err(rustix::io::Errno::NODATA | rustix::io::Errno::NOTSUP) => {}
            Ok(_) => return Err(invalid("package binary has file capabilities")),
            Err(err) => return Err(err.into()),
        }
        Ok(Self {
            len: md.len(),
            owner: md.uid(),
            group: md.gid(),
            mode: md.mode(),
            changed_contents: md.modified()?,
        })
    }
}

impl PackageBinary {
    pub fn open(path: &Path, release: &VerifiedRelease, role: PackageRole) -> io::Result<Self> {
        Ok(Self {
            executable: VerifiedElf::open(path, release.digest(role))?,
            role,
        })
    }

    #[cfg(test)]
    fn verify_handle(file: File, expected: [u8; 32], role: PackageRole) -> io::Result<Self> {
        Ok(Self {
            executable: VerifiedElf::verify_handle(file, expected)?,
            role,
        })
    }

    pub(crate) fn check_unchanged(&self) -> io::Result<()> {
        self.executable.check_unchanged()
    }

    fn command(&self, instance: Instance, cwd: &Path) -> io::Result<Command> {
        self.executable.command(instance, cwd)
    }
}

impl VerifiedElf {
    pub(crate) fn open(path: &Path, expected: [u8; 32]) -> io::Result<Self> {
        Self::verify_handle(open_controlled(path)?, expected)
    }

    /// Staged operator files are not installed packages and cannot produce
    /// a launch handle through this helper.
    pub(crate) fn check_staged(path: &Path, expected: [u8; 32]) -> io::Result<()> {
        let file = open_operator_staging(path)?;
        Self::verify_handle(file, expected).map(|_| ())
    }

    pub(crate) fn digest(&self) -> [u8; 32] {
        self.digest
    }

    fn verify_handle(mut file: File, expected: [u8; 32]) -> io::Result<Self> {
        let measured = ElfMetadata::read(&file)?;
        let mut magic = [0; 4];
        file.read_exact(&mut magic)?;
        if magic != *b"\x7fELF" {
            return Err(invalid("package binary must be ELF"));
        }
        file.seek(SeekFrom::Start(0))?;
        let mut digest = Sha256::new();
        let len = io::copy(&mut (&mut file).take(MAX_BINARY + 1), &mut digest)?;
        let actual: [u8; 32] = digest.finalize().into();
        if actual != expected || len != measured.len || ElfMetadata::read(&file)? != measured {
            return Err(invalid("package binary does not match the verified digest"));
        }
        Ok(Self {
            file,
            digest: actual,
            measured,
        })
    }

    fn check_unchanged(&self) -> io::Result<()> {
        if ElfMetadata::read(&self.file)? != self.measured {
            return Err(invalid("verified package inode changed after admission"));
        }
        Ok(())
    }

    pub(crate) fn command(&self, instance: Instance, cwd: &Path) -> io::Result<Command> {
        if rustix::process::geteuid().is_root() {
            return Err(invalid(
                "managed processes must use an unprivileged service account",
            ));
        }
        if self.digest() != instance.digest {
            return Err(invalid(
                "supervisor invocation uses a different package digest",
            ));
        }
        self.check_unchanged()?;
        // The file stays open through spawn; replacement of the pathname
        // cannot select another inode. The original descriptor is CLOEXEC.
        let mut command = Command::new(format!("/proc/self/fd/{}", self.file.as_raw_fd()));
        command.env_clear().current_dir(cwd).stdin(Stdio::null());
        Ok(command)
    }
}

pub(crate) fn private(path: &Path, directory: bool) -> io::Result<PathBuf> {
    if !path.is_absolute() || path.canonicalize()? != path {
        return Err(invalid("state path must be exact, absolute and canonical"));
    }
    let mode = fs::symlink_metadata(path)?;
    if mode.is_dir() != directory || (!directory && !mode.is_file()) || mode.mode() & 0o077 != 0 {
        return Err(invalid("component state is not private"));
    }
    Ok(path.to_owned())
}

/// The pinned SSDB engine publishes exactly <deployment>/apps/<name>/nsoe.sock.
/// The socket need not yet exist when validating provisioning. Parent aliases,
/// paths to other engines, and an occupied non-socket pathname fail closed.
fn check_managed_socket(deployment: &Path, socket: &Path) -> io::Result<()> {
    let apps = deployment.join("apps");
    let parent = socket
        .parent()
        .filter(|parent| parent.parent() == Some(apps.as_path()))
        .ok_or_else(|| invalid("SSDB endpoint is outside the managed app directory"))?;
    let app = parent
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| invalid("SSDB endpoint does not name an enrolled app"))?;
    let bytes = app.as_bytes();
    if bytes.len() > 32
        || !bytes.first().is_some_and(u8::is_ascii_lowercase)
        || !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        || socket.as_os_str() != apps.join(app).join("nsoe.sock").as_os_str()
    {
        return Err(invalid("SSDB endpoint is not canonical"));
    }
    private(&apps, true)?;
    private(parent, true)?;
    match fs::symlink_metadata(socket) {
        Ok(meta) if meta.file_type().is_socket() => Ok(()),
        Ok(_) => Err(invalid("managed SSDB endpoint is not a socket")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

// Never unlink an occupied managed endpoint to make room for a child.
pub(crate) fn require_absent_endpoint(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
        Ok(_) => Err(invalid("managed endpoint path is already occupied")),
    }
}

pub(crate) fn require_ssdb_endpoints_absent(deployment: &Path) -> io::Result<()> {
    let apps = private(&deployment.join("apps"), true)?;
    for entry in fs::read_dir(apps)? {
        let app = private(&entry?.path(), true)?;
        require_absent_endpoint(&app.join("nsoe.sock"))?;
    }
    Ok(())
}

// Provisioning allows a missing socket. A live canary does not, and
// should not report success against a replaced endpoint.
fn managed_socket_identity(deployment: &Path, socket: &Path) -> Option<(u64, u64)> {
    check_managed_socket(deployment, socket).ok()?;
    let info = fs::symlink_metadata(socket).ok()?;
    if !info.file_type().is_socket() || info.uid() != rustix::process::geteuid().as_raw() {
        return None;
    }
    Some((info.dev(), info.ino()))
}

fn read_via_current_ssdb_socket<T>(
    deployment: &Path,
    socket: &Path,
    read: impl FnOnce() -> Result<T, horizon_store::Error>,
) -> Result<T, horizon_store::Error> {
    let before = managed_socket_identity(deployment, socket).ok_or(horizon_store::Error::Scope)?;
    let result = read()?;
    if managed_socket_identity(deployment, socket) != Some(before) {
        return Err(horizon_store::Error::Scope);
    }
    Ok(result)
}

/// Explicit scope for native collector qualification. Only the engine's own
/// enrollment file and a separate private collector working directory are
/// accepted. This is not an attestation of independent OS-user custody.
pub struct NativeLabPaths {
    deployment: PathBuf,
    enrollment: PathBuf,
    collector_state: PathBuf,
    socket: PathBuf,
}

impl NativeLabPaths {
    pub fn open(deployment: &Path, enrollment: &Path, collector_state: &Path) -> io::Result<Self> {
        let deployment = private(deployment, true)?;
        let enrollment = private(enrollment, false)?;
        let collector_state = crate::collector_package::collector_state(collector_state)?;
        if enrollment.file_name() != Some(std::ffi::OsStr::new("connection"))
            || collector_state.starts_with(&deployment)
            || deployment.starts_with(&collector_state)
        {
            return Err(invalid(
                "native lab needs a canonical enrollment and separate state",
            ));
        }
        let socket = enrollment.with_file_name("nsoe.sock");
        check_managed_socket(&deployment, &socket)?;
        Ok(Self {
            deployment,
            enrollment,
            collector_state,
            socket,
        })
    }

    pub fn checked_enrollment(&self) -> io::Result<&Path> {
        private(&self.deployment, true)?;
        private(&self.enrollment, false)?;
        check_managed_enrollment(&self.deployment, &self.enrollment)?;
        Ok(&self.enrollment)
    }

    /// Compare the real parsed client socket, not a second read of the
    /// descriptor from which the client was opened.
    pub fn check_opened_socket(&self, socket: &Path) -> io::Result<()> {
        self.checked_enrollment()?;
        check_managed_socket(&self.deployment, socket)?;
        if socket.as_os_str() != self.socket.as_os_str() {
            return Err(invalid("native lab endpoint does not match its enrollment"));
        }
        Ok(())
    }

    pub fn checked_collector_state(&self) -> io::Result<&Path> {
        crate::collector_package::collector_state(&self.collector_state)?;
        Ok(&self.collector_state)
    }
}

#[derive(Debug)]
pub enum SsdbProbeError {
    Supervisor(supervisor::Error),
    Native(horizon_store::Error),
}

pub struct Ssdb {
    binary: PackageBinary,
    state: PathBuf,
    invocation: Option<Instance>,
    stop_helper: StopHelper,
}

impl Ssdb {
    /// State must be a confirmed exclusive, previously provisioned SSDB dir.
    /// This adapter does not initialize, migrate, alter or delete it.
    pub fn new(binary: PackageBinary, state: &Path) -> io::Result<Self> {
        if binary.role != PackageRole::Ssdb {
            return Err(invalid("package was not signed for the SSDB role"));
        }
        Ok(Self {
            binary,
            state: private(state, true)?,
            invocation: None,
            stop_helper: StopHelper::default(),
        })
    }

    pub(crate) fn check_launch_paths(&self) -> io::Result<()> {
        require_ssdb_endpoints_absent(&self.state)
    }

    pub fn start(
        &mut self,
        supervisor: &mut Supervisor,
        now_ms: u64,
    ) -> Result<Instance, supervisor::Error> {
        if self.stop_helper_pending() {
            return Err(supervisor::Error::NotAllowed);
        }
        require_ssdb_endpoints_absent(&self.state).map_err(|_| supervisor::Error::NotAllowed)?;
        let instance = supervisor.start_owned(Component::Ssdb, now_ms, |_, instance| {
            self.command(instance, "serve")?.spawn()
        })?;
        self.invocation = Some(instance);
        Ok(instance)
    }

    /// The operator provisions the canary for this exclusive engine state.
    /// A failed native refresh cannot leave a previously ready engine cached.
    pub fn probe_readiness(
        &self,
        supervisor: &mut Supervisor,
        instance: Instance,
        measured_at_ms: u64,
        canary: &NativeCanary,
    ) -> Result<(), SsdbProbeError> {
        if self.invocation != Some(instance) {
            return Err(SsdbProbeError::Supervisor(supervisor::Error::StaleInstance));
        }
        supervisor
            .begin_probe(Component::Ssdb, instance, measured_at_ms)
            .map_err(SsdbProbeError::Supervisor)?;
        let evidence =
            read_via_current_ssdb_socket(&self.state, canary.store.socket_path(), || {
                canary.probe()
            })
            .map_err(SsdbProbeError::Native)?;
        supervisor
            .record_probe(
                Component::Ssdb,
                Probe {
                    instance,
                    measured_at_ms,
                    evidence,
                },
            )
            .map_err(SsdbProbeError::Supervisor)
    }

    /// Requests the canonical stop marker only for the same operator-owned
    /// state/invocation. Exit zero means the marker command completed, not
    /// that the engine stopped. The supervisor reaps the actual child.
    pub fn request_stop(
        &mut self,
        supervisor: &mut Supervisor,
        instance: Instance,
        now_ms: u64,
    ) -> Result<(), supervisor::Error> {
        if self.invocation != Some(instance) {
            return Err(supervisor::Error::StaleInstance);
        }
        supervisor.request_stop(Component::Ssdb, instance, now_ms, |_| {
            let command = self.command(instance, "stop")?;
            self.stop_helper.run(command, STOP_DEADLINE)
        })
    }

    pub(crate) fn stop_helper_pending(&mut self) -> bool {
        self.stop_helper.pending()
    }

    fn command(&self, instance: Instance, verb: &'static str) -> io::Result<Command> {
        let state = private(&self.state, true)?;
        let mut command = self.binary.command(instance, &state)?;
        command.arg(verb).arg(state);
        Ok(command)
    }
}

#[derive(Default)]
struct StopHelper {
    child: Option<Child>,
}

impl StopHelper {
    fn observe(&mut self) -> io::Result<Option<ExitStatus>> {
        let status = self
            .child
            .as_mut()
            .map(Child::try_wait)
            .transpose()?
            .flatten();
        if status.is_some() {
            self.child = None;
        }
        Ok(status)
    }

    fn pending(&mut self) -> bool {
        self.observe().is_err() || self.child.is_some()
    }

    fn run(&mut self, mut command: Command, budget: Duration) -> io::Result<()> {
        if self.child.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "prior SSDB stop helper has not been observed",
            ));
        }
        self.child = Some(command.spawn()?);
        let started = Instant::now();
        loop {
            if let Some(status) = self.observe()? {
                return if status.success() {
                    Ok(())
                } else {
                    Err(io::Error::other("SSDB stop command failed"))
                };
            }
            if started.elapsed() >= budget {
                // Only request interruption of the owned control helper;
                // never block on its exit or signal the managed SSDB process.
                if let Some(child) = &mut self.child {
                    let _ = child.kill();
                }
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "SSDB stop outcome unknown",
                ));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for StopHelper {
    fn drop(&mut self) {
        let _ = self.observe();
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct NativeCanaryView {
    socket: PathBuf,
    membership: bool,
    key: ServiceKey,
    revision: i64,
    manifest: Manifest,
}

/// Continuity of the expected row and its exact already-bound enrollment.
#[derive(Clone, Eq, PartialEq)]
pub(crate) struct NativeCanaryBinding {
    expected: NativeCanaryView,
    custody: horizon_store::CatalogueCustodyWitness,
}

/// Explicitly provisioned private catalogue canary. Exact value checked via
/// two native requests. Parsing an enrollment or probing a TCP port is not ready.
pub struct NativeCanary {
    store: Store,
    key: ServiceKey,
    expected_revision: i64,
    expected_manifest: Manifest,
}

impl NativeCanary {
    pub fn new(
        store: Store,
        key: ServiceKey,
        expected_revision: i64,
        expected_manifest: Manifest,
    ) -> Result<Self, horizon_store::Error> {
        if expected_revision <= 0 {
            return Err(horizon_store::Error::InvalidManifest);
        }
        Ok(Self {
            store,
            key,
            expected_revision,
            expected_manifest,
        })
    }

    pub(crate) fn binding(&self) -> NativeCanaryBinding {
        NativeCanaryBinding {
            expected: NativeCanaryView {
                socket: self.store.socket_path().to_owned(),
                membership: self.store.uses_membership_layout(),
                key: self.key.clone(),
                revision: self.expected_revision,
                manifest: self.expected_manifest.clone(),
            },
            custody: self.store.bound_catalogue_custody(),
        }
    }

    pub(crate) fn tenant(&self) -> &horizon_core::catalogue::Name {
        &self.key.app.zone.tenant
    }

    pub fn probe(&self) -> Result<Evidence, horizon_store::Error> {
        let [locate, read] = fresh_ids().map_err(|_| horizon_store::Error::Unavailable)?;
        let data = self
            .store
            .read(locate, read, &self.key)?
            .ok_or(horizon_store::Error::Rejected)?;
        if data.revision() != self.expected_revision
            || data.manifest() != Some(&self.expected_manifest)
        {
            return Err(horizon_store::Error::UnexpectedReply);
        }
        Ok(Evidence::Ssdb {
            native_round_trip: true,
        })
    }
}

/// Arcum Auth must be a private standalone process. The pinned server's
/// cleartext listener is loopback-only; the authorized TLS front door is
/// responsible for private trust and is not installed by this adapter.
pub struct Auth {
    binary: PackageBinary,
    state: PathBuf,
    connection: PathBuf,
    ssdb_state: PathBuf,
    bind: SocketAddrV4,
    trust_domain: String,
    invocation: Option<Instance>,
}

pub struct AuthReadiness<'a> {
    pub client: &'a Client,
    pub token: &'a str,
    pub principal: &'a Name,
    pub key: &'a ServiceKey,
    pub proofs: Proofs<'a>,
}

#[derive(Debug)]
pub enum AuthProbeError {
    Supervisor(supervisor::Error),
    WrongTrustDomain,
    WrongCanaryTenant,
    Enrollment(io::Error),
    Auth(Denial),
}

impl Auth {
    pub fn new(
        binary: PackageBinary,
        state: &Path,
        connection: &Path,
        ssdb_state: &Path,
        bind: SocketAddrV4,
        trust_domain: &str,
    ) -> io::Result<Self> {
        if binary.role != PackageRole::Auth {
            return Err(invalid("package was not signed for the Auth role"));
        }
        validate_auth_network(bind, trust_domain)?;
        let state = private(state, true)?;
        let connection = private(connection, false)?;
        if connection.starts_with(&state) || connection.to_str().is_none() {
            return Err(invalid(
                "Auth's private SSDB enrollment must be separate and Unicode",
            ));
        }
        let ssdb_state = private(ssdb_state, true)?;
        if state.starts_with(&ssdb_state) || ssdb_state.starts_with(&state) {
            return Err(invalid("Auth and SSDB state must be separate"));
        }
        check_auth_enrollment(&ssdb_state, &connection)?;
        Ok(Self {
            binary,
            state,
            connection,
            ssdb_state,
            bind,
            trust_domain: trust_domain.to_owned(),
            invocation: None,
        })
    }

    /// Only launch from the operator-controlled supervisor after native SSDB
    /// readiness. Auth's authoritative store failure must abort process startup.
    /// The pinned CLI lacks a qualified graceful shutdown adapter; the
    /// separate termination operation does not offer a graceful drain.
    pub fn start(
        &mut self,
        supervisor: &mut Supervisor,
        now_ms: u64,
    ) -> Result<Instance, supervisor::Error> {
        self.require_workload_endpoint_absent()
            .map_err(|_| supervisor::Error::NotAllowed)?;
        let instance = supervisor.start_owned(Component::Auth, now_ms, |_, instance| {
            self.command(instance)?.spawn()
        })?;
        self.invocation = Some(instance);
        Ok(instance)
    }

    /// The TLS origin and subject must be operator-provisioned to reach this
    /// exact child, never selected by a request. Supply a dedicated scoped
    /// canary token, not an administrator credential.
    pub fn probe_readiness(
        &self,
        supervisor: &mut Supervisor,
        instance: Instance,
        measured_at_ms: u64,
        canary: AuthReadiness<'_>,
    ) -> Result<(), AuthProbeError> {
        if self.invocation != Some(instance) {
            return Err(AuthProbeError::Supervisor(supervisor::Error::StaleInstance));
        }
        supervisor
            .begin_probe(Component::Auth, instance, measured_at_ms)
            .map_err(AuthProbeError::Supervisor)?;
        if self.trust_domain != canary.client.trust_domain().as_str() {
            return Err(AuthProbeError::WrongTrustDomain);
        }
        let decision = self.with_current_enrollment(|| {
            canary
                .client
                .check_readiness_canary(canary.token, canary.principal, canary.key, canary.proofs)
                .map_err(AuthProbeError::Auth)
        })?;
        if !decision.is_unexpired() {
            return Err(AuthProbeError::Auth(Denial::Expired));
        }
        let valid_until = decision
            .valid_until()
            .ok_or(AuthProbeError::Auth(Denial::Expired))?;
        let issuer_deadline = decision
            .monotonic_deadline()
            .ok_or(AuthProbeError::Auth(Denial::Expired))?;
        supervisor
            .record_authorized_probe_until(
                Component::Auth,
                Probe {
                    instance,
                    measured_at_ms,
                    evidence: Evidence::Auth {
                        bootstrapped: true,
                        normal: true,
                        native_store_round_trip: true,
                    },
                },
                valid_until,
                issuer_deadline,
            )
            .map_err(AuthProbeError::Supervisor)
    }

    /// Operator-requested SIGTERM to the same owned Auth process, only after
    /// its dependents actually stop. Success means no more than a signal
    /// request or an already exited child. This is not a graceful drain.
    pub fn request_termination(
        &self,
        supervisor: &mut Supervisor,
        instance: Instance,
        now_ms: u64,
    ) -> Result<(), supervisor::Error> {
        if self.invocation != Some(instance) {
            return Err(supervisor::Error::StaleInstance);
        }
        supervisor.request_stop(Component::Auth, instance, now_ms, terminate_owned)
    }

    pub(crate) fn validate_launch_enrollments(&self, canary: &NativeCanary) -> io::Result<()> {
        self.checked_connection()?;
        self.check_ssdb_canary(canary)?;
        let catalogue = canary.store.socket_path().with_file_name("connection");
        check_managed_enrollment(&self.ssdb_state, &catalogue)?;
        horizon_store::validate_private_enrollment(&catalogue)
            .map_err(|_| invalid("catalogue canary requires a current private enrollment"))?;
        Ok(())
    }

    /// The catalogue canary must use its own private SSDB application,
    /// inside the same managed engine but never the Auth enrollment.
    pub(crate) fn check_ssdb_canary(&self, canary: &NativeCanary) -> io::Result<()> {
        let socket = canary.store.socket_path();
        check_managed_socket(&self.ssdb_state, socket)?;
        if socket == self.connection.with_file_name("nsoe.sock") {
            return Err(invalid(
                "SSDB and Auth canaries must not share an enrollment",
            ));
        }
        Ok(())
    }

    fn checked_connection(&self) -> io::Result<PathBuf> {
        let connection = private(&self.connection, false)?;
        private(&self.ssdb_state, true)?;
        check_auth_enrollment(&self.ssdb_state, &connection)?;
        Ok(connection)
    }

    fn with_current_enrollment<T>(
        &self,
        read: impl FnOnce() -> Result<T, AuthProbeError>,
    ) -> Result<T, AuthProbeError> {
        let before = self
            .enrollment_metadata()
            .map_err(AuthProbeError::Enrollment)?;
        let result = read()?;
        let after = self
            .enrollment_metadata()
            .map_err(AuthProbeError::Enrollment)?;
        if before != after {
            return Err(AuthProbeError::Enrollment(invalid(
                "managed Auth enrollment changed during readiness check",
            )));
        }
        Ok(result)
    }

    fn enrollment_metadata(&self) -> io::Result<[FileChange; 2]> {
        let connection = self.checked_connection()?;
        Ok([
            FileChange::read(&connection)?,
            FileChange::read(&connection.with_file_name("seed"))?,
        ])
    }

    pub(crate) fn require_workload_endpoint_absent(&self) -> io::Result<()> {
        let state = private(&self.state, true)?;
        require_absent_endpoint(&state.join("workload.sock"))
    }

    fn command(&self, instance: Instance) -> io::Result<Command> {
        self.require_workload_endpoint_absent()?;
        let state = private(&self.state, true)?;
        let connection = self.checked_connection()?;
        let mut command = self.binary.command(instance, &state)?;
        command
            .env("ARCUM_DATA", &state)
            .env("ARCUM_SSDB_CONNECTION", connection)
            .env("ARCUM_BIND", self.bind.to_string())
            .env("ARCUM_TRUST_DOMAIN", &self.trust_domain)
            .env("ARCUM_ISSUER", format!("https://{}", self.trust_domain))
            .env("ARCUM_WORKLOAD_SOCKET", state.join("workload.sock"));
        Ok(command)
    }
}

// Detect ordinary replacement or rewrite without exposing credential
// bytes. This is an observation, not an atomic lock on the files.
#[derive(Eq, PartialEq)]
struct FileChange {
    device: u64,
    inode: u64,
    length: u64,
    changed_seconds: i64,
    changed_nanos: i64,
}

impl FileChange {
    fn read(path: &Path) -> io::Result<Self> {
        let md = fs::symlink_metadata(private(path, false)?)?;
        Ok(Self {
            device: md.dev(),
            inode: md.ino(),
            length: md.len(),
            changed_seconds: md.ctime(),
            changed_nanos: md.ctime_nsec(),
        })
    }
}

pub(crate) fn check_auth_enrollment(ssdb_state: &Path, connection: &Path) -> io::Result<()> {
    check_managed_enrollment(ssdb_state, connection)?;
    horizon_store::validate_private_enrollment(connection)
        .map_err(|_| invalid("Auth requires a valid private SSDB enrollment"))
}

pub(crate) fn check_managed_enrollment(ssdb_state: &Path, connection: &Path) -> io::Result<()> {
    if connection.file_name() != Some(std::ffi::OsStr::new("connection")) {
        return Err(invalid(
            "SSDB enrollment must use the engine's exact descriptor path",
        ));
    }
    let expected_socket = connection.with_file_name("nsoe.sock");
    let expected_seed = connection.with_file_name("seed");
    check_managed_socket(ssdb_state, &expected_socket)?;
    let length = fs::symlink_metadata(private(connection, false)?)?.len();
    if !(1..=MAX_MANAGED_DESCRIPTOR).contains(&length) {
        return Err(invalid("managed SSDB descriptor length is out of policy"));
    }
    let (socket, seed) = horizon_store::private_enrollment_paths(connection)
        .map_err(|_| invalid("invalid private SSDB enrollment descriptor"))?;
    if socket.as_os_str() != expected_socket.as_os_str()
        || seed.as_os_str() != expected_seed.as_os_str()
    {
        return Err(invalid(
            "SSDB descriptor references another application or state",
        ));
    }
    if fs::symlink_metadata(private(&seed, false)?)?.len() != NATIVE_SEED_BYTES {
        return Err(invalid("managed SSDB seed has the wrong length"));
    }
    Ok(())
}

/// Signal an exclusive child, not an externally supplied PID. Opening the
/// pidfd and rechecking the owned unreaped child prevents PID substitution.
/// There is deliberately no numeric-PID, process-group, or SIGKILL fallback.
pub(crate) fn terminate_owned(child: &mut std::process::Child) -> io::Result<()> {
    use rustix::process::{pidfd_open, pidfd_send_signal, Pid, PidfdFlags, Signal};
    if child.try_wait()?.is_some() {
        return Ok(());
    }
    let raw = i32::try_from(child.id()).map_err(|_| invalid("invalid owned child id"))?;
    let pid = Pid::from_raw(raw).ok_or_else(|| invalid("missing owned child id"))?;
    let handle = pidfd_open(pid, PidfdFlags::empty())?;
    if child.try_wait()?.is_none() {
        pidfd_send_signal(&handle, Signal::TERM)?;
    }
    Ok(())
}

pub(crate) fn validate_auth_network(bind: SocketAddrV4, trust_domain: &str) -> io::Result<()> {
    use std::net::Ipv4Addr;
    if *bind.ip() != Ipv4Addr::LOCALHOST
        || bind.port() == 0
        || trust_domain.len() > 128
        || trust_domain.split('.').any(|s| {
            s.is_empty()
                || s.len() > 63
                || s.starts_with('-')
                || s.ends_with('-')
                || !s
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
    {
        return Err(invalid(
            "Auth must have an exact loopback bind and a trusted DNS name",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn canary_binding_distinguishes_expected_data_and_enrollment() {
        use horizon_core::{
            advisory::OperationName,
            catalogue::{AppKey, Protocol, ZoneKey},
        };
        let name = |s| Name::parse(s).unwrap();
        let old = NativeCanaryView {
            socket: "/lab/state/apps/catalogue/nsoe.sock".into(),
            membership: false,
            key: ServiceKey {
                app: AppKey {
                    zone: ZoneKey {
                        tenant: name("t"),
                        zone: name("z"),
                    },
                    app: name("catalogue"),
                    deployment: name("first"),
                },
                service: name("canary"),
            },
            revision: 4,
            manifest: Manifest {
                protocol: Protocol::Http,
                operations: [OperationName::parse("GET /probe").unwrap()].into(),
                max_payload_bytes: 64,
            },
        };
        assert_eq!(old, old.clone());
        let mut next = old.clone();
        next.revision += 1;
        assert_ne!(old, next);
        let mut next = old.clone();
        next.socket.set_file_name("other.sock");
        assert_ne!(old, next);
        let mut next = old.clone();
        next.membership = true;
        assert_ne!(old, next);
        let mut next = old.clone();
        next.manifest.max_payload_bytes *= 2;
        assert_ne!(old, next);
        let mut next = old.clone();
        next.key.service = name("other");
        assert_ne!(old, next);
    }

    use super::*;
    use std::num::NonZeroU128;
    fn system_fixture() -> (PathBuf, [u8; 32]) {
        let path = Path::new("/usr/bin/true").canonicalize().unwrap();
        let digest = Sha256::digest(fs::read(&path).unwrap()).into();
        (path, digest)
    }

    #[test]
    fn protected_binary_runs_by_verified_handle_and_rejects_wrong_digest() {
        let (path, digest) = system_fixture();
        let (manifest, signature, key) = crate::release::fixture_release(1, digest, [7; 32]);
        let release = VerifiedRelease::verify(&manifest, &signature, &key, 1).unwrap();
        assert!(PackageBinary::open(&path, &release, PackageRole::Auth).is_err());
        assert!(PackageBinary::open(Path::new("true"), &release, PackageRole::Ssdb).is_err());
        let protected = path.ancestors().all(|p| {
            let m = fs::symlink_metadata(p).unwrap();
            m.uid() == 0 && m.mode() & 0o022 == 0
        });
        // Managed cloud images remap system ownership. Assert that policy
        // remains restrictive, then test the descriptor algorithm separately.
        assert_eq!(
            PackageBinary::open(&path, &release, PackageRole::Ssdb).is_ok(),
            protected
        );
        let handle = |role| {
            PackageBinary::verify_handle(File::open(&path).unwrap(), release.digest(role), role)
        };
        assert!(handle(PackageRole::Auth).is_err());
        let verified = handle(PackageRole::Ssdb).unwrap();
        let mut instance = Instance {
            digest,
            run_id: NonZeroU128::MIN,
        };
        let mut cmd = verified.command(instance, Path::new("/")).unwrap();
        assert_eq!(cmd.get_envs().count(), 0);
        assert!(cmd.status().unwrap().success());
        instance.digest = [8; 32];
        assert!(verified.command(instance, Path::new("/")).is_err());
    }

    #[test]
    fn ssdb_verbs_are_fixed_and_auth_absent_or_insecure_enrollment_is_denied() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "hz-component-{}",
            u128::from_ne_bytes(super::fresh_ids().unwrap()[0])
        ));
        fs::create_dir(&dir).unwrap();
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(dir.clone());
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let (path, digest) = system_fixture();
        let binary =
            |role| PackageBinary::verify_handle(File::open(&path).unwrap(), digest, role).unwrap();
        assert!(Ssdb::new(binary(PackageRole::Auth), &dir).is_err());
        let ssdb = Ssdb::new(binary(PackageRole::Ssdb), &dir).unwrap();
        let instance = Instance {
            digest,
            run_id: NonZeroU128::MIN,
        };
        for verb in ["serve", "stop"] {
            let cmd = ssdb.command(instance, verb).unwrap();
            let args: Vec<_> = cmd.get_args().collect();
            assert_eq!(args, [std::ffi::OsStr::new(verb), dir.as_os_str()]);
            assert_eq!(cmd.get_current_dir(), Some(dir.as_path()));
        }
        let auth_data = dir.join("auth-data");
        fs::create_dir(&auth_data).unwrap();
        fs::set_permissions(&auth_data, fs::Permissions::from_mode(0o700)).unwrap();
        let connection = dir.join("connection");
        let ssdb_state = dir.join("ssdb-data");
        fs::create_dir(&ssdb_state).unwrap();
        fs::set_permissions(&ssdb_state, fs::Permissions::from_mode(0o700)).unwrap();
        let bind = "127.0.0.1:8080".parse().unwrap();
        assert!(Auth::new(
            binary(PackageRole::Auth),
            &auth_data,
            &connection,
            &ssdb_state,
            bind,
            "arcum.local"
        )
        .is_err());
        fs::write(&connection, b"malformed test descriptor").unwrap();
        fs::set_permissions(&connection, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(Auth::new(
            binary(PackageRole::Auth),
            &auth_data,
            &connection,
            &ssdb_state,
            bind,
            "arcum.local"
        )
        .is_err());
        fs::set_permissions(&connection, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(Auth::new(
            binary(PackageRole::Auth),
            &auth_data,
            &connection,
            &ssdb_state,
            bind,
            "arcum.local"
        )
        .is_err());
    }

    #[test]
    #[ignore = "requires disposable connection files created by the pinned SSDB engine"]
    fn native_descriptor_auth_launch_environment() {
        let state = PathBuf::from(std::env::var_os("HZ_AUTH_FIXTURE_STATE").unwrap());
        let private = PathBuf::from(std::env::var_os("HZ_AUTH_FIXTURE_CONNECTION").unwrap());
        let public = PathBuf::from(std::env::var_os("HZ_AUTH_FIXTURE_PUBLIC").unwrap());
        let sibling = PathBuf::from(std::env::var_os("HZ_AUTH_FIXTURE_SIBLING").unwrap());
        let ssdb_state = private.ancestors().nth(3).unwrap();
        let (p, digest) = system_fixture();
        let bind = "127.0.0.1:18080".parse().unwrap();
        let binary =
            |role| PackageBinary::verify_handle(File::open(&p).unwrap(), digest, role).unwrap();
        assert!(Auth::new(
            binary(PackageRole::Ssdb),
            &state,
            &private,
            ssdb_state,
            bind,
            "arcum.local"
        )
        .is_err());
        assert!(Auth::new(
            binary(PackageRole::Auth),
            &state,
            &public,
            ssdb_state,
            bind,
            "arcum.local"
        )
        .is_err());
        let auth = Auth::new(
            binary(PackageRole::Auth),
            &state,
            &private,
            ssdb_state,
            bind,
            "arcum.local",
        )
        .unwrap();
        // Both packages would be valid native catalogue clients in
        // isolation. Central must still separate the two app enrollments.
        use horizon_core::catalogue::{AppKey, Protocol, ZoneKey};
        let name = |s| Name::parse(s).unwrap();
        let witness = || {
            crate::deployment::NativeProvisioning {
                ssdb: ssdb_state,
                auth: &state,
                auth_enrollment: &private,
                catalogue_enrollment: &sibling,
                tenant: name("lab"),
                layout: crate::deployment::NativeCatalogueLayout::Classic,
            }
            .catalogue_witness()
        };
        let exact = witness().unwrap();
        assert_eq!(exact.tenant, name("lab"));
        assert_eq!(
            exact.schema,
            horizon_store::catalogue_schema_witness(&sibling, false).unwrap()
        );
        assert!(exact.schema.table_id > 0 && exact.schema.revision > 0);
        assert_eq!(exact.schema.columns, 6);
        let archive = PathBuf::from(std::env::var_os("HZ_BACKUP_FIXTURE").unwrap());
        let restored = PathBuf::from(std::env::var_os("HZ_BACKUP_RESTORED").unwrap());
        let pin = crate::backup_preflight::BackupPin {
            bytes: std::env::var("HZ_BACKUP_BYTES").unwrap().parse().unwrap(),
            sha256: crate::operator_plan::hex32(&std::env::var("HZ_BACKUP_SHA").unwrap()).unwrap(),
        };
        assert_eq!(
            crate::backup_preflight::verify_private_backup(&archive, pin)
                .unwrap()
                .pin(),
            pin
        );
        let restored_schema = horizon_store::catalogue_schema_witness(&restored, false).unwrap();
        assert_eq!(restored_schema.columns, exact.schema.columns);
        assert_ne!(restored, sibling);
        assert!(!restored.with_file_name("nsoe.sock").exists());
        assert!(restored_schema.table_id > 0 && restored_schema.revision > 0);
        let canary = |endpoint: &Path| {
            NativeCanary::new(
                Store::open(name("lab"), endpoint).unwrap(),
                ServiceKey {
                    app: AppKey {
                        zone: ZoneKey {
                            tenant: name("lab"),
                            zone: name("one"),
                        },
                        app: name("fixture"),
                        deployment: name("offline"),
                    },
                    service: name("canary"),
                },
                1,
                Manifest {
                    protocol: Protocol::Http,
                    operations: [horizon_core::advisory::OperationName::parse("read").unwrap()]
                        .into_iter()
                        .collect(),
                    max_payload_bytes: 32,
                },
            )
            .unwrap()
        };
        assert!(auth.check_ssdb_canary(&canary(&sibling)).is_ok());
        let admitted = canary(&sibling);
        assert!(auth.validate_launch_enrollments(&admitted).is_ok());
        let saved_sibling = fs::read(&sibling).unwrap();
        // A valid descriptor in the wrong slot is not safe current custody.
        fs::write(&sibling, fs::read(&private).unwrap()).unwrap();
        assert!(auth.validate_launch_enrollments(&admitted).is_err());
        fs::write(&sibling, saved_sibling).unwrap();
        assert!(auth.validate_launch_enrollments(&admitted).is_ok());

        assert!(auth.check_ssdb_canary(&canary(&private)).is_err());
        assert!(!sibling.with_file_name("nsoe.sock").exists());
        assert!(require_ssdb_endpoints_absent(ssdb_state).is_ok());
        let occupied = sibling.with_file_name("nsoe.sock");
        fs::write(&occupied, b"preserve me").unwrap();
        assert!(witness().is_err());
        assert!(require_ssdb_endpoints_absent(ssdb_state).is_err());
        assert_eq!(fs::read(&occupied).unwrap(), b"preserve me");
        fs::remove_file(&occupied).unwrap();
        std::os::unix::fs::symlink(ssdb_state.join("missing"), &occupied).unwrap();
        assert!(require_ssdb_endpoints_absent(ssdb_state).is_err());
        assert!(fs::symlink_metadata(&occupied).unwrap().is_symlink());
        fs::remove_file(&occupied).unwrap();
        assert!(require_ssdb_endpoints_absent(ssdb_state).is_ok());

        let absent = read_via_current_ssdb_socket(
            ssdb_state,
            &sibling.with_file_name("nsoe.sock"),
            || -> Result<(), horizon_store::Error> {
                panic!("missing socket must block live check")
            },
        );
        assert!(matches!(absent, Err(horizon_store::Error::Scope)));

        assert!(!private.with_file_name("nsoe.sock").exists());

        let i = Instance {
            digest,
            run_id: NonZeroU128::MIN,
        };
        let workload = state.join("workload.sock");
        fs::write(&workload, b"original workload owner").unwrap();
        assert!(auth.require_workload_endpoint_absent().is_err());
        assert!(auth.command(i).is_err());
        assert_eq!(fs::read(&workload).unwrap(), b"original workload owner");
        fs::remove_file(&workload).unwrap();
        let cmd = auth.command(i).unwrap();
        let env: std::collections::BTreeMap<_, _> = cmd.get_envs().collect();
        use std::ffi::OsStr;
        assert_eq!(
            env.get(OsStr::new("ARCUM_SSDB_CONNECTION")),
            Some(&Some(private.as_os_str()))
        );
        assert_eq!(
            env.get(OsStr::new("ARCUM_BIND")),
            Some(&Some(OsStr::new("127.0.0.1:18080")))
        );
        assert_eq!(
            env.get(OsStr::new("ARCUM_DATA")),
            Some(&Some(state.as_os_str()))
        );
        assert_eq!(env.len(), 6);
        assert_eq!(cmd.get_args().count(), 0);

        // Copy only within the freshly provisioned test deployment. Both
        // descriptors are native private enrollments; the sibling is refused
        // because it is not the selected application's custody boundary.
        let lab = NativeLabPaths::open(ssdb_state, &private, &state).unwrap();
        let selected_socket = private.with_file_name("nsoe.sock");
        assert!(lab.check_opened_socket(&selected_socket).is_ok());
        assert!(lab
            .check_opened_socket(&sibling.with_file_name("nsoe.sock"))
            .is_err());
        let primary_data = fs::read_to_string(&private).unwrap();
        let sibling_data = fs::read_to_string(&sibling).unwrap();
        fs::write(&private, sibling_data).unwrap();
        assert!(auth.command(i).is_err());

        let own_seed = private.with_file_name("seed");
        let sibling_seed = sibling.with_file_name("seed");
        let foreign_seed = primary_data.replace(
            &format!("key={}\n", own_seed.display()),
            &format!("key={}\n", sibling_seed.display()),
        );
        assert!(foreign_seed != primary_data);
        fs::write(&private, foreign_seed).unwrap();
        assert!(auth.command(i).is_err());
        assert!(lab.check_opened_socket(&selected_socket).is_err());

        fs::write(&private, primary_data).unwrap();
        assert!(auth.command(i).is_ok());
        assert!(lab.check_opened_socket(&selected_socket).is_ok());
    }

    #[test]
    fn held_elf_refuses_in_place_edits_but_keeps_its_inode_after_rename() {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        let (from, expected) = system_fixture();
        let root = std::env::temp_dir().join(format!(
            "hz-elf-check-{:032x}",
            u128::from_ne_bytes(fresh_ids().unwrap()[0])
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let staged = root.join("staged");
        let held = root.join("held");
        fs::copy(from, &staged).unwrap();
        fs::set_permissions(&staged, fs::Permissions::from_mode(0o700)).unwrap();
        let verified = VerifiedElf::verify_handle(File::open(&staged).unwrap(), expected).unwrap();
        fs::rename(&staged, &held).unwrap();
        fs::write(&staged, b"unrelated replacement").unwrap();
        verified.check_unchanged().unwrap();
        let f = fs::OpenOptions::new().write(true).open(&held).unwrap();
        f.set_len(f.metadata().unwrap().len() + 1).unwrap();
        assert!(verified.check_unchanged().is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    #[ignore = "requires exact independently built Auth and SSDB packages in a disposable lab"]
    fn native_descriptor_signed_package_pair() {
        use crate::release::fixture_release;

        fn package(name: &str) -> (PathBuf, [u8; 32]) {
            let path = PathBuf::from(std::env::var_os(name).unwrap());
            let mut file = File::open(&path).unwrap();
            let mut digest = Sha256::new();
            let _size = io::copy(&mut file, &mut digest).unwrap();
            (path, digest.finalize().into())
        }

        let (ssdb_path, ssdb_digest) = package("HZ_SIGNATURE_FIXTURE_SSDB_BIN");
        let (auth_path, auth_digest) = package("HZ_SIGNATURE_FIXTURE_AUTH_BIN");
        let (manifest, signature, key) = fixture_release(41, ssdb_digest, auth_digest);
        let release = VerifiedRelease::verify(&manifest, &signature, &key, 41).unwrap();
        let signed_binary = |path: &Path, role| {
            PackageBinary::verify_handle(File::open(path).unwrap(), release.digest(role), role)
        };
        assert!(signed_binary(&ssdb_path, PackageRole::Ssdb).is_ok());
        assert!(signed_binary(&auth_path, PackageRole::Auth).is_ok());
        assert!(signed_binary(&ssdb_path, PackageRole::Auth).is_err());
        assert!(signed_binary(&auth_path, PackageRole::Ssdb).is_err());

        let state = PathBuf::from(std::env::var_os("HZ_AUTH_FIXTURE_STATE").unwrap());
        let connection = PathBuf::from(std::env::var_os("HZ_AUTH_FIXTURE_CONNECTION").unwrap());
        let deployment = connection.ancestors().nth(3).unwrap();
        let staged_manifest = state.join("base.manifest");
        let staged_signature = state.join("base.signature");
        fs::write(&staged_manifest, manifest).unwrap();
        fs::write(&staged_signature, signature).unwrap();
        let paths = || crate::deployment::ReleasePaths {
            manifest: &staged_manifest,
            signature: &staged_signature,
            ssdb_binary: &ssdb_path,
            auth_binary: &auth_path,
        };
        assert_eq!(
            paths().check_staging(&key, 41).unwrap(),
            release.manifest_digest()
        );
        assert!(paths().check_staging(&key, 42).is_err());
        assert!(paths().preflight(&key, 41).is_err());
        use crate::collector_package::{check_staged_bundle, CollectorPaths, StagedBundleError};
        use crate::collector_release::unsigned_companion;
        use ring::signature::{Ed25519KeyPair, KeyPair};
        use std::os::unix::fs::PermissionsExt;
        let (fixture_elf, fixture_digest) = system_fixture();
        let collector_elf = state.join("collector-test-elf");
        fs::copy(fixture_elf, &collector_elf).unwrap();
        fs::set_permissions(&collector_elf, fs::Permissions::from_mode(0o700)).unwrap();
        let independent = Ed25519KeyPair::from_seed_unchecked(&[27; 32]).unwrap();
        let collector_key = independent.public_key().as_ref().try_into().unwrap();
        let payload = unsigned_companion(&release, &collector_key, fixture_digest).unwrap();
        let collector_manifest = state.join("collector.manifest");
        let collector_signature = state.join("collector.signature");
        fs::write(&collector_manifest, payload).unwrap();
        fs::write(&collector_signature, independent.sign(&payload).as_ref()).unwrap();
        let collector = || CollectorPaths {
            manifest: &collector_manifest,
            signature: &collector_signature,
            binary: &collector_elf,
        };
        let report = check_staged_bundle(paths(), &key, 41, collector(), &collector_key).unwrap();
        assert_eq!(report.base_manifest, release.manifest_digest());
        assert_eq!(report.companion_elf, fixture_digest);
        assert!(matches!(
            check_staged_bundle(paths(), &key, 41, collector(), &key),
            Err(StagedBundleError::Companion(_))
        ));

        let key_hex: String = key.iter().map(|byte| format!("{byte:02x}")).collect();
        let cli = std::env::var_os("HZ_STAGING_CHECK_BIN").unwrap();
        let run = |sequence: &str| {
            Command::new(&cli)
                .args(["--staging", sequence, &key_hex])
                .arg(&staged_manifest)
                .arg(&staged_signature)
                .arg(&ssdb_path)
                .arg(&auth_path)
                .output()
                .unwrap()
        };
        let ok = run("41");
        assert!(ok.status.success());
        assert!(ok.stdout.starts_with(b"SIGNED_STAGING_ONLY sequence=41 "));
        assert_eq!(run("42").status.code(), Some(1));

        let sandbox = state.join("package-sandbox");
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(&sandbox).unwrap();
        let digest = release.manifest_digest();
        let staged =
            crate::release_staging::stage_base(paths(), &sandbox, &key, 41, digest).unwrap();
        let prep = crate::release_staging::materialize_sandbox_base(
            staged.directory(),
            &sandbox,
            &key,
            41,
            digest,
        )
        .unwrap();
        let id = prep
            .directory()
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .strip_prefix("install-")
            .unwrap();
        let digest_hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
        let check_preparation = |id: &str, digest: &str| {
            Command::new(&cli)
                .arg("--sandbox-preparation-check")
                .arg(&sandbox)
                .args([id, "41", &key_hex, digest])
                .output()
                .unwrap()
        };
        let observed = check_preparation(id, &digest_hex);
        assert!(observed.status.success());
        assert!(observed
            .stdout
            .starts_with(b"SANDBOX_PREPARATION_VISIBLE sequence=41 "));
        assert!(observed
            .stdout
            .ends_with(b"; NO ADOPTION, ACTIVATION OR DURABILITY CLAIM\n"));
        let wrong = check_preparation(id, &"5a".repeat(32));
        assert_eq!(wrong.status.code(), Some(1));
        assert!(wrong.stdout.is_empty());
        assert_eq!(
            check_preparation("../current", &digest_hex).status.code(),
            Some(2)
        );
        assert!(!sandbox.join("sandbox-selection.record").exists());

        // Exercise the offline switch with the actual, independently pinned
        // binaries. Sandbox test signatures grant no service activation.
        use crate::release_staging::{place_sandbox_slot, stage_base};
        use crate::release_transition::{BasePin, RollbackPin, SandboxSelector};
        let first = place_sandbox_slot(staged.directory(), &sandbox, &key, 41, digest).unwrap();
        let installed = BasePin {
            signer: &key,
            sequence: 41,
            manifest: digest,
        };
        let (next_bytes, next_signature, _next_key) = fixture_release(42, ssdb_digest, auth_digest);
        let next_manifest_path = sandbox.join("next.manifest");
        let next_signature_path = sandbox.join("next.signature");
        fs::write(&next_manifest_path, next_bytes).unwrap();
        fs::write(&next_signature_path, next_signature).unwrap();
        let next_manifest = Sha256::digest(next_bytes).into();
        let staged_next = stage_base(
            crate::deployment::ReleasePaths {
                manifest: &next_manifest_path,
                signature: &next_signature_path,
                ..paths()
            },
            &sandbox,
            &key,
            42,
            next_manifest,
        )
        .unwrap();
        place_sandbox_slot(staged_next.directory(), &sandbox, &key, 42, next_manifest).unwrap();
        let next_pin = BasePin {
            signer: &key,
            sequence: 42,
            manifest: next_manifest,
        };
        let mut selector = SandboxSelector::open(&sandbox).unwrap();
        assert_eq!(
            selector
                .initialize_installed(installed)
                .unwrap()
                .generation(),
            1
        );
        assert_eq!(
            selector
                .select_installed(1, next_pin, None)
                .unwrap()
                .generation(),
            2
        );
        drop(selector);
        let mut selector = SandboxSelector::open(&sandbox).unwrap();
        let rollback = RollbackPin {
            current_manifest: next_manifest,
            target_manifest: digest,
            minimum_sequence: 41,
        };
        let installed_auth = first.directory().join("auth.elf");
        fs::set_permissions(&installed_auth, fs::Permissions::from_mode(0o700)).unwrap();
        let blocked = selector.select_installed(2, installed, Some(rollback));
        assert!(blocked.is_err());
        assert_eq!(selector.inspect().unwrap().generation(), 2);
        fs::set_permissions(&installed_auth, fs::Permissions::from_mode(0o500)).unwrap();
        assert_eq!(
            selector
                .select_installed(2, installed, Some(rollback))
                .unwrap()
                .generation(),
            3
        );
        assert!(selector.select_installed(3, next_pin, None).is_err());
        assert_eq!(
            selector
                .observe_selected_base()
                .unwrap()
                .release()
                .manifest_digest(),
            digest
        );
        assert!(!sandbox.join("current").exists());
        drop(selector);

        let sibling = std::env::var_os("HZ_AUTH_FIXTURE_SIBLING").unwrap();
        let installed = Command::new(&cli)
            .args(["--installed-native-check", "41", &key_hex])
            .args([&staged_manifest, &staged_signature, &ssdb_path, &auth_path])
            .arg(deployment)
            .arg(&state)
            .arg(&connection)
            .arg(sibling)
            .args(["tenant", "classic"])
            .output()
            .unwrap();
        assert_eq!(installed.status.code(), Some(1));
        assert!(installed.stdout.is_empty());
        assert!(installed.stderr.starts_with(b"INSTALLED_PREFLIGHT_REFUSED"));

        let sentinel_hex: String = collector_key
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let run_bundle = |sentinel_pin: &str, extra: bool| {
            let mut cmd = Command::new(&cli);
            cmd.args(["--bundle-staging", "41", &key_hex])
                .arg(&staged_manifest)
                .arg(&staged_signature)
                .arg(&ssdb_path)
                .arg(&auth_path)
                .arg(sentinel_pin)
                .arg(&collector_manifest)
                .arg(&collector_signature)
                .arg(&collector_elf);
            if extra {
                cmd.arg("unexpected");
            }
            cmd.output().unwrap()
        };
        let positive = run_bundle(&sentinel_hex, false);
        assert!(positive.status.success());
        assert!(positive
            .stdout
            .starts_with(b"SIGNED_BUNDLE_STAGING_ONLY sequence=41 "));
        let shared = run_bundle(&key_hex, false);
        assert_eq!(shared.status.code(), Some(1));
        assert!(shared.stdout.is_empty());
        let extra = run_bundle(&sentinel_hex, true);
        assert_eq!(extra.status.code(), Some(2));
        assert!(extra.stdout.is_empty());

        fs::write(&staged_signature, [0; 64]).unwrap();
        assert!(paths().check_staging(&key, 41).is_err());

        let staged = state.join("fixture-ssdb");
        fs::copy(&ssdb_path, &staged).unwrap();
        // A valid fixture signature never authorizes an unprivileged install.
        // This path is inside the caller-created disposable state directory.
        assert!(PackageBinary::open(&staged, &release, PackageRole::Ssdb).is_err());
        {
            use std::io::Write;
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&staged, fs::Permissions::from_mode(0o700)).unwrap();
            assert!(signed_binary(&staged, PackageRole::Ssdb).is_ok());
            let mut file = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&staged)
                .unwrap();
            file.seek(SeekFrom::End(-1)).unwrap();
            let mut byte = [0];
            file.read_exact(&mut byte).unwrap();
            file.seek(SeekFrom::End(-1)).unwrap();
            file.write_all(&[byte[0] ^ 1]).unwrap();
        }
        assert!(signed_binary(&staged, PackageRole::Ssdb).is_err());
        let ssdb = Ssdb::new(
            signed_binary(&ssdb_path, PackageRole::Ssdb).unwrap(),
            deployment,
        )
        .unwrap();
        let ssdb_cmd = ssdb
            .command(
                Instance {
                    digest: ssdb_digest,
                    run_id: NonZeroU128::MIN,
                },
                "serve",
            )
            .unwrap();
        assert_eq!(ssdb_cmd.get_current_dir(), Some(deployment));
        assert_eq!(ssdb_cmd.get_args().count(), 2);

        let auth = Auth::new(
            signed_binary(&auth_path, PackageRole::Auth).unwrap(),
            &state,
            &connection,
            deployment,
            "127.0.0.1:18080".parse().unwrap(),
            "arcum.local",
        )
        .unwrap();
        let instance = Instance {
            digest: auth_digest,
            run_id: NonZeroU128::MIN,
        };
        let auth_cmd = auth.command(instance).unwrap();
        assert_eq!(auth_cmd.get_current_dir(), Some(state.as_path()));
        assert_eq!(auth_cmd.get_args().count(), 0);
        assert!(auth_cmd.get_envs().any(|(key, value)| {
            key == "ARCUM_SSDB_CONNECTION" && value == Some(connection.as_os_str())
        }));
        assert!(auth
            .command(Instance {
                digest: ssdb_digest,
                ..instance
            })
            .is_err());
    }

    #[test]
    fn timed_out_control_helper_stays_owned_until_observed() {
        let mut helper = StopHelper::default();
        let mut process = Command::new("/bin/sleep");
        process.arg("10");
        assert_eq!(
            helper.run(process, Duration::ZERO).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert!(helper.child.is_some());
        assert_eq!(
            helper
                .run(Command::new("/dev/null"), Duration::ZERO)
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        let started = Instant::now();
        while helper.pending() {
            assert!(started.elapsed() < Duration::from_secs(2));
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(helper.child.is_none());
        // Reaping the helper is not proof the requested SSDB stop happened.
    }

    #[test]
    fn private_auth_descriptor_stays_inside_the_owned_deployment_on_launch() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        struct Fixture(PathBuf);
        impl Drop for Fixture {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        fn dir(path: &Path) {
            fs::create_dir(path).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        fn write(path: &Path, contents: impl AsRef<[u8]>) {
            fs::write(path, contents).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let dirpath = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "hz-enrollment-{}",
            u128::from_ne_bytes(fresh_ids().unwrap()[0]),
        ));
        dir(&dirpath);
        let _fixture = Fixture(dirpath.clone());
        let database = dirpath.join("db");
        let other = dirpath.join("other");
        let auth_state = dirpath.join("auth");
        let key = database.join("apps/auth/seed");
        let connection = database.join("apps/auth/connection");
        for root in [&database, &other] {
            dir(root);
            dir(&root.join("apps"));
            dir(&root.join("apps/auth"));
        }
        dir(&auth_state);
        let mut random_seed = [0u8; 32];
        getrandom::fill(&mut random_seed).unwrap();
        write(&key, random_seed);
        let primary = database.join("apps/auth/nsoe.sock");
        let secondary = other.join("apps/auth/nsoe.sock");
        let descriptor = |socket: &Path| {
            format!(
                "SSDBCONN1\nsocket={}\nuid=1000\ngid=1000\nkey={}\nreception={:032x}\nprincipal={:032x}\nread_delegation={:032x}\nwrite_delegation={:032x}\nbuilding={:032x}\nfloor={:032x}\nflat={:032x}\nepoch=1\npolicy_epoch=1\ntable=1\nrequest_bytes=4096\noutput_bytes=4096\nrecords=16\nprofile=private\n",
                socket.display(), key.display(), 1, 2, 3, 4, 5, 6, 7,
            )
        };
        write(&connection, descriptor(&primary));
        let (elf, digest) = system_fixture();
        let binary =
            PackageBinary::verify_handle(File::open(elf).unwrap(), digest, PackageRole::Auth)
                .unwrap();
        let auth = Auth::new(
            binary,
            &auth_state,
            &connection,
            &database,
            "127.0.0.1:8080".parse().unwrap(),
            "arcum.local",
        )
        .unwrap();
        let instance = Instance {
            digest,
            run_id: NonZeroU128::MIN,
        };
        assert!(auth.command(instance).is_ok()); // no process or socket opened

        let oversized = descriptor(&primary) + &"\n".repeat(MAX_MANAGED_DESCRIPTOR as usize);
        write(&connection, oversized);
        // The official parser deliberately allows blank lines. Our admission
        // rejects an oversized otherwise valid file before asking it to read.
        assert!(horizon_store::validate_private_enrollment(&connection).is_ok());
        assert_eq!(
            auth.command(instance).unwrap_err().to_string(),
            "managed SSDB descriptor length is out of policy"
        );

        write(&connection, descriptor(&primary));
        write(&key, [1u8; 33]);
        assert_eq!(
            auth.command(instance).unwrap_err().to_string(),
            "managed SSDB seed has the wrong length"
        );
        write(&key, random_seed);
        assert!(auth.command(instance).is_ok());

        assert_eq!(
            auth.with_current_enrollment(|| Ok("fixture")).unwrap(),
            "fixture"
        );
        assert!(matches!(
            auth.with_current_enrollment(|| {
                let path = key.with_file_name("replacement-seed");
                write(&path, [61u8; 32]);
                fs::rename(&path, &key).unwrap();
                assert!(auth.checked_connection().is_ok());
                Ok("same-path credential replacement")
            }),
            Err(AuthProbeError::Enrollment(_))
        ));
        write(&key, random_seed);
        assert!(matches!(
            auth.with_current_enrollment(|| {
                write(&connection, descriptor(&secondary));
                Ok("fixture read result")
            }),
            Err(AuthProbeError::Enrollment(_))
        ));
        assert!(matches!(
            auth.with_current_enrollment::<()>(|| panic!("out-of-scope enrollment reached read")),
            Err(AuthProbeError::Enrollment(_))
        ));

        write(&connection, descriptor(&secondary));
        assert!(horizon_store::validate_private_enrollment(&connection).is_ok());
        assert!(auth.command(instance).is_err());

        // A canonical-looking app link and a linked or occupied socket are
        // rejected by the same check used before SSDB canary I/O.
        symlink(other.join("apps/auth"), database.join("apps/linked")).unwrap();
        assert!(check_managed_socket(&database, &database.join("apps/linked/nsoe.sock")).is_err());
        write(&connection, descriptor(&primary));
        symlink(&secondary, &primary).unwrap();
        assert!(auth.command(instance).is_err());
        fs::remove_file(&primary).unwrap();
        write(&primary, b"not a socket");
        assert!(auth.command(instance).is_err());
    }

    #[test]
    fn native_lab_rejects_foreign_enrollments_and_state_overlap() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        struct Fixture(PathBuf);
        impl Drop for Fixture {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        fn dir(path: &Path) {
            fs::create_dir(path).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let root = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "hz-labscope-{}",
            u128::from_ne_bytes(fresh_ids().unwrap()[0]),
        ));
        dir(&root);
        let _fixture = Fixture(root.clone());
        let database = root.join("db");
        let collector = root.join("collector");
        let nested = database.join("collector");
        let enrollment = database.join("apps/sentinel/connection");
        let other = database.join("apps/second/connection");
        for path in [
            &database,
            &collector,
            &nested,
            &database.join("apps"),
            enrollment.parent().unwrap(),
            other.parent().unwrap(),
        ] {
            dir(path);
        }
        for path in [&enrollment, &other] {
            fs::write(path, b"unused path fixture").unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let scope = NativeLabPaths::open(&database, &enrollment, &collector).unwrap();
        assert_eq!(scope.checked_collector_state().unwrap(), collector);
        fs::set_permissions(&collector, fs::Permissions::from_mode(0o750)).unwrap();
        assert!(scope.checked_collector_state().is_err());
        fs::set_permissions(&collector, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(scope.checked_enrollment().is_err());
        assert!(scope
            .check_opened_socket(&enrollment.with_file_name("nsoe.sock"))
            .is_err());
        assert!(scope
            .check_opened_socket(&other.with_file_name("nsoe.sock"))
            .is_err());
        assert!(NativeLabPaths::open(&database, &enrollment, &nested).is_err());
        assert!(NativeLabPaths::open(&database, &enrollment, &root).is_err());
        assert!(NativeLabPaths::open(&collector, &enrollment, &database).is_err());
        fs::remove_dir(&collector).unwrap();
        symlink(&nested, &collector).unwrap();
        assert!(scope.checked_collector_state().is_err());
    }

    #[test]
    fn auth_network_prevents_public_or_ambiguous_bindings() {
        for allowed in ["127.0.0.1:8080", "127.0.0.1:4433"] {
            assert!(validate_auth_network(allowed.parse().unwrap(), "arcum.local").is_ok());
        }
        for denied in ["0.0.0.0:8080", "127.0.0.2:8080", "127.0.0.1:0"] {
            assert!(validate_auth_network(denied.parse().unwrap(), "arcum.local").is_err());
        }
        for denied in [
            "", "foo..bar", "x:443", ".example", "x/y", "-x.local", "x.local.",
        ] {
            assert!(validate_auth_network("127.0.0.1:8080".parse().unwrap(), denied).is_err());
        }
    }
}
