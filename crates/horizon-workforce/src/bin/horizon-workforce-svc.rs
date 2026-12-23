#![forbid(unsafe_code)]
//! Loopback-only Arcum Horizon Workforce HTTP service (LAB).
//!
//! Reuses horizon-core::workforce, horizon-workforce, mh-release and
//! horizon-store::worker_approval backed by a dedicated private SSDB daemon.
//! No worker execution/dispatch path exists in the Rust engine; this service
//! exposes only what the engine genuinely supports: live worker listing,
//! signed approval admission, revocation, signed heartbeat recording, and
//! live eligibility assessment.
//!
//! AI work, NOT RELEASE, not independently reviewed by a human specialist.

use horizon_auth::{Client, WorkforceAction};
use horizon_core::{
    catalogue::{AppKey, Family, Name, Rank, WorkerDefinition, WorkerTypeKey, Zone, ZoneKey},
    planes::DeploymentPlanes,
    workforce::{assess, heartbeat_current, Approval, Denial, Observation, Scope, Worker, Workload},
};
use horizon_store::worker_approval::{
    worker::{Entry as WorkerEntry, Report as HeartbeatReport},
    Fence, Registry,
};
use horizon_workforce::{
    commitment, heartbeat,
    service_auth::{authorize_mutation, screen_audience, MutationTicket},
    signing_payload, Authority, Budget, Error as WfError, OwnerRecord,
};
use mh_release::{verify_signed, ReleaseSigner, SignedRelease};
use ring::{
    digest::{digest, SHA256},
    rand::{SecureRandom, SystemRandom},
    signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{IpAddr, SocketAddr, TcpListener, TcpStream},
    num::NonZeroU64,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const AI_LABEL: &str = "AI work, NOT RELEASE, not independently reviewed by a human specialist.";
const TENANT: &str = "owner";
const ZONE_NAME: &str = "lab";
const APP_NAME: &str = "arcum-zero";
const DEPLOYMENT_NAME: &str = "era";
const ZERO_ID: &str = "zero-era";
const MINI_ID: &str = "mini-era";
const PRINCIPAL_NAME: &str = "zero-portal";

const LOCAL_LIMIT: Budget = Budget {
    concurrent: 3,
    wall_ms: 30_000,
    memory_bytes: 256 * 1024 * 1024,
    output_bytes: 4 * 1024 * 1024,
};

struct Config {
    bind: SocketAddr,
    state_dir: PathBuf,
    token_file: PathBuf,
    ssdb_bin: PathBuf,
    auth_origin: Option<String>,
    auth_trust_domain: Option<String>,
    auth_ca: Option<PathBuf>,
}

struct AuthHold {
    planes: DeploymentPlanes,
    client: Option<Client>,
}

fn parse_args() -> Result<Config, String> {
    let args: Vec<String> = std::env::args().collect();
    let mut bind: Option<String> = None;
    let mut state_dir: Option<PathBuf> = None;
    let mut token_file: Option<PathBuf> = None;
    let mut ssdb_bin: Option<PathBuf> = None;
    let mut auth_origin: Option<String> = None;
    let mut auth_trust_domain: Option<String> = None;
    let mut auth_ca: Option<PathBuf> = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--bind" => {
                i += 1;
                bind = args.get(i).cloned();
            }
            "--state" => {
                i += 1;
                state_dir = args.get(i).map(PathBuf::from);
            }
            "--token-file" => {
                i += 1;
                token_file = args.get(i).map(PathBuf::from);
            }
            "--ssdb-bin" => {
                i += 1;
                ssdb_bin = args.get(i).map(PathBuf::from);
            }
            "--auth-origin" => {
                i += 1;
                auth_origin = args.get(i).cloned();
            }
            "--auth-trust-domain" => {
                i += 1;
                auth_trust_domain = args.get(i).cloned();
            }
            "--auth-ca" => {
                i += 1;
                auth_ca = args.get(i).map(PathBuf::from);
            }
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }
    let bind_str = bind.unwrap_or_else(|| "127.0.0.1:18775".into());
    let addr = parse_loopback_bind(&bind_str)?;
    Ok(Config {
        bind: addr,
        state_dir: state_dir.ok_or("missing --state")?,
        token_file: token_file.ok_or("missing --token-file")?,
        ssdb_bin: ssdb_bin.ok_or("missing --ssdb-bin")?,
        auth_origin,
        auth_trust_domain,
        auth_ca,
    })
}

fn parse_loopback_bind(s: &str) -> Result<SocketAddr, String> {
    let addr: SocketAddr = s.parse().map_err(|e| format!("invalid --bind {s}: {e}"))?;
    if !matches!(addr.ip(), IpAddr::V4(v4) if v4.is_loopback()) {
        return Err(format!("refusing non-loopback bind address: {addr}"));
    }
    Ok(addr)
}

fn read_secret_file(p: &Path) -> Result<String, String> {
    let md = fs::symlink_metadata(p).map_err(|e| format!("{}: {e}", p.display()))?;
    if !md.file_type().is_file() || md.len() == 0 || md.len() > 4096 {
        return Err(format!("{} must be a bounded regular file", p.display()));
    }
    if md.permissions().mode() & 0o077 != 0 {
        return Err(format!("{} must be owner-only (0600)", p.display()));
    }
    let raw = fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?;
    let tok = raw.trim().to_string();
    if tok.len() < 16 {
        return Err("service token too short".into());
    }
    Ok(tok)
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn random_bytes<const N: usize>(rng: &SystemRandom) -> Result<[u8; N], String> {
    let mut buf = [0u8; N];
    rng.fill(&mut buf).map_err(|_| "rng failed".to_string())?;
    if buf.iter().all(|b| *b == 0) {
        buf[0] = 1;
    }
    Ok(buf)
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return Err("odd hex length".into());
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let b = s.as_bytes();
    for i in (0..b.len()).step_by(2) {
        let hi = from_hex_digit(b[i])?;
        let lo = from_hex_digit(b[i + 1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn from_hex_digit(c: u8) -> Result<u8, String> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' => Ok(c - b'A' + 10),
        _ => Err("bad hex char".into()),
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn workload_parse(s: &str) -> Result<Workload, String> {
    match s {
        "request" => Ok(Workload::Request),
        "streaming" => Ok(Workload::Streaming),
        "object" => Ok(Workload::Object),
        "tool" => Ok(Workload::Tool),
        "custom" => Ok(Workload::Custom),
        _ => Err(format!("unknown workload {s}")),
    }
}

fn workload_code(w: Workload) -> &'static str {
    match w {
        Workload::Request => "request",
        Workload::Streaming => "streaming",
        Workload::Object => "object",
        Workload::Tool => "tool",
        Workload::Custom => "custom",
    }
}

fn denial_label(d: &Denial) -> &'static str {
    match d {
        Denial::Scope => "Denied: Scope",
        Denial::Approval => "Denied: Approval",
        Denial::Heartbeat => "Denied: Heartbeat",
        Denial::Capability => "Denied: Capability",
        Denial::InvalidSnapshot => "Denied: InvalidSnapshot",
        Denial::Capacity => "Denied: Capacity",
        Denial::Duplicate => "Denied: Duplicate",
        Denial::Lease => "Denied: Lease",
    }
}

struct SsdbGuard {
    ssdb_bin: PathBuf,
    ssdb_dir: PathBuf,
    child: Child,
}

impl Drop for SsdbGuard {
    fn drop(&mut self) {
        let _ = Command::new(&self.ssdb_bin)
            .arg("stop")
            .arg(&self.ssdb_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn start_ssdb(ssdb_bin: &Path, state_dir: &Path) -> Result<(SsdbGuard, PathBuf), String> {
    let ssdb_dir = state_dir.join("ssdb");
    let conn_record = state_dir.join("ssdb-conn-path");
    if !conn_record.exists() {
        fs::create_dir_all(state_dir).map_err(|e| e.to_string())?;
        fs::set_permissions(state_dir, fs::Permissions::from_mode(0o700)).ok();
        let st = Command::new(ssdb_bin)
            .arg("init")
            .arg(&ssdb_dir)
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("ssdb init: {e}"))?;
        if !st.status.success() {
            return Err(format!(
                "ssdb init failed: {}",
                String::from_utf8_lossy(&st.stderr)
            ));
        }
        let enr = Command::new(ssdb_bin)
            .arg("enroll")
            .arg(&ssdb_dir)
            .arg("workforce")
            .arg("private")
            .arg("wake_maximum=5000")
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("ssdb enroll: {e}"))?;
        if !enr.status.success() {
            return Err(format!(
                "ssdb enroll failed: {}",
                String::from_utf8_lossy(&enr.stderr)
            ));
        }
        let conn_path = String::from_utf8_lossy(&enr.stdout).trim().to_string();
        if conn_path.is_empty() {
            return Err("ssdb enroll returned empty connection path".into());
        }
        let tbl = Command::new(ssdb_bin)
            .arg("table")
            .arg(&ssdb_dir)
            .arg("workforce")
            .arg("create")
            .arg(horizon_store::worker_approval::TABLE)
            .arg("!text")
            .arg("integer")
            .arg("bytes")
            .arg("boolean")
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("ssdb table create: {e}"))?;
        if !tbl.status.success() {
            return Err(format!(
                "ssdb table create failed: {}",
                String::from_utf8_lossy(&tbl.stderr)
            ));
        }
        fs::write(&conn_record, format!("{conn_path}\n")).map_err(|e| e.to_string())?;
        fs::set_permissions(&conn_record, fs::Permissions::from_mode(0o600)).ok();
    }
    let conn_path = PathBuf::from(
        fs::read_to_string(&conn_record)
            .map_err(|e| format!("read ssdb-conn-path: {e}"))?
            .trim(),
    );
    let _ = Command::new(ssdb_bin)
        .arg("stop")
        .arg(&ssdb_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    std::thread::sleep(Duration::from_millis(200));
    let log = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(state_dir.join("ssdb.log"))
        .map_err(|e| format!("open ssdb.log: {e}"))?;
    let child = Command::new(ssdb_bin)
        .arg("serve")
        .arg(&ssdb_dir)
        .stdin(Stdio::null())
        .stdout(log.try_clone().map_err(|e| e.to_string())?)
        .stderr(log)
        .spawn()
        .map_err(|e| format!("spawn ssdb serve: {e}"))?;
    let sock = horizon_store::private_enrollment_socket(&conn_path)
        .map_err(|e| format!("read private enrollment socket: {e:?}"))?;
    for _ in 0..80 {
        if sock.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    if !sock.exists() {
        return Err(format!("ssdb socket did not appear at {}", sock.display()));
    }
    std::thread::sleep(Duration::from_millis(200));
    Ok((
        SsdbGuard {
            ssdb_bin: ssdb_bin.to_path_buf(),
            ssdb_dir,
            child,
        },
        conn_path,
    ))
}

#[derive(Clone)]
struct WorkerSpec {
    id: String,
    kind: String,
    version: String,
    rank: Rank,
    workload: Workload,
    capabilities: Vec<String>,
    primary_capability: String,
    row_approval: NonZeroU64,
    row_worker: NonZeroU64,
    declared_digest: [u8; 32],
    owner_revision: u64,
    valid_from: u64,
    expires: u64,
    artifact: Vec<u8>,
    release_sig: Vec<u8>,
    owner_sig: Vec<u8>,
    worker_seed: [u8; 32],
    note: String,
}

impl WorkerSpec {
    fn zone_key(&self) -> ZoneKey {
        ZoneKey {
            tenant: Name::parse(TENANT).unwrap(),
            zone: Name::parse(ZONE_NAME).unwrap(),
        }
    }

    fn zone(&self) -> Zone {
        Zone {
            key: self.zone_key(),
            zero_id: Name::parse(ZERO_ID).unwrap(),
            mini_id: Name::parse(MINI_ID).unwrap(),
        }
    }

    fn scope(&self) -> Scope {
        Scope {
            app: AppKey {
                zone: self.zone_key(),
                app: Name::parse(APP_NAME).unwrap(),
                deployment: Name::parse(DEPLOYMENT_NAME).unwrap(),
            },
            worker: Name::parse(&self.id).unwrap(),
            workload: self.workload,
            capability: Name::parse(&self.primary_capability).unwrap(),
            package: self.declared_digest,
            external: false,
        }
    }

    fn definition(&self) -> WorkerDefinition {
        let caps: BTreeSet<Name> = self
            .capabilities
            .iter()
            .map(|c| Name::parse(c).unwrap())
            .collect();
        WorkerDefinition {
            key: WorkerTypeKey {
                family: Family::Arcum,
                kind: Name::parse(&self.kind).unwrap(),
                version: Name::parse(&self.version).unwrap(),
            },
            rank: self.rank,
            capabilities: caps,
            artifact_digest: self.declared_digest,
        }
    }

    fn worker_keypair(&self) -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed_unchecked(&self.worker_seed).expect("valid ed25519 seed")
    }

    fn worker_pubkey(&self) -> [u8; 32] {
        self.worker_keypair()
            .public_key()
            .as_ref()
            .try_into()
            .expect("32-byte pubkey")
    }

    fn owner_record<'a>(&self, scope: &'a Scope) -> OwnerRecord<'a> {
        OwnerRecord {
            scope,
            revision: self.owner_revision,
            valid_from: self.valid_from,
            expires: self.expires,
            limit: LOCAL_LIMIT,
        }
    }

    fn signed_release(&self) -> Result<SignedRelease, String> {
        Ok(SignedRelease {
            version: mh_contracts::BoundedName::parse(&self.version)
                .map_err(|e| format!("bad release version: {e:?}"))?,
            digest_hex: hex_encode(&self.declared_digest),
            signature: self.release_sig.clone(),
        })
    }
}

struct EngineState {
    conn_path: PathBuf,
    release_der: Vec<u8>,
    owner_pubkey: [u8; 32],
    workers: BTreeMap<String, WorkerSpec>,
    rng: SystemRandom,
}

fn ensure_seed(path: &Path, rng: &SystemRandom) -> Result<[u8; 32], String> {
    if path.exists() {
        let b = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        return b
            .as_slice()
            .try_into()
            .map_err(|_| format!("{} must be 32 bytes", path.display()));
    }
    let seed = random_bytes::<32>(rng)?;
    fs::write(path, seed).map_err(|e| format!("write {}: {e}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).ok();
    Ok(seed)
}

fn write_worker_to_disk(dir: &Path, spec: &WorkerSpec) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).ok();
    let meta = format!(
        "id={}\nkind={}\nversion={}\nrank={}\nworkload={}\ncapabilities={}\nprimary_capability={}\nrow_approval={}\nrow_worker={}\ndeclared_digest={}\nowner_revision={}\nvalid_from={}\nexpires={}\nnote={}\n",
        spec.id,
        spec.kind,
        spec.version,
        spec.rank.label(),
        workload_code(spec.workload),
        spec.capabilities.join(","),
        spec.primary_capability,
        spec.row_approval.get(),
        spec.row_worker.get(),
        hex_encode(&spec.declared_digest),
        spec.owner_revision,
        spec.valid_from,
        spec.expires,
        spec.note
    );
    fs::write(dir.join("meta.txt"), meta).map_err(|e| e.to_string())?;
    fs::write(dir.join("artifact.bin"), &spec.artifact).map_err(|e| e.to_string())?;
    fs::write(dir.join("release.sig"), &spec.release_sig).map_err(|e| e.to_string())?;
    fs::write(dir.join("owner.sig"), &spec.owner_sig).map_err(|e| e.to_string())?;
    let seed_path = dir.join("worker.seed");
    fs::write(&seed_path, spec.worker_seed).map_err(|e| e.to_string())?;
    fs::set_permissions(&seed_path, fs::Permissions::from_mode(0o600)).ok();
    Ok(())
}

fn load_worker_from_disk(dir: &Path) -> Result<WorkerSpec, String> {
    let raw = fs::read_to_string(dir.join("meta.txt"))
        .map_err(|e| format!("read meta.txt in {}: {e}", dir.display()))?;
    let mut kv = BTreeMap::new();
    for line in raw.lines() {
        if let Some((k, v)) = line.split_once('=') {
            kv.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    let req = |k: &str| kv.get(k).cloned().ok_or_else(|| format!("missing {k}"));
    let declared_digest: [u8; 32] = hex_decode(&req("declared_digest")?)?
        .try_into()
        .map_err(|_| "declared_digest must be 32 bytes".to_string())?;
    let worker_seed: [u8; 32] = fs::read(dir.join("worker.seed"))
        .map_err(|e| e.to_string())?
        .try_into()
        .map_err(|_| "worker.seed must be 32 bytes".to_string())?;
    let caps: Vec<String> = req("capabilities")?
        .split(',')
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect();
    Ok(WorkerSpec {
        id: req("id")?,
        kind: req("kind")?,
        version: req("version")?,
        rank: Rank::parse(&req("rank")?).map_err(|e| format!("bad rank: {e:?}"))?,
        workload: workload_parse(&req("workload")?)?,
        capabilities: caps,
        primary_capability: req("primary_capability")?,
        row_approval: NonZeroU64::new(
            req("row_approval")?.parse().map_err(|_| "bad row_approval")?,
        )
        .ok_or("row_approval 0")?,
        row_worker: NonZeroU64::new(req("row_worker")?.parse().map_err(|_| "bad row_worker")?)
            .ok_or("row_worker 0")?,
        declared_digest,
        owner_revision: req("owner_revision")?.parse().map_err(|_| "bad rev")?,
        valid_from: req("valid_from")?.parse().map_err(|_| "bad valid_from")?,
        expires: req("expires")?.parse().map_err(|_| "bad expires")?,
        artifact: fs::read(dir.join("artifact.bin")).map_err(|e| e.to_string())?,
        release_sig: fs::read(dir.join("release.sig")).map_err(|e| e.to_string())?,
        owner_sig: fs::read(dir.join("owner.sig")).map_err(|e| e.to_string())?,
        worker_seed,
        note: kv.get("note").cloned().unwrap_or_default(),
    })
}

fn seed_lab_workers(
    workers_dir: &Path,
    release_signer: &ReleaseSigner,
    release_der: &[u8],
    owner_kp: &Ed25519KeyPair,
    rng: &SystemRandom,
) -> Result<(), String> {
    let now = now_secs();
    let valid_from = now.saturating_sub(3600);
    let expires = now + 30 * 86_400;

    struct SeedDef {
        id: &'static str,
        kind: &'static str,
        version: &'static str,
        rank: Rank,
        workload: Workload,
        caps: &'static [&'static str],
        primary: &'static str,
        row_approval: u64,
        row_worker: u64,
        sign_owner: bool,
        tamper_artifact: bool,
        note: &'static str,
    }
    let defs = [
        SeedDef {
            id: "catalogue-worker",
            kind: "catalogue",
            version: "v1",
            rank: Rank::Passenger,
            workload: Workload::Request,
            caps: &["items"],
            primary: "items",
            row_approval: 101,
            row_worker: 201,
            sign_owner: true,
            tamper_artifact: false,
            note: "LAB signed request worker (starts unapproved; approves through real ML-DSA-65 + Ed25519 + SSDB fence)",
        },
        SeedDef {
            id: "stream-worker",
            kind: "stream",
            version: "v1",
            rank: Rank::PassengerPlus,
            workload: Workload::Streaming,
            caps: &["items", "stream"],
            primary: "stream",
            row_approval: 102,
            row_worker: 202,
            sign_owner: true,
            tamper_artifact: false,
            note: "LAB signed streaming worker (starts unapproved)",
        },
        SeedDef {
            id: "unsigned-worker",
            kind: "actions",
            version: "v1",
            rank: Rank::Action,
            workload: Workload::Tool,
            caps: &["tool-exec"],
            primary: "tool-exec",
            row_approval: 103,
            row_worker: 203,
            sign_owner: false,
            tamper_artifact: false,
            note: "LAB negative fixture: missing owner signature (approval must be refused)",
        },
        SeedDef {
            id: "tampered-worker",
            kind: "cargo",
            version: "v1",
            rank: Rank::Cargo,
            workload: Workload::Object,
            caps: &["objects"],
            primary: "objects",
            row_approval: 104,
            row_worker: 204,
            sign_owner: true,
            tamper_artifact: true,
            note: "LAB negative fixture: artifact modified after signing (approval must be refused)",
        },
    ];

    for d in defs {
        let dir = workers_dir.join(d.id);
        if dir.join("meta.txt").exists() {
            continue;
        }
        let original_artifact = format!(
            "ARCUM-LAB-WORKER id={} kind={} version={} ai-work-not-release\n",
            d.id, d.kind, d.version
        )
        .into_bytes();
        let digest_bytes: [u8; 32] = digest(&SHA256, &original_artifact)
            .as_ref()
            .try_into()
            .unwrap();
        let signed_rel = release_signer
            .sign(d.version, &original_artifact)
            .map_err(|e| format!("release sign {}: {e:?}", d.id))?;
        let worker_seed = random_bytes::<32>(rng)?;
        let mut spec = WorkerSpec {
            id: d.id.into(),
            kind: d.kind.into(),
            version: d.version.into(),
            rank: d.rank,
            workload: d.workload,
            capabilities: d.caps.iter().map(|s| (*s).to_string()).collect(),
            primary_capability: d.primary.into(),
            row_approval: NonZeroU64::new(d.row_approval).unwrap(),
            row_worker: NonZeroU64::new(d.row_worker).unwrap(),
            declared_digest: digest_bytes,
            owner_revision: 1,
            valid_from,
            expires,
            artifact: original_artifact.clone(),
            release_sig: signed_rel.signature,
            owner_sig: Vec::new(),
            worker_seed,
            note: d.note.into(),
        };
        if d.sign_owner {
            let scope = spec.scope();
            let def = spec.definition();
            let rec = spec.owner_record(&scope);
            let payload = signing_payload(&rec, &def, release_der)
                .map_err(|e| format!("signing_payload {}: {e:?}", d.id))?;
            spec.owner_sig = owner_kp.sign(&payload).as_ref().to_vec();
        }
        if d.tamper_artifact {
            spec.artifact[0] ^= 0xff;
        }
        write_worker_to_disk(&dir, &spec)?;
    }
    Ok(())
}

fn verify_worker_package_and_owner(
    spec: &WorkerSpec,
    release_der: &[u8],
    owner_pubkey: &[u8; 32],
) -> Result<[u8; 32], (&'static str, String)> {
    let actual_digest = digest(&SHA256, &spec.artifact);
    if actual_digest.as_ref() != spec.declared_digest {
        return Err((
            "tampered-artifact",
            "artifact SHA-256 does not match signed definition digest".into(),
        ));
    }
    let rel = spec
        .signed_release()
        .map_err(|e| ("invalid-release", e))?;
    if let Err(e) = verify_signed(&rel, release_der, &spec.artifact) {
        return Err((
            "invalid-release-signature",
            format!("ML-DSA-65 release verification failed: {e:?}"),
        ));
    }
    if spec.owner_sig.is_empty() {
        return Err((
            "unsigned",
            "missing owner Ed25519 approval signature".into(),
        ));
    }
    let scope = spec.scope();
    let def = spec.definition();
    let rec = spec.owner_record(&scope);
    let zone = spec.zone();
    let wid = Name::parse(&spec.id).unwrap();
    let principal = Name::parse(PRINCIPAL_NAME).unwrap();
    let wpub = spec.worker_pubkey();
    let authority = Authority {
        enrollment: heartbeat::Enrollment {
            zone: &zone,
            worker: &wid,
            principal: &principal,
            public_key: &wpub,
        },
        release_der,
        owner_key: owner_pubkey,
        current_revision: spec.owner_revision,
        revoked: false,
        local_limit: LOCAL_LIMIT,
    };
    commitment(&rec, &def, &authority, &spec.owner_sig).map_err(|e| match e {
        WfError::OwnerSignature => (
            "invalid-owner-signature",
            "owner Ed25519 approval signature verification failed".into(),
        ),
        other => (
            "invalid-record",
            format!("approval commitment rejected: {other:?}"),
        ),
    })
}

fn worker_identity_for(spec: &WorkerSpec) -> Result<[u8; 32], String> {
    let zone = spec.zone();
    let wid = Name::parse(&spec.id).unwrap();
    let principal = Name::parse(PRINCIPAL_NAME).unwrap();
    let wpub = spec.worker_pubkey();
    let def = spec.definition();
    let workloads = BTreeSet::from([spec.workload]);
    let declared = def.capabilities.clone();
    let enrollment = heartbeat::Enrollment {
        zone: &zone,
        worker: &wid,
        principal: &principal,
        public_key: &wpub,
    };
    let worker = Worker {
        id: &wid,
        zone: &zone.key,
        definition: &def,
        workloads: &workloads,
        declared: &declared,
        approved: false,
        heartbeat: None,
    };
    heartbeat::identity(&enrollment, &worker).map_err(|e| format!("heartbeat::identity: {e:?}"))
}

impl EngineState {
    fn open_registry(&self) -> Result<Registry, String> {
        Registry::open(Name::parse(TENANT).unwrap(), &self.conn_path)
            .map_err(|e| format!("open SSDB workforce registry: {e:?}"))
    }

    fn ensure_enrolled(&self, reg: &Registry, spec: &WorkerSpec) -> Result<WorkerEntry, String> {
        let zone = spec.zone_key();
        let wid = Name::parse(&spec.id).unwrap();
        let ids = [random_bytes(&self.rng)?, random_bytes(&self.rng)?];
        if let Some(entry) = reg
            .worker_while(ids, &zone, &wid, &|| true)
            .map_err(|e| format!("read worker {}: {e:?}", spec.id))?
        {
            return Ok(entry);
        }
        let identity = worker_identity_for(spec)?;
        let id = random_bytes(&self.rng)?;
        reg.enroll_worker(id, spec.row_worker, &zone, &wid, identity, &|| true)
            .map_err(|e| format!("enroll worker {}: {e:?}", spec.id))?;
        let ids2 = [random_bytes(&self.rng)?, random_bytes(&self.rng)?];
        reg.worker_while(ids2, &zone, &wid, &|| true)
            .map_err(|e| format!("re-read worker {}: {e:?}", spec.id))?
            .ok_or_else(|| format!("worker {} missing after enroll", spec.id))
    }

    fn read_fence(&self, reg: &Registry, spec: &WorkerSpec) -> Result<Option<Fence>, String> {
        let scope = spec.scope();
        let ids = [random_bytes(&self.rng)?, random_bytes(&self.rng)?];
        reg.read(ids, &scope)
            .map_err(|e| format!("read fence {}: {e:?}", spec.id))
    }

    fn worker_json(&self, reg: &Registry, spec: &WorkerSpec) -> Result<String, String> {
        let now = now_secs();
        let entry = self.ensure_enrolled(reg, spec)?;
        let fence = self.read_fence(reg, spec)?;

        let (sig_status, sig_detail, verified_commit) =
            match verify_worker_package_and_owner(spec, &self.release_der, &self.owner_pubkey) {
                Ok(c) => (
                    "valid",
                    "ML-DSA-65 release + Ed25519 owner signature verified".to_string(),
                    Some(c),
                ),
                Err((code, msg)) => (code, msg, None),
            };

        let (approval_state, approval_rev, fence_active) = match &fence {
            None => ("unapproved", 0u64, false),
            Some(f) if f.revoked() => ("revoked", f.revision(), false),
            Some(f) => {
                let matches = verified_commit
                    .map(|c| f.matches_active(spec.owner_revision, &c))
                    .unwrap_or(false);
                if matches {
                    ("approved", f.revision(), true)
                } else {
                    ("stale-or-mismatched", f.revision(), false)
                }
            }
        };

        let latest = entry.latest();
        let hb_signed_at = latest.map(|r| r.signed_at);
        let hb_current = heartbeat_current(Duration::from_secs(now), hb_signed_at);

        let scope = spec.scope();
        let def = spec.definition();
        let workloads = BTreeSet::from([spec.workload]);
        let declared = def.capabilities.clone();
        let worker_view = Worker {
            id: &scope.worker,
            zone: &scope.app.zone,
            definition: &def,
            workloads: &workloads,
            declared: &declared,
            approved: fence_active && !entry.retired(),
            heartbeat: hb_signed_at,
        };
        let approval_view = Approval {
            scope: &scope,
            valid_from: spec.valid_from,
            expires: spec.expires,
            revoked: !fence_active,
            concurrency_limit: usize::from(LOCAL_LIMIT.concurrent),
        };
        let (eligible, eligibility_reason) =
            match assess(now, &scope, &approval_view, &worker_view, &[], None) {
                Ok(Observation::MayRequestLease) => (true, "MayRequestLease"),
                Ok(Observation::ExistingLeaseMatches) => (true, "ExistingLeaseMatches"),
                Err(d) => (false, denial_label(&d)),
            };

        let caps_json = spec
            .capabilities
            .iter()
            .map(|c| json_escape(c))
            .collect::<Vec<_>>()
            .join(",");

        let actual_sha = hex_encode(digest(&SHA256, &spec.artifact).as_ref());
        Ok(format!(
            concat!(
                "{{",
                "\"id\":{},\"kind\":{},\"version\":{},\"family\":\"arcum\",\"rank\":{},",
                "\"workload\":{},\"workloadLabel\":{},\"capabilities\":[{}],",
                "\"declaredArtifactSha256\":{},\"actualArtifactSha256\":{},",
                "\"signatureStatus\":{},\"signatureDetail\":{},",
                "\"enrolled\":true,\"retired\":{},\"identitySha256\":{},",
                "\"approvalState\":{},\"approvalRevision\":{},\"commitmentSha256\":{},",
                "\"heartbeatSequence\":{},\"heartbeatSignedAt\":{},\"heartbeatLoad\":{},\"heartbeatCurrent\":{},",
                "\"eligible\":{},\"eligibilityReason\":{},",
                "\"note\":{}",
                "}}"
            ),
            json_escape(&spec.id),
            json_escape(&spec.kind),
            json_escape(&spec.version),
            json_escape(spec.rank.label()),
            json_escape(workload_code(spec.workload)),
            json_escape(spec.workload.legacy_label()),
            caps_json,
            json_escape(&hex_encode(&spec.declared_digest)),
            json_escape(&actual_sha),
            json_escape(sig_status),
            json_escape(&sig_detail),
            entry.retired(),
            json_escape(&hex_encode(&entry.identity())),
            json_escape(approval_state),
            approval_rev,
            match verified_commit {
                Some(c) => json_escape(&hex_encode(&c)),
                None => "null".to_string(),
            },
            latest.map_or(0, |r| r.sequence),
            match hb_signed_at {
                Some(ts) => ts.to_string(),
                None => "null".to_string(),
            },
            latest.map_or(0, |r| r.load),
            hb_current,
            eligible,
            json_escape(eligibility_reason),
            json_escape(&spec.note),
        ))
    }

    fn list_workers_json(&self) -> Result<String, String> {
        let reg = self.open_registry()?;
        let mut items = Vec::with_capacity(self.workers.len());
        for spec in self.workers.values() {
            items.push(self.worker_json(&reg, spec)?);
        }
        Ok(format!(
            concat!(
                "{{",
                "\"available\":true,",
                "\"engine\":\"arcum-horizon-rust\",",
                "\"tenant\":{},\"zone\":{},\"now\":{},",
                "\"executionSupported\":false,",
                "\"executionNote\":\"Rust horizon-workforce performs signed admission, SSDB approval fencing, signed heartbeat recording, and eligibility assessment only. Worker execution/dispatch is not implemented in the engine.\",",
                "\"supportedActions\":[\"approve\",\"revoke\",\"heartbeat\",\"assess\"],",
                "\"label\":{},",
                "\"workers\":[{}]",
                "}}"
            ),
            json_escape(TENANT),
            json_escape(ZONE_NAME),
            now_secs(),
            json_escape(AI_LABEL),
            items.join(","),
        ))
    }

    fn approve_worker(&self, id: &str) -> Result<(u16, String), String> {
        let Some(spec) = self.workers.get(id) else {
            return Ok((404, format!("{{\"error\":{}}}", json_escape("unknown worker"))));
        };
        let commit = match verify_worker_package_and_owner(spec, &self.release_der, &self.owner_pubkey)
        {
            Ok(c) => c,
            Err((code, msg)) => {
                return Ok((
                    403,
                    format!(
                        "{{\"error\":{},\"code\":{},\"workerId\":{}}}",
                        json_escape(&msg),
                        json_escape(code),
                        json_escape(id)
                    ),
                ));
            }
        };
        let reg = self.open_registry()?;
        let _ = self.ensure_enrolled(&reg, spec)?;
        let existing = self.read_fence(&reg, spec)?;
        match existing {
            None => {
                let req_id = random_bytes(&self.rng)?;
                reg.register(req_id, spec.row_approval, &spec.scope(), commit)
                    .map_err(|e| format!("ssdb register fence: {e:?}"))?;
            }
            Some(f) if f.revoked() => {
                return Ok((
                    409,
                    format!(
                        "{{\"error\":\"worker approval was revoked at revision {}; horizon-store requires a newly signed higher revision to re-approve\",\"workerId\":{}}}",
                        f.revision(),
                        json_escape(id)
                    ),
                ));
            }
            Some(f) if f.matches_active(spec.owner_revision, &commit) => {}
            Some(_) => {
                return Ok((
                    409,
                    format!(
                        "{{\"error\":\"existing SSDB fence does not match this signed revision\",\"workerId\":{}}}",
                        json_escape(id)
                    ),
                ));
            }
        }
        let wj = self.worker_json(&reg, spec)?;
        Ok((200, format!("{{\"action\":\"approve\",\"worker\":{wj}}}")))
    }

    fn revoke_worker(&self, id: &str) -> Result<(u16, String), String> {
        let Some(spec) = self.workers.get(id) else {
            return Ok((404, format!("{{\"error\":{}}}", json_escape("unknown worker"))));
        };
        let reg = self.open_registry()?;
        let Some(fence) = self.read_fence(&reg, spec)? else {
            return Ok((
                409,
                format!(
                    "{{\"error\":\"worker has no active approval fence to revoke\",\"workerId\":{}}}",
                    json_escape(id)
                ),
            ));
        };
        if fence.revoked() {
            return Ok((
                409,
                format!(
                    "{{\"error\":\"worker approval is already revoked\",\"workerId\":{}}}",
                    json_escape(id)
                ),
            ));
        }
        let req_id = random_bytes(&self.rng)?;
        reg.revoke(req_id, fence)
            .map_err(|e| format!("ssdb revoke fence: {e:?}"))?;
        let wj = self.worker_json(&reg, spec)?;
        Ok((200, format!("{{\"action\":\"revoke\",\"worker\":{wj}}}")))
    }

    fn record_worker_heartbeat(&self, id: &str) -> Result<(u16, String), String> {
        let Some(spec) = self.workers.get(id) else {
            return Ok((404, format!("{{\"error\":{}}}", json_escape("unknown worker"))));
        };
        let reg = self.open_registry()?;
        let entry = self.ensure_enrolled(&reg, spec)?;
        if entry.retired() {
            return Ok((409, "{\"error\":\"worker is retired\"}".into()));
        }
        let prev = entry.latest();
        let next_seq = prev.map_or(1, |r| r.sequence + 1);
        let now = now_secs();
        let signed_at = match prev {
            Some(r) if now <= r.signed_at => r.signed_at + 1,
            _ => now,
        };
        let identity = worker_identity_for(spec)?;
        let pulse = heartbeat::Pulse {
            sequence: next_seq,
            signed_at,
            load: 10,
        };
        let payload = heartbeat::signing_payload(identity, pulse)
            .map_err(|e| format!("heartbeat signing_payload: {e:?}"))?;
        let kp = spec.worker_keypair();
        let sig = kp.sign(&payload);
        UnparsedPublicKey::new(&ED25519, kp.public_key().as_ref())
            .verify(&payload, sig.as_ref())
            .map_err(|_| "heartbeat self-verify failed".to_string())?;
        let report_digest: [u8; 32] = digest(&SHA256, &payload).as_ref().try_into().unwrap();
        let report = HeartbeatReport {
            sequence: pulse.sequence,
            signed_at: pulse.signed_at,
            load: pulse.load,
            digest: report_digest,
        };
        let req_id = random_bytes(&self.rng)?;
        reg.record_heartbeat(req_id, entry, identity, report, &|| true)
            .map_err(|e| format!("ssdb record_heartbeat: {e:?}"))?;
        let wj = self.worker_json(&reg, spec)?;
        Ok((200, format!("{{\"action\":\"heartbeat\",\"worker\":{wj}}}")))
    }

    fn assess_worker(&self, id: &str) -> Result<(u16, String), String> {
        let Some(spec) = self.workers.get(id) else {
            return Ok((404, format!("{{\"error\":{}}}", json_escape("unknown worker"))));
        };
        let reg = self.open_registry()?;
        let wj = self.worker_json(&reg, spec)?;
        Ok((200, format!("{{\"action\":\"assess\",\"worker\":{wj}}}")))
    }
}

fn workforce_action(action: &str) -> Option<WorkforceAction> {
    match action {
        "approve" => Some(WorkforceAction::Assign),
        "revoke" => Some(WorkforceAction::Revoke),
        "heartbeat" => Some(WorkforceAction::Heartbeat),
        "assess" => Some(WorkforceAction::Preview),
        _ => None,
    }
}

fn open_auth(cfg: &Config, planes: DeploymentPlanes) -> Result<AuthHold, String> {
    let client = match (&cfg.auth_origin, &cfg.auth_trust_domain) {
        (None, None) => None,
        (Some(origin), Some(domain)) => {
            let trust = Name::parse(domain).map_err(|_| "invalid --auth-trust-domain".to_string())?;
            let audience = planes.workforce.auth_audience.as_str();
            let client = if let Some(path) = &cfg.auth_ca {
                let pem = fs::read(path).map_err(|e| format!("auth ca: {e}"))?;
                Client::with_ca(origin, audience, trust, &pem)
                    .map_err(|_| "auth client rejected the CA or origin".to_string())?
            } else {
                Client::new(origin, audience, trust)
                    .map_err(|_| "auth client rejected the origin".to_string())?
            };
            Some(client)
        }
        _ => return Err("--auth-origin and --auth-trust-domain must be set together".into()),
    };
    Ok(AuthHold { planes, client })
}

fn mutation_gate(
    auth: &AuthHold,
    action: WorkforceAction,
    audience: Option<&str>,
    principal_name: Option<&str>,
    auth_token: Option<&str>,
    introspect: Option<&str>,
    authorize: Option<&str>,
    digest_hex: Option<&str>,
) -> Result<(), (u16, String)> {
    let Some(audience) = audience else {
        return Err((401, "{\"error\":\"auth-audience-required\"}".into()));
    };
    if screen_audience(audience, &auth.planes).is_err() {
        return Err((403, "{\"error\":\"workforce-audience-required\"}".into()));
    }
    let Some(client) = auth.client.as_ref() else {
        return Err((401, "{\"error\":\"auth-origin-required\"}".into()));
    };
    let (Some(principal_name), Some(auth_token), Some(introspect), Some(authorize), Some(digest_hex)) =
        (principal_name, auth_token, introspect, authorize, digest_hex)
    else {
        return Err((401, "{\"error\":\"auth-proof-required\"}".into()));
    };
    let principal = Name::parse(principal_name)
        .map_err(|_| (400, "{\"error\":\"invalid principal\"}".to_string()))?;
    let tenant = Name::parse(TENANT).expect("static tenant");
    let digest = hex_decode(digest_hex)
        .map_err(|_| (400, "{\"error\":\"invalid digest\"}".to_string()))?;
    let digest: [u8; 32] = digest
        .try_into()
        .map_err(|_| (400, "{\"error\":\"invalid digest\"}".to_string()))?;
    let ticket = MutationTicket {
        audience,
        action,
        digest,
        principal: &principal,
        tenant: &tenant,
        token: auth_token,
        introspect,
        authorize,
    };
    authorize_mutation(client, &ticket)
        .map_err(|_| (403, "{\"error\":\"auth-denied\"}".to_string()))
}

fn handle_client(mut stream: TcpStream, state: &Arc<Mutex<EngineState>>, token: &str, auth: &AuthHold) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let Ok(cloned) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(cloned);
    let mut req_line = String::new();
    if reader.by_ref().take(4096).read_line(&mut req_line).unwrap_or(0) == 0 {
        return;
    }
    let parts: Vec<&str> = req_line.trim().split_whitespace().collect();
    if parts.len() != 3 {
        write_http(&mut stream, 400, "{\"error\":\"bad request\"}");
        return;
    }
    let (method, raw_path) = (parts[0], parts[1]);
    let mut auth_header: Option<String> = None;
    let mut audience_header: Option<String> = None;
    let mut principal_header: Option<String> = None;
    let mut auth_token_header: Option<String> = None;
    let mut introspect_header: Option<String> = None;
    let mut authorize_header: Option<String> = None;
    let mut digest_header: Option<String> = None;
    let mut content_len: usize = 0;
    for _ in 0..64 {
        let mut line = String::new();
        if reader.by_ref().take(4096).read_line(&mut line).unwrap_or(0) == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            if k.eq_ignore_ascii_case("authorization") {
                auth_header = Some(v.trim().to_string());
            } else if k.eq_ignore_ascii_case("x-horizon-audience") {
                audience_header = Some(v.trim().to_string());
            } else if k.eq_ignore_ascii_case("x-horizon-principal") {
                principal_header = Some(v.trim().to_string());
            } else if k.eq_ignore_ascii_case("x-horizon-auth-token") {
                auth_token_header = Some(v.trim().to_string());
            } else if k.eq_ignore_ascii_case("x-horizon-introspect") {
                introspect_header = Some(v.trim().to_string());
            } else if k.eq_ignore_ascii_case("x-horizon-authorize") {
                authorize_header = Some(v.trim().to_string());
            } else if k.eq_ignore_ascii_case("x-horizon-digest") {
                digest_header = Some(v.trim().to_string());
            } else if k.eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().unwrap_or(0);
            }
        }
    }
    if content_len > 16 * 1024 {
        write_http(&mut stream, 413, "{\"error\":\"body too large\"}");
        return;
    }
    if content_len > 0 {
        let mut discard = vec![0u8; content_len];
        let _ = reader.read_exact(&mut discard);
    }

    let authed = auth_header
        .as_deref()
        .and_then(|h| h.strip_prefix("Bearer "))
        .map(|t| ct_eq(t.as_bytes(), token.as_bytes()))
        .unwrap_or(false);
    if !authed {
        write_http(&mut stream, 401, "{\"error\":\"unauthorized\"}");
        return;
    }

    if raw_path.contains('?') || raw_path.contains("..") || raw_path.contains('%') {
        write_http(&mut stream, 400, "{\"error\":\"invalid path\"}");
        return;
    }

    let (status, body) = match (method, raw_path) {
        ("GET", "/api/v1/workforce/health") => {
            let guard = state.lock().unwrap();
            match guard.open_registry() {
                Ok(_) => (
                    200,
                    format!(
                        "{{\"status\":\"ok\",\"engine\":\"arcum-horizon-rust\",\"ssdb\":\"connected\",\"executionSupported\":false,\"label\":{}}}",
                        json_escape(AI_LABEL)
                    ),
                ),
                Err(e) => (
                    503,
                    format!("{{\"status\":\"unavailable\",\"error\":{}}}", json_escape(&e)),
                ),
            }
        }
        ("GET", "/api/v1/workforce/workers") => {
            let guard = state.lock().unwrap();
            match guard.list_workers_json() {
                Ok(j) => (200, j),
                Err(e) => (
                    503,
                    format!("{{\"available\":false,\"error\":{}}}", json_escape(&e)),
                ),
            }
        }
        ("POST", p) if p.starts_with("/api/v1/workforce/workers/") => {
            let rest = &p["/api/v1/workforce/workers/".len()..];
            let segs: Vec<&str> = rest.split('/').collect();
            if segs.len() != 2 {
                (404, "{\"error\":\"not found\"}".into())
            } else {
                let (wid, action) = (segs[0], segs[1]);
                let Some(wf_action) = workforce_action(action) else {
                    return write_http(
                        &mut stream,
                        404,
                        "{\"error\":\"unsupported action; engine supports only approve, revoke, heartbeat, assess\"}",
                    );
                };
                if let Err((status, body)) = mutation_gate(
                    auth,
                    wf_action,
                    audience_header.as_deref(),
                    principal_header.as_deref(),
                    auth_token_header.as_deref(),
                    introspect_header.as_deref(),
                    authorize_header.as_deref(),
                    digest_header.as_deref(),
                ) {
                    return write_http(&mut stream, status, &body);
                }
                let guard = state.lock().unwrap();
                let res = match action {
                    "approve" => guard.approve_worker(wid),
                    "revoke" => guard.revoke_worker(wid),
                    "heartbeat" => guard.record_worker_heartbeat(wid),
                    "assess" => guard.assess_worker(wid),
                    _ => Ok((
                        404,
                        "{\"error\":\"unsupported action; engine supports only approve, revoke, heartbeat, assess\"}".into(),
                    )),
                };
                match res {
                    Ok(v) => v,
                    Err(e) => (503, format!("{{\"error\":{}}}", json_escape(&e))),
                }
            }
        }
        _ => (404, "{\"error\":\"not found\"}".into()),
    };
    write_http(&mut stream, status, &body);
}

fn write_http(stream: &mut TcpStream, status: u16, body: &str) {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        413 => "Payload Too Large",
        503 => "Service Unavailable",
        _ => "Error",
    };
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

fn main() {
    if let Err(e) = run() {
        eprintln!("horizon-workforce-svc: {e}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let cfg = parse_args()?;
    // Identity labels only. The loopback token file is not Arcum Auth, and
    // this check does not open SSDB or admit a worker.
    let planes = horizon_core::planes::DeploymentPlanes::era_lab();
    if planes.app.zone.tenant.as_str() != TENANT
        || planes.app.zone.zone.as_str() != ZONE_NAME
        || planes.app.app.as_str() != APP_NAME
        || planes.app.deployment.as_str() != DEPLOYMENT_NAME
    {
        return Err("workforce identity drifted from the HZ-335 plane binding".into());
    }
    let auth = Arc::new(open_auth(&cfg, planes)?);
    let token = read_secret_file(&cfg.token_file)?;
    fs::create_dir_all(&cfg.state_dir).map_err(|e| e.to_string())?;
    fs::set_permissions(&cfg.state_dir, fs::Permissions::from_mode(0o700)).ok();

    let keys_dir = cfg.state_dir.join("keys");
    fs::create_dir_all(&keys_dir).map_err(|e| e.to_string())?;
    fs::set_permissions(&keys_dir, fs::Permissions::from_mode(0o700)).ok();
    let workers_dir = cfg.state_dir.join("workers");
    fs::create_dir_all(&workers_dir).map_err(|e| e.to_string())?;
    fs::set_permissions(&workers_dir, fs::Permissions::from_mode(0o700)).ok();

    let rng = SystemRandom::new();
    let release_seed = ensure_seed(&keys_dir.join("release-lab.seed"), &rng)?;
    let owner_seed = ensure_seed(&keys_dir.join("owner-lab.seed"), &rng)?;
    let release_signer =
        ReleaseSigner::from_seed(&release_seed).map_err(|e| format!("ReleaseSigner: {e:?}"))?;
    let release_der = release_signer
        .public_der()
        .map_err(|e| format!("public_der: {e:?}"))?;
    let owner_kp = Ed25519KeyPair::from_seed_unchecked(&owner_seed)
        .map_err(|_| "invalid owner seed".to_string())?;
    let owner_pubkey: [u8; 32] = owner_kp.public_key().as_ref().try_into().unwrap();

    seed_lab_workers(&workers_dir, &release_signer, &release_der, &owner_kp, &rng)?;

    let mut workers = BTreeMap::new();
    for entry in fs::read_dir(&workers_dir).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        if entry.path().is_dir() && entry.path().join("meta.txt").exists() {
            let spec = load_worker_from_disk(&entry.path())?;
            workers.insert(spec.id.clone(), spec);
        }
    }

    let (_ssdb_guard, conn_path) = start_ssdb(&cfg.ssdb_bin, &cfg.state_dir)?;

    let state = Arc::new(Mutex::new(EngineState {
        conn_path,
        release_der,
        owner_pubkey,
        workers,
        rng,
    }));

    {
        let guard = state.lock().unwrap();
        let reg = guard.open_registry()?;
        for spec in guard.workers.values() {
            let _ = guard.ensure_enrolled(&reg, spec)?;
        }
    }

    let listener = TcpListener::bind(cfg.bind)
        .map_err(|e| format!("bind {}: {e}", cfg.bind))?;
    eprintln!(
        "horizon-workforce-svc listening on {} (loopback only, {} workers)",
        cfg.bind,
        state.lock().unwrap().workers.len()
    );
    for incoming in listener.incoming() {
        let Ok(stream) = incoming else { continue };
        let st = Arc::clone(&state);
        let tok = token.clone();
        let gate = Arc::clone(&auth);
        std::thread::spawn(move || handle_client(stream, &st, &tok, &gate));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_bind_rejects_non_loopback() {
        assert!(parse_loopback_bind("127.0.0.1:18775").is_ok());
        assert!(parse_loopback_bind("0.0.0.0:18775").is_err());
        assert!(parse_loopback_bind("192.168.1.10:18775").is_err());
    }

    #[test]
    fn era_lab_plane_matches_service_identity() {
        let planes = horizon_core::planes::DeploymentPlanes::era_lab();
        assert_eq!(planes.app.zone.tenant.as_str(), TENANT);
        assert_eq!(planes.app.zone.zone.as_str(), ZONE_NAME);
        assert_eq!(planes.app.app.as_str(), APP_NAME);
        assert_eq!(planes.app.deployment.as_str(), DEPLOYMENT_NAME);
        assert!(horizon_core::planes::catalogue_audience_on_plane(
            &planes.workforce.auth_audience,
            &planes
        )
        .is_err());
    }

    #[test]
    fn mutation_without_auth_origin_is_denied() {
        let planes = horizon_core::planes::DeploymentPlanes::era_lab();
        let auth = AuthHold {
            planes: planes.clone(),
            client: None,
        };
        let err = mutation_gate(
            &auth,
            horizon_auth::WorkforceAction::Assign,
            Some(planes.workforce.auth_audience.as_str()),
            Some("zero-portal"),
            Some("token-token-token"),
            Some("intro-proof-value"),
            Some("authz-proof-value"),
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
        )
        .unwrap_err();
        assert_eq!(err.0, 401);
        let catalogue = mutation_gate(
            &auth,
            horizon_auth::WorkforceAction::Assign,
            Some(planes.catalogue.auth_audience.as_str()),
            None,
            None,
            None,
            None,
            None,
        )
        .unwrap_err();
        assert_eq!(catalogue.0, 403);
    }

    #[test]
    fn constant_time_token_eq() {
        assert!(ct_eq(b"secret-token-1234", b"secret-token-1234"));
        assert!(!ct_eq(b"secret-token-1234", b"secret-token-1235"));
        assert!(!ct_eq(b"short", b"longer"));
    }

    #[test]
    fn seeded_workers_enforce_signed_approval_and_reject_unsigned_and_tampered() {
        let tmp = std::env::temp_dir().join(format!("wf-svc-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let rng = SystemRandom::new();
        let rel_signer = ReleaseSigner::from_seed(&[7u8; 32]).unwrap();
        let rel_der = rel_signer.public_der().unwrap();
        let owner_kp = Ed25519KeyPair::from_seed_unchecked(&[9u8; 32]).unwrap();
        let owner_pub: [u8; 32] = owner_kp.public_key().as_ref().try_into().unwrap();
        seed_lab_workers(&tmp, &rel_signer, &rel_der, &owner_kp, &rng).unwrap();

        let valid = load_worker_from_disk(&tmp.join("catalogue-worker")).unwrap();
        assert!(verify_worker_package_and_owner(&valid, &rel_der, &owner_pub).is_ok());

        let unsigned = load_worker_from_disk(&tmp.join("unsigned-worker")).unwrap();
        let err = verify_worker_package_and_owner(&unsigned, &rel_der, &owner_pub).unwrap_err();
        assert_eq!(err.0, "unsigned");

        let tampered = load_worker_from_disk(&tmp.join("tampered-worker")).unwrap();
        let err2 = verify_worker_package_and_owner(&tampered, &rel_der, &owner_pub).unwrap_err();
        assert_eq!(err2.0, "tampered-artifact");

        let _ = fs::remove_dir_all(&tmp);
    }
}
