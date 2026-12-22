//! Frozen v1 application session.
//!
//! This module emits the same request bytes, caller proof and Unix session
//! the engine already verifies. It does not open a Rack, hold a data key, or
//! decide authorization. A VAULT profile refuses ordinary operations here and
//! the engine refuses them again.

use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::num::NonZeroU64;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signer, SigningKey};
use rustix::net::sockopt::socket_peercred;
use rustix::net::{connect, socket_with, AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const PROOF_HEADER: &[u8; 10] = b"SSDBCALL\x01\x01";
const BODY_LEN: usize = 199;
const PROOF_LEN: usize = BODY_LEN + 64;
const MAX_FRAME: usize = 64 * 1024;
const MAX_SCALAR: usize = 16 * 1024;
const MAX_COLUMNS: usize = 32;
const MAX_MUTATIONS: usize = 16;
const MAX_RESULTS: u16 = 256;
const MAX_SNAPSHOT_BYTES: usize = 8 * 1024 * 1024;
const MAX_RECORDS: usize = 4096;
const MAX_LEASE_MS: u64 = 30_000;
const LEASE_MS: u64 = 5_000;
const HELLO: &[u8; 5] = b"NSOU\x01";
const RESPONSE: &[u8; 5] = b"NSOR\x01";
const TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Profile {
    Public,
    Private,
    Vault,
}

impl Profile {
    fn parse(value: &str) -> Result<Self, Error> {
        match value {
            "public" => Ok(Self::Public),
            "private" => Ok(Self::Private),
            "vault" => Ok(Self::Vault),
            _ => Err(Error::Config),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Private => "private",
            Self::Vault => "vault",
        }
    }

    pub fn allows_ordinary(self) -> bool {
        !matches!(self, Self::Vault)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Scalar {
    Null,
    Boolean(bool),
    Integer(i64),
    Text(String),
    Bytes(Vec<u8>),
    /// Exact local row version. Building and flat are the enrolled Rack.
    Reference(Reference),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScalarRef<'a> {
    Null,
    Boolean(bool),
    Integer(i64),
    Text(&'a str),
    Bytes(&'a [u8]),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Compare {
    Equal,
    NotEqual,
    Less,
    Greater,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Filter<'a> {
    pub column: u8,
    pub compare: Compare,
    pub value: ScalarRef<'a>,
}

/// One change inside a native batch. Row identifiers must increase.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Change<'a> {
    Insert {
        row: u64,
        values: &'a [ScalarRef<'a>],
    },
    Update {
        row: u64,
        version: u64,
        values: &'a [ScalarRef<'a>],
    },
    Remove {
        row: u64,
        version: u64,
    },
}

/// One frozen request. The engine still decodes this with its own codec.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Operation<'a> {
    Read {
        row: u64,
        columns: &'a [u8],
    },
    Insert {
        row: u64,
        values: &'a [ScalarRef<'a>],
    },
    Update {
        row: u64,
        version: u64,
        values: &'a [ScalarRef<'a>],
    },
    Remove {
        row: u64,
        version: u64,
    },
    Match {
        columns: &'a [u8],
        filter: Filter<'a>,
        limit: u16,
    },
    Count {
        filter: Filter<'a>,
        limit: u16,
    },
    /// Existing NSOE tag 7. The engine applies every change or none.
    Commit {
        changes: &'a [Change<'a>],
    },
    /// Existing unique-index lookup. The response is the stable row identifier.
    Locate {
        column: u8,
        value: ScalarRef<'a>,
    },
}

impl Operation<'_> {
    fn tag(&self) -> u8 {
        match self {
            Self::Read { .. } => 1,
            Self::Insert { .. } => 2,
            Self::Update { .. } => 3,
            Self::Remove { .. } => 4,
            Self::Match { .. } => 5,
            Self::Count { .. } => 6,
            Self::Commit { .. } => 7,
            Self::Locate { .. } => 8,
        }
    }

    fn is_mutation(&self) -> bool {
        matches!(
            self,
            Self::Insert { .. } | Self::Update { .. } | Self::Remove { .. } | Self::Commit { .. }
        )
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Outcome {
    Missing,
    Data {
        version: u64,
        bytes: Zeroizing<Vec<u8>>,
    },
    Committed(u64),
}

/// One row returned by a match, in ascending stable identifier order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MatchRow {
    pub row: u64,
    pub version: u64,
    pub values: Vec<Scalar>,
}

/// One durable integer-index hit, ordered by value and then row.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RangeHit {
    pub value: i64,
    pub row: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RangePage {
    pub hits: Vec<RangeHit>,
    pub more: bool,
}

/// One projected row. `values` follows the requested column order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProjectedRow {
    pub row: u64,
    pub version: u64,
    pub values: Vec<Scalar>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProjectedPage {
    pub generation: u64,
    pub next_after: Option<u64>,
    pub rows: Vec<ProjectedRow>,
}

/// One local reference. Other Racks are not addressable from this client.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Reference {
    pub building: [u8; 16],
    pub flat: [u8; 16],
    pub epoch: u64,
    pub table: u64,
    pub row: u64,
    pub version: u64,
}

/// One signed read in a frozen traversal. Intermediate hops project one column.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TraversalHop<'a> {
    pub row: u64,
    pub columns: &'a [u8],
}

#[derive(Clone, Copy)]
struct Stamp {
    generation: u64,
    schema_revision: u64,
}

/// A native table published beside the default connection fields.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TableBinding {
    pub name: String,
    pub id: u64,
    pub read: [u8; 16],
    pub write: [u8; 16],
    pub columns: u8,
    /// Schema record version published by the engine. Zero means an older
    /// connection file that did not carry it.
    pub revision: u64,
}

#[derive(Debug)]
pub enum Error {
    Config,
    Profile,
    Request,
    Clock,
    Connect(io::Error),
    Busy,
    Peer,
    Rejected,
    Protocol,
    Exchange(io::Error),
}

impl std::fmt::Display for Error {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Config => write!(out, "the SSDB connection file is not usable"),
            Self::Profile => write!(out, "ordinary operations are refused for a VAULT profile"),
            Self::Request => write!(out, "the request could not be encoded or signed"),
            Self::Clock => write!(
                out,
                "a fresh proof could not be issued from the local clock"
            ),
            Self::Connect(error) => write!(out, "could not connect to the SSDB socket: {error}"),
            Self::Busy => write!(out, "the listener queue is full; no request was sent"),
            Self::Peer => write!(out, "the server did not match the configured peer"),
            Self::Rejected => write!(out, "the server rejected the request"),
            Self::Protocol => write!(out, "the session did not produce a valid response"),
            Self::Exchange(error) => {
                write!(
                    out,
                    "transport failed after connect; the outcome may be unknown: {error}"
                )
            }
        }
    }
}

impl std::error::Error for Error {}

/// Application enrollment published by the engine. It names a socket and an
/// application signing key. It never contains a Rack key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Endpoint {
    pub socket: PathBuf,
    pub uid: u32,
    pub gid: u32,
    pub key: PathBuf,
    pub reception: [u8; 16],
    pub principal: [u8; 16],
    pub read_delegation: [u8; 16],
    pub write_delegation: [u8; 16],
    pub building: [u8; 16],
    pub floor: [u8; 16],
    pub flat: [u8; 16],
    pub epoch: u64,
    pub policy_epoch: u64,
    pub table: u64,
    pub request_bytes: u32,
    pub output_bytes: u32,
    pub records: u32,
    pub profile: Profile,
    /// Empty for a connection file that only names the default table.
    pub tables: Vec<TableBinding>,
}

impl Endpoint {
    pub fn write(&self, path: &Path) -> Result<(), Error> {
        self.check()?;
        let mut body = String::from("SSDBCONN1\n");
        let fields = [
            ("socket", path_text(&self.socket)?),
            ("uid", self.uid.to_string()),
            ("gid", self.gid.to_string()),
            ("key", path_text(&self.key)?),
            ("reception", hex(&self.reception)),
            ("principal", hex(&self.principal)),
            ("read_delegation", hex(&self.read_delegation)),
            ("write_delegation", hex(&self.write_delegation)),
            ("building", hex(&self.building)),
            ("floor", hex(&self.floor)),
            ("flat", hex(&self.flat)),
            ("epoch", self.epoch.to_string()),
            ("policy_epoch", self.policy_epoch.to_string()),
            ("table", self.table.to_string()),
            ("request_bytes", self.request_bytes.to_string()),
            ("output_bytes", self.output_bytes.to_string()),
            ("records", self.records.to_string()),
            ("profile", self.profile.as_str().to_string()),
        ];
        for (name, value) in fields {
            if value.is_empty() || value.contains(['\n', '\r', '=']) {
                return Err(Error::Config);
            }
            body.push_str(name);
            body.push('=');
            body.push_str(&value);
            body.push('\n');
        }
        let mut tables = self.tables.clone();
        tables.sort_by(|left, right| left.name.cmp(&right.name));
        for table in tables {
            let name = format!("table.{}", table.name);
            let value = format!(
                "{},{},{},{},{}",
                table.id,
                hex(&table.read),
                hex(&table.write),
                table.columns,
                table.revision
            );
            if name.contains(['\n', '\r', '=']) || value.contains(['\n', '\r', '=']) {
                return Err(Error::Config);
            }
            body.push_str(&name);
            body.push('=');
            body.push_str(&value);
            body.push('\n');
        }
        let tmp = path.with_extension("tmp");
        if tmp.exists() {
            return Err(Error::Config);
        }
        {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)
                .map_err(|_| Error::Config)?;
            file.write_all(body.as_bytes()).map_err(|_| Error::Config)?;
            file.sync_all().map_err(|_| Error::Config)?;
        }
        fs::rename(&tmp, path).map_err(|_| Error::Config)?;
        Ok(())
    }

    pub fn read(path: &Path) -> Result<Self, Error> {
        let text = fs::read_to_string(path).map_err(|_| Error::Config)?;
        let mut lines = text.lines();
        if lines.next() != Some("SSDBCONN1") {
            return Err(Error::Config);
        }
        let mut values = std::collections::BTreeMap::new();
        for line in lines {
            if line.is_empty() {
                continue;
            }
            let (name, value) = line.split_once('=').ok_or(Error::Config)?;
            if value.is_empty() || values.insert(name, value).is_some() {
                return Err(Error::Config);
            }
        }
        let mut take = |name| values.remove(name).ok_or(Error::Config);
        let endpoint = Self {
            socket: PathBuf::from(take("socket")?),
            uid: parse(take("uid")?)?,
            gid: parse(take("gid")?)?,
            key: PathBuf::from(take("key")?),
            reception: id(take("reception")?)?,
            principal: id(take("principal")?)?,
            read_delegation: id(take("read_delegation")?)?,
            write_delegation: id(take("write_delegation")?)?,
            building: id(take("building")?)?,
            floor: id(take("floor")?)?,
            flat: id(take("flat")?)?,
            epoch: parse(take("epoch")?)?,
            policy_epoch: parse(take("policy_epoch")?)?,
            table: parse(take("table")?)?,
            request_bytes: parse(take("request_bytes")?)?,
            output_bytes: parse(take("output_bytes")?)?,
            records: parse(take("records")?)?,
            profile: Profile::parse(take("profile")?)?,
            tables: take_tables(&mut values)?,
        };
        if !values.is_empty() {
            return Err(Error::Config);
        }
        endpoint.check()?;
        Ok(endpoint)
    }

    fn check(&self) -> Result<(), Error> {
        if !self.socket.is_absolute()
            || !self.key.is_absolute()
            || self.socket == self.key
            || NonZeroU64::new(self.epoch).is_none()
            || NonZeroU64::new(self.policy_epoch).is_none()
            || NonZeroU64::new(self.table).is_none()
            || !valid_limits(self.request_bytes, self.output_bytes, self.records)
            || self.read_delegation == self.write_delegation
            || !valid_tables(&self.tables)
        {
            return Err(Error::Config);
        }
        Ok(())
    }
}

/// An enrolled application session. Each call opens one Unix session and closes it.
pub struct Session {
    endpoint: Endpoint,
    signer: SigningKey,
}

impl Session {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, Error> {
        let endpoint = Endpoint::read(path.as_ref())?;
        let bytes = fs::read(&endpoint.key).map_err(|_| Error::Config)?;
        if bytes.len() != 32 || bytes == [0; 32] {
            return Err(Error::Config);
        }
        let mut seed = Zeroizing::new([0; 32]);
        seed.copy_from_slice(&bytes);
        Ok(Self {
            endpoint,
            signer: SigningKey::from_bytes(&seed),
        })
    }

    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    pub fn profile(&self) -> Profile {
        self.endpoint.profile
    }

    /// Use another enrolled table without opening a second engine.
    pub fn bind(&self, name: &str) -> Result<Session, Error> {
        let table = self
            .endpoint
            .tables
            .iter()
            .find(|table| table.name == name)
            .ok_or(Error::Config)?;
        let mut endpoint = self.endpoint.clone();
        endpoint.table = table.id;
        endpoint.read_delegation = table.read;
        endpoint.write_delegation = table.write;
        Ok(Session {
            endpoint,
            signer: self.signer.clone(),
        })
    }

    pub fn read(&self, id: [u8; 16], row: u64, columns: &[u8]) -> Result<Outcome, Error> {
        self.submit(id, &Operation::Read { row, columns })
    }

    pub fn insert(&self, id: [u8; 16], row: u64, values: &[ScalarRef<'_>]) -> Result<u64, Error> {
        match self.submit(id, &Operation::Insert { row, values })? {
            Outcome::Committed(generation) => Ok(generation),
            _ => Err(Error::Protocol),
        }
    }

    pub fn update(
        &self,
        id: [u8; 16],
        row: u64,
        version: u64,
        values: &[ScalarRef<'_>],
    ) -> Result<u64, Error> {
        match self.submit(
            id,
            &Operation::Update {
                row,
                version,
                values,
            },
        )? {
            Outcome::Committed(generation) => Ok(generation),
            _ => Err(Error::Protocol),
        }
    }

    pub fn remove(&self, id: [u8; 16], row: u64, version: u64) -> Result<u64, Error> {
        match self.submit(id, &Operation::Remove { row, version })? {
            Outcome::Committed(generation) => Ok(generation),
            _ => Err(Error::Protocol),
        }
    }

    pub fn commit(&self, id: [u8; 16], changes: &[Change<'_>]) -> Result<u64, Error> {
        match self.submit(id, &Operation::Commit { changes })? {
            Outcome::Committed(generation) => Ok(generation),
            _ => Err(Error::Protocol),
        }
    }

    /// Complete matches in stable row-identifier order.
    ///
    /// The engine scans every visited row against the record budget and rejects
    /// the call when another match would pass `limit`. It does not return a
    /// partial page. A range comparison is `Compare::Less` or `Compare::Greater`.
    pub fn select(
        &self,
        id: [u8; 16],
        columns: &[u8],
        filter: Filter<'_>,
        limit: u16,
    ) -> Result<Vec<MatchRow>, Error> {
        match self.submit(
            id,
            &Operation::Match {
                columns,
                filter,
                limit,
            },
        )? {
            Outcome::Data { bytes, .. } => decode_matches(&bytes),
            _ => Err(Error::Protocol),
        }
    }

    pub fn count(&self, id: [u8; 16], filter: Filter<'_>, limit: u16) -> Result<u16, Error> {
        match self.submit(id, &Operation::Count { filter, limit })? {
            Outcome::Data { bytes, .. } => decode_count(&bytes),
            _ => Err(Error::Protocol),
        }
    }

    /// Resolve one unique indexed value to its stable row identifier.
    pub fn locate(
        &self,
        id: [u8; 16],
        column: u8,
        value: ScalarRef<'_>,
    ) -> Result<Option<u64>, Error> {
        match self.submit(id, &Operation::Locate { column, value })? {
            Outcome::Missing => Ok(None),
            Outcome::Data { bytes, .. } if bytes.len() == 8 => {
                let row =
                    u64::from_be_bytes(bytes.as_slice().try_into().map_err(|_| Error::Protocol)?);
                NonZeroU64::new(row)
                    .map(|row| row.get())
                    .ok_or(Error::Protocol)
                    .map(Some)
            }
            _ => Err(Error::Protocol),
        }
    }

    /// Point one nullable reference column at a row in this Rack.
    ///
    /// The engine accepts the link only when that target version exists.
    /// A missing row, a stale version, or a self-link is `Rejected` or
    /// `Request`. The value is not written by insert or update.
    #[allow(clippy::too_many_arguments)]
    pub fn relate(
        &self,
        id: [u8; 16],
        row: u64,
        version: u64,
        column: u8,
        target_table: u64,
        target_row: u64,
        target_version: u64,
    ) -> Result<u64, Error> {
        if !self.endpoint.profile.allows_ordinary() {
            return Err(Error::Profile);
        }
        let frame = encode_relate(
            &self.endpoint,
            id,
            row,
            version,
            column,
            target_table,
            target_row,
            target_version,
        )?;
        match self.submit_digest(frame, true, checked_relate_digest)? {
            Outcome::Committed(generation) => Ok(generation),
            _ => Err(Error::Protocol),
        }
    }

    /// Follow two to eight signed reads. Each hop except the last projects
    /// the reference column that names the next hop's row.
    pub fn traverse(&self, id: [u8; 16], hops: &[TraversalHop<'_>]) -> Result<Outcome, Error> {
        if !self.endpoint.profile.allows_ordinary() {
            return Err(Error::Profile);
        }
        if !(2..=8).contains(&hops.len()) {
            return Err(Error::Request);
        }
        let now = wall_millis().map_err(|_| Error::Clock)?;
        let expires = now.checked_add(LEASE_MS).ok_or(Error::Clock)?;
        let mut signed = Vec::with_capacity(hops.len());
        for (index, hop) in hops.iter().enumerate() {
            if hop.row == 0
                || (index + 1 < hops.len() && hop.columns.len() != 1)
                || hop.columns.is_empty()
            {
                return Err(Error::Request);
            }
            let mut hop_id = id;
            hop_id[15] = hop_id[15].wrapping_add(index as u8).wrapping_add(1);
            let operation = Operation::Read {
                row: hop.row,
                columns: hop.columns,
            };
            let frame = encode_request(&self.endpoint, hop_id, &operation)?;
            let proof = sign_proof(
                &self.signer,
                &self.endpoint,
                &operation,
                &frame,
                now,
                expires,
            )?;
            signed.push((proof, frame));
        }
        let frame = encode_traverse(&self.endpoint, id, &signed)?;
        self.submit_digest(frame, false, frame_digest)
    }

    fn submit_digest(
        &self,
        frame: Vec<u8>,
        mutation: bool,
        digest_of: impl FnOnce(&[u8]) -> [u8; 32],
    ) -> Result<Outcome, Error> {
        let digest = digest_of(&frame);
        let now = wall_millis().map_err(|_| Error::Clock)?;
        let expires = now.checked_add(LEASE_MS).ok_or(Error::Clock)?;
        let proof = sign_bound(&self.signer, &self.endpoint, mutation, digest, now, expires)?;
        let stream = connect_unix(&self.endpoint.socket)?;
        let response = exchange(
            stream,
            &self.signer,
            self.endpoint.uid,
            self.endpoint.gid,
            &proof,
            &frame,
        )?;
        match decode_response(&response)? {
            Outcome::Missing if !mutation => Ok(Outcome::Missing),
            Outcome::Data { version, bytes } if !mutation => Ok(Outcome::Data { version, bytes }),
            Outcome::Committed(generation) if mutation => Ok(Outcome::Committed(generation)),
            _ => Err(Error::Protocol),
        }
    }

    pub fn submit(&self, id: [u8; 16], operation: &Operation<'_>) -> Result<Outcome, Error> {
        if !self.endpoint.profile.allows_ordinary() {
            return Err(Error::Profile);
        }
        let frame = encode_request(&self.endpoint, id, operation)?;
        let now = wall_millis().map_err(|_| Error::Clock)?;
        let expires = now.checked_add(LEASE_MS).ok_or(Error::Clock)?;
        let proof = sign_proof(
            &self.signer,
            &self.endpoint,
            operation,
            &frame,
            now,
            expires,
        )?;
        let stream = connect_unix(&self.endpoint.socket)?;
        let response = exchange(
            stream,
            &self.signer,
            self.endpoint.uid,
            self.endpoint.gid,
            &proof,
            &frame,
        )?;
        let mutation = operation.is_mutation();
        match decode_response(&response)? {
            Outcome::Missing if !mutation => Ok(Outcome::Missing),
            Outcome::Data { version, bytes } if !mutation => Ok(Outcome::Data { version, bytes }),
            Outcome::Committed(generation) if mutation => Ok(Outcome::Committed(generation)),
            _ => Err(Error::Protocol),
        }
    }

    /// One page of the signed durable integer index, ordered by value then row.
    ///
    /// The engine rejects the call when that index is absent. This does not
    /// scan the table. `after` is the last value and row from the previous
    /// page and is exclusive. `more` means another page was not included.
    pub fn integer_range_page(
        &self,
        id: [u8; 16],
        column: u8,
        minimum: i64,
        maximum: i64,
        limit: u8,
        after: Option<(i64, u64)>,
    ) -> Result<RangePage, Error> {
        if !self.endpoint.profile.allows_ordinary() {
            return Err(Error::Profile);
        }
        let revision = self.table_revision()?;
        let scan_rows = self.endpoint.records;
        let after = match after {
            Some((value, row)) => Some((value, NonZeroU64::new(row).ok_or(Error::Request)?)),
            None => None,
        };
        let frame = encode_range_page(
            &self.endpoint,
            id,
            column,
            minimum,
            maximum,
            scan_rows,
            limit,
            after,
        )?;
        let digest = range_page_digest(
            &self.endpoint,
            revision,
            column,
            minimum,
            maximum,
            scan_rows,
            limit,
            after,
        )?;
        let response = self.submit_negotiated(frame, digest, crate::INTEGER_RANGE)?;
        decode_range_page(&response)
    }

    /// Native projection pages in stable row order.
    ///
    /// The first call reads the current generation. The page request signs
    /// that generation, the schema revision and the policy epoch. A commit
    /// between the two calls rejects the page; this method tries once more
    /// with a new stamp. It does not walk rows itself.
    pub fn projection_page(
        &self,
        id: [u8; 16],
        columns: &[u8],
        after: Option<u64>,
        max_rows: u8,
    ) -> Result<ProjectedPage, Error> {
        if !self.endpoint.profile.allows_ordinary() {
            return Err(Error::Profile);
        }
        if after.is_some_and(|row| row == 0) {
            return Err(Error::Request);
        }
        let mut attempt = 0;
        loop {
            attempt += 1;
            let stamp = self.placement_stamp(id)?;
            let frame =
                encode_projection_page(&self.endpoint, id, stamp, columns, after, max_rows)?;
            let digest = projection_page_digest(&self.endpoint, stamp, columns, after, max_rows)?;
            match self.submit_negotiated(frame, digest, crate::PROJECTION_PAGE) {
                Ok(response) => return decode_projected_page(&response),
                Err(Error::Rejected) if attempt == 1 => continue,
                Err(error) => return Err(error),
            }
        }
    }

    fn table_revision(&self) -> Result<u64, Error> {
        let revision = self
            .endpoint
            .tables
            .iter()
            .find(|table| table.id == self.endpoint.table)
            .map(|table| table.revision)
            .unwrap_or(0);
        if revision == 0 {
            Err(Error::Request)
        } else {
            Ok(revision)
        }
    }

    fn placement_stamp(&self, id: [u8; 16]) -> Result<Stamp, Error> {
        let frame = encode_stamp(&self.endpoint, id)?;
        let digest = stamp_digest(&self.endpoint)?;
        let response = self.submit_negotiated(frame, digest, crate::PROJECTION_PAGE)?;
        let Outcome::Data { version, bytes } = decode_response(&response)? else {
            return Err(Error::Protocol);
        };
        if version == 0 || bytes.len() != 8 {
            return Err(Error::Protocol);
        }
        let revision =
            u64::from_be_bytes(bytes.as_slice().try_into().map_err(|_| Error::Protocol)?);
        if revision == 0 {
            return Err(Error::Protocol);
        }
        Ok(Stamp {
            generation: version,
            schema_revision: revision,
        })
    }

    fn submit_negotiated(
        &self,
        frame: Zeroizing<Vec<u8>>,
        digest: [u8; 32],
        required: u64,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        let now = wall_millis().map_err(|_| Error::Clock)?;
        let expires = now.checked_add(LEASE_MS).ok_or(Error::Clock)?;
        let proof = sign_bound(&self.signer, &self.endpoint, false, digest, now, expires)?;
        let stream = connect_unix(&self.endpoint.socket)?;
        exchange_negotiated(
            stream,
            &self.signer,
            self.endpoint.uid,
            self.endpoint.gid,
            &proof,
            &frame,
            required,
        )
    }
}

pub fn decode_scalars(bytes: &[u8]) -> Result<Vec<Scalar>, Error> {
    let mut input = bytes;
    let count = *input.first().ok_or(Error::Protocol)? as usize;
    input = &input[1..];
    if !(1..=MAX_COLUMNS).contains(&count) {
        return Err(Error::Protocol);
    }
    let mut values = Vec::with_capacity(count);
    for _ in 0..count {
        values.push(take_scalar(&mut input)?);
    }
    if !input.is_empty() {
        return Err(Error::Protocol);
    }
    Ok(values)
}

pub fn decode_matches(bytes: &[u8]) -> Result<Vec<MatchRow>, Error> {
    let (count, mut input) = split_prefix(bytes, 2).ok_or(Error::Protocol)?;
    let count = u16::from_be_bytes(count.try_into().map_err(|_| Error::Protocol)?);
    let mut rows = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let row = u64::from_be_bytes(take(&mut input)?);
        let version = u64::from_be_bytes(take(&mut input)?);
        let length = u32::from_be_bytes(take(&mut input)?) as usize;
        if row == 0 || version == 0 || length > MAX_FRAME {
            return Err(Error::Protocol);
        }
        let (projected, rest) = split_prefix(input, length).ok_or(Error::Protocol)?;
        input = rest;
        rows.push(MatchRow {
            row,
            version,
            values: decode_scalars(projected)?,
        });
    }
    if !input.is_empty() {
        return Err(Error::Protocol);
    }
    Ok(rows)
}

pub fn decode_count(bytes: &[u8]) -> Result<u16, Error> {
    if bytes.len() != 2 {
        return Err(Error::Protocol);
    }
    Ok(u16::from_be_bytes(
        bytes.try_into().map_err(|_| Error::Protocol)?,
    ))
}

pub fn encode_request(
    endpoint: &Endpoint,
    id: [u8; 16],
    operation: &Operation<'_>,
) -> Result<Vec<u8>, Error> {
    endpoint.check()?;
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(b"NSOE\x01");
    out.push(operation.tag());
    for field in [id, endpoint.building, endpoint.floor, endpoint.flat] {
        out.extend_from_slice(&field);
    }
    number(&mut out, endpoint.table)?;
    match operation {
        Operation::Read { row, columns } => {
            number(&mut out, *row)?;
            write_columns(&mut out, columns)?;
        }
        Operation::Insert { row, values } => {
            number(&mut out, *row)?;
            write_values(&mut out, values)?;
        }
        Operation::Update {
            row,
            version,
            values,
        } => {
            number(&mut out, *row)?;
            number(&mut out, *version)?;
            write_values(&mut out, values)?;
        }
        Operation::Remove { row, version } => {
            number(&mut out, *row)?;
            number(&mut out, *version)?;
        }
        Operation::Match {
            columns,
            filter,
            limit,
        } => {
            write_columns(&mut out, columns)?;
            write_filter(&mut out, *filter, *limit)?;
        }
        Operation::Count { filter, limit } => write_filter(&mut out, *filter, *limit)?,
        Operation::Commit { changes } => write_changes(&mut out, changes)?,
        Operation::Locate { column, value } => {
            if *column as usize >= MAX_COLUMNS || matches!(value, ScalarRef::Null) {
                return Err(Error::Request);
            }
            out.push(*column);
            write_scalar(&mut out, *value)?;
        }
    }
    if out.len() > MAX_FRAME {
        return Err(Error::Request);
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn encode_relate(
    endpoint: &Endpoint,
    id: [u8; 16],
    row: u64,
    version: u64,
    column: u8,
    target_table: u64,
    target_row: u64,
    target_version: u64,
) -> Result<Vec<u8>, Error> {
    if column as usize >= MAX_COLUMNS || (target_table == endpoint.table && target_row == row) {
        return Err(Error::Request);
    }
    let reference = encode_reference(&Reference {
        building: endpoint.building,
        flat: endpoint.flat,
        epoch: endpoint.epoch,
        table: target_table,
        row: target_row,
        version: target_version,
    })?;
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(b"NSOE\x01");
    out.push(9);
    for field in [id, endpoint.building, endpoint.floor, endpoint.flat] {
        out.extend_from_slice(&field);
    }
    number(&mut out, endpoint.table)?;
    number(&mut out, row)?;
    number(&mut out, version)?;
    out.push(column);
    out.extend_from_slice(&reference);
    if out.len() > MAX_FRAME {
        return Err(Error::Request);
    }
    Ok(out)
}

fn encode_traverse(
    endpoint: &Endpoint,
    id: [u8; 16],
    hops: &[([u8; PROOF_LEN], Vec<u8>)],
) -> Result<Vec<u8>, Error> {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(b"NSOE\x01");
    out.push(10);
    for field in [id, endpoint.building, endpoint.floor, endpoint.flat] {
        out.extend_from_slice(&field);
    }
    number(&mut out, endpoint.table)?;
    out.push(u8::try_from(hops.len()).map_err(|_| Error::Request)?);
    for (proof, frame) in hops {
        if frame.len() > u16::MAX as usize || out.len() + 4 + proof.len() + frame.len() > MAX_FRAME
        {
            return Err(Error::Request);
        }
        out.extend_from_slice(&(proof.len() as u16).to_be_bytes());
        out.extend_from_slice(proof);
        out.extend_from_slice(&(frame.len() as u16).to_be_bytes());
        out.extend_from_slice(frame);
    }
    Ok(out)
}

fn checked_relate_digest(frame: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"ssdb/v1/checked-local-relationship");
    hash.update(1_u32.to_be_bytes());
    hash.update(frame_digest(frame));
    hash.finalize().into()
}

fn encode_reference(reference: &Reference) -> Result<[u8; 65], Error> {
    if reference.epoch == 0 || reference.table == 0 || reference.row == 0 || reference.version == 0
    {
        return Err(Error::Request);
    }
    let mut bytes = [0; 65];
    bytes[0] = 1;
    bytes[1..17].copy_from_slice(&reference.building);
    bytes[17..33].copy_from_slice(&reference.flat);
    for (chunk, value) in bytes[33..].chunks_mut(8).zip([
        reference.epoch,
        reference.table,
        reference.row,
        reference.version,
    ]) {
        chunk.copy_from_slice(&value.to_be_bytes());
    }
    Ok(bytes)
}

fn decode_reference(bytes: &[u8]) -> Result<Reference, Error> {
    if bytes.len() != 65 || bytes[0] != 1 {
        return Err(Error::Protocol);
    }
    let number = |at: usize| u64::from_be_bytes(bytes[at..at + 8].try_into().unwrap());
    let epoch = number(33);
    let table = number(41);
    let row = number(49);
    let version = number(57);
    if epoch == 0 || table == 0 || row == 0 || version == 0 {
        return Err(Error::Protocol);
    }
    let mut building = [0; 16];
    let mut flat = [0; 16];
    building.copy_from_slice(&bytes[1..17]);
    flat.copy_from_slice(&bytes[17..33]);
    Ok(Reference {
        building,
        flat,
        epoch,
        table,
        row,
        version,
    })
}

fn sign_proof(
    signer: &SigningKey,
    endpoint: &Endpoint,
    operation: &Operation<'_>,
    frame: &[u8],
    issued_ms: u64,
    expires_ms: u64,
) -> Result<[u8; PROOF_LEN], Error> {
    let span = expires_ms.checked_sub(issued_ms).ok_or(Error::Request)?;
    if !(1..=MAX_LEASE_MS).contains(&span) {
        return Err(Error::Request);
    }
    let mut nonce = [0; 32];
    getrandom::fill(&mut nonce).map_err(|_| Error::Request)?;
    let mut body = [0; BODY_LEN];
    let mut cursor = &mut body[..];
    let digest = frame_digest(frame);
    let action = [u8::from(operation.is_mutation()) + 1];
    let limits = limits_bytes(endpoint);
    for field in [
        &PROOF_HEADER[..],
        &endpoint.reception[..],
        &endpoint.principal[..],
        &delegation(endpoint, operation)[..],
        &endpoint.building[..],
        &endpoint.flat[..],
        &digest[..],
        &nonce[..],
        &action[..],
        &endpoint.epoch.to_le_bytes()[..],
        &endpoint.policy_epoch.to_le_bytes()[..],
        &issued_ms.to_le_bytes()[..],
        &expires_ms.to_le_bytes()[..],
        &limits[..],
    ] {
        let (head, tail) = split_prefix_mut(cursor, field.len()).ok_or(Error::Request)?;
        head.copy_from_slice(field);
        cursor = tail;
    }
    if !cursor.is_empty() {
        return Err(Error::Request);
    }
    let mut proof = [0; PROOF_LEN];
    proof[..BODY_LEN].copy_from_slice(&body);
    proof[BODY_LEN..].copy_from_slice(&signer.sign(&body).to_bytes());
    Ok(proof)
}

fn delegation(endpoint: &Endpoint, operation: &Operation<'_>) -> [u8; 16] {
    if operation.is_mutation() {
        endpoint.write_delegation
    } else {
        endpoint.read_delegation
    }
}

fn frame_digest(frame: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"ssdb/v1/nsoe-request");
    hash.update(frame);
    hash.finalize().into()
}

fn limits_bytes(endpoint: &Endpoint) -> [u8; 12] {
    let mut bytes = [0; 12];
    bytes[..4].copy_from_slice(&endpoint.request_bytes.to_le_bytes());
    bytes[4..8].copy_from_slice(&endpoint.output_bytes.to_le_bytes());
    bytes[8..].copy_from_slice(&endpoint.records.to_le_bytes());
    bytes
}

fn connect_unix(path: &Path) -> Result<UnixStream, Error> {
    let address = SocketAddrUnix::new(path).map_err(|error| Error::Connect(error.into()))?;
    let socket = socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )
    .map_err(|error| Error::Connect(error.into()))?;
    match connect(&socket, &address) {
        Ok(()) => {}
        Err(rustix::io::Errno::AGAIN) => return Err(Error::Busy),
        Err(error) => return Err(Error::Connect(error.into())),
    }
    let stream = UnixStream::from(socket);
    stream.set_nonblocking(false).map_err(Error::Connect)?;
    Ok(stream)
}

fn exchange(
    mut stream: UnixStream,
    signer: &SigningKey,
    uid: u32,
    gid: u32,
    proof: &[u8; PROOF_LEN],
    frame: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let peer = socket_peercred(&stream).map_err(|_| Error::Peer)?;
    if peer.uid.as_raw() != uid || peer.gid.as_raw() != gid {
        return Err(Error::Peer);
    }
    if !(1..=MAX_FRAME).contains(&frame.len()) {
        return Err(Error::Request);
    }
    let deadline = Instant::now() + TIMEOUT;
    let mut magic = [0; 5];
    let mut challenge = [0; 32];
    read_exact(&mut stream, &mut magic, deadline)?;
    if &magic != HELLO {
        return Err(Error::Protocol);
    }
    read_exact(&mut stream, &mut challenge, deadline)?;
    let digest = session_digest(&challenge, proof, frame);
    let signature = signer.sign(&digest).to_bytes();
    write_all(&mut stream, &(frame.len() as u32).to_be_bytes(), deadline)?;
    write_all(&mut stream, proof, deadline)?;
    write_all(&mut stream, &signature, deadline)?;
    write_all(&mut stream, frame, deadline)?;
    stream.shutdown(Shutdown::Write).map_err(Error::Exchange)?;
    let mut length = [0; 4];
    read_exact(&mut stream, &mut length, deadline)?;
    let length = u32::from_be_bytes(length) as usize;
    if length == 0 {
        return Err(Error::Rejected);
    }
    if length > MAX_FRAME + 18 {
        return Err(Error::Protocol);
    }
    let mut response = Zeroizing::new(vec![0; length]);
    read_exact(&mut stream, &mut response, deadline)?;
    match read_exact(&mut stream, &mut [0], deadline) {
        Err(Error::Exchange(error)) if error.kind() == io::ErrorKind::UnexpectedEof => {}
        Ok(()) => return Err(Error::Protocol),
        Err(error) => return Err(error),
    }
    decode_response(&response)?;
    Ok(response)
}

fn session_digest(challenge: &[u8; 32], proof: &[u8], frame: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"ssdb/v1/unix-session-proof");
    hash.update(challenge);
    hash.update(proof);
    hash.update(frame);
    hash.finalize().into()
}

fn negotiated_digest(
    challenge: &[u8; 32],
    offer: &[u8],
    selection: &[u8],
    proof: &[u8],
    frame: &[u8],
) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"ssdb/v1/unix-negotiated-session");
    hash.update(challenge);
    hash.update(offer);
    hash.update(selection);
    hash.update(proof);
    hash.update(frame);
    hash.finalize().into()
}

const PAGE_HEADER: usize = 86;
const RANGE_BOUND: u32 = 111;
const STAMP_BOUND: u32 = 64;
const MAX_PAGE_ROWS: u8 = 64;

fn sign_bound(
    signer: &SigningKey,
    endpoint: &Endpoint,
    mutation: bool,
    digest: [u8; 32],
    issued_ms: u64,
    expires_ms: u64,
) -> Result<[u8; PROOF_LEN], Error> {
    let span = expires_ms.checked_sub(issued_ms).ok_or(Error::Request)?;
    if !(1..=MAX_LEASE_MS).contains(&span) {
        return Err(Error::Request);
    }
    let mut nonce = [0; 32];
    getrandom::fill(&mut nonce).map_err(|_| Error::Request)?;
    let mut body = [0; BODY_LEN];
    let mut cursor = &mut body[..];
    let action = [u8::from(mutation) + 1];
    let limits = limits_bytes(endpoint);
    let delegation = if mutation {
        endpoint.write_delegation
    } else {
        endpoint.read_delegation
    };
    for field in [
        &PROOF_HEADER[..],
        &endpoint.reception[..],
        &endpoint.principal[..],
        &delegation[..],
        &endpoint.building[..],
        &endpoint.flat[..],
        &digest[..],
        &nonce[..],
        &action[..],
        &endpoint.epoch.to_le_bytes()[..],
        &endpoint.policy_epoch.to_le_bytes()[..],
        &issued_ms.to_le_bytes()[..],
        &expires_ms.to_le_bytes()[..],
        &limits[..],
    ] {
        let (head, tail) = split_prefix_mut(cursor, field.len()).ok_or(Error::Request)?;
        head.copy_from_slice(field);
        cursor = tail;
    }
    if !cursor.is_empty() {
        return Err(Error::Request);
    }
    let mut proof = [0; PROOF_LEN];
    proof[..BODY_LEN].copy_from_slice(&body);
    proof[BODY_LEN..].copy_from_slice(&signer.sign(&body).to_bytes());
    Ok(proof)
}

fn exchange_negotiated(
    mut stream: UnixStream,
    signer: &SigningKey,
    uid: u32,
    gid: u32,
    proof: &[u8; PROOF_LEN],
    frame: &[u8],
    required: u64,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let peer = socket_peercred(&stream).map_err(|_| Error::Peer)?;
    if peer.uid.as_raw() != uid || peer.gid.as_raw() != gid {
        return Err(Error::Peer);
    }
    if !(1..=MAX_FRAME).contains(&frame.len()) {
        return Err(Error::Request);
    }
    let deadline = Instant::now() + TIMEOUT;
    let mut magic = [0; 5];
    let mut challenge = [0; 32];
    read_exact(&mut stream, &mut magic, deadline)?;
    if &magic != HELLO {
        return Err(Error::Protocol);
    }
    read_exact(&mut stream, &mut challenge, deadline)?;
    let offer = crate::write_offer(crate::CONTRACT_V2, crate::CONTRACT_V2, required, 0);
    write_all(
        &mut stream,
        &crate::NEGOTIATION_MARKER.to_be_bytes(),
        deadline,
    )?;
    write_all(&mut stream, &offer, deadline)?;
    let mut selected = [0; crate::SELECTION_LEN];
    read_exact(&mut stream, &mut selected, deadline)?;
    if selected == [0; crate::SELECTION_LEN] {
        return Err(Error::Rejected);
    }
    let version = u16::from_be_bytes(selected[..2].try_into().map_err(|_| Error::Protocol)?);
    let features = u64::from_be_bytes(selected[2..].try_into().map_err(|_| Error::Protocol)?);
    if version != crate::CONTRACT_V2 || features != required {
        return Err(Error::Rejected);
    }
    let digest = negotiated_digest(&challenge, &offer, &selected, proof, frame);
    let signature = signer.sign(&digest).to_bytes();
    write_all(&mut stream, &(frame.len() as u32).to_be_bytes(), deadline)?;
    write_all(&mut stream, proof, deadline)?;
    write_all(&mut stream, &signature, deadline)?;
    write_all(&mut stream, frame, deadline)?;
    stream.shutdown(Shutdown::Write).map_err(Error::Exchange)?;
    let mut length = [0; 4];
    read_exact(&mut stream, &mut length, deadline)?;
    let length = u32::from_be_bytes(length) as usize;
    if length == 0 {
        return Err(Error::Rejected);
    }
    if length > MAX_FRAME + 18 {
        return Err(Error::Protocol);
    }
    let mut response = Zeroizing::new(vec![0; length]);
    read_exact(&mut stream, &mut response, deadline)?;
    match read_exact(&mut stream, &mut [0], deadline) {
        Err(Error::Exchange(error)) if error.kind() == io::ErrorKind::UnexpectedEof => {}
        Ok(()) => return Err(Error::Protocol),
        Err(error) => return Err(error),
    }
    decode_response(&response)?;
    Ok(response)
}

fn page_prefix(endpoint: &Endpoint, id: [u8; 16], tag: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(PAGE_HEADER);
    out.extend_from_slice(b"NSOE");
    out.push(2);
    out.push(tag);
    out.extend_from_slice(&id);
    out.extend_from_slice(&endpoint.building);
    out.extend_from_slice(&endpoint.floor);
    out.extend_from_slice(&endpoint.flat);
    out.extend_from_slice(&endpoint.table.to_be_bytes());
    out.extend_from_slice(&endpoint.epoch.to_be_bytes());
    out
}

fn stamp_digest(endpoint: &Endpoint) -> Result<[u8; 32], Error> {
    let epoch = NonZeroU64::new(endpoint.epoch).ok_or(Error::Request)?;
    let table = NonZeroU64::new(endpoint.table).ok_or(Error::Request)?;
    let mut hash = Sha256::new();
    hash.update(b"ssdb/v2/typed-placement-stamp");
    hash.update(endpoint.building);
    hash.update(endpoint.floor);
    hash.update(endpoint.flat);
    hash.update(table.get().to_be_bytes());
    hash.update(epoch.get().to_be_bytes());
    Ok(hash.finalize().into())
}

fn encode_stamp(endpoint: &Endpoint, id: [u8; 16]) -> Result<Zeroizing<Vec<u8>>, Error> {
    if endpoint.request_bytes < STAMP_BOUND {
        return Err(Error::Request);
    }
    Ok(Zeroizing::new(page_prefix(endpoint, id, 1)))
}

#[allow(clippy::too_many_arguments)]
fn range_page_digest(
    endpoint: &Endpoint,
    revision: u64,
    column: u8,
    minimum: i64,
    maximum: i64,
    scan_rows: u32,
    limit: u8,
    after: Option<(i64, NonZeroU64)>,
) -> Result<[u8; 32], Error> {
    if column as usize >= MAX_COLUMNS
        || minimum > maximum
        || !(1..=MAX_PAGE_ROWS).contains(&limit)
        || scan_rows == 0
        || scan_rows as usize > MAX_RECORDS
        || revision == 0
    {
        return Err(Error::Request);
    }
    let mut hash = Sha256::new();
    hash.update(b"ssdb/v2/typed-durable-integer-range-page");
    hash.update(endpoint.building);
    hash.update(endpoint.floor);
    hash.update(endpoint.flat);
    hash.update(endpoint.table.to_be_bytes());
    hash.update(endpoint.epoch.to_be_bytes());
    hash.update(revision.to_be_bytes());
    hash.update([column]);
    hash.update(minimum.to_be_bytes());
    hash.update(maximum.to_be_bytes());
    hash.update(scan_rows.to_be_bytes());
    hash.update([limit]);
    hash.update([u8::from(after.is_some())]);
    if let Some((value, row)) = after {
        hash.update(value.to_be_bytes());
        hash.update(row.get().to_be_bytes());
    }
    Ok(hash.finalize().into())
}

#[allow(clippy::too_many_arguments)]
fn encode_range_page(
    endpoint: &Endpoint,
    id: [u8; 16],
    column: u8,
    minimum: i64,
    maximum: i64,
    scan_rows: u32,
    limit: u8,
    after: Option<(i64, NonZeroU64)>,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    if endpoint.request_bytes < RANGE_BOUND {
        return Err(Error::Request);
    }
    let result = 3 + 16 * u32::from(limit);
    if result > endpoint.output_bytes || scan_rows > endpoint.records {
        return Err(Error::Request);
    }
    let stored = endpoint
        .tables
        .iter()
        .find(|table| table.id == endpoint.table)
        .map(|table| table.revision)
        .unwrap_or(0);
    range_page_digest(
        endpoint, stored, column, minimum, maximum, scan_rows, limit, after,
    )?;
    let mut out = page_prefix(endpoint, id, 2);
    out.extend_from_slice(&stored.to_be_bytes());
    out.push(column);
    out.extend_from_slice(&minimum.to_be_bytes());
    out.extend_from_slice(&maximum.to_be_bytes());
    out.extend_from_slice(&scan_rows.to_be_bytes());
    out.push(limit);
    match after {
        None => out.push(0),
        Some((value, row)) => {
            out.push(1);
            out.extend_from_slice(&value.to_be_bytes());
            out.extend_from_slice(&row.get().to_be_bytes());
        }
    }
    if out.len() > MAX_FRAME {
        return Err(Error::Request);
    }
    Ok(Zeroizing::new(out))
}

fn projection_page_digest(
    endpoint: &Endpoint,
    stamp: Stamp,
    columns: &[u8],
    after: Option<u64>,
    max_rows: u8,
) -> Result<[u8; 32], Error> {
    if columns.is_empty()
        || columns.len() > MAX_COLUMNS
        || columns.iter().any(|column| *column as usize >= MAX_COLUMNS)
        || columns.windows(2).any(|pair| pair[0] >= pair[1])
        || !(1..=MAX_PAGE_ROWS).contains(&max_rows)
        || u32::from(max_rows) > endpoint.records
        || stamp.generation == 0
        || stamp.schema_revision == 0
    {
        return Err(Error::Request);
    }
    let max_bytes = endpoint.output_bytes;
    if max_bytes < 17 || max_bytes as usize > MAX_FRAME {
        return Err(Error::Request);
    }
    let mut hash = Sha256::new();
    hash.update(b"ssdb/v1/typed-projection-page");
    hash.update(endpoint.building);
    hash.update(endpoint.floor);
    hash.update(endpoint.flat);
    for value in [
        endpoint.table,
        endpoint.epoch,
        stamp.schema_revision,
        stamp.generation,
        endpoint.policy_epoch,
    ] {
        hash.update(value.to_be_bytes());
    }
    hash.update(after.unwrap_or(0).to_be_bytes());
    hash.update([max_rows]);
    hash.update(max_bytes.to_be_bytes());
    hash.update([columns.len() as u8]);
    hash.update(columns);
    Ok(hash.finalize().into())
}

fn encode_projection_page(
    endpoint: &Endpoint,
    id: [u8; 16],
    stamp: Stamp,
    columns: &[u8],
    after: Option<u64>,
    max_rows: u8,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    projection_page_digest(endpoint, stamp, columns, after, max_rows)?;
    let bound = 102 + columns.len();
    if bound > endpoint.request_bytes as usize {
        return Err(Error::Request);
    }
    let mut out = page_prefix(endpoint, id, 3);
    out.extend_from_slice(&stamp.schema_revision.to_be_bytes());
    out.extend_from_slice(&stamp.generation.to_be_bytes());
    out.extend_from_slice(&endpoint.policy_epoch.to_be_bytes());
    out.extend_from_slice(&after.unwrap_or(0).to_be_bytes());
    out.push(max_rows);
    out.extend_from_slice(&endpoint.output_bytes.to_be_bytes());
    out.push(columns.len() as u8);
    out.extend_from_slice(columns);
    Ok(Zeroizing::new(out))
}

fn decode_range_page(frame: &[u8]) -> Result<RangePage, Error> {
    let Outcome::Data { bytes, .. } = decode_response(frame)? else {
        return Err(Error::Protocol);
    };
    if bytes.len() < 3 {
        return Err(Error::Protocol);
    }
    let more = match bytes[0] {
        0 => false,
        1 => true,
        _ => return Err(Error::Protocol),
    };
    let count = u16::from_be_bytes(bytes[1..3].try_into().map_err(|_| Error::Protocol)?) as usize;
    if bytes.len() != 3 + count * 16 || count > usize::from(MAX_PAGE_ROWS) {
        return Err(Error::Protocol);
    }
    let mut hits = Vec::with_capacity(count);
    for chunk in bytes[3..].chunks(16) {
        let value = i64::from_be_bytes(chunk[..8].try_into().map_err(|_| Error::Protocol)?);
        let row = u64::from_be_bytes(chunk[8..].try_into().map_err(|_| Error::Protocol)?);
        if row == 0 {
            return Err(Error::Protocol);
        }
        hits.push(RangeHit { value, row });
    }
    if more && hits.len() < usize::from(MAX_PAGE_ROWS) && hits.is_empty() {
        return Err(Error::Protocol);
    }
    Ok(RangePage { hits, more })
}

fn decode_projected_page(frame: &[u8]) -> Result<ProjectedPage, Error> {
    let Outcome::Data { version, bytes } = decode_response(frame)? else {
        return Err(Error::Protocol);
    };
    if bytes.len() < 10 || version == 0 {
        return Err(Error::Protocol);
    }
    let next = u64::from_be_bytes(bytes[..8].try_into().map_err(|_| Error::Protocol)?);
    let count = u16::from_be_bytes(bytes[8..10].try_into().map_err(|_| Error::Protocol)?) as usize;
    let mut input = &bytes[10..];
    let mut rows = Vec::with_capacity(count);
    for _ in 0..count {
        if input.len() < 20 {
            return Err(Error::Protocol);
        }
        let row = u64::from_be_bytes(input[..8].try_into().map_err(|_| Error::Protocol)?);
        let row_version = u64::from_be_bytes(input[8..16].try_into().map_err(|_| Error::Protocol)?);
        let length =
            u32::from_be_bytes(input[16..20].try_into().map_err(|_| Error::Protocol)?) as usize;
        input = &input[20..];
        if row == 0 || row_version == 0 || length > input.len() {
            return Err(Error::Protocol);
        }
        let values = decode_scalars(&input[..length])?;
        input = &input[length..];
        rows.push(ProjectedRow {
            row,
            version: row_version,
            values,
        });
    }
    if !input.is_empty() {
        return Err(Error::Protocol);
    }
    Ok(ProjectedPage {
        generation: version,
        next_after: NonZeroU64::new(next).map(NonZeroU64::get),
        rows,
    })
}

fn decode_response(frame: &[u8]) -> Result<Outcome, Error> {
    let (header, bytes) = split_prefix(frame, 18).ok_or(Error::Protocol)?;
    if &header[..5] != RESPONSE {
        return Err(Error::Protocol);
    }
    let version = u64::from_be_bytes(header[6..14].try_into().map_err(|_| Error::Protocol)?);
    let length =
        u32::from_be_bytes(header[14..18].try_into().map_err(|_| Error::Protocol)?) as usize;
    if length > MAX_FRAME || bytes.len() != length {
        return Err(Error::Protocol);
    }
    match (header[5], NonZeroU64::new(version), length) {
        (0, None, 0) => Ok(Outcome::Missing),
        (1, Some(version), 1..) => Ok(Outcome::Data {
            version: version.get(),
            bytes: Zeroizing::new(bytes.to_vec()),
        }),
        (2, Some(version), 0) => Ok(Outcome::Committed(version.get())),
        _ => Err(Error::Protocol),
    }
}

fn read_exact(
    stream: &mut UnixStream,
    mut bytes: &mut [u8],
    deadline: Instant,
) -> Result<(), Error> {
    while !bytes.is_empty() {
        stream
            .set_read_timeout(Some(remaining(deadline)?))
            .map_err(Error::Exchange)?;
        match stream.read(bytes) {
            Ok(0) => return Err(Error::Exchange(io::ErrorKind::UnexpectedEof.into())),
            Ok(count) => bytes = &mut bytes[count..],
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(Error::Exchange(error)),
        }
    }
    Ok(())
}

fn write_all(stream: &mut UnixStream, mut bytes: &[u8], deadline: Instant) -> Result<(), Error> {
    while !bytes.is_empty() {
        stream
            .set_write_timeout(Some(remaining(deadline)?))
            .map_err(Error::Exchange)?;
        match stream.write(bytes) {
            Ok(0) => return Err(Error::Exchange(io::ErrorKind::WriteZero.into())),
            Ok(count) => bytes = &bytes[count..],
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(Error::Exchange(error)),
        }
    }
    Ok(())
}

fn remaining(deadline: Instant) -> Result<Duration, Error> {
    let duration = deadline.saturating_duration_since(Instant::now());
    if duration.is_zero() {
        Err(Error::Exchange(io::ErrorKind::TimedOut.into()))
    } else {
        Ok(duration)
    }
}

fn number(out: &mut Vec<u8>, value: u64) -> Result<(), Error> {
    if value == 0 {
        return Err(Error::Request);
    }
    out.extend_from_slice(&value.to_be_bytes());
    Ok(())
}

fn write_columns(out: &mut Vec<u8>, columns: &[u8]) -> Result<(), Error> {
    if !(1..=MAX_COLUMNS).contains(&columns.len())
        || columns.iter().any(|column| *column as usize >= MAX_COLUMNS)
        || columns.windows(2).any(|pair| pair[0] >= pair[1])
    {
        return Err(Error::Request);
    }
    out.push(columns.len() as u8);
    out.extend_from_slice(columns);
    Ok(())
}

fn write_changes(out: &mut Vec<u8>, changes: &[Change<'_>]) -> Result<(), Error> {
    if !(1..=MAX_MUTATIONS).contains(&changes.len()) {
        return Err(Error::Request);
    }
    let mut previous = 0;
    for change in changes {
        let row = match change {
            Change::Insert { row, .. }
            | Change::Update { row, .. }
            | Change::Remove { row, .. } => *row,
        };
        if row <= previous {
            return Err(Error::Request);
        }
        previous = row;
    }
    out.push(changes.len() as u8);
    for change in changes {
        match *change {
            Change::Insert { row, values } => {
                out.push(2);
                number(out, row)?;
                write_values(out, values)?;
            }
            Change::Update {
                row,
                version,
                values,
            } => {
                out.push(3);
                number(out, row)?;
                number(out, version)?;
                write_values(out, values)?;
            }
            Change::Remove { row, version } => {
                out.push(4);
                number(out, row)?;
                number(out, version)?;
            }
        }
    }
    Ok(())
}

fn write_values(out: &mut Vec<u8>, values: &[ScalarRef<'_>]) -> Result<(), Error> {
    if !(1..=MAX_COLUMNS).contains(&values.len()) {
        return Err(Error::Request);
    }
    out.push(values.len() as u8);
    for value in values {
        write_scalar(out, *value)?;
    }
    Ok(())
}

fn write_filter(out: &mut Vec<u8>, filter: Filter<'_>, limit: u16) -> Result<(), Error> {
    if filter.column as usize >= MAX_COLUMNS || !(1..=MAX_RESULTS).contains(&limit) {
        return Err(Error::Request);
    }
    if matches!(filter.compare, Compare::Less | Compare::Greater)
        && !matches!(filter.value, ScalarRef::Integer(_) | ScalarRef::Text(_))
    {
        return Err(Error::Request);
    }
    if matches!(filter.value, ScalarRef::Null) {
        return Err(Error::Request);
    }
    out.push(filter.column);
    out.push(match filter.compare {
        Compare::Equal => 1,
        Compare::NotEqual => 2,
        Compare::Less => 3,
        Compare::Greater => 4,
    });
    write_scalar(out, filter.value)?;
    out.extend_from_slice(&limit.to_be_bytes());
    Ok(())
}

fn write_scalar(out: &mut Vec<u8>, value: ScalarRef<'_>) -> Result<(), Error> {
    let size = match value {
        ScalarRef::Null | ScalarRef::Boolean(_) => 1,
        ScalarRef::Integer(_) => 9,
        ScalarRef::Text(value) => value.len().saturating_add(3),
        ScalarRef::Bytes(value) => value.len().saturating_add(3),
    };
    if size > MAX_SCALAR + 3 || size > MAX_FRAME.saturating_sub(out.len()) {
        return Err(Error::Request);
    }
    match value {
        ScalarRef::Null => out.push(0),
        ScalarRef::Boolean(false) => out.push(1),
        ScalarRef::Boolean(true) => out.push(2),
        ScalarRef::Integer(value) => {
            out.push(3);
            out.extend_from_slice(&value.to_be_bytes());
        }
        ScalarRef::Text(value) => write_bytes(out, 4, value.as_bytes()),
        ScalarRef::Bytes(value) => write_bytes(out, 5, value),
    }
    Ok(())
}

fn write_bytes(out: &mut Vec<u8>, tag: u8, bytes: &[u8]) {
    out.push(tag);
    out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn take_scalar(input: &mut &[u8]) -> Result<Scalar, Error> {
    let tag = *input.first().ok_or(Error::Protocol)?;
    *input = &input[1..];
    Ok(match tag {
        0 => Scalar::Null,
        1 => Scalar::Boolean(false),
        2 => Scalar::Boolean(true),
        3 => {
            let bytes = take::<8>(input)?;
            Scalar::Integer(i64::from_be_bytes(bytes))
        }
        4 => Scalar::Text(String::from_utf8(take_bytes(input)?).map_err(|_| Error::Protocol)?),
        5 => Scalar::Bytes(take_bytes(input)?),
        6 => {
            if input.len() < 65 {
                return Err(Error::Protocol);
            }
            let (encoded, rest) = input.split_at(65);
            *input = rest;
            Scalar::Reference(decode_reference(encoded)?)
        }
        _ => return Err(Error::Protocol),
    })
}

fn take_bytes(input: &mut &[u8]) -> Result<Vec<u8>, Error> {
    let length = u16::from_be_bytes(take(input)?) as usize;
    if length > MAX_SCALAR {
        return Err(Error::Protocol);
    }
    let (head, tail) = split_prefix(input, length).ok_or(Error::Protocol)?;
    *input = tail;
    Ok(head.to_vec())
}

fn take<const N: usize>(input: &mut &[u8]) -> Result<[u8; N], Error> {
    let (head, tail) = split_prefix(input, N).ok_or(Error::Protocol)?;
    *input = tail;
    head.try_into().map_err(|_| Error::Protocol)
}

fn split_prefix(bytes: &[u8], mid: usize) -> Option<(&[u8], &[u8])> {
    if mid > bytes.len() {
        None
    } else {
        Some(bytes.split_at(mid))
    }
}

fn split_prefix_mut(bytes: &mut [u8], mid: usize) -> Option<(&mut [u8], &mut [u8])> {
    if mid > bytes.len() {
        None
    } else {
        Some(bytes.split_at_mut(mid))
    }
}

fn valid_limits(request: u32, output: u32, records: u32) -> bool {
    request != 0
        && request as usize <= MAX_SNAPSHOT_BYTES
        && output as usize <= MAX_SNAPSHOT_BYTES
        && records != 0
        && records as usize <= MAX_RECORDS
}

fn valid_tables(tables: &[TableBinding]) -> bool {
    let mut names = Vec::new();
    let mut ids = Vec::new();
    for table in tables {
        if !label(&table.name)
            || NonZeroU64::new(table.id).is_none()
            || !(1..=MAX_COLUMNS).contains(&(table.columns as usize))
            || table.read == table.write
        {
            return false;
        }
        names.push(table.name.as_str());
        ids.push(table.id);
    }
    names.sort_unstable();
    ids.sort_unstable();
    names.windows(2).all(|pair| pair[0] != pair[1]) && ids.windows(2).all(|pair| pair[0] != pair[1])
}

fn label(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 32
        && bytes[0].is_ascii_lowercase()
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
}

fn take_tables(
    values: &mut std::collections::BTreeMap<&str, &str>,
) -> Result<Vec<TableBinding>, Error> {
    let keys = values
        .keys()
        .filter(|key| key.starts_with("table."))
        .copied()
        .collect::<Vec<_>>();
    let mut tables = Vec::with_capacity(keys.len());
    for key in keys {
        let name = key.strip_prefix("table.").ok_or(Error::Config)?;
        let value = values.remove(key).ok_or(Error::Config)?;
        tables.push(parse_table(name, value)?);
    }
    tables.sort_by(|left, right| left.name.cmp(&right.name));
    Ok(tables)
}

fn parse_table(name: &str, value: &str) -> Result<TableBinding, Error> {
    let mut parts = value.split(',');
    let table_id = parse(parts.next().ok_or(Error::Config)?)?;
    let read = id(parts.next().ok_or(Error::Config)?)?;
    let write = id(parts.next().ok_or(Error::Config)?)?;
    let columns = parse(parts.next().ok_or(Error::Config)?)?;
    let revision = match parts.next() {
        Some(value) => parse(value)?,
        None => 0,
    };
    if parts.next().is_some() {
        return Err(Error::Config);
    }
    Ok(TableBinding {
        name: name.to_string(),
        id: table_id,
        read,
        write,
        columns,
        revision,
    })
}

fn wall_millis() -> Result<u64, ()> {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| ())?
            .as_millis(),
    )
    .map_err(|_| ())
}

fn path_text(path: &Path) -> Result<String, Error> {
    let text = path.to_str().ok_or(Error::Config)?;
    if !path.is_absolute() || text.contains(['\n', '\r', '=']) {
        return Err(Error::Config);
    }
    Ok(text.to_string())
}

fn parse<T: std::str::FromStr>(value: &str) -> Result<T, Error> {
    value.parse().map_err(|_| Error::Config)
}

fn id(value: &str) -> Result<[u8; 16], Error> {
    if value.len() != 32 {
        return Err(Error::Config);
    }
    let mut bytes = [0; 16];
    for (index, chunk) in value.as_bytes().chunks(2).enumerate() {
        bytes[index] =
            u8::from_str_radix(std::str::from_utf8(chunk).map_err(|_| Error::Config)?, 16)
                .map_err(|_| Error::Config)?;
    }
    Ok(bytes)
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0xf) as usize] as char);
    }
    out
}
