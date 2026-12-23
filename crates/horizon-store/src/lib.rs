#![forbid(unsafe_code)]
//! The Central service-record storage boundary. Not an authentication layer.
//! A trusted operator binds each private endpoint to its owning tenant and
//! provisions the schema below; never accept endpoints from a network caller.
use horizon_core::advisory::{CurrentService, OperationName};
use horizon_core::catalogue::{AppKey, Name, NamedServices, Protocol, ServiceKey};
use libssdb::client::{
    decode_scalars, Endpoint, Error as ClientError, Operation, Outcome, Profile, Scalar, ScalarRef,
    Session, TableBinding,
};
use std::{
    collections::BTreeSet,
    num::NonZeroU64,
    path::{Path, PathBuf},
    sync::Arc,
};
pub mod evidence;
pub mod gateway_registry;
pub mod intent;
#[cfg(feature = "legacy-sqlite-preview")]
pub mod legacy_catalogue_review;
pub mod membership;
pub mod migration_audit;
pub mod migration_evidence;
pub mod nonce;
pub mod panel_services;
pub mod publication;
pub mod worker_approval;
pub mod zone;

pub const TABLE: &str = "horizon-services";
pub const MEMBERSHIP_TABLE: &str = "horizon-members";
pub const SCHEMA: [&str; 6] = ["!text", "integer", "integer", "bytes", "integer", "boolean"];
/// The explicit fresh layout has an exact membership discriminator. It is
/// written in the authoritative service mutation, never in a side table.
pub const MEMBERSHIP_SCHEMA: [&str; 7] = [
    "!text", "integer", "integer", "bytes", "integer", "boolean", "text",
];
const COLUMNS: [u8; 6] = [0, 1, 2, 3, 4, 5];
const MAX_OPERATIONS: usize = 16;
const MAX_OPERATION_BYTES: usize = MAX_OPERATIONS * 161;

#[derive(Debug, Eq, PartialEq)]
pub enum Error {
    Scope,
    Schema,
    InvalidManifest,
    Unavailable,
    UnexpectedReply,
    MutationUnknown,
    Rejected,
    Withdrawn,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Manifest {
    pub protocol: Protocol,
    pub operations: BTreeSet<OperationName>,
    pub max_payload_bytes: u32,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Stored {
    origin: Arc<()>,
    key: ServiceKey,
    row: NonZeroU64,
    row_version: NonZeroU64,
    revision: i64,
    active: bool,
    manifest: Manifest,
}

impl Stored {
    pub fn revision(&self) -> i64 {
        self.revision
    }
    pub fn active(&self) -> bool {
        self.active
    }
    pub fn manifest(&self) -> Option<&Manifest> {
        self.active.then_some(&self.manifest)
    }

    /// Borrow only the active, scoped service metadata already validated by
    /// the native row decoder. A tombstone has no directory projection.
    pub fn current_service(&self) -> Option<CurrentService<'_>> {
        let manifest = self.manifest()?;
        Some(CurrentService {
            key: &self.key,
            operations: &manifest.operations,
            protocol: manifest.protocol,
            revision: u64::try_from(self.revision).ok()?,
            max_payload_bytes: manifest.max_payload_bytes,
        })
    }
}

pub struct Store {
    origin: Arc<()>,
    tenant: Name,
    session: Session,
    membership_layout: bool,
}

impl Store {
    pub fn open(tenant: Name, endpoint: impl AsRef<Path>) -> Result<Self, Error> {
        Self::open_layout(tenant, endpoint, false)
    }

    /// Opt into the seven-column layout on a newly provisioned catalogue.
    /// The private Rack must provide complete row visibility for its owning
    /// tenant. This does not migrate or read a six-column catalogue.
    pub fn open_membership(tenant: Name, endpoint: impl AsRef<Path>) -> Result<Self, Error> {
        Self::open_layout(tenant, endpoint, true)
    }

    fn open_layout(
        tenant: Name,
        endpoint: impl AsRef<Path>,
        membership_layout: bool,
    ) -> Result<Self, Error> {
        let session = Session::open(endpoint).map_err(read_error)?;
        let (table, columns) =
            catalogue_binding(session.endpoint().tables.as_slice(), membership_layout)?;
        let session = bind_private_table(session, table, columns)?;
        Ok(Self {
            origin: Arc::new(()),
            tenant,
            session,
            membership_layout,
        })
    }

    /// The row family already admitted by this native store.
    pub fn uses_membership_layout(&self) -> bool {
        self.membership_layout
    }

    /// Only the socket of the parsed, bound session, not key material.
    pub fn socket_path(&self) -> &Path {
        &self.session.endpoint().socket
    }

    /// Observe the same descriptor already admitted by this store, without
    /// reopening the path or selecting a new session or table.
    pub fn bound_catalogue_schema(&self) -> Result<CatalogueSchemaWitness, Error> {
        schema_from_tables(&self.session.endpoint().tables, self.membership_layout)
    }

    /// A comparison-only snapshot of the bound enrollment, not an
    /// authority, attestation, or disclosure of signing key material.
    pub fn bound_catalogue_custody(&self) -> CatalogueCustodyWitness {
        let e = self.session.endpoint();
        CatalogueCustodyWitness {
            reception: e.reception,
            principal: e.principal,
            read_delegation: e.read_delegation,
            write_delegation: e.write_delegation,
            building: e.building,
            floor: e.floor,
            flat: e.flat,
            epoch: e.epoch,
            policy_epoch: e.policy_epoch,
            table: e.table,
            uid: e.uid,
            gid: e.gid,
        }
    }

    /// A row id comes from the trusted allocator, not the application request.
    /// The unique key and the row id must both be unused; never upsert.
    pub fn register(
        &self,
        id: [u8; 16],
        row: NonZeroU64,
        key: &ServiceKey,
        manifest: &Manifest,
    ) -> Result<u64, Error> {
        let exact = scoped_key(&self.tenant, key)?;
        let encoded = encode_operations(manifest)?;
        let scope = membership_key(&self.tenant, &key.app)?;
        let row_values = row_fields(
            self.membership_layout,
            values(&exact, 1, manifest, &encoded, true),
            Some(&scope),
        );
        mutation(self.session.submit(
            id,
            &Operation::Insert {
                row: row.get(),
                values: &row_values,
            },
        ))
    }

    /// Locate through the unique index; then independently check row identity.
    /// Read only the exact requested keys, in the supplied order, against
    /// one private enrollment. Any native error suppresses the whole result.
    /// Individual native reads can observe different transaction moments.
    pub fn read_named(
        &self,
        selection: &NamedServices<'_>,
        ids: &[[[u8; 16]; 2]],
    ) -> Result<Vec<Option<Stored>>, Error> {
        self.read_named_while(selection, ids, &|| true)
    }

    /// Carry the combined caller gate through every native lookup/read.
    /// Stops on the first denial or native error and returns no partial list.
    pub fn read_named_while(
        &self,
        selection: &NamedServices<'_>,
        ids: &[[[u8; 16]; 2]],
        allowed: &dyn Fn() -> bool,
    ) -> Result<Vec<Option<Stored>>, Error> {
        validate_named_reads(&self.tenant, selection, ids)?;
        selection
            .keys()
            .iter()
            .zip(ids)
            .map(|(key, [locate, read])| self.read_while(*locate, *read, key, allowed))
            .collect()
    }

    pub fn read(
        &self,
        locate_id: [u8; 16],
        read_id: [u8; 16],
        key: &ServiceKey,
    ) -> Result<Option<Stored>, Error> {
        self.read_while(locate_id, read_id, key, &|| true)
    }

    /// Read an exact service only while the caller's combined live checks
    /// hold. A revocation after Locate suppresses both Read and disclosure.
    pub fn read_while(
        &self,
        locate_id: [u8; 16],
        read_id: [u8; 16],
        key: &ServiceKey,
        allowed: &dyn Fn() -> bool,
    ) -> Result<Option<Stored>, Error> {
        read_ids(locate_id, read_id)?;
        let exact = scoped_key(&self.tenant, key)?;
        guarded_lookup(
            allowed,
            || {
                self.session
                    .locate(locate_id, 0, ScalarRef::Text(&exact))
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
                decode_row(
                    self.origin.clone(),
                    key,
                    &exact,
                    row,
                    version,
                    &decode_scalars(&bytes).map_err(read_error)?,
                )
            },
        )
    }

    pub fn revise(
        &self,
        id: [u8; 16],
        current: &Stored,
        manifest: &Manifest,
    ) -> Result<u64, Error> {
        self.change(id, current, manifest, true)
    }

    /// Preserve a tombstone, the unique key and the revision fence.
    /// Reactivation requires a separately designed authority path.
    pub fn withdraw(&self, id: [u8; 16], current: &Stored) -> Result<u64, Error> {
        self.change(id, current, &current.manifest, false)
    }

    fn change(
        &self,
        id: [u8; 16],
        current: &Stored,
        manifest: &Manifest,
        active: bool,
    ) -> Result<u64, Error> {
        let exact = scoped_key(&self.tenant, &current.key)?;
        ensure_origin(&self.origin, &current.origin)?;
        let revision = successor(current.revision, current.active)?;
        let encoded = encode_operations(manifest)?;
        let scope = membership_key(&self.tenant, &current.key.app)?;
        let row_values = row_fields(
            self.membership_layout,
            values(&exact, revision, manifest, &encoded, active),
            active.then_some(scope.as_str()),
        );
        mutation(self.session.submit(
            id,
            &Operation::Update {
                row: current.row.get(),
                version: current.row_version.get(),
                values: &row_values,
            },
        ))
    }
}

/// Reject missing, malformed and non-private enrollment descriptors. This is
/// strictly a configuration check; no server liveness is inferred.
pub fn validate_private_enrollment(endpoint: impl AsRef<Path>) -> Result<(), Error> {
    private_enrollment_socket(endpoint).map(|_| ())
}

/// Expose the socket named by an already parsed private enrollment so an
/// owning supervisor can enforce its deployment boundary before launch.
pub fn private_enrollment_socket(endpoint: impl AsRef<Path>) -> Result<PathBuf, Error> {
    let session = Session::open(endpoint).map_err(read_error)?;
    if session.profile() != Profile::Private {
        return Err(Error::Scope);
    }
    Ok(session.endpoint().socket.clone())
}

/// Read the exact native descriptor's filesystem references without opening
/// its signing seed or a connection. Deployment code must constrain both
/// paths to the operator-selected application's separate custody boundary.
pub fn private_enrollment_paths(connection: impl AsRef<Path>) -> Result<(PathBuf, PathBuf), Error> {
    let endpoint = Endpoint::read(connection.as_ref()).map_err(read_error)?;
    if endpoint.profile != Profile::Private {
        return Err(Error::Scope);
    }
    Ok((endpoint.socket, endpoint.key))
}

fn open_private_table(
    endpoint: impl AsRef<Path>,
    table_name: &str,
    columns: usize,
) -> Result<Session, Error> {
    let session = Session::open(endpoint).map_err(read_error)?;
    bind_private_table(session, table_name, columns)
}

/// Opaque, non-secret comparison of the coordinates and epochs on the
/// already bound catalogue enrollment. This does not attest the endpoint.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct CatalogueCustodyWitness {
    reception: [u8; 16],
    principal: [u8; 16],
    read_delegation: [u8; 16],
    write_delegation: [u8; 16],
    building: [u8; 16],
    floor: [u8; 16],
    flat: [u8; 16],
    epoch: u64,
    policy_epoch: u64,
    table: u64,
    uid: u32,
    gid: u32,
}

impl CatalogueCustodyWitness {
    /// Compare the installed storage identity with an independently pinned
    /// coordinate. A data epoch is not a committed storage generation.
    pub fn matches_storage_identity(&self, building: [u8; 16], flat: [u8; 16], epoch: u64) -> bool {
        self.building == building && self.flat == flat && self.epoch == epoch
    }
}

/// Non-secret schema metadata from the native enrollment descriptor.
/// This does not establish column types, restored data or service liveness.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CatalogueSchemaWitness {
    pub table_id: u64,
    pub columns: u8,
    pub revision: u64,
    pub membership_layout: bool,
}

/// Read the exact descriptor only, with no signing-seed or socket access.
pub fn catalogue_schema_witness(
    connection: impl AsRef<Path>,
    membership_layout: bool,
) -> Result<CatalogueSchemaWitness, Error> {
    let endpoint = Endpoint::read(connection.as_ref()).map_err(read_error)?;
    if endpoint.profile != Profile::Private {
        return Err(Error::Scope);
    }
    schema_from_tables(&endpoint.tables, membership_layout)
}

fn schema_from_tables(
    tables: &[TableBinding],
    membership_layout: bool,
) -> Result<CatalogueSchemaWitness, Error> {
    let table = select_catalogue_binding(tables, membership_layout)?;
    Ok(CatalogueSchemaWitness {
        table_id: table.id,
        columns: table.columns,
        revision: table.revision,
        membership_layout,
    })
}

fn catalogue_binding(
    tables: &[TableBinding],
    membership_layout: bool,
) -> Result<(&'static str, usize), Error> {
    let table = select_catalogue_binding(tables, membership_layout)?;
    let name = if membership_layout {
        MEMBERSHIP_TABLE
    } else {
        TABLE
    };
    Ok((name, usize::from(table.columns)))
}

fn select_catalogue_binding(
    tables: &[TableBinding],
    membership_layout: bool,
) -> Result<&TableBinding, Error> {
    let (table, opposite, columns) = if membership_layout {
        (MEMBERSHIP_TABLE, TABLE, MEMBERSHIP_SCHEMA.len())
    } else {
        (TABLE, MEMBERSHIP_TABLE, SCHEMA.len())
    };
    if tables.iter().any(|binding| binding.name == opposite) {
        return Err(Error::Schema);
    }
    let mut candidates = tables.iter().filter(|binding| binding.name == table);
    let first = candidates.next().ok_or(Error::Schema)?;
    if first.id == 0
        || first.revision == 0
        || usize::from(first.columns) != columns
        || candidates.next().is_some()
    {
        return Err(Error::Schema);
    }
    Ok(first)
}

fn bind_private_table(
    session: Session,
    table_name: &str,
    columns: usize,
) -> Result<Session, Error> {
    if session.profile() != Profile::Private {
        return Err(Error::Scope);
    }
    if !session.endpoint().tables.iter().any(|table| {
        table.name == table_name && usize::from(table.columns) == columns && table.revision > 0
    }) {
        return Err(Error::Schema);
    }
    session.bind(table_name).map_err(read_error)
}

fn ensure_origin(expected: &Arc<()>, found: &Arc<()>) -> Result<(), Error> {
    if Arc::ptr_eq(expected, found) {
        Ok(())
    } else {
        Err(Error::Scope)
    }
}

fn successor(revision: i64, active: bool) -> Result<i64, Error> {
    if !active {
        return Err(Error::Withdrawn);
    }
    revision.checked_add(1).ok_or(Error::InvalidManifest)
}

fn validate_named_reads(
    tenant: &Name,
    selection: &NamedServices<'_>,
    ids: &[[[u8; 16]; 2]],
) -> Result<(), Error> {
    if tenant != &selection.app().zone.tenant {
        return Err(Error::Scope);
    }
    if ids.len() != selection.keys().len() {
        return Err(Error::InvalidManifest);
    }
    let mut seen = BTreeSet::new();
    if ids
        .iter()
        .flatten()
        .any(|id| *id == [0; 16] || !seen.insert(id))
    {
        return Err(Error::InvalidManifest);
    }
    Ok(())
}

fn membership_key(tenant: &Name, app: &AppKey) -> Result<String, Error> {
    if tenant != &app.zone.tenant {
        return Err(Error::Scope);
    }
    // Names cannot contain the separator. The final separator also allows
    // decoding exactly one service name without a prefix query.
    Ok(format!(
        "{}|{}|{}|{}|",
        tenant.as_str(),
        app.zone.zone.as_str(),
        app.app.as_str(),
        app.deployment.as_str(),
    ))
}

fn row_fields<'a>(
    membership_layout: bool,
    base: [ScalarRef<'a>; 6],
    active_scope: Option<&'a str>,
) -> Vec<ScalarRef<'a>> {
    let mut fields = Vec::from(base);
    if membership_layout {
        // Metadata receipts, fences, and tombstones are never members.
        fields.push(ScalarRef::Text(active_scope.unwrap_or("-")));
    }
    fields
}

fn scoped_key(tenant: &Name, key: &ServiceKey) -> Result<String, Error> {
    let mut scope = membership_key(tenant, &key.app)?;
    scope.push_str(key.service.as_str());
    Ok(scope)
}

fn encode_operations(manifest: &Manifest) -> Result<Vec<u8>, Error> {
    if !(1..=MAX_OPERATIONS).contains(&manifest.operations.len())
        || !(64..=65_536).contains(&manifest.max_payload_bytes)
    {
        return Err(Error::InvalidManifest);
    }
    let mut out = Vec::new();
    for op in &manifest.operations {
        let b = op.as_str().as_bytes();
        out.push(u8::try_from(b.len()).map_err(|_| Error::InvalidManifest)?);
        out.extend_from_slice(b);
    }
    Ok(out)
}

fn decode_operations(mut bytes: &[u8]) -> Result<BTreeSet<OperationName>, Error> {
    if bytes.is_empty() || bytes.len() > MAX_OPERATION_BYTES {
        return Err(Error::Schema);
    }
    let mut ops = BTreeSet::new();
    while let Some((&len, remaining)) = bytes.split_first() {
        let (scalar, rest) = remaining
            .split_at_checked(usize::from(len))
            .ok_or(Error::Schema)?;
        let name = OperationName::parse(std::str::from_utf8(scalar).map_err(|_| Error::Schema)?)
            .ok_or(Error::Schema)?;
        if ops.len() == MAX_OPERATIONS || ops.last().is_some_and(|last| last >= &name) {
            return Err(Error::Schema);
        }
        ops.insert(name);
        bytes = rest;
    }
    Ok(ops)
}

fn protocol_tag(protocol: Protocol) -> i64 {
    match protocol {
        Protocol::Mcp => 1,
        Protocol::Http => 2,
        Protocol::Custom => 3,
    }
}

fn values<'a>(
    exact: &'a str,
    revision: i64,
    manifest: &Manifest,
    encoded: &'a [u8],
    active: bool,
) -> [ScalarRef<'a>; 6] {
    [
        ScalarRef::Text(exact),
        ScalarRef::Integer(revision),
        ScalarRef::Integer(protocol_tag(manifest.protocol)),
        ScalarRef::Bytes(encoded),
        ScalarRef::Integer(i64::from(manifest.max_payload_bytes)),
        ScalarRef::Boolean(active),
    ]
}

fn decode_row(
    origin: Arc<()>,
    key: &ServiceKey,
    exact: &str,
    row: NonZeroU64,
    version: u64,
    columns: &[Scalar],
) -> Result<Stored, Error> {
    let [Scalar::Text(actual), Scalar::Integer(revision), Scalar::Integer(protocol), Scalar::Bytes(encoded), Scalar::Integer(quota), Scalar::Boolean(active)] =
        columns
    else {
        return Err(Error::Schema);
    };
    if actual != exact {
        return Err(Error::Scope);
    }
    if *revision < 1 || !(64..=65_536).contains(quota) {
        return Err(Error::Schema);
    }
    let protocol = match protocol {
        1 => Protocol::Mcp,
        2 => Protocol::Http,
        3 => Protocol::Custom,
        _ => return Err(Error::Schema),
    };
    Ok(Stored {
        origin,
        key: key.clone(),
        row,
        row_version: NonZeroU64::new(version).ok_or(Error::UnexpectedReply)?,
        revision: *revision,
        active: *active,
        manifest: Manifest {
            protocol,
            operations: decode_operations(encoded)?,
            max_payload_bytes: u32::try_from(*quota).map_err(|_| Error::Schema)?,
        },
    })
}

/// Deny before submission. Do not disclose or replay an acknowledged
/// mutation whose authority was lost while the native write ran.
fn submit_while(
    allowed: &dyn Fn() -> bool,
    write: impl FnOnce() -> Result<u64, Error>,
) -> Result<u64, Error> {
    if !allowed() {
        return Err(Error::Rejected);
    }
    let result = write()?;
    if !allowed() {
        return Err(Error::MutationUnknown);
    }
    Ok(result)
}

// Each call observes authorization immediately before and after native I/O.
// The closure boundary also permits testing expiry without a network listener.
fn guarded_lookup<T>(
    allowed: &dyn Fn() -> bool,
    locate: impl FnOnce() -> Result<Option<u64>, Error>,
    read: impl FnOnce(u64) -> Result<T, Error>,
) -> Result<Option<T>, Error> {
    if !allowed() {
        return Err(Error::Rejected);
    }
    let row = locate();
    if !allowed() {
        return Err(Error::Rejected);
    }
    let Some(row) = row? else { return Ok(None) };
    let value = read(row);
    if !allowed() {
        return Err(Error::Rejected);
    }
    value.map(Some)
}

fn request_id(id: [u8; 16]) -> Result<(), Error> {
    if id == [0; 16] {
        return Err(Error::Rejected);
    }
    Ok(())
}

fn read_ids(locate: [u8; 16], read: [u8; 16]) -> Result<(), Error> {
    request_id(locate)?;
    request_id(read)?;
    if locate == read {
        return Err(Error::Rejected);
    }
    Ok(())
}

fn read_error(error: ClientError) -> Error {
    match error {
        ClientError::Rejected => Error::Rejected,
        ClientError::Protocol => Error::UnexpectedReply,
        _ => Error::Unavailable,
    }
}

fn mutation(result: Result<Outcome, ClientError>) -> Result<u64, Error> {
    match result {
        Ok(Outcome::Committed(revision)) if revision > 0 => Ok(revision),
        Ok(Outcome::Missing) | Err(ClientError::Rejected) => Err(Error::Rejected),
        Ok(_) | Err(ClientError::Exchange(_) | ClientError::Protocol) => {
            Err(Error::MutationUnknown)
        }
        Err(other) => Err(read_error(other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use horizon_core::catalogue::{AppKey, ZoneKey};
    fn name(s: &str) -> Name {
        Name::parse(s).unwrap()
    }
    #[test]
    fn fresh_and_legacy_catalogue_bindings_are_disjoint_even_after_schema_migration() {
        let binding = |name: &str, columns| TableBinding {
            name: name.into(),
            id: 1,
            read: [1; 16],
            write: [2; 16],
            columns,
            revision: 1,
        };
        assert_eq!(
            catalogue_binding(&[binding(TABLE, 6)], false),
            Ok((TABLE, 6))
        );
        assert_eq!(
            catalogue_binding(&[binding(MEMBERSHIP_TABLE, 7)], true),
            Ok((MEMBERSHIP_TABLE, 7))
        );
        assert_eq!(
            catalogue_binding(&[binding(TABLE, 7)], true),
            Err(Error::Schema)
        );
        assert_eq!(
            catalogue_binding(&[binding(TABLE, 7)], false),
            Err(Error::Schema)
        );
        let mixed = [binding(TABLE, 6), binding(MEMBERSHIP_TABLE, 7)];
        assert_eq!(catalogue_binding(&mixed, true), Err(Error::Schema));
        assert_eq!(catalogue_binding(&mixed, false), Err(Error::Schema));
    }

    #[test]
    fn native_schema_witness_rejects_ambiguous_or_unversioned_bindings() {
        let binding = |id, revision| TableBinding {
            name: TABLE.into(),
            id,
            read: [1; 16],
            write: [2; 16],
            columns: 6,
            revision,
        };
        assert!(matches!(
            select_catalogue_binding(&[binding(0, 4)], false),
            Err(Error::Schema)
        ));
        assert!(matches!(
            select_catalogue_binding(&[binding(4, 0)], false),
            Err(Error::Schema)
        ));
        assert!(matches!(
            select_catalogue_binding(&[binding(4, 2), binding(5, 2)], false),
            Err(Error::Schema)
        ));
        let exact = [binding(4, 2)];
        let selected = select_catalogue_binding(&exact, false).unwrap();
        assert_eq!(
            (selected.id, selected.columns, selected.revision),
            (4, 6, 2)
        );
    }

    #[test]
    fn membership_discriminator_is_exact_and_legacy_rows_are_unchanged() {
        let key = key();
        let manifest = manifest();
        let exact = scoped_key(&key.app.zone.tenant, &key).unwrap();
        let scope = membership_key(&key.app.zone.tenant, &key.app).unwrap();
        assert_eq!(exact, format!("{scope}{}", key.service.as_str()));
        assert!(membership_key(&name("outsider"), &key.app).is_err());
        let changed = horizon_core::catalogue::AppKey {
            deployment: name("other"),
            ..key.app.clone()
        };
        assert_ne!(
            scope,
            membership_key(&key.app.zone.tenant, &changed).unwrap()
        );
        let base = values(&exact, 1, &manifest, b"", true);
        assert_eq!(row_fields(false, base, Some(&scope)), base);
        assert_eq!(
            row_fields(true, base, Some(&scope))[6],
            ScalarRef::Text(&scope)
        );
        assert_eq!(row_fields(true, base, None)[6], ScalarRef::Text("-"));
    }

    #[test]
    fn named_reads_deny_scope_and_repeated_request_ids_before_lookup() {
        let first = key();
        let mut second = first.clone();
        second.service = name("notes");
        let selected = NamedServices::new(&[&second, &first]).unwrap();
        let ids = [[[1; 16], [2; 16]], [[3; 16], [4; 16]]];
        let tenant = &first.app.zone.tenant;
        assert_eq!(validate_named_reads(tenant, &selected, &ids), Ok(()));
        assert_eq!(
            validate_named_reads(&name("foreign"), &selected, &ids),
            Err(Error::Scope)
        );
        assert_eq!(
            validate_named_reads(tenant, &selected, &ids[..1]),
            Err(Error::InvalidManifest)
        );
        assert_eq!(
            validate_named_reads(tenant, &selected, &[[[1; 16], [2; 16]], [[3; 16], [2; 16]]]),
            Err(Error::InvalidManifest)
        );
        assert_eq!(
            validate_named_reads(tenant, &selected, &[[[0; 16], [2; 16]], [[3; 16], [4; 16]]]),
            Err(Error::InvalidManifest)
        );
    }

    fn key() -> ServiceKey {
        ServiceKey {
            app: AppKey {
                zone: ZoneKey {
                    tenant: name("a"),
                    zone: name("EU1"),
                },
                app: name("shop"),
                deployment: name("one"),
            },
            service: name("items"),
        }
    }
    fn manifest() -> Manifest {
        Manifest {
            protocol: Protocol::Http,
            operations: BTreeSet::from([OperationName::parse("GET /items").unwrap()]),
            max_payload_bytes: 64,
        }
    }

    #[test]
    fn scoped_key_includes_all_five_fields() {
        let k = key();
        assert_eq!(scoped_key(&name("a"), &k).unwrap(), "a|EU1|shop|one|items");
        assert_eq!(scoped_key(&name("b"), &k), Err(Error::Scope));
        assert!(Name::parse("one|items").is_err());
    }

    #[test]
    fn canonical_operation_codec_rejects_truncation_and_duplicate_entries() {
        let m = manifest();
        let b = encode_operations(&m).unwrap();
        assert_eq!(decode_operations(&b), Ok(m.operations));
        assert_eq!(decode_operations(&b[..b.len() - 1]), Err(Error::Schema));
        assert_eq!(
            decode_operations(&[b.as_slice(), b.as_slice()].concat()),
            Err(Error::Schema)
        );
        assert_eq!(decode_operations(&[2, b' ', b'x']), Err(Error::Schema));
    }

    #[test]
    fn typed_row_rejects_wrong_binding_and_preserves_tombstone() {
        let m = manifest();
        let k = key();
        let exact = scoped_key(&name("a"), &k).unwrap();
        let row = NonZeroU64::MIN;
        let b = encode_operations(&m).unwrap();
        let cols = [
            Scalar::Text(exact.clone()),
            Scalar::Integer(3),
            Scalar::Integer(2),
            Scalar::Bytes(b),
            Scalar::Integer(64),
            Scalar::Boolean(false),
        ];
        let stored = decode_row(Arc::new(()), &k, &exact, row, 7, &cols).unwrap();
        assert_eq!(stored.revision(), 3);
        assert_eq!(stored.manifest(), None);
        assert!(stored.current_service().is_none());
        let mut active = cols.clone();
        active[5] = Scalar::Boolean(true);
        let active = decode_row(Arc::new(()), &k, &exact, row, 8, &active).unwrap();
        let projected = active.current_service().unwrap();
        assert_eq!(projected.key, &k);
        assert_eq!(projected.revision, 3);
        assert_eq!(projected.operations, &m.operations);
        assert_eq!(
            decode_row(Arc::new(()), &k, "other", row, 7, &cols),
            Err(Error::Scope)
        );
        assert_eq!(
            successor(stored.revision(), stored.active()),
            Err(Error::Withdrawn)
        );
        assert_eq!(successor(i64::MAX, true), Err(Error::InvalidManifest));
    }

    #[test]
    fn stored_row_must_come_from_the_same_open_store() {
        let first = Arc::new(());
        let second = Arc::new(());
        assert_eq!(ensure_origin(&first, &second), Err(Error::Scope));
        assert_eq!(ensure_origin(&first, &first.clone()), Ok(()));
    }

    #[test]
    fn pinned_client_encodes_exactly_sixteen_and_rejects_seventeen_changes() {
        use libssdb::client::{encode_request, Change, Endpoint, Operation, Profile, ScalarRef};
        let endpoint = Endpoint {
            socket: "/tmp/ssdb-test.sock".into(),
            uid: 1,
            gid: 1,
            key: "/tmp/ssdb-test.key".into(),
            reception: [2; 16],
            principal: [3; 16],
            read_delegation: [4; 16],
            write_delegation: [14; 16],
            building: [5; 16],
            floor: [9; 16],
            flat: [6; 16],
            epoch: 1,
            policy_epoch: 1,
            table: 1,
            request_bytes: 128,
            output_bytes: 128,
            records: 1,
            profile: Profile::Private,
            tables: Vec::new(),
        };
        let values = [ScalarRef::Integer(1)];
        let changes: Vec<_> = (1..=17)
            .map(|row| Change::Insert {
                row,
                values: &values,
            })
            .collect();
        assert!(encode_request(
            &endpoint,
            [1; 16],
            &Operation::Commit {
                changes: &changes[..16]
            }
        )
        .is_ok());
        assert!(
            encode_request(&endpoint, [1; 16], &Operation::Commit { changes: &changes }).is_err()
        );
        let update = |version| Change::Update {
            row: 7,
            version,
            values: &values,
        };
        let changed = [update(0x0102_0304_0506_0708)];
        let frame =
            encode_request(&endpoint, [2; 16], &Operation::Commit { changes: &changed }).unwrap();
        let header = 5 + 1 + 16 * 4 + 8;
        assert_eq!(frame[header], 1);
        assert_eq!(frame[header + 1], 3);
        assert_eq!(&frame[header + 2..header + 10], &7u64.to_be_bytes());
        assert_eq!(
            &frame[header + 10..header + 18],
            &0x0102_0304_0506_0708u64.to_be_bytes()
        );
        let invalid = [update(0)];
        assert!(
            encode_request(&endpoint, [2; 16], &Operation::Commit { changes: &invalid }).is_err()
        );
    }

    #[test]
    fn mutation_outcomes_do_not_authorize_automatic_retry() {
        assert_eq!(mutation(Ok(Outcome::Committed(9))), Ok(9));
        assert_eq!(mutation(Ok(Outcome::Missing)), Err(Error::Rejected));
        assert_eq!(
            mutation(Err(ClientError::Protocol)),
            Err(Error::MutationUnknown)
        );
        assert_eq!(
            mutation(Err(ClientError::Exchange(
                std::io::ErrorKind::TimedOut.into()
            ))),
            Err(Error::MutationUnknown)
        );
    }
}
