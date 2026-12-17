//! Native checkpoint and nonce receipts for *already verified* Sentinel frames.
//! This is not an evidence verifier, telemetry collector, or routing authority.
use super::{
    ensure_origin, mutation, nonce::ReceiptState, open_private_table, read_error, read_ids,
    request_id, Error,
};
use horizon_core::catalogue::{Name, ZoneKey};
use libssdb::client::{
    decode_scalars, Change, Endpoint, Operation, Outcome, Scalar, ScalarRef, Session,
};
use std::{fmt::Write, num::NonZeroU64, path::Path, sync::Arc};

pub const TABLE: &str = "horizon-evidence";
pub const SCHEMA: [&str; 9] = [
    "!text", "text", "bytes", "bytes", "integer", "integer", "integer", "boolean", "bytes",
];
const COLUMNS: [u8; 9] = [0, 1, 2, 3, 4, 5, 6, 7, 8];

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Binding {
    pub zone: ZoneKey,
    pub sentinel_tenant: [u8; 16],
    pub node: [u8; 16],
    pub verifying_key: [u8; 32],
    pub generation: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Observation {
    pub signer: Binding,
    pub sequence: u64,
    pub nonce: [u8; 16],
    pub observed_unix_ms: u64,
    pub signature: [u8; 64],
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct State {
    binding: Binding,
    sequence: i64,
    observed_unix_ms: i64,
    active: bool,
    signature: [u8; 64],
}

#[derive(Debug, Eq, PartialEq)]
pub struct Checkpoint {
    origin: Arc<()>,
    row: NonZeroU64,
    version: NonZeroU64,
    state: State,
}

impl Checkpoint {
    pub fn active(&self) -> bool {
        self.state.active
    }
    /// Compare a previously verified, exact receipt with the current node
    /// state. This is a consistency check, not a new grant.
    pub fn covers_receipt(&self, observation: &Observation) -> bool {
        let (Ok(sequence), Ok(time)) = (
            positive(observation.sequence),
            positive(observation.observed_unix_ms),
        ) else {
            return false;
        };
        self.state.active
            && self.state.binding == observation.signer
            && ((self.state.sequence == sequence
                && self.state.observed_unix_ms == time
                && self.state.signature == observation.signature)
                || (self.state.sequence > sequence && self.state.observed_unix_ms >= time))
    }

    pub fn sequence(&self) -> u64 {
        self.state.sequence as u64
    }
}

/// Opaque equality witness for the public metadata of the exact bound
/// enrollment. Holds no signing key and is not a liveness proof.
#[derive(Eq, PartialEq)]
pub struct EnrollmentBinding(Endpoint);

pub struct Ledger {
    tenant: Name,
    sentinel_tenant: [u8; 16],
    session: Session,
    origin: Arc<()>,
}

impl Ledger {
    /// Both tenant bindings and the private enrollment are operator config.
    /// Use one authoritative table per enrolled pair across all consumers.
    pub fn open(
        tenant: Name,
        sentinel_tenant: [u8; 16],
        endpoint: impl AsRef<Path>,
    ) -> Result<Self, Error> {
        if sentinel_tenant == [0; 16] {
            return Err(Error::Scope);
        }
        let session = open_private_table(endpoint, TABLE, SCHEMA.len())?;
        Ok(Self {
            tenant,
            sentinel_tenant,
            session,
            origin: Arc::new(()),
        })
    }

    /// Socket path of this bound official client; never exposes the signer.
    pub fn socket_path(&self) -> &Path {
        &self.session.endpoint().socket
    }

    /// The lab's reopen test refuses to continue when the native
    /// enrollment changed rather than reporting it as one continuous run.
    pub fn enrollment_binding(&self) -> EnrollmentBinding {
        EnrollmentBinding(self.session.endpoint().clone())
    }

    /// Only a trusted enrollment owner may establish this checkpoint. No
    /// upsert, relocation, rekey, fallback or reactivation is implemented.
    pub fn register(&self, id: [u8; 16], row: NonZeroU64, binding: &Binding) -> Result<u64, Error> {
        request_id(id)?;
        let key = self.node_key(binding)?;
        let state = State {
            binding: binding.clone(),
            sequence: 0,
            observed_unix_ms: 0,
            active: true,
            signature: [0; 64],
        };
        mutation(self.session.submit(
            id,
            &Operation::Insert {
                row: row.get(),
                values: &fields(&key, &state),
            },
        ))
    }

    pub fn checkpoint(
        &self,
        locate_id: [u8; 16],
        read_id: [u8; 16],
        expected: &Binding,
    ) -> Result<Option<Checkpoint>, Error> {
        let key = self.node_key(expected)?;
        let Some((row, version, state)) = self.read_row(locate_id, read_id, &key)? else {
            return Ok(None);
        };
        if &state.binding != expected {
            return Err(Error::Scope);
        }
        Ok(Some(Checkpoint {
            origin: self.origin.clone(),
            row,
            version,
            state,
        }))
    }

    /// One same-table native batch checks the node row version, advances its
    /// sequence and inserts a tenant-wide nonce. Stale checkpoints and repeated
    /// nonces must reject the *whole* batch. Never retry an ambiguous mutation.
    pub fn record_verified(
        &self,
        id: [u8; 16],
        receipt_row: NonZeroU64,
        current: &Checkpoint,
        observation: &Observation,
    ) -> Result<u64, Error> {
        request_id(id)?;
        ensure_origin(&self.origin, &current.origin)?;
        let node_key = self.node_key(&current.state.binding)?;
        let (updated, nonce_key) = self.prepare(&current.state, observation)?;
        let checkpoint = fields(&node_key, &updated);
        let receipt = fields(&nonce_key, &updated);
        let changes = pair(current, receipt_row, &checkpoint, &receipt)?;
        mutation(
            self.session
                .submit(id, &Operation::Commit { changes: &changes }),
        )
    }

    /// Revoke through the same version fence as evidence intake.
    pub fn revoke(&self, id: [u8; 16], current: &Checkpoint) -> Result<u64, Error> {
        request_id(id)?;
        ensure_origin(&self.origin, &current.origin)?;
        if !current.state.active {
            return Err(Error::Withdrawn);
        }
        let key = self.node_key(&current.state.binding)?;
        let mut state = current.state.clone();
        state.active = false;
        mutation(self.session.submit(
            id,
            &Operation::Update {
                row: current.row.get(),
                version: current.version.get(),
                values: &fields(&key, &state),
            },
        ))
    }

    /// Reconcile proof metadata only. Neither Exact nor NotFound authorizes
    /// replays, restores trust, or exposes the signed payload.
    pub fn inspect(
        &self,
        locate_id: [u8; 16],
        read_id: [u8; 16],
        observation: &Observation,
    ) -> Result<ReceiptState, Error> {
        let (key, expected) = self.receipt(observation)?;
        match self.read_row(locate_id, read_id, &key)? {
            None => Ok(ReceiptState::NotFound),
            Some((_, _, state)) if !state.active || state.sequence == 0 => Err(Error::Schema),
            Some((_, _, state)) if state == expected => Ok(ReceiptState::Exact),
            Some(_) => Ok(ReceiptState::Conflicting),
        }
    }

    fn node_key(&self, binding: &Binding) -> Result<String, Error> {
        scoped_node_key(&self.tenant, self.sentinel_tenant, binding)
    }

    fn receipt(&self, observation: &Observation) -> Result<(String, State), Error> {
        validate_binding(&self.tenant, self.sentinel_tenant, &observation.signer)?;
        receipt_state(&self.tenant, self.sentinel_tenant, observation)
    }

    fn prepare(
        &self,
        current: &State,
        observation: &Observation,
    ) -> Result<(State, String), Error> {
        self.node_key(&current.binding)?;
        let (key, next) = self.receipt(observation)?;
        check_transition(current, &next)?;
        Ok((next, key))
    }

    fn read_row(
        &self,
        locate: [u8; 16],
        read: [u8; 16],
        key: &str,
    ) -> Result<Option<(NonZeroU64, NonZeroU64, State)>, Error> {
        read_ids(locate, read)?;
        let Some(row) = self
            .session
            .locate(locate, 0, ScalarRef::Text(key))
            .map_err(read_error)?
        else {
            return Ok(None);
        };
        let row = NonZeroU64::new(row).ok_or(Error::UnexpectedReply)?;
        let Outcome::Data { version, bytes } = self
            .session
            .read(read, row.get(), &COLUMNS)
            .map_err(read_error)?
        else {
            return Err(Error::UnexpectedReply);
        };
        let version = NonZeroU64::new(version).ok_or(Error::UnexpectedReply)?;
        let state = decode(
            &self.tenant,
            self.sentinel_tenant,
            key,
            &decode_scalars(&bytes).map_err(|_| Error::Schema)?,
        )?;
        Ok(Some((row, version, state)))
    }
}

fn scoped_node_key(
    tenant: &Name,
    sentinel_tenant: [u8; 16],
    binding: &Binding,
) -> Result<String, Error> {
    validate_binding(tenant, sentinel_tenant, binding)?;
    Ok(index('n', tenant, sentinel_tenant, binding.node))
}

fn validate_binding(
    tenant: &Name,
    sentinel_tenant: [u8; 16],
    binding: &Binding,
) -> Result<(), Error> {
    if &binding.zone.tenant != tenant || binding.sentinel_tenant != sentinel_tenant {
        return Err(Error::Scope);
    }
    if binding.node == [0; 16] || binding.verifying_key == [0; 32] {
        return Err(Error::InvalidManifest);
    }
    positive(binding.generation)?;
    Ok(())
}

fn index(kind: char, tenant: &Name, sentinel: [u8; 16], id: [u8; 16]) -> String {
    let mut key = format!("{kind}|{}|", tenant.as_str());
    for bytes in [sentinel, id] {
        for byte in bytes {
            write!(&mut key, "{byte:02x}").expect("writing to String cannot fail");
        }
    }
    key
}

fn positive(value: u64) -> Result<i64, Error> {
    i64::try_from(value)
        .ok()
        .filter(|v| *v > 0)
        .ok_or(Error::InvalidManifest)
}

fn receipt_state(
    tenant: &Name,
    sentinel: [u8; 16],
    observation: &Observation,
) -> Result<(String, State), Error> {
    if observation.nonce == [0; 16] || observation.signature == [0; 64] {
        return Err(Error::InvalidManifest);
    }
    Ok((
        index('r', tenant, sentinel, observation.nonce),
        State {
            binding: observation.signer.clone(),
            sequence: positive(observation.sequence)?,
            observed_unix_ms: positive(observation.observed_unix_ms)?,
            active: true,
            signature: observation.signature,
        },
    ))
}

fn check_transition(current: &State, next: &State) -> Result<(), Error> {
    if current.binding != next.binding {
        return Err(Error::Scope);
    }
    if !current.active {
        return Err(Error::Withdrawn);
    }
    if next.sequence <= current.sequence || next.observed_unix_ms < current.observed_unix_ms {
        return Err(Error::Rejected);
    }
    Ok(())
}

fn fields<'a>(key: &'a str, state: &'a State) -> [ScalarRef<'a>; 9] {
    let b = &state.binding;
    [
        ScalarRef::Text(key),
        ScalarRef::Text(b.zone.zone.as_str()),
        ScalarRef::Bytes(&b.node),
        ScalarRef::Bytes(&b.verifying_key),
        ScalarRef::Integer(b.generation as i64),
        ScalarRef::Integer(state.sequence),
        ScalarRef::Integer(state.observed_unix_ms),
        ScalarRef::Boolean(state.active),
        ScalarRef::Bytes(&state.signature),
    ]
}

fn pair<'a>(
    current: &Checkpoint,
    receipt_row: NonZeroU64,
    updated: &'a [ScalarRef<'a>],
    receipt: &'a [ScalarRef<'a>],
) -> Result<[Change<'a>; 2], Error> {
    let update = Change::Update {
        row: current.row.get(),
        version: current.version.get(),
        values: updated,
    };
    let insert = Change::Insert {
        row: receipt_row.get(),
        values: receipt,
    };
    use std::cmp::Ordering;
    match current.row.cmp(&receipt_row) {
        Ordering::Less => Ok([update, insert]),
        Ordering::Greater => Ok([insert, update]),
        Ordering::Equal => Err(Error::InvalidManifest),
    }
}

fn decode(
    tenant: &Name,
    sentinel_tenant: [u8; 16],
    key: &str,
    values: &[Scalar],
) -> Result<State, Error> {
    let [Scalar::Text(found), Scalar::Text(zone), Scalar::Bytes(node), Scalar::Bytes(verifying_key), Scalar::Integer(generation), Scalar::Integer(sequence), Scalar::Integer(observed_unix_ms), Scalar::Boolean(active), Scalar::Bytes(signature)] =
        values
    else {
        return Err(Error::Schema);
    };
    if found != key {
        return Err(Error::Scope);
    }
    if *generation <= 0
        || *sequence < 0
        || *observed_unix_ms < 0
        || (*sequence == 0) != (*observed_unix_ms == 0)
    {
        return Err(Error::Schema);
    }
    let binding = Binding {
        zone: ZoneKey {
            tenant: tenant.clone(),
            zone: Name::parse(zone).map_err(|_| Error::Schema)?,
        },
        sentinel_tenant,
        node: node.as_slice().try_into().map_err(|_| Error::Schema)?,
        verifying_key: verifying_key
            .as_slice()
            .try_into()
            .map_err(|_| Error::Schema)?,
        generation: *generation as u64,
    };
    validate_binding(tenant, sentinel_tenant, &binding).map_err(|_| Error::Schema)?;
    let signature: [u8; 64] = signature.as_slice().try_into().map_err(|_| Error::Schema)?;
    if (*sequence == 0) != (signature == [0; 64]) {
        return Err(Error::Schema);
    }
    Ok(State {
        binding,
        sequence: *sequence,
        observed_unix_ms: *observed_unix_ms,
        active: *active,
        signature,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reopened_ledger_binding_detects_same_socket_enrollment_change() {
        use libssdb::client::{Profile, TableBinding};
        use std::{fs, os::unix::fs::PermissionsExt, path::PathBuf, time::SystemTime};

        struct Scratch(PathBuf);
        impl Drop for Scratch {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        let nonce = SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let temp =
            std::env::temp_dir().join(format!("hz-ledger-binding-{}-{nonce}", std::process::id()));
        fs::create_dir(&temp).unwrap();
        let _scratch = Scratch(temp.clone());
        fs::set_permissions(&temp, fs::Permissions::from_mode(0o700)).unwrap();
        let seed = temp.join("fixture-seed");
        fs::write(&seed, [1u8; 32]).unwrap();
        fs::set_permissions(&seed, fs::Permissions::from_mode(0o600)).unwrap();
        let descriptor = temp.join("connection");
        let mut endpoint = Endpoint {
            socket: temp.join("fixture.sock"),
            uid: 1000,
            gid: 1000,
            key: seed,
            reception: [2; 16],
            principal: [3; 16],
            read_delegation: [4; 16],
            write_delegation: [5; 16],
            building: [6; 16],
            floor: [7; 16],
            flat: [8; 16],
            epoch: 1,
            policy_epoch: 1,
            table: 1,
            request_bytes: 4096,
            output_bytes: 4096,
            records: 16,
            profile: Profile::Private,
            tables: vec![TableBinding {
                name: TABLE.into(),
                id: 1,
                read: [4; 16],
                write: [5; 16],
                columns: SCHEMA.len() as u8,
                revision: 1,
            }],
        };
        endpoint.write(&descriptor).unwrap();
        let open = || {
            Ledger::open(name("owner"), [1; 16], &descriptor)
                .unwrap()
                .enrollment_binding()
        };
        let first = open();
        assert!(first == open());
        endpoint.policy_epoch += 1;
        endpoint.write(&descriptor).unwrap();
        assert!(first != open());
    }

    fn name(value: &str) -> Name {
        Name::parse(value).unwrap()
    }
    fn binding() -> Binding {
        Binding {
            zone: ZoneKey {
                tenant: name("owner"),
                zone: name("EU1"),
            },
            sentinel_tenant: [1; 16],
            node: [2; 16],
            verifying_key: [3; 32],
            generation: 1,
        }
    }
    fn observation() -> Observation {
        Observation {
            signer: binding(),
            sequence: 1,
            nonce: [4; 16],
            observed_unix_ms: 100,
            signature: [5; 64],
        }
    }

    #[test]
    fn checkpoint_must_cover_the_exact_receipt_without_regressing_time() {
        let receipt = observation();
        let (_, state) = receipt_state(&name("owner"), [1; 16], &receipt).unwrap();
        let check = |state| {
            Checkpoint {
                origin: Arc::new(()),
                row: NonZeroU64::MIN,
                version: NonZeroU64::MIN,
                state,
            }
            .covers_receipt(&receipt)
        };
        assert!(check(state.clone()));
        assert!(!check(State {
            signature: [8; 64],
            ..state.clone()
        }));
        assert!(!check(State {
            active: false,
            ..state.clone()
        }));
        assert!(!check(State {
            sequence: 2,
            observed_unix_ms: 99,
            ..state.clone()
        }));
        assert!(check(State {
            sequence: 2,
            signature: [8; 64],
            ..state
        }));
    }

    #[test]
    fn node_and_nonce_indexes_are_separate_and_nonce_is_tenant_wide() {
        let tenant = name("owner");
        let mut o = observation();
        let node = scoped_node_key(&tenant, [1; 16], &o.signer).unwrap();
        let (nonce, _) = receipt_state(&tenant, [1; 16], &o).unwrap();
        o.signer.node = [8; 16];
        assert_ne!(node, scoped_node_key(&tenant, [1; 16], &o.signer).unwrap());
        assert_eq!(nonce, receipt_state(&tenant, [1; 16], &o).unwrap().0);
        let id = [2; 16];
        assert_ne!(
            index('n', &tenant, [1; 16], id),
            index('r', &tenant, [1; 16], id)
        );
        assert_ne!(nonce, receipt_state(&tenant, [9; 16], &o).unwrap().0);
        assert_eq!(
            scoped_node_key(&name("other"), [1; 16], &o.signer),
            Err(Error::Scope)
        );
        assert_eq!(
            scoped_node_key(&tenant, [9; 16], &o.signer),
            Err(Error::Scope)
        );
    }

    #[test]
    fn changed_generation_zone_key_or_revoked_state_cannot_advance() {
        let o = observation();
        let (_, state) = receipt_state(&name("owner"), [1; 16], &o).unwrap();
        let mut next = State {
            sequence: 2,
            ..state.clone()
        };
        assert_eq!(check_transition(&state, &next), Ok(()));
        assert_eq!(check_transition(&state, &state), Err(Error::Rejected));
        next.observed_unix_ms -= 1;
        assert_eq!(check_transition(&state, &next), Err(Error::Rejected));
        next.observed_unix_ms = state.observed_unix_ms;
        for binding in [
            Binding {
                generation: 2,
                ..o.signer.clone()
            },
            Binding {
                verifying_key: [9; 32],
                ..o.signer.clone()
            },
            Binding {
                zone: ZoneKey {
                    tenant: name("owner"),
                    zone: name("EU2"),
                },
                ..o.signer.clone()
            },
        ] {
            assert_eq!(
                check_transition(
                    &state,
                    &State {
                        binding,
                        ..next.clone()
                    }
                ),
                Err(Error::Scope)
            );
        }
        assert_eq!(
            check_transition(
                &State {
                    active: false,
                    ..state
                },
                &next
            ),
            Err(Error::Withdrawn)
        );
    }

    #[test]
    fn commit_pair_is_sorted_exact_version_cas_plus_insert() {
        let (_, state) = receipt_state(&name("owner"), [1; 16], &observation()).unwrap();
        let p = Checkpoint {
            origin: Arc::new(()),
            row: NonZeroU64::new(10).unwrap(),
            version: NonZeroU64::new(17).unwrap(),
            state,
        };
        let f = fields("node", &p.state);
        let r = fields("receipt", &p.state);
        let expected = Change::Update {
            row: 10,
            version: 17,
            values: &f,
        };
        for (id, prepend) in [(1, true), (12, false)] {
            let insert = Change::Insert {
                row: id,
                values: &r,
            };
            assert_eq!(
                pair(&p, NonZeroU64::new(id).unwrap(), &f, &r).unwrap(),
                if prepend {
                    [insert, expected]
                } else {
                    [expected, insert]
                }
            );
        }
        assert_eq!(pair(&p, p.row, &f, &r), Err(Error::InvalidManifest));
    }

    #[test]
    fn receipt_reconciliation_binds_signature_and_rejects_inconsistent_rows() {
        let o = observation();
        let t = name("owner");
        let (key, state) = receipt_state(&t, o.signer.sentinel_tenant, &o).unwrap();
        let mut v = fields(&key, &state)
            .into_iter()
            .map(|v| match v {
                ScalarRef::Text(x) => Scalar::Text(x.into()),
                ScalarRef::Bytes(x) => Scalar::Bytes(x.into()),
                ScalarRef::Integer(x) => Scalar::Integer(x),
                ScalarRef::Boolean(x) => Scalar::Boolean(x),
                ScalarRef::Null => Scalar::Null,
            })
            .collect::<Vec<_>>();
        assert_eq!(decode(&t, [1; 16], &key, &v), Ok(state));
        assert_eq!(decode(&t, [1; 16], "wrong", &v), Err(Error::Scope));
        v[8] = Scalar::Bytes(vec![0; 64]);
        assert_eq!(decode(&t, [1; 16], &key, &v), Err(Error::Schema));
    }
}
