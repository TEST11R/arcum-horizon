//! Worker identity and latest heartbeat share the private approval table.
//! Only trusted operators enroll or retire. Report admission belongs to
//! the signed Central boundary. Never retry an uncertain mutation.
use super::*;
use horizon_core::catalogue::ZoneKey;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Report {
    pub sequence: i64,
    pub signed_at: u64,
    pub load: u8,
    pub digest: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExpectedWorker {
    pub identity: [u8; 32],
    pub signed_at: u64,
}

pub struct Entry {
    pub(super) row: NonZeroU64,
    pub(super) version: u64,
    pub(super) key: String,
    origin: Arc<()>,
    identity: [u8; 32],
    latest: Option<Report>,
    retired: bool,
}

fn worker_key(tenant: &Name, zone: &ZoneKey, worker: &Name) -> Result<String, Error> {
    if tenant != &zone.tenant {
        return Err(Error::Scope);
    }
    Ok(format!(
        "|worker|{}|{}|{}",
        tenant.as_str(),
        zone.zone.as_str(),
        worker.as_str()
    ))
}

fn pack(identity: [u8; 32], report: Option<Report>) -> [u8; 73] {
    let mut bytes = [0; 73];
    bytes[..32].copy_from_slice(&identity);
    if let Some(r) = report {
        bytes[32..40].copy_from_slice(&r.signed_at.to_be_bytes());
        bytes[40] = r.load;
        bytes[41..].copy_from_slice(&r.digest);
    }
    bytes
}

fn valid(r: Report) -> bool {
    r.sequence > 0 && r.signed_at != 0 && r.load <= 100 && r.digest != [0; 32]
}

fn unpack(sequence: i64, bytes: &[u8]) -> Result<([u8; 32], Option<Report>), Error> {
    let bytes: &[u8; 73] = bytes.try_into().map_err(|_| Error::Schema)?;
    let identity = bytes[..32].try_into().unwrap();
    if identity == [0; 32] {
        return Err(Error::Schema);
    }
    if sequence == 0 && bytes[32..].iter().all(|b| *b == 0) {
        return Ok((identity, None));
    }
    let r = Report {
        sequence,
        signed_at: u64::from_be_bytes(bytes[32..40].try_into().unwrap()),
        load: bytes[40],
        digest: bytes[41..].try_into().unwrap(),
    };
    if !valid(r) {
        return Err(Error::Schema);
    }
    Ok((identity, Some(r)))
}

fn fields<'a>(key: &'a str, seq: i64, bytes: &'a [u8; 73], retired: bool) -> [ScalarRef<'a>; 4] {
    [
        ScalarRef::Text(key),
        ScalarRef::Integer(seq),
        ScalarRef::Bytes(bytes),
        ScalarRef::Boolean(retired),
    ]
}

impl Entry {
    pub fn latest(&self) -> Option<Report> {
        self.latest
    }
    pub fn retired(&self) -> bool {
        self.retired
    }
    pub fn identity(&self) -> [u8; 32] {
        self.identity
    }
    pub fn matches(&self, expected: ExpectedWorker) -> bool {
        !self.retired
            && self.identity == expected.identity
            && self
                .latest
                .is_some_and(|r| r.signed_at == expected.signed_at)
    }
    fn sequence(&self) -> i64 {
        self.latest.map_or(0, |r| r.sequence)
    }
    pub(super) fn bytes(&self) -> [u8; 73] {
        pack(self.identity, self.latest)
    }
    pub(super) fn unchanged<'a>(&'a self, bytes: &'a [u8; 73]) -> [ScalarRef<'a>; 4] {
        fields(&self.key, self.sequence(), bytes, self.retired)
    }
    fn accepts(&self, identity: [u8; 32], next: Report) -> bool {
        !self.retired
            && self.identity == identity
            && valid(next)
            && self.sequence().checked_add(1) == Some(next.sequence)
            && self.latest.is_none_or(|old| next.signed_at > old.signed_at)
    }
}

/// Hold the same authorization guard at the final send and receipt edges.
fn mutate_while(
    allowed: &dyn Fn() -> bool,
    submit: impl FnOnce() -> Result<u64, Error>,
) -> Result<u64, Error> {
    if !allowed() {
        return Err(Error::Rejected);
    }
    let version = submit()?;
    if !allowed() {
        return Err(Error::MutationUnknown);
    }
    Ok(version)
}

impl Registry {
    pub fn enroll_worker(
        &self,
        id: [u8; 16],
        row: NonZeroU64,
        zone: &ZoneKey,
        worker: &Name,
        identity: [u8; 32],
        allowed: &dyn Fn() -> bool,
    ) -> Result<u64, Error> {
        request_id(id)?;
        if identity == [0; 32] {
            return Err(Error::InvalidManifest);
        }
        let key = worker_key(&self.tenant, zone, worker)?;
        let packed = pack(identity, None);
        let values = fields(&key, 0, &packed, false);
        mutate_while(allowed, || {
            mutation(self.session.submit(
                id,
                &Operation::Insert {
                    row: row.get(),
                    values: &values,
                },
            ))
        })
    }

    pub fn worker_while(
        &self,
        ids: [[u8; 16]; 2],
        zone: &ZoneKey,
        worker: &Name,
        allowed: &dyn Fn() -> bool,
    ) -> Result<Option<Entry>, Error> {
        let key = worker_key(&self.tenant, zone, worker)?;
        let Some((row, version, v)) = self.lookup(ids, &key, allowed)? else {
            return Ok(None);
        };
        let [_, Scalar::Integer(seq), Scalar::Bytes(bytes), Scalar::Boolean(retired)] =
            v.as_slice()
        else {
            return Err(Error::Schema);
        };
        let (identity, latest) = unpack(*seq, bytes)?;
        Ok(Some(Entry {
            row,
            version,
            key,
            origin: self.origin.clone(),
            identity,
            latest,
            retired: *retired,
        }))
    }

    pub fn record_heartbeat(
        &self,
        id: [u8; 16],
        entry: Entry,
        identity: [u8; 32],
        next: Report,
        allowed: &dyn Fn() -> bool,
    ) -> Result<u64, Error> {
        request_id(id)?;
        ensure_origin(&self.origin, &entry.origin)?;
        if !entry.accepts(identity, next) {
            return Err(Error::Rejected);
        }
        let payload = pack(identity, Some(next));
        let values = fields(&entry.key, next.sequence, &payload, false);
        mutate_while(allowed, || {
            mutation(self.session.submit(
                id,
                &Operation::Update {
                    row: entry.row.get(),
                    version: entry.version,
                    values: &values,
                },
            ))
        })
    }

    pub fn retire_worker(
        &self,
        id: [u8; 16],
        entry: Entry,
        allowed: &dyn Fn() -> bool,
    ) -> Result<u64, Error> {
        request_id(id)?;
        ensure_origin(&self.origin, &entry.origin)?;
        if entry.retired {
            return Err(Error::Withdrawn);
        }
        let payload = entry.bytes();
        let values = fields(&entry.key, entry.sequence(), &payload, true);
        mutate_while(allowed, || {
            mutation(self.session.submit(
                id,
                &Operation::Update {
                    row: entry.row.get(),
                    version: entry.version,
                    values: &values,
                },
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worker_write_guard_checks_before_send_and_after_acknowledgement() {
        use std::cell::Cell;
        let sent = Cell::new(0);
        let allowed = Cell::new(false);
        let authority = || allowed.get();
        let submit = || {
            sent.set(sent.get() + 1);
            allowed.set(false);
            Ok(7)
        };
        assert_eq!(mutate_while(&authority, submit), Err(Error::Rejected));
        assert_eq!(sent.get(), 0);
        allowed.set(true);
        assert_eq!(
            mutate_while(&authority, submit),
            Err(Error::MutationUnknown)
        );
        assert_eq!(sent.get(), 1);
        allowed.set(true);
        assert_eq!(
            mutate_while(&authority, || Err(Error::MutationUnknown)),
            Err(Error::MutationUnknown)
        );
        assert_eq!(mutate_while(&authority, || Ok(8)), Ok(8));
    }

    #[test]
    fn canonical_encoding_and_replay_fence() {
        let identity = [4; 32];
        let first = Report {
            sequence: 1,
            signed_at: 90,
            load: 100,
            digest: [1; 32],
        };
        let raw = pack(identity, Some(first));
        assert_eq!(unpack(1, &raw), Ok((identity, Some(first))));
        assert_eq!(unpack(0, &pack(identity, None)), Ok((identity, None)));
        for (seq, bytes) in [
            (0, &raw[..]),
            (1, &raw[..72]),
            (-1, &raw[..]),
            (1, &[0; 73][..]),
        ] {
            assert_eq!(unpack(seq, bytes), Err(Error::Schema));
        }
        let mut entry = Entry {
            row: NonZeroU64::MIN,
            version: 1,
            key: "worker".into(),
            origin: Arc::new(()),
            identity,
            latest: None,
            retired: false,
        };
        let expected = ExpectedWorker {
            identity,
            signed_at: 90,
        };
        assert!(!entry.matches(expected));
        assert!(entry.accepts(identity, first));
        entry.latest = Some(first);
        assert!(entry.matches(expected));
        let next = Report {
            sequence: 2,
            signed_at: 91,
            digest: [2; 32],
            ..first
        };
        assert!(entry.accepts(identity, next));
        assert!(!entry.accepts([3; 32], next));
        for bad in [
            first,
            Report {
                sequence: 3,
                ..next
            },
            Report {
                signed_at: 90,
                ..next
            },
            Report { load: 101, ..next },
            Report {
                digest: [0; 32],
                ..next
            },
        ] {
            assert!(!entry.accepts(identity, bad));
        }
        entry.retired = true;
        assert!(!entry.matches(expected));
        assert!(!entry.accepts(identity, next));
    }
}
