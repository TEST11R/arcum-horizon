//! Private operator-maintained worker approval fences. A stored commitment
//! alone never proves a signature, reserves capacity or permits execution.
use super::{ensure_origin, mutation, open_private_table, read_error, read_ids, request_id, Error};
use horizon_core::{catalogue::Name, workforce::Scope};
use libssdb::client::{decode_scalars, Operation, Outcome, Scalar, ScalarRef, Session};
use std::{num::NonZeroU64, path::Path, sync::Arc};

pub mod assignment;
pub mod worker;

pub const TABLE: &str = "horizon-worker-approvals";
pub const SCHEMA: [&str; 4] = ["!text", "integer", "bytes", "boolean"];

pub struct Registry {
    tenant: Name,
    session: Session,
    origin: Arc<()>,
}

pub struct Fence {
    origin: Arc<()>,
    key: String,
    row: NonZeroU64,
    version: NonZeroU64,
    revision: i64,
    digest: [u8; 32],
    revoked: bool,
}

impl Fence {
    pub fn matches_active(&self, revision: u64, digest: &[u8; 32]) -> bool {
        !self.revoked && self.revision as u64 == revision && &self.digest == digest
    }

    pub fn revoked(&self) -> bool {
        self.revoked
    }
    pub fn revision(&self) -> u64 {
        self.revision as u64
    }
}

// Package changes at an existing scope must advance this same fence.
fn key(tenant: &Name, scope: &Scope) -> Result<String, Error> {
    let app = &scope.app;
    if tenant != &app.zone.tenant || scope.external {
        return Err(Error::Scope);
    }
    Ok([
        tenant.as_str(),
        app.zone.zone.as_str(),
        app.app.as_str(),
        app.deployment.as_str(),
        scope.worker.as_str(),
        scope.workload.legacy_label(),
        scope.capability.as_str(),
    ]
    .join("|"))
}

fn decode(
    origin: Arc<()>,
    key: String,
    row: NonZeroU64,
    version: u64,
    values: &[Scalar],
) -> Result<Fence, Error> {
    let [Scalar::Text(actual), Scalar::Integer(revision), Scalar::Bytes(bytes), Scalar::Boolean(revoked)] =
        values
    else {
        return Err(Error::Schema);
    };
    if actual != &key {
        return Err(Error::Scope);
    }
    let digest = bytes.as_slice().try_into().map_err(|_| Error::Schema)?;
    if *revision <= 0 || digest == [0; 32] {
        return Err(Error::Schema);
    }
    Ok(Fence {
        origin,
        key,
        row,
        version: NonZeroU64::new(version).ok_or(Error::UnexpectedReply)?,
        revision: *revision,
        digest,
        revoked: *revoked,
    })
}

fn values<'a>(
    key: &'a str,
    revision: i64,
    digest: &'a [u8; 32],
    revoked: bool,
) -> [ScalarRef<'a>; 4] {
    [
        ScalarRef::Text(key),
        ScalarRef::Integer(revision),
        ScalarRef::Bytes(digest),
        ScalarRef::Boolean(revoked),
    ]
}

impl Registry {
    pub fn open(tenant: Name, endpoint: impl AsRef<Path>) -> Result<Self, Error> {
        Ok(Self {
            tenant,
            session: open_private_table(endpoint, TABLE, SCHEMA.len())?,
            origin: Arc::new(()),
        })
    }

    pub fn read(&self, ids: [[u8; 16]; 2], scope: &Scope) -> Result<Option<Fence>, Error> {
        self.read_while(ids, scope, &|| true)
    }

    pub fn read_while(
        &self,
        ids: [[u8; 16]; 2],
        scope: &Scope,
        allowed: &dyn Fn() -> bool,
    ) -> Result<Option<Fence>, Error> {
        let exact = key(&self.tenant, scope)?;
        let Some((row, version, values)) = self.lookup(ids, &exact, allowed)? else {
            return Ok(None);
        };
        decode(self.origin.clone(), exact, row, version, &values).map(Some)
    }

    fn lookup(
        &self,
        ids: [[u8; 16]; 2],
        key: &str,
        allowed: &dyn Fn() -> bool,
    ) -> Result<Option<(NonZeroU64, u64, Vec<Scalar>)>, Error> {
        read_ids(ids[0], ids[1])?;
        if !allowed() {
            return Err(Error::Rejected);
        }
        let Some(row) = self
            .session
            .locate(ids[0], 0, ScalarRef::Text(key))
            .map_err(read_error)?
        else {
            return if allowed() {
                Ok(None)
            } else {
                Err(Error::Rejected)
            };
        };
        let row = NonZeroU64::new(row).ok_or(Error::UnexpectedReply)?;
        if !allowed() {
            return Err(Error::Rejected);
        }
        let Outcome::Data { version, bytes } = self
            .session
            .read(ids[1], row.get(), &[0, 1, 2, 3])
            .map_err(read_error)?
        else {
            return Err(Error::UnexpectedReply);
        };
        if !allowed() {
            return Err(Error::Rejected);
        }
        if version == 0 {
            return Err(Error::UnexpectedReply);
        }
        let values = decode_scalars(&bytes).map_err(|_| Error::Schema)?;
        if !matches!(values.first(),Some(Scalar::Text(actual)) if actual == key) {
            return Err(Error::Scope);
        }
        Ok(Some((row, version, values)))
    }

    /// For trusted writers after independent verification. Never replay an
    /// unknown outcome. Read the exact scope and compare the commitment.
    pub fn register(
        &self,
        id: [u8; 16],
        row: NonZeroU64,
        scope: &Scope,
        digest: [u8; 32],
    ) -> Result<u64, Error> {
        request_id(id)?;
        let key = key(&self.tenant, scope)?;
        if digest == [0; 32] {
            return Err(Error::InvalidManifest);
        }
        mutation(self.session.submit(
            id,
            &Operation::Insert {
                row: row.get(),
                values: &values(&key, 1, &digest, false),
            },
        ))
    }

    /// Replace only the observed revision with the next owner's commitment.
    pub fn advance(
        &self,
        id: [u8; 16],
        previous: Fence,
        scope: &Scope,
        revision: u64,
        digest: [u8; 32],
    ) -> Result<u64, Error> {
        request_id(id)?;
        let exact = key(&self.tenant, scope)?;
        let next = check_next(&self.origin, &previous, &exact, revision, &digest)?;
        mutation(self.session.submit(
            id,
            &Operation::Update {
                row: previous.row.get(),
                version: previous.version.get(),
                values: &values(&exact, next, &digest, false),
            },
        ))
    }

    /// Revocation retains the commitment and revision. A new owner record
    /// must advance the revision to become eligible again.
    pub fn revoke(&self, id: [u8; 16], previous: Fence) -> Result<u64, Error> {
        request_id(id)?;
        ensure_origin(&self.origin, &previous.origin)?;
        if previous.revoked {
            return Err(Error::Withdrawn);
        }
        mutation(self.session.submit(
            id,
            &Operation::Update {
                row: previous.row.get(),
                version: previous.version.get(),
                values: &values(&previous.key, previous.revision, &previous.digest, true),
            },
        ))
    }
}

fn check_next(
    origin: &Arc<()>,
    previous: &Fence,
    exact: &str,
    revision: u64,
    digest: &[u8; 32],
) -> Result<i64, Error> {
    ensure_origin(origin, &previous.origin)?;
    if previous.key != exact {
        return Err(Error::Scope);
    }
    let next = previous
        .revision
        .checked_add(1)
        .ok_or(Error::InvalidManifest)?;
    if revision != next as u64 || digest == &[0; 32] || digest == &previous.digest {
        return Err(Error::InvalidManifest);
    }
    Ok(next)
}

#[cfg(test)]
mod tests {
    use super::*;
    use horizon_core::{
        catalogue::{AppKey, ZoneKey},
        workforce::Workload,
    };
    fn name(s: &str) -> Name {
        Name::parse(s).unwrap()
    }
    #[test]
    fn package_rotation_cannot_escape_scoped_fence() {
        let mut scope = Scope {
            app: AppKey {
                zone: ZoneKey {
                    tenant: name("t"),
                    zone: name("z"),
                },
                app: name("a"),
                deployment: name("d"),
            },
            worker: name("w"),
            workload: Workload::Request,
            capability: name("cap"),
            package: [3; 32],
            external: false,
        };
        let exact = key(&name("t"), &scope).unwrap();
        scope.package = [4; 32];
        assert_eq!(key(&name("t"), &scope).unwrap(), exact);
        assert_eq!(key(&name("other"), &scope), Err(Error::Scope));
        scope.app.deployment = name("d2");
        assert_ne!(key(&name("t"), &scope).unwrap(), exact);
        scope.external = true;
        assert_eq!(key(&name("t"), &scope), Err(Error::Scope));
    }
    #[test]
    fn strict_readback_and_successors() {
        let origin = Arc::new(());
        let read = |revision, bytes: Vec<u8>, revoked, version| {
            decode(
                origin.clone(),
                "scope".into(),
                NonZeroU64::MIN,
                version,
                &[
                    Scalar::Text("scope".into()),
                    Scalar::Integer(revision),
                    Scalar::Bytes(bytes),
                    Scalar::Boolean(revoked),
                ],
            )
        };
        assert!(read(0, vec![1; 32], false, 1).is_err());
        assert!(read(1, vec![1; 31], false, 1).is_err());
        assert!(read(1, vec![0; 32], false, 1).is_err());
        assert!(read(1, vec![1; 32], false, 0).is_err());
        let current = read(2, vec![1; 32], false, 7).unwrap();
        assert!(current.matches_active(2, &[1; 32]));
        assert!(!current.matches_active(1, &[1; 32]));
        assert!(!current.matches_active(2, &[2; 32]));
        let old = read(2, vec![1; 32], true, 8).unwrap();
        assert!(!old.matches_active(2, &[1; 32]));
        assert_eq!(check_next(&origin, &old, "scope", 3, &[2; 32]), Ok(3));
        for rev in [1, 2, 4] {
            assert!(check_next(&origin, &old, "scope", rev, &[2; 32]).is_err());
        }
        assert!(check_next(&origin, &old, "scope", 3, &[1; 32]).is_err());
        assert!(check_next(&origin, &old, "other", 3, &[2; 32]).is_err());
        assert!(check_next(&Arc::new(()), &old, "scope", 3, &[2; 32]).is_err());
    }
}
