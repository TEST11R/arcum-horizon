//! Root-controlled Sentinel companion preflight. No launch or readiness.
use crate::{
    collector_release::{self, VerifiedCollectorRelease, COLLECTOR_MANIFEST_LEN},
    components::{open_controlled, VerifiedElf},
    deployment::record,
    release::VerifiedRelease,
};
use std::{io, path::Path};

pub struct CollectorPaths<'a> {
    pub manifest: &'a Path,
    pub signature: &'a Path,
    pub binary: &'a Path,
}

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Release(collector_release::Error),
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

pub struct CollectorPackage {
    executable: VerifiedElf,
}

impl CollectorPackage {
    /// The Sentinel release key and paths must come from trusted local
    /// configuration, never from the companion package or from a request.
    pub fn open(
        central: &VerifiedRelease,
        paths: CollectorPaths<'_>,
        pinned_sentinel_key: &[u8; 32],
    ) -> Result<Self, Error> {
        let proof = VerifiedCollectorRelease::verify(
            central,
            &record::<COLLECTOR_MANIFEST_LEN>(open_controlled(paths.manifest)?)?,
            &record::<64>(open_controlled(paths.signature)?)?,
            pinned_sentinel_key,
        )
        .map_err(Error::Release)?;
        Ok(Self {
            executable: VerifiedElf::open(paths.binary, proof.digest())?,
        })
    }

    pub fn digest(&self) -> [u8; 32] {
        self.executable.digest()
    }
}
