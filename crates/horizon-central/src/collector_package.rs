//! Root-controlled Sentinel companion preflight. No launch or readiness.
use crate::{
    collector_process::{self, Exchange, REQUEST_LEN, RESPONSE_LEN},
    collector_release::{self, VerifiedCollectorRelease, COLLECTOR_MANIFEST_LEN},
    components::{open_controlled, private, VerifiedElf},
    deployment::record,
    release::VerifiedRelease,
};
use horizon_core::managed::Instance;
use std::{io, num::NonZeroU128, path::Path, process::ExitStatus, time::Duration};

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
    exchange: Exchange,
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
            exchange: Exchange::default(),
        })
    }

    /// Operate only the held verified binary with fixed empty arguments and
    /// an operator-owned private working directory. The response is framed,
    /// not authenticated or committed; send it to the existing Sentinel verifier.
    pub fn collect(
        &mut self,
        state: &Path,
        request: &[u8; REQUEST_LEN],
        deadline: Duration,
    ) -> Result<[u8; RESPONSE_LEN], collector_process::Error> {
        let [id, _] =
            crate::fresh_ids().map_err(|_| io::Error::other("collector identity unavailable"))?;
        let run_id = NonZeroU128::new(u128::from_ne_bytes(id))
            .ok_or(io::Error::other("collector identity unavailable"))?;
        let cwd = private(state, true)?;
        let command = self.executable.command(
            Instance {
                digest: self.digest(),
                run_id,
            },
            &cwd,
        )?;
        self.exchange.run(command, request, deadline)
    }

    /// Observe actual exit after a failed exchange before attempting a new
    /// collection. This is local exit evidence, not a replay authorization.
    pub fn reap_failed_exchange(&mut self) -> io::Result<Option<ExitStatus>> {
        self.exchange.reap()
    }

    pub fn digest(&self) -> [u8; 32] {
        self.executable.digest()
    }
}
