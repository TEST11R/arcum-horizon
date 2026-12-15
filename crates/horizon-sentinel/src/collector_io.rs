//! Single bounded collector exchange. The operator must supply authenticated,
//! deadline-bounded streams. These helpers never spawn or choose a process.
use crate::{
    collector::{CaptureError, SampleRequest, SIGNED_MEMORY_LEN},
    request::REQUEST_LEN,
};
use sentinel_core::{NodeId, TenantId};
use std::io::{self, Read, Write};

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Capture(CaptureError),
}

impl From<io::Error> for Error {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<CaptureError> for Error {
    fn from(err: CaptureError) -> Self {
        Self::Capture(err)
    }
}

fn exact_record<const N: usize>(mut input: impl Read) -> io::Result<[u8; N]> {
    let mut record = [0; N];
    input.read_exact(&mut record)?;
    let mut tail = [0; 1];
    loop {
        match input.read(&mut tail) {
            Ok(0) => return Ok(record),
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "trailing collector bytes",
                ))
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
}

/// The caller closes the write side after sending one request.
pub fn write_request(request: SampleRequest, mut output: impl Write) -> Result<(), Error> {
    output.write_all(&request.request_wire()?)?;
    output.flush()?;
    Ok(())
}

/// Read one complete record and EOF. The worker still verifies the response.
pub fn read_response(input: impl Read) -> Result<[u8; SIGNED_MEMORY_LEN], Error> {
    Ok(exact_record(input)?)
}

/// Serve exactly one request for this collector's independently configured
/// identity. Refuse wrong-scope or incomplete input before touching the signer.
pub fn serve_one(
    node: NodeId,
    tenant: TenantId,
    input: impl Read,
    mut output: impl Write,
    sign: impl FnOnce(&[u8]) -> Result<[u8; 64], CaptureError>,
) -> Result<(), Error> {
    let wire = exact_record::<REQUEST_LEN>(input)?;
    let request = SampleRequest::from_request_wire(&wire)?;
    if request.node != node || request.tenant != tenant {
        return Err(CaptureError::InvalidIdentity.into());
    }
    output.write_all(&request.capture(sign)?.to_wire())?;
    output.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::num::NonZeroU64;

    #[test]
    fn wrong_scope_or_trailing_bytes_never_call_signer() {
        let request = SampleRequest {
            node: NodeId([8; 16]),
            tenant: TenantId([7; 16]),
            sequence: NonZeroU64::MIN,
        };
        let mut outgoing = Vec::new();
        write_request(request, &mut outgoing).unwrap();
        assert!(matches!(
            serve_one(
                NodeId([9; 16]),
                request.tenant,
                outgoing.as_slice(),
                io::sink(),
                |_| panic!("wrong scope")
            ),
            Err(Error::Capture(CaptureError::InvalidIdentity))
        ));
        outgoing.push(0);
        assert!(matches!(
            serve_one(
                request.node,
                request.tenant,
                outgoing.as_slice(),
                io::sink(),
                |_| panic!("trailing input")
            ),
            Err(Error::Io(_))
        ));
        assert!(read_response(&[0; SIGNED_MEMORY_LEN - 1][..]).is_err());
        assert!(read_response(&[0; SIGNED_MEMORY_LEN + 1][..]).is_err());
    }
}
