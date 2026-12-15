//! Owned one-shot Linux collector exchange. Not a readiness signal.
use crate::components::terminate_owned;
use rustix::fs::{fcntl_getfl, fcntl_setfl, OFlags};
use std::{
    io::{self, Read, Write},
    os::fd::AsFd,
    process::{Child, Command, ExitStatus, Stdio},
    thread,
    time::{Duration, Instant},
};

pub const REQUEST_LEN: usize = 48;
pub const RESPONSE_LEN: usize = 149;

#[derive(Debug)]
pub enum Error {
    Request,
    Timeout,
    OutstandingChild,
    Framing,
    Exit(ExitStatus),
    Io(io::Error),
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

#[derive(Default)]
pub(crate) struct Exchange {
    child: Option<Child>,
}

impl Exchange {
    /// Never clear a child on a failed wait or replace it while running.
    pub(crate) fn reap(&mut self) -> io::Result<Option<ExitStatus>> {
        let Some(child) = &mut self.child else {
            return Ok(None);
        };
        let status = child.try_wait()?;
        if status.is_some() {
            self.child = None;
        }
        Ok(status)
    }

    pub(crate) fn run(
        &mut self,
        mut command: Command,
        request: &[u8; REQUEST_LEN],
        budget: Duration,
    ) -> Result<[u8; RESPONSE_LEN], Error> {
        if &request[..8] != b"HZCOL001"
            || request[8..24] == [0; 16]
            || request[24..40] == [0; 16]
            || !(1..=i64::MAX as u64)
                .contains(&u64::from_be_bytes(request[40..].try_into().unwrap()))
            || budget.is_zero()
            || budget > Duration::from_secs(10)
        {
            return Err(Error::Request);
        }
        if self.child.is_some() {
            return Err(Error::OutstandingChild);
        }
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        self.child = Some(command.spawn()?);
        let child = self.child.as_mut().unwrap();
        let response = exchange(child, request, budget);
        match response {
            Ok(response) => {
                self.child = None;
                Ok(response)
            }
            Err(error) => {
                // The stop request is not exit evidence. Retain this handle
                // even if signaling fails, and never launch a replacement here.
                let _ = terminate_owned(child);
                Err(error)
            }
        }
    }
}

impl Drop for Exchange {
    fn drop(&mut self) {
        if let Some(child) = &mut self.child {
            let _ = child.try_wait();
        }
    }
}

fn nonblocking<T: AsFd>(pipe: &T) -> io::Result<()> {
    let flags = fcntl_getfl(pipe)?;
    Ok(fcntl_setfl(pipe, flags | OFlags::NONBLOCK)?)
}

fn exchange(
    child: &mut Child,
    request: &[u8; REQUEST_LEN],
    budget: Duration,
) -> Result<[u8; RESPONSE_LEN], Error> {
    let mut input = Some(child.stdin.take().ok_or(Error::Framing)?);
    let mut output = child.stdout.take().ok_or(Error::Framing)?;
    nonblocking(input.as_ref().unwrap())?;
    nonblocking(&output)?;
    let deadline = Instant::now() + budget;
    let mut sent = 0;
    let mut size = 0;
    let mut eof = false;
    // Read up to one byte beyond the frame, never accumulate arbitrary output.
    let mut response = [0; RESPONSE_LEN + 1];
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(Error::Timeout);
        }
        if let Some(pipe) = &mut input {
            match pipe.write(&request[sent..]) {
                Ok(0) => return Err(Error::Framing),
                Ok(count) => sent += count,
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                Err(err) => return Err(err.into()),
            }
            if sent == request.len() {
                input = None; // EOF commits precisely one request.
            }
        }
        if !eof {
            match output.read(&mut response[size..]) {
                Ok(0) => eof = true,
                Ok(count) => size += count,
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                Err(err) => return Err(err.into()),
            }
            if size > RESPONSE_LEN {
                return Err(Error::Framing);
            }
        }
        if let Some(status) = child.try_wait()? {
            if !status.success() {
                return Err(Error::Exit(status));
            }
            if eof {
                if sent != REQUEST_LEN || size != RESPONSE_LEN || response[..40] != request[8..48] {
                    return Err(Error::Framing);
                }
                return Ok(response[..RESPONSE_LEN].try_into().unwrap());
            }
        }
        thread::sleep(
            Duration::from_millis(2).min(deadline.saturating_duration_since(Instant::now())),
        );
    }
}
