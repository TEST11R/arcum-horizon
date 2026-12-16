#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
use horizon_central::release::{unsigned_manifest, MANIFEST_LEN};
#[cfg(target_os = "linux")]
use std::{
    ffi::OsString,
    io::{self, Write},
    process::ExitCode,
};

#[cfg(target_os = "linux")]
fn digest(arg: &OsString) -> Option<[u8; 32]> {
    let bytes = arg.to_str()?.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let digit = |byte| match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    };
    let mut result = [0; 32];
    for (out, pair) in result.iter_mut().zip(bytes.chunks_exact(2)) {
        *out = digit(pair[0])? << 4 | digit(pair[1])?;
    }
    Some(result)
}

#[cfg(target_os = "linux")]
fn payload(args: &[OsString]) -> Option<[u8; MANIFEST_LEN]> {
    let [seq, ssdb, auth] = args else {
        return None;
    };
    let seq = seq.to_str()?;
    if seq.starts_with('0') || !seq.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    unsigned_manifest(seq.parse().ok()?, digest(ssdb)?, digest(auth)?).ok()
}

#[cfg(target_os = "linux")]
fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).take(4).collect();
    let Some(payload) = payload(&args) else {
        eprintln!("usage: horizon-signing-payload SEQUENCE SSDB_SHA256 AUTH_SHA256");
        return ExitCode::from(2);
    };
    let mut out = io::stdout().lock();
    if out.write_all(&payload).and_then(|()| out.flush()).is_err() {
        eprintln!("payload output failed; discard incomplete output");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    eprintln!("horizon-signing-payload requires Linux");
    std::process::ExitCode::from(2)
}
