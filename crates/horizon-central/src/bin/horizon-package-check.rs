#![forbid(unsafe_code)]

use std::process::ExitCode;

#[cfg(target_os = "linux")]
use horizon_central::deployment::ReleasePaths;

#[cfg(target_os = "linux")]
fn arguments(args: &[std::ffi::OsString]) -> Option<([u8; 32], u64, ReleasePaths<'_>)> {
    use std::path::Path;
    let [seq, key, manifest, signature, ssdb, auth] = args else {
        return None;
    };
    let seq = seq.to_str()?;
    if seq.starts_with('0') || !seq.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let sequence = seq.parse().ok()?;
    let key = key.to_str()?.as_bytes();
    if key.len() != 64 {
        return None;
    }
    let mut pubkey = [0; 32];
    let digit = |byte| match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    };
    for (out, pair) in pubkey.iter_mut().zip(key.chunks_exact(2)) {
        *out = digit(pair[0])? << 4 | digit(pair[1])?;
    }
    if pubkey == [0; 32] {
        return None;
    }
    Some((
        pubkey,
        sequence,
        ReleasePaths {
            manifest: Path::new(manifest),
            signature: Path::new(signature),
            ssdb_binary: Path::new(ssdb),
            auth_binary: Path::new(auth),
        },
    ))
}

#[cfg(target_os = "linux")]
fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).take(8).collect();
    let staging = args.first().is_some_and(|arg| arg == "--staging");
    let Some((key, sequence, paths)) = arguments(&args[usize::from(staging)..]) else {
        eprintln!("usage: horizon-package-check SEQUENCE INDEPENDENT_KEY_HEX MANIFEST SIGNATURE SSDB_ELF AUTH_ELF");
        return ExitCode::from(2);
    };
    if staging {
        return match paths.check_staging(&key, sequence) {
            Ok(digest) => {
                print!("SIGNED_STAGING_ONLY sequence={sequence} manifest_sha256=");
                for byte in digest {
                    print!("{byte:02x}");
                }
                println!("; NO INSTALL OR STARTUP");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("STAGING_REFUSED {error:?}");
                ExitCode::FAILURE
            }
        };
    }
    match paths.preflight(&key, sequence) {
        Ok(release) => {
            print!(
                "PACKAGE_BYTES_VERIFIED sequence={} manifest_sha256=",
                release.sequence()
            );
            for byte in release.manifest_digest() {
                print!("{byte:02x}");
            }
            println!("; NO STARTUP OR DEPLOYMENT");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("PACKAGE_REFUSED {error:?}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn main() -> ExitCode {
    eprintln!("horizon-package-check requires Linux");
    ExitCode::from(2)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn operator_pin_is_exact_and_rejects_extra_arguments() {
        let key = "ab".repeat(32);
        let args = |seq: &str, key: &str| {
            [seq, key, "manifest", "signature", "ssdb", "auth"].map(std::ffi::OsString::from)
        };
        let valid = args("42", &key);
        let (pubkey, sequence, paths) = arguments(&valid).unwrap();
        assert_eq!((pubkey, sequence), ([0xab; 32], 42));
        assert_eq!(paths.ssdb_binary, std::path::Path::new("ssdb"));
        for seq in ["", "0", "042", "+42", " 42", "18446744073709551616"] {
            assert!(arguments(&args(seq, &key)).is_none());
        }
        for malformed in [&key[..63], &"AB".repeat(32), &"00".repeat(32)] {
            assert!(arguments(&args("42", malformed)).is_none());
        }
        let too_many = [valid.as_slice(), &["extra".into()]].concat();
        assert!(arguments(&too_many).is_none());
    }
}
