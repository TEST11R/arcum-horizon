#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    use std::{env, io, process::ExitCode};
    if env::args_os().count() != 1 {
        return ExitCode::from(2);
    }
    let success = env::current_dir().is_ok_and(|state| {
        horizon_sentinel::companion::collect_once(&state, io::stdin().lock(), io::stdout().lock())
            .is_ok()
    });
    if success {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    std::process::ExitCode::from(2)
}
