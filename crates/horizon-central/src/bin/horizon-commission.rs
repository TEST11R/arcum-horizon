#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
mod linux {
    use horizon_central::{
        deployment::{LaunchPreflight, ShutdownProgress},
        operator::{CloseOutcome, ClosedBase, CommissioningStep, OperatorSession},
        operator_plan::{TrustedOperatorPlan, TrustedPlanError},
    };
    use horizon_core::catalogue::ServiceKey;
    use rustix::event::{poll, PollFd, PollFlags, Timespec};
    use std::{
        env,
        ffi::OsStr,
        fs::File,
        io::{self, BufRead, BufReader, IsTerminal, Read, Write},
        os::fd::AsFd,
        path::Path,
        process::ExitCode,
        thread,
        time::{Duration, Instant},
    };

    const CONSENT: &str = "confirm-empty-and-stop-owned-on-disconnect";
    const APPROVAL_INPUT_BUDGET: Duration = Duration::from_secs(30);
    const SHUTDOWN_BUDGET: Duration = Duration::from_secs(12);

    // Bounded, line-framed commands on a local terminal, not a shell.
    // A partial, oversized or unreadable command grants no approval.
    fn line<R: Read + AsFd>(
        input: &mut BufReader<R>,
        deadline: Option<Instant>,
    ) -> io::Result<Option<String>> {
        let mut bytes = Vec::with_capacity(64);
        loop {
            if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                return Err(io::ErrorKind::TimedOut.into());
            }
            if input.buffer().is_empty() {
                let timeout = deadline.map(|deadline| {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    Timespec {
                        tv_sec: remaining.as_secs() as i64,
                        tv_nsec: remaining.subsec_nanos().into(),
                    }
                });
                let mut descriptors = [PollFd::new(input.get_ref(), PollFlags::IN)];
                match poll(&mut descriptors, timeout.as_ref()) {
                    Ok(0) => return Err(io::ErrorKind::TimedOut.into()),
                    Ok(_) if descriptors[0].revents().contains(PollFlags::IN) => {}
                    Ok(_) => return Ok(None),
                    Err(rustix::io::Errno::INTR) => continue,
                    Err(error) => return Err(error.into()),
                }
            }
            let available = match input.fill_buf() {
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                result => result?,
            };
            if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                return Err(io::ErrorKind::TimedOut.into());
            }
            if available.is_empty() {
                return Ok(None);
            }
            let end = available.iter().position(|&b| b == b'\n');
            let n = end.map_or(available.len(), |i| i + 1);
            if bytes.len() + n > 96 {
                // The terminal is no longer a reliable command stream.
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "command too long",
                ));
            }
            bytes.extend_from_slice(&available[..n]);
            input.consume(n);
            if end.is_some() {
                bytes.pop();
                return String::from_utf8(bytes).map(Some).map_err(io::Error::other);
            }
        }
    }

    fn show(out: &mut impl Write, message: std::fmt::Arguments<'_>) -> io::Result<()> {
        out.write_fmt(message)?;
        out.write_all(b"\n")?;
        out.flush()
    }

    fn next(
        session: &mut OperatorSession,
        key: &ServiceKey,
        probe_file: &Path,
        input: &mut BufReader<File>,
        out: &mut impl Write,
    ) -> io::Result<()> {
        match session.commissioning_step() {
            CommissioningStep::LaunchReview(target, LaunchPreflight::Eligible) => {
                let deadline = Instant::now() + APPROVAL_INPUT_BUDGET;
                let Ok(offer) = session.offer_launch(target) else {
                    return show(out, format_args!("LAUNCH_OFFER_REFUSED"));
                };
                let expected = format!("start {target:?}");
                show(
                    out,
                    format_args!(
                        "Type {expected} within 30 seconds to launch this signed component."
                    ),
                )?;
                match line(input, Some(deadline))? {
                    Some(answer) if answer == expected => {}
                    Some(_) => return show(out, format_args!("LAUNCH_NOT_APPROVED")),
                    None => return Err(io::ErrorKind::UnexpectedEof.into()),
                }
                if Instant::now() >= deadline {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                match session.launch_approved(offer) {
                    Ok(instance) => show(
                        out,
                        format_args!("STARTED {target:?} {instance:?}; not ready"),
                    ),
                    Err(_) => show(
                        out,
                        format_args!("LAUNCH_NOT_CONFIRMED; inspect before proceeding"),
                    ),
                }
            }
            CommissioningStep::ProbeSsdb(instance) => {
                if session.probe_ssdb(instance).is_ok() {
                    show(out, format_args!("OWNED_SSDB_READY"))
                } else {
                    show(out, format_args!("SSDB_NOT_READY"))
                }
            }
            CommissioningStep::ProbeAuthWithScopedChallenge(instance) => {
                if session
                    .probe_auth_from_private_file(instance, key, probe_file)
                    .is_ok()
                {
                    show(out, format_args!("OWNED_AUTH_READY"))
                } else {
                    show(
                        out,
                        format_args!("AUTH_NOT_READY; provide a fresh scoped challenge"),
                    )
                }
            }
            CommissioningStep::BasePairReady => show(
                out,
                format_args!("SIGNED_BASE_READY; no worker or public gateway claim"),
            ),
            other => show(out, format_args!("NO_ACTION {other:?}")),
        }
    }

    // Entered only on a shutdown command or the initial explicitly approved
    // console-loss case. Underlying offers can only address tracked children.
    fn shutdown(session: &mut OperatorSession) -> ShutdownProgress {
        session.begin_shutdown();
        let start = Instant::now();
        loop {
            let progress = session.shutdown_progress();
            if start.elapsed() >= SHUTDOWN_BUDGET {
                return progress;
            }
            match progress {
                ShutdownProgress::StopEligible(_, _) => {
                    let Ok(offer) = session.offer_stop() else {
                        return session.shutdown_progress();
                    };
                    if session.stop_approved(offer).is_err() {
                        // A failed or ambiguous stop is never repeated here.
                        return session.shutdown_progress();
                    }
                }
                ShutdownProgress::WaitingForExit => thread::sleep(Duration::from_millis(100)),
                _ => return progress,
            }
        }
    }

    fn operate(
        mut session: OperatorSession,
        key: &ServiceKey,
        probe_file: &Path,
        input: &mut BufReader<File>,
        out: &mut impl Write,
        reopen: impl Fn(ClosedBase) -> Result<OperatorSession, TrustedPlanError>,
    ) -> ExitCode {
        let mut attached = true;
        loop {
            let command = if attached {
                show(
                    out,
                    format_args!("Commands: status | next | restart | shutdown"),
                )
                .and_then(|()| line(input, None))
            } else {
                Ok(None)
            };
            match command.as_ref().ok().and_then(|c| c.as_deref()) {
                Some("status") => {
                    let report = session.inspect();
                    attached = show(
                        out,
                        format_args!(
                            "BASE {:?} sequence={} components={:?}",
                            report.availability, report.release_sequence, report.components
                        ),
                    )
                    .is_ok();
                    if attached {
                        if let Some(observed) = session.observe_recovery() {
                            attached = show(
                                out,
                                format_args!(
                                    "REOPENED_PAIR_READY {observed:?}; process-local evidence"
                                ),
                            )
                            .is_ok();
                        }
                    }
                }
                Some("next") => {
                    attached = match next(&mut session, key, probe_file, input, out) {
                        Ok(()) => true,
                        Err(err) => {
                            if err.kind() == io::ErrorKind::TimedOut {
                                let _ = show(
                                    out,
                                    format_args!("APPROVAL_EXPIRED; closing owned scope"),
                                );
                            }
                            false
                        }
                    };
                }
                Some("restart") => {
                    if session.commissioning_step() != CommissioningStep::BasePairReady {
                        attached = show(
                            out,
                            format_args!(
                                "RESTART_REFUSED; exact owned pair must currently be ready"
                            ),
                        )
                        .is_ok();
                        continue;
                    }
                    let progress = shutdown(&mut session);
                    let stopped = match session.close_for_reopen() {
                        Ok(stopped) => stopped,
                        Err(held) => {
                            session = *held;
                            attached = show(
                                out,
                                format_args!("RESTART_UNCONFIRMED {progress:?}; custody retained"),
                            )
                            .is_ok();
                            continue;
                        }
                    };
                    if show(out, format_args!("Owned pair stopped. Independently confirm the same scope is empty and exclusive. Type reopen-confirmed-empty within 30 seconds to reacquire; nothing starts automatically."))
                        .and_then(|()| line(input, Some(Instant::now() + APPROVAL_INPUT_BUDGET))).ok().flatten().as_deref() != Some("reopen-confirmed-empty")
                    {
                        let _ = show(out, format_args!("OWNED_PAIR_STOPPED; session not reopened"));
                        return ExitCode::from(2);
                    }
                    match reopen(stopped) {
                        Ok(reopened) => {
                            session = reopened;
                            attached = show(out, format_args!("EXACT_SCOPE_REACQUIRED; approve starts and run fresh probes with next")).is_ok();
                        }
                        Err(_) => {
                            let _ =
                                show(out, format_args!("REOPEN_REFUSED; no new process started"));
                            return ExitCode::from(4);
                        }
                    }
                }
                Some("shutdown") | None => {
                    let progress = shutdown(&mut session);
                    match session.close() {
                        CloseOutcome::Closed(_) => {
                            let _ = show(out, format_args!("OWNED_SCOPE_CLOSED"));
                            return ExitCode::SUCCESS;
                        }
                        CloseOutcome::StillOpen { session: held, .. } => {
                            session = *held;
                            if matches!(command, Ok(Some(_))) && attached {
                                attached = show(
                                    out,
                                    format_args!(
                                        "SHUTDOWN_UNCONFIRMED {progress:?}; custody retained"
                                    ),
                                )
                                .is_ok();
                            } else {
                                eprintln!("SHUTDOWN_UNCONFIRMED {progress:?}; do not restart until independently reconciled");
                                return ExitCode::from(4);
                            }
                        }
                    }
                }
                _ => attached = show(out, format_args!("UNKNOWN_COMMAND")).is_ok(),
            }
        }
    }

    pub fn main() -> ExitCode {
        let args: Vec<_> = env::args_os().skip(1).take(6).collect();
        let usage = || {
            eprintln!("usage: horizon-commission PLAN AUTH_PROFILE CATALOGUE_EXPECTATION PRIVATE_AUTH_CHALLENGE");
            ExitCode::from(2)
        };
        let [plan, auth, catalogue, probe] = args.as_slice() else {
            return usage();
        };
        if args.iter().any(|a| a == OsStr::new("")) {
            return usage();
        }
        let stdin = io::stdin();
        let stderr = io::stderr();
        if !stdin.is_terminal() || !stderr.is_terminal() {
            eprintln!("COMMISSIONING_REQUIRES_LOCAL_TERMINAL");
            return ExitCode::from(2);
        }
        let prepared = TrustedOperatorPlan::open(Path::new(plan))
            .and_then(|plan| plan.prepare_commissioning(Path::new(auth), Path::new(catalogue)));
        let Ok(prepared) = prepared else {
            eprintln!("COMMISSIONING_CONFIGURATION_REFUSED");
            return ExitCode::from(3);
        };
        let Ok((sequence, _)) = prepared.preflight() else {
            eprintln!("SIGNED_BASE_PREFLIGHT_REFUSED");
            return ExitCode::from(3);
        };
        let Ok(input_fd) = rustix::io::dup(&stdin) else {
            eprintln!("COMMISSIONING_TERMINAL_UNAVAILABLE");
            return ExitCode::from(2);
        };
        let mut input = BufReader::new(File::from(input_fd));
        let mut out = stderr.lock();
        if show(&mut out, format_args!(
            "Verified signed base sequence {sequence}. Independently confirm the state scope is empty and exclusive. On console loss this session will attempt ordered shutdown of only its own children. Type {CONSENT} to continue."
        )).and_then(|()| line(&mut input, None)).ok().flatten().as_deref() != Some(CONSENT) {
            return ExitCode::from(2);
        }
        let key = prepared.catalogue_key().clone();
        let Ok(session) = prepared.open_confirmed_empty_session() else {
            let _ = show(&mut out, format_args!("COMMISSIONING_SCOPE_REFUSED"));
            return ExitCode::from(3);
        };
        let reopen = |stopped| {
            TrustedOperatorPlan::open(Path::new(plan))?
                .prepare_commissioning(Path::new(auth), Path::new(catalogue))?
                .reopen_confirmed_empty_session(stopped)
        };
        operate(
            session,
            &key,
            Path::new(probe),
            &mut input,
            &mut out,
            reopen,
        )
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn approval_timeout_rejects_unterminated_input() {
            let (reader, mut writer) = io::pipe().unwrap();
            writer.write_all(b"start Ssdb").unwrap();
            let mut input = BufReader::new(reader);
            assert_eq!(
                line(&mut input, Some(Instant::now() + Duration::from_millis(50)))
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::TimedOut
            );
        }

        #[test]
        fn handles_buffered_lines_and_disconnect() {
            let (reader, mut writer) = io::pipe().unwrap();
            writer.write_all(b"next\nstart Ssdb\n").unwrap();
            drop(writer);
            let mut input = BufReader::new(reader);
            assert_eq!(line(&mut input, None).unwrap().as_deref(), Some("next"));
            assert_eq!(
                line(&mut input, None).unwrap().as_deref(),
                Some("start Ssdb")
            );
            assert!(line(&mut input, None).unwrap().is_none());
        }
    }
}

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    linux::main()
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    eprintln!("horizon-commission requires Linux");
    std::process::ExitCode::from(2)
}
