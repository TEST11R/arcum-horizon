#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
mod linux {
    use horizon_central::{
        deployment::ReleasePaths,
        release_staging::{self, SandboxInstalledBase},
        release_transition::{BasePin, RollbackPin, SandboxSelector, Selection, SelectorError},
    };
    use std::{env, ffi::OsStr, path::Path, process::ExitCode};

    fn digest(arg: &OsStr) -> Option<[u8; 32]> {
        let s = arg.to_str()?;
        if s.len() != 64
            || !s
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return None;
        }
        let mut result = [0; 32];
        for (i, v) in result.iter_mut().enumerate() {
            *v = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
        }
        (result != [0; 32]).then_some(result)
    }

    fn positive(arg: &OsStr) -> Option<u64> {
        let s = arg.to_str()?;
        if s.is_empty() || s.starts_with('0') || !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        s.parse().ok()
    }

    fn show_base(
        base: SandboxInstalledBase,
        expected_signer: [u8; 32],
        generation: Option<u64>,
    ) -> ExitCode {
        let release = base.release();
        if !release.is_from(&expected_signer) {
            return refused();
        }
        print!(
            "SANDBOX_SLOT_VERIFIED sequence={} manifest=",
            release.sequence()
        );
        for byte in release.manifest_digest() {
            print!("{byte:02x}");
        }
        if let Some(generation) = generation {
            print!(" generation={generation}");
        }
        println!("; NO STARTUP OR DEPLOYMENT");
        ExitCode::SUCCESS
    }

    fn refused() -> ExitCode {
        eprintln!("SANDBOX_RELEASE_REFUSED");
        ExitCode::FAILURE
    }

    fn unknown() -> ExitCode {
        eprintln!(
            "SANDBOX_OUTCOME_UNCONFIRMED; inspect the exact slot or selector before further action"
        );
        ExitCode::from(4)
    }

    fn placement(
        result: Result<SandboxInstalledBase, release_staging::Error>,
        signer: [u8; 32],
    ) -> ExitCode {
        match result {
            Ok(base) => show_base(base, signer, None),
            Err(
                release_staging::Error::SyncUnknown { .. }
                | release_staging::Error::ObservationUnknown { .. },
            ) => unknown(),
            Err(_) => refused(),
        }
    }

    fn selection(result: Result<Selection, SelectorError>) -> ExitCode {
        match result {
            Ok(next) => {
                println!(
                    "SANDBOX_SELECTION_VERIFIED generation={}; NO STARTUP OR DEPLOYMENT",
                    next.generation()
                );
                ExitCode::SUCCESS
            }
            Err(SelectorError::SyncUnknown(_) | SelectorError::ObservationUnknown) => unknown(),
            Err(_) => refused(),
        }
    }

    fn preview(result: Result<Selection, SelectorError>) -> ExitCode {
        match result {
            Ok(next) => {
                println!(
                    "SANDBOX_SELECTION_PREVIEW next_generation={}; NO WRITE OR DEPLOYMENT",
                    next.generation()
                );
                ExitCode::SUCCESS
            }
            Err(_) => refused(),
        }
    }

    pub fn main() -> ExitCode {
        let args: Vec<_> = env::args_os().skip(1).take(11).collect();
        let usage = || {
            eprintln!("usage: horizon-release-sandbox stage ROOT SIGNER SEQ DIGEST MANIFEST SIG SSDB AUTH");
            eprintln!(
                "       horizon-release-sandbox place ROOT SIGNER SEQ DIGEST INERT_DIRECTORY"
            );
            eprintln!(
                "       horizon-release-sandbox verify-slot|initialize ROOT SIGNER SEQ DIGEST"
            );
            eprintln!(
                "       horizon-release-sandbox select|preview-select ROOT SIGNER SEQ DIGEST EXPECTED_GENERATION"
            );
            eprintln!("       horizon-release-sandbox rollback|preview-rollback ROOT SIGNER SEQ DIGEST EXPECTED_GENERATION CURRENT_DIGEST MIN_SEQUENCE");
            eprintln!("       horizon-release-sandbox inspect ROOT SIGNER");
            eprintln!("       horizon-release-sandbox inspect-exact ROOT SIGNER SEQ DIGEST EXPECTED_GENERATION [EXPECTED_HIGH_WATER]");
            eprintln!("       horizon-release-sandbox sync-exact ROOT SIGNER SEQ DIGEST EXPECTED_GENERATION EXPECTED_HIGH_WATER");
            ExitCode::from(2)
        };
        let [action, root, signer, tail @ ..] = args.as_slice() else {
            return usage();
        };
        let Some(signer) = digest(signer) else {
            return usage();
        };
        let root = Path::new(root);
        if action == "inspect" && tail.is_empty() {
            return match SandboxSelector::open(root).and_then(|x| x.observe_selected_for(&signer)) {
                Ok((state, base)) => show_base(base, signer, Some(state.generation())),
                Err(_) => refused(),
            };
        }
        let [seq, manifest, tail @ ..] = tail else {
            return usage();
        };
        let (Some(sequence), Some(manifest)) = (positive(seq), digest(manifest)) else {
            return usage();
        };
        let pin = BasePin {
            signer: &signer,
            sequence,
            manifest,
        };
        match (action.to_str(), tail) {
            (Some("stage"), [manifest_file, signature, ssdb, auth]) => {
                let input = ReleasePaths {
                    manifest: Path::new(manifest_file),
                    signature: Path::new(signature),
                    ssdb_binary: Path::new(ssdb),
                    auth_binary: Path::new(auth),
                };
                match release_staging::stage_base(input, root, &signer, sequence, manifest) {
                    Ok(staged) => {
                        println!("SANDBOX_STAGED {:?}; NOT SELECTED", staged.directory());
                        ExitCode::SUCCESS
                    }
                    Err(_) => refused(),
                }
            }
            (Some("place"), [inert]) => placement(
                release_staging::place_sandbox_slot(
                    Path::new(inert),
                    root,
                    &signer,
                    sequence,
                    manifest,
                ),
                signer,
            ),
            (Some("verify-slot"), []) => placement(
                release_staging::verify_sandbox_slot(root, &signer, sequence, manifest),
                signer,
            ),
            (Some("inspect-exact"), [generation, high_water @ ..]) if high_water.len() <= 1 => {
                let Some(generation) = positive(generation) else {
                    return usage();
                };
                let high_water = match high_water {
                    [] => None,
                    [expected] => {
                        let Some(value) = positive(expected) else {
                            return usage();
                        };
                        Some(value)
                    }
                    _ => return usage(),
                };
                let observed = SandboxSelector::open(root)
                    .and_then(|selector| selector.observe_selected_for(&signer));
                match observed {
                    Ok((state, base))
                        if state.generation() == generation
                            && high_water
                                .is_none_or(|expected| state.highest_sequence() == expected)
                            && base.release().sequence() == sequence
                            && base.release().manifest_digest() == manifest =>
                    {
                        show_base(base, signer, Some(generation))
                    }
                    _ => {
                        eprintln!("SANDBOX_SELECTION_INDETERMINATE; exact expected selection not verified");
                        ExitCode::from(4)
                    }
                }
            }
            (Some("sync-exact"), [generation, high_water]) => {
                let (Some(generation), Some(high_water)) =
                    (positive(generation), positive(high_water))
                else {
                    return usage();
                };
                match SandboxSelector::open(root)
                    .and_then(|x| x.sync_exact_selection(pin, generation, high_water))
                {
                    Ok(selected) => {
                        println!("SANDBOX_SELECTOR_SYNC_ACKNOWLEDGED generation={}; COLD DURABILITY NOT TESTED", selected.generation());
                        ExitCode::SUCCESS
                    }
                    Err(SelectorError::SyncUnknown(_) | SelectorError::ObservationUnknown) => {
                        unknown()
                    }
                    Err(_) => refused(),
                }
            }
            (Some("initialize"), []) => {
                selection(SandboxSelector::open(root).and_then(|mut x| x.initialize_installed(pin)))
            }
            (Some("preview-select"), [generation]) => {
                let Some(generation) = positive(generation) else {
                    return usage();
                };
                preview(
                    SandboxSelector::open(root)
                        .and_then(|x| x.preview_installed_transition(generation, pin, None)),
                )
            }
            (Some("select"), [generation]) => {
                let Some(generation) = positive(generation) else {
                    return usage();
                };
                selection(
                    SandboxSelector::open(root)
                        .and_then(|mut x| x.select_installed(generation, pin, None)),
                )
            }
            (Some("rollback" | "preview-rollback"), [generation, current, minimum]) => {
                let (Some(generation), Some(current_manifest), Some(minimum_sequence)) =
                    (positive(generation), digest(current), positive(minimum))
                else {
                    return usage();
                };
                let rollback = RollbackPin {
                    current_manifest,
                    target_manifest: manifest,
                    minimum_sequence,
                };
                if action == "preview-rollback" {
                    preview(SandboxSelector::open(root).and_then(|x| {
                        x.preview_installed_transition(generation, pin, Some(rollback))
                    }))
                } else {
                    selection(
                        SandboxSelector::open(root)
                            .and_then(|mut x| x.select_installed(generation, pin, Some(rollback))),
                    )
                }
            }
            _ => usage(),
        }
    }
}

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    linux::main()
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    eprintln!("horizon-release-sandbox requires Linux");
    std::process::ExitCode::from(2)
}
