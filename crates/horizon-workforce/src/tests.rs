use super::*;
use horizon_core::catalogue::{AppKey, Rank, WorkerTypeKey, ZoneKey};
use horizon_core::workforce::Workload;
use mh_release::ReleaseSigner;
use ring::signature::{Ed25519KeyPair, KeyPair};
use std::collections::BTreeSet;

fn name(s: &str) -> Name {
    Name::parse(s).unwrap()
}
const LIMIT: Budget = Budget {
    concurrent: 4,
    wall_ms: 5000,
    memory_bytes: 8192,
    output_bytes: 4096,
};
const JOB: Budget = Budget {
    concurrent: 1,
    wall_ms: 2000,
    memory_bytes: 2048,
    output_bytes: 512,
};

fn fixture(check: impl FnOnce(Authority<'_>, Evidence<'_>, Request<'_>)) {
    let artifact = b"offline synthetic worker";
    let publisher = ReleaseSigner::generate().unwrap();
    let der = publisher.public_der().unwrap();
    let release = publisher.sign("v2", artifact).unwrap();
    let owner = Ed25519KeyPair::from_seed_unchecked(&[19; 32]).unwrap();
    let key = owner.public_key().as_ref().try_into().unwrap();
    let worker_signer = Ed25519KeyPair::from_seed_unchecked(&[41; 32]).unwrap();
    let worker_key = worker_signer.public_key().as_ref().try_into().unwrap();
    let zone = horizon_core::catalogue::Zone {
        key: ZoneKey {
            tenant: name("a"),
            zone: name("eu"),
        },
        zero_id: name("zero"),
        mini_id: name("mini"),
    };
    let worker_id = name("w1");
    let principal = name("agent");
    let authority = Authority {
        enrollment: heartbeat::Enrollment {
            zone: &zone,
            worker: &worker_id,
            principal: &principal,
            public_key: &worker_key,
        },
        release_der: &der,
        owner_key: &key,
        current_revision: 3,
        revoked: false,
        local_limit: Budget {
            memory_bytes: 4096,
            ..LIMIT
        },
    };
    let scope = Scope {
        app: AppKey {
            zone: ZoneKey {
                tenant: name("a"),
                zone: name("eu"),
            },
            app: name("shop"),
            deployment: name("one"),
        },
        worker: name("w1"),
        workload: Workload::Request,
        capability: name("items"),
        package: digest(&SHA256, artifact).as_ref().try_into().unwrap(),
        external: false,
    };
    let definition = WorkerDefinition {
        key: WorkerTypeKey {
            family: Family::Arcum,
            kind: name("catalogue"),
            version: name("v2"),
        },
        rank: Rank::Passenger,
        capabilities: BTreeSet::from([name("items")]),
        artifact_digest: scope.package,
    };
    let record = OwnerRecord {
        scope: &scope,
        revision: 3,
        valid_from: 100,
        expires: 200,
        limit: LIMIT,
    };
    let sig = owner.sign(&signing_payload(&record, &definition, &der).unwrap());
    let evidence = Evidence {
        release: &release,
        artifact,
        owner: &record,
        signature: sig.as_ref(),
    };
    let worker = Worker {
        id: &scope.worker,
        zone: &scope.app.zone,
        definition: &definition,
        approved: true,
        declared: &definition.capabilities,
        workloads: &BTreeSet::from([Workload::Request]),
        heartbeat: Some(99),
    };
    let request = Request {
        scope: &scope,
        worker: &worker,
        leases: &[],
        existing: None,
        requested: JOB,
    };
    check(authority, evidence, request);
}

#[test]
fn checks_real_signatures_and_intersects_limits() {
    fixture(|authority, evidence, request| {
        assert_eq!(
            preview(100, &authority, &evidence, &request),
            Ok(Preview {
                observation: Observation::MayRequestLease,
                ceiling: Budget {
                    concurrent: 3,
                    memory_bytes: 4096,
                    ..LIMIT
                }
            })
        );
        for budget in [
            Budget {
                memory_bytes: 4097,
                ..JOB
            },
            Budget {
                wall_ms: 5001,
                ..JOB
            },
            Budget {
                output_bytes: 4097,
                ..JOB
            },
            Budget {
                concurrent: 2,
                ..JOB
            },
            Budget { wall_ms: 0, ..JOB },
        ] {
            assert_eq!(
                preview(
                    100,
                    &authority,
                    &evidence,
                    &Request {
                        requested: budget,
                        ..request
                    }
                ),
                Err(Error::Budget)
            );
        }
        assert_eq!(
            preview(199, &authority, &evidence, &request),
            Err(Error::Budget)
        );
    });
}

#[test]
fn rejects_package_substitution_and_wrong_signer() {
    fixture(|authority, evidence, request| {
        let mut modified = evidence.release.clone();
        modified.signature[0] ^= 1;
        assert_eq!(
            preview(
                100,
                &authority,
                &Evidence {
                    release: &modified,
                    ..evidence
                },
                &request
            ),
            Err(Error::Package)
        );
        let alternate = ReleaseSigner::generate().unwrap();
        for version in ["v2", "v3"] {
            let release = alternate.sign(version, evidence.artifact).unwrap();
            assert_eq!(
                preview(
                    100,
                    &authority,
                    &Evidence {
                        release: &release,
                        ..evidence
                    },
                    &request
                ),
                Err(Error::Package)
            );
        }
        assert_eq!(
            preview(
                100,
                &authority,
                &Evidence {
                    artifact: b"changed",
                    ..evidence
                },
                &request
            ),
            Err(Error::Package)
        );
        let der = alternate.public_der().unwrap();
        assert_eq!(
            preview(
                100,
                &Authority {
                    release_der: &der,
                    ..authority
                },
                &evidence,
                &request
            ),
            Err(Error::OwnerSignature)
        );
    });
}

#[test]
fn approval_is_exact_and_revocable() {
    fixture(|authority, evidence, request| {
        for now in [99, 200] {
            assert_eq!(
                preview(now, &authority, &evidence, &request),
                Err(Error::StaleApproval)
            );
        }
        assert_eq!(
            preview(
                100,
                &Authority {
                    revoked: true,
                    ..authority
                },
                &evidence,
                &request
            ),
            Err(Error::StaleApproval)
        );
        assert_eq!(
            preview(
                100,
                &Authority {
                    current_revision: 4,
                    ..authority
                },
                &evidence,
                &request
            ),
            Err(Error::StaleApproval)
        );
        assert_eq!(
            preview(
                100,
                &Authority {
                    owner_key: &[7; 32],
                    ..authority
                },
                &evidence,
                &request
            ),
            Err(Error::OwnerSignature)
        );
        let raised = OwnerRecord {
            limit: Budget {
                wall_ms: 6000,
                ..LIMIT
            },
            ..*evidence.owner
        };
        assert_eq!(
            preview(
                100,
                &authority,
                &Evidence {
                    owner: &raised,
                    ..evidence
                },
                &request
            ),
            Err(Error::OwnerSignature)
        );
        let mut other = request.scope.clone();
        other.app.deployment = name("two");
        let retargeted = OwnerRecord {
            scope: &other,
            ..*evidence.owner
        };
        assert_eq!(
            preview(
                100,
                &authority,
                &Evidence {
                    owner: &retargeted,
                    ..evidence
                },
                &request
            ),
            Err(Error::OwnerSignature)
        );
        assert_eq!(
            preview(
                100,
                &authority,
                &evidence,
                &Request {
                    scope: &other,
                    ..request
                }
            ),
            Err(Error::Ineligible(Denial::Scope))
        );
    });
}

#[test]
fn existing_lease_must_cover_requested_duration() {
    fixture(|authority, evidence, request| {
        let id = name("lease");
        let leases = [Lease {
            id: &id,
            scope: request.scope,
            starts: 100,
            expires: 102,
            revoked: false,
        }];
        let existing = Request {
            existing: Some(&id),
            leases: &leases,
            ..request
        };
        assert_eq!(
            preview(100, &authority, &evidence, &existing)
                .unwrap()
                .observation,
            Observation::ExistingLeaseMatches
        );
        assert_eq!(
            preview(101, &authority, &evidence, &existing),
            Err(Error::Budget)
        );
        assert_eq!(
            preview(102, &authority, &evidence, &existing),
            Err(Error::Ineligible(Denial::Lease))
        );
    });
}

#[test]
fn native_fence_is_required_and_late_observations_are_discarded() {
    use std::cell::Cell;
    fixture(|authority, evidence, request| {
        let check = |times: [u64; 3], answer: Result<bool, Error>| {
            let i = Cell::new(0);
            checked_read(
                &authority,
                &evidence,
                &request,
                || {
                    let index = i.get();
                    i.set(index + 1);
                    Ok(Duration::from_secs(times[index]))
                },
                |observed, admission| {
                    assert_eq!(admission, Duration::from_secs(times[1]));
                    let expected = commitment(
                        evidence.owner,
                        request.worker.definition,
                        &authority,
                        evidence.signature,
                    )
                    .unwrap();
                    assert_eq!(observed, expected);
                    answer
                },
            )
        };
        assert_eq!(check([100, 100, 100], Ok(false)), Err(Error::StaleApproval));
        assert_eq!(
            check([100, 100, 100], Err(Error::Storage)),
            Err(Error::Storage)
        );
        assert_eq!(check([100, 101, 100], Ok(true)), Err(Error::Clock));
        assert_eq!(check([100, 101, 200], Ok(true)), Err(Error::StaleApproval));
        assert_eq!(check([100, 101, 199], Ok(true)), Err(Error::Budget));
        let bad = Evidence {
            signature: &[0; 64],
            ..evidence
        };
        assert_eq!(
            checked_read(
                &authority,
                &bad,
                &request,
                || Ok(Duration::from_secs(100)),
                |_, _| panic!("unexpected native read")
            ),
            Err(Error::OwnerSignature)
        );
    });
}

#[test]
fn preview_observation_cannot_recover_after_a_rollback_during_native_work() {
    fixture(|authority, evidence, request| {
        let time = |value| Ok(Duration::from_secs(value));
        let sequence = std::cell::Cell::new(101);
        let clock = || {
            let current = sequence.get();
            sequence.set(current + 1);
            time(current)
        };
        let result = checked_read(&authority, &evidence, &request, clock, |_, admitted| {
            let guard = LiveGuard::new(admitted);
            let check = |now| {
                guard.check(time(now), |t| {
                    evaluate(t, &authority, &evidence, &request).is_ok()
                })
            };
            assert!(check(103));
            assert!(!check(102));
            if !check(104) {
                return Err(Error::Authorization);
            }
            Ok(true)
        });
        assert_eq!(result, Err(Error::Authorization));
    });
}

#[test]
fn subsecond_time_cannot_extend_approval_or_lease() {
    fixture(|authority, evidence, request| {
        let expires = Duration::from_secs(198);
        assert_eq!(
            evaluate(expires, &authority, &evidence, &request)
                .unwrap()
                .ceiling
                .wall_ms,
            2000
        );
        assert_eq!(
            evaluate(
                expires + Duration::from_nanos(1),
                &authority,
                &evidence,
                &request
            ),
            Err(Error::Budget)
        );
        let invalid = OwnerRecord {
            revision: u64::MAX,
            ..*evidence.owner
        };
        assert_eq!(
            signing_payload(&invalid, request.worker.definition, authority.release_der),
            Err(Error::InvalidRecord)
        );
    });
}

#[test]
fn auth_target_separates_principal_approval_budget_and_lease() {
    fixture(|_, _, request| {
        let owner = name("owner");
        let target = request_digest([1; 32], &owner, &request);
        assert_ne!(target, request_digest([1; 32], &name("other"), &request));
        assert_ne!(target, request_digest([2; 32], &owner, &request));
        for requested in [
            Budget {
                concurrent: 2,
                ..JOB
            },
            Budget { wall_ms: 1, ..JOB },
            Budget {
                memory_bytes: 1,
                ..JOB
            },
            Budget {
                output_bytes: 1,
                ..JOB
            },
        ] {
            assert_ne!(
                target,
                request_digest(
                    [1; 32],
                    &owner,
                    &Request {
                        requested,
                        ..request
                    }
                )
            );
        }
        let id = name("lease");
        assert_ne!(
            target,
            request_digest(
                [1; 32],
                &owner,
                &Request {
                    existing: Some(&id),
                    ..request
                }
            )
        );
    });
}

#[test]
fn preview_auth_resource_changes_with_worker_key_and_heartbeat() {
    fixture(|authority, evidence, request| {
        let principal = name("issuer");
        let base = preview_resource(&authority, &evidence, &request, &principal).unwrap();
        let new_key = [43; 32];
        let changed = Authority {
            enrollment: heartbeat::Enrollment {
                public_key: &new_key,
                ..authority.enrollment
            },
            ..authority
        };
        assert_ne!(
            preview_resource(&changed, &evidence, &request, &principal).unwrap(),
            base
        );
        let worker = Worker {
            heartbeat: Some(request.worker.heartbeat.unwrap() + 1),
            ..*request.worker
        };
        let fresh = Request {
            worker: &worker,
            ..request
        };
        assert_ne!(
            preview_resource(&authority, &evidence, &fresh, &principal).unwrap(),
            base
        );
        let worker = Worker {
            heartbeat: None,
            ..worker
        };
        let missing = Request {
            worker: &worker,
            ..fresh
        };
        assert_eq!(
            preview_resource(&authority, &evidence, &missing, &principal),
            Err(Error::WorkerIdentity)
        );
    });
}

#[test]
fn receipt_reference_is_stable_and_exact_even_after_revocation() {
    fixture(|mut authority, evidence, request| {
        let principal = name("issuer");
        let lease = name("lease");
        let expected =
            accounting::reference(&authority, &evidence, &request, &principal, &lease, 150)
                .unwrap()
                .digest();
        authority.revoked = true;
        assert_eq!(
            accounting::reference(&authority, &evidence, &request, &principal, &lease, 150)
                .unwrap()
                .digest(),
            expected
        );
        for (subject, id, expires) in [
            (name("other"), lease.clone(), 150),
            (principal.clone(), name("other"), 150),
            (principal.clone(), lease.clone(), 151),
        ] {
            assert_ne!(
                accounting::reference(&authority, &evidence, &request, &subject, &id, expires)
                    .unwrap()
                    .digest(),
                expected
            );
        }
        for expires in [-1, 0, 100, 201] {
            assert!(accounting::reference(
                &authority, &evidence, &request, &principal, &lease, expires
            )
            .is_err());
        }
    });
}

#[test]
fn assignment_reference_binds_zone_and_enrolled_key_without_legacy_fallback() {
    fixture(|authority, evidence, request| {
        let principal = name("issuer");
        let lease = name("lease");
        let build = |authority: &Authority<'_>| {
            accounting::reference(authority, &evidence, &request, &principal, &lease, 150)
                .unwrap()
                .digest()
        };
        let legacy = |authority: &Authority<'_>| {
            accounting::legacy_reference(authority, &evidence, &request, &principal, &lease, 150)
                .unwrap()
                .digest()
        };
        let pinned = build(&authority);
        assert_ne!(pinned, legacy(&authority));
        let mut zone = authority.enrollment.zone.clone();
        zone.mini_id = name("replacement-mini");
        let replacement = Authority {
            enrollment: heartbeat::Enrollment {
                zone: &zone,
                ..authority.enrollment
            },
            ..authority
        };
        assert_ne!(build(&replacement), pinned);
        assert_eq!(legacy(&replacement), legacy(&authority));
        let changed_key = [42; 32];
        let replacement = Authority {
            enrollment: heartbeat::Enrollment {
                public_key: &changed_key,
                ..authority.enrollment
            },
            ..authority
        };
        assert_ne!(build(&replacement), pinned);
        let changed_zero = horizon_core::catalogue::Zone {
            zero_id: name("replacement-zero"),
            ..authority.enrollment.zone.clone()
        };
        let replacement = Authority {
            enrollment: heartbeat::Enrollment {
                zone: &changed_zero,
                ..authority.enrollment
            },
            ..authority
        };
        assert_ne!(build(&replacement), pinned);
    });
}

#[test]
fn worker_pulse_binds_exact_enrollment_time_sequence_and_load() {
    use heartbeat::{identity, verify, Pulse};
    fixture(|authority, _, request| {
        let worker = request.worker;
        let signer = Ed25519KeyPair::from_seed_unchecked(&[41; 32]).unwrap();
        let enrollment = authority.enrollment;
        let id = identity(&enrollment, worker).unwrap();
        let pulse = Pulse {
            sequence: 7,
            signed_at: 100,
            load: 75,
        };
        let payload = heartbeat::signing_payload(id, pulse).unwrap();
        let resource = heartbeat::readback_resource(&enrollment, worker, pulse).unwrap();
        assert_eq!(resource.as_slice(), digest(&SHA256, &payload).as_ref());
        assert_ne!(
            resource,
            heartbeat::readback_resource(
                &enrollment,
                worker,
                Pulse {
                    sequence: 8,
                    ..pulse
                }
            )
            .unwrap()
        );
        assert_ne!(
            resource,
            heartbeat::readback_resource(
                &enrollment,
                worker,
                Pulse {
                    signed_at: 101,
                    ..pulse
                }
            )
            .unwrap()
        );
        assert_ne!(
            resource,
            heartbeat::readback_resource(&enrollment, worker, Pulse { load: 74, ..pulse }).unwrap()
        );
        for change in [0, 1] {
            let mut changed_zone = enrollment.zone.clone();
            if change == 0 {
                changed_zone.zero_id = name("other-zero");
            } else {
                changed_zone.mini_id = name("other-mini");
            }
            let changed = heartbeat::Enrollment {
                zone: &changed_zone,
                ..enrollment
            };
            assert_ne!(
                resource,
                heartbeat::readback_resource(&changed, worker, pulse).unwrap()
            );
        }
        let other_principal = name("other-principal");
        let changed = heartbeat::Enrollment {
            principal: &other_principal,
            ..enrollment
        };
        assert_ne!(
            resource,
            heartbeat::readback_resource(&changed, worker, pulse).unwrap()
        );
        let signature = signer.sign(&payload);
        let check = |e: &heartbeat::Enrollment<'_>, subject: &Name, p: Pulse, now: Duration| {
            verify(e, worker, subject, p, signature.as_ref(), now)
        };
        let cutoff = Duration::from_secs(190);
        let (observed, report) = check(&enrollment, enrollment.principal, pulse, cutoff).unwrap();
        assert_eq!(observed, id);
        assert_eq!(report.sequence, 7);
        assert_eq!(report.load, 75);
        assert_eq!(report.signed_at, 100);
        assert_ne!(report.digest, [0; 32]);
        for time in [Duration::from_secs(99), cutoff + Duration::from_nanos(1)] {
            assert_eq!(
                check(&enrollment, enrollment.principal, pulse, time),
                Err(Error::WorkerIdentity)
            );
        }
        for bad in [
            Pulse {
                sequence: 8,
                ..pulse
            },
            Pulse { load: 74, ..pulse },
            Pulse {
                signed_at: 101,
                ..pulse
            },
        ] {
            assert_eq!(
                check(&enrollment, enrollment.principal, bad, cutoff),
                Err(Error::WorkerIdentity)
            );
        }
        for invalid in [
            Pulse {
                sequence: 0,
                ..pulse
            },
            Pulse { load: 101, ..pulse },
            Pulse {
                signed_at: 0,
                ..pulse
            },
        ] {
            assert_eq!(
                heartbeat::signing_payload(id, invalid),
                Err(Error::InvalidRecord)
            );
        }
        assert!(check(&enrollment, &name("other"), pulse, cutoff).is_err());
        let mut zone = enrollment.zone.clone();
        zone.mini_id = name("other-mini");
        let other_zone = heartbeat::Enrollment {
            zone: &zone,
            ..enrollment
        };
        assert!(check(&other_zone, enrollment.principal, pulse, cutoff).is_err());
        let other_worker = name("other-worker");
        let swapped = heartbeat::Enrollment {
            worker: &other_worker,
            ..enrollment
        };
        assert!(check(&swapped, enrollment.principal, pulse, cutoff).is_err());
        let other_key = heartbeat::Enrollment {
            public_key: authority.owner_key,
            ..enrollment
        };
        assert!(check(&other_key, enrollment.principal, pulse, cutoff).is_err());
        assert_eq!(
            heartbeat::expected(
                &Authority {
                    enrollment: other_key,
                    ..authority
                },
                worker
            ),
            Err(Error::WorkerIdentity)
        );
    });
}

#[test]
fn worker_identity_is_bound_to_package_and_declared_capabilities() {
    fixture(|authority, _, request| {
        let worker = request.worker;
        let expected = heartbeat::expected(&authority, worker).unwrap();
        assert_eq!(expected.signed_at, 99);
        let mut changed = worker.definition.clone();
        changed.artifact_digest = [1; 32];
        let rotated = Worker {
            definition: &changed,
            ..*worker
        };
        assert_ne!(
            heartbeat::expected(&authority, &rotated).unwrap().identity,
            expected.identity
        );
        let expanded = BTreeSet::from([name("items"), name("other")]);
        let overclaim = Worker {
            declared: &expanded,
            ..*worker
        };
        assert_eq!(
            heartbeat::expected(&authority, &overclaim),
            Err(Error::WorkerIdentity)
        );
        let missing = Worker {
            heartbeat: None,
            ..*worker
        };
        assert_eq!(
            heartbeat::expected(&authority, &missing),
            Err(Error::WorkerIdentity)
        );
    });
}

#[test]
fn operation_freshness_denial_cannot_be_revived() {
    let seconds = |n| Duration::from_secs(n);
    let guard = LiveGuard::new(seconds(100));
    assert!(guard.check(Ok(seconds(101)), |_| true));
    assert!(!guard.check(Ok(seconds(100)), |_| true));
    assert!(!guard.check(Ok(seconds(102)), |_| true));
    let guard = LiveGuard::new(seconds(100));
    assert!(!guard.check(Ok(seconds(101)), |_| false));
    assert!(!guard.check(Ok(seconds(102)), |_| true));
    let guard = LiveGuard::new(seconds(100));
    assert!(!guard.check(Err(Error::Clock), |_| true));
    assert!(!guard.check(Ok(seconds(102)), |_| true));
}

#[test]
fn central_name_keeps_legacy_worker_identity_bytes_and_exact_comparison() {
    fixture(|authority, _, request| {
        let id = name("Zone:Worker-A");
        let worker = Worker {
            id: &id,
            ..*request.worker
        };
        let enrollment = heartbeat::Enrollment {
            worker: &id,
            ..authority.enrollment
        };
        // Explicit legacy HZWRKR01 fixture framing, including case and colon.
        let mut expected = b"HZWRKR01\x01a\x02eu\x04zero\x04mini\x0dZone:Worker-A\x05agent\x09catalogue\x02v2\x09Passenger".to_vec();
        expected.extend_from_slice(enrollment.public_key);
        expected.extend_from_slice(&worker.definition.artifact_digest);
        expected.extend_from_slice(b"\x00\x01\x05items\x01\x12Request / response");
        let digest = digest(&SHA256, &expected);
        assert_eq!(
            heartbeat::identity(&enrollment, &worker)
                .unwrap()
                .as_slice(),
            digest.as_ref()
        );
        let wrong_case = heartbeat::Enrollment {
            worker: &name("zone:worker-a"),
            ..enrollment
        };
        assert_eq!(
            heartbeat::identity(&wrong_case, &worker),
            Err(Error::WorkerIdentity)
        );
    });
}
