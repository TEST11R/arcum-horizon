use horizon_core::advisory::*;
use horizon_core::catalogue::*;
use std::collections::BTreeSet;

fn name(s: &str) -> Name {
    Name::parse(s).unwrap()
}
fn zone(tenant: &str, zone: &str) -> ZoneKey {
    ZoneKey {
        tenant: name(tenant),
        zone: name(zone),
    }
}

struct Fixture {
    intent: RecordedIntent,
    ops: BTreeSet<OperationName>,
}
impl Fixture {
    fn new() -> Self {
        let service = ServiceKey {
            app: AppKey {
                zone: zone("owner", "EU1"),
                app: name("shop"),
                deployment: name("one"),
            },
            service: name("items"),
        };
        Self {
            intent: RecordedIntent {
                binding: IntentBinding {
                    scope: OperationScope {
                        service,
                        destination: zone("owner", "US1"),
                        operation: OperationName::parse("read").unwrap(),
                        worker_class: WorkerClass::ActionMcp,
                    },
                    intent_nonce: [4; 16],
                    payload_sha256: [5; 32],
                    catalogue_revision: 1,
                    grant_revision: 2,
                    workflow_revision: 3,
                    worker: name("worker"),
                },
                app_key: [1; 32],
                created_at_seconds: 100,
                payload_bytes: 64,
                eligible: true,
            },
            ops: BTreeSet::from([OperationName::parse("read").unwrap()]),
        }
    }
    fn snapshot(&self) -> RegionalSnapshot<'_> {
        let b = &self.intent.binding;
        RegionalSnapshot {
            current_app_key: Some([1; 32]),
            destination: &b.scope.destination,
            current_region_key: Some([2; 32]),
            intent: Some(&self.intent),
            service: Some(CurrentService {
                key: &b.scope.service,
                operations: &self.ops,
                protocol: Protocol::Mcp,
                revision: 1,
                max_payload_bytes: 64,
            }),
            grant: Some(CurrentGrant {
                scope: &b.scope,
                revision: 2,
                active: true,
            }),
            worker: Some(CurrentWorker {
                scope: &b.scope,
                workflow_revision: 3,
                worker: &b.worker,
                ready: true,
            }),
        }
    }
}

#[test]
fn advisory_only_at_the_exact_v37_clock_bounds() {
    let f = Fixture::new();
    for (now, ok) in [
        (94, false),
        (95, true),
        (100, true),
        (144, true),
        (145, false),
    ] {
        let r = evaluate(&f.intent.binding, [2; 32], f.snapshot(), now);
        if ok {
            assert!(r.is_ok());
        } else {
            assert_eq!(r, Err(Denial::IntentTime));
        }
    }
}

#[test]
fn rejects_region_key_rotation_and_application_suspension() {
    let f = Fixture::new();
    let b = &f.intent.binding;
    assert_eq!(
        evaluate(b, [3; 32], f.snapshot(), 100),
        Err(Denial::RegionalIdentity)
    );
    let mut s = f.snapshot();
    s.current_app_key = None;
    assert_eq!(
        evaluate(b, [2; 32], s, 100),
        Err(Denial::ApplicationIdentity)
    );
    let mut s = f.snapshot();
    s.current_app_key = Some([3; 32]);
    assert_eq!(evaluate(b, [2; 32], s, 100), Err(Denial::IntentBinding));
}

#[test]
fn rejects_tenant_scope_rebindings_and_legacy_rows() {
    let f = Fixture::new();
    let mut b = f.intent.binding.clone();
    b.scope.destination.tenant = name("other");
    assert_eq!(
        evaluate(&b, [2; 32], f.snapshot(), 100),
        Err(Denial::WrongTenant)
    );
    let mut b = f.intent.binding.clone();
    b.payload_sha256 = [6; 32];
    assert_eq!(
        evaluate(&b, [2; 32], f.snapshot(), 100),
        Err(Denial::IntentBinding)
    );
    let mut b = f.intent.binding.clone();
    b.intent_nonce = [6; 16];
    assert_eq!(
        evaluate(&b, [2; 32], f.snapshot(), 100),
        Err(Denial::IntentBinding)
    );
    let mut s = f.snapshot();
    s.intent = None;
    assert_eq!(
        evaluate(&f.intent.binding, [2; 32], s, 100),
        Err(Denial::MissingOrLegacyIntent)
    );
}

#[test]
fn rejects_catalogue_and_grant_changes_without_fallback() {
    let f = Fixture::new();
    let b = &f.intent.binding;
    let mut s = f.snapshot();
    s.service.as_mut().unwrap().revision = 2;
    assert_eq!(evaluate(b, [2; 32], s, 100), Err(Denial::ServiceChanged));
    let mut s = f.snapshot();
    s.service.as_mut().unwrap().protocol = Protocol::Http;
    assert_eq!(evaluate(b, [2; 32], s, 100), Err(Denial::ServiceChanged));
    let mut s = f.snapshot();
    s.grant.as_mut().unwrap().active = false;
    assert_eq!(evaluate(b, [2; 32], s, 100), Err(Denial::GrantChanged));
    let mut s = f.snapshot();
    s.grant.as_mut().unwrap().revision = 3;
    assert_eq!(evaluate(b, [2; 32], s, 100), Err(Denial::GrantChanged));
}

#[test]
fn rejects_oversized_payload_and_unready_or_changed_worker() {
    let mut f = Fixture::new();
    f.intent.payload_bytes = 65;
    assert_eq!(
        evaluate(&f.intent.binding, [2; 32], f.snapshot(), 100),
        Err(Denial::ServiceChanged)
    );
    f.intent.payload_bytes = 64;
    let mut s = f.snapshot();
    s.worker.as_mut().unwrap().ready = false;
    assert_eq!(
        evaluate(&f.intent.binding, [2; 32], s, 100),
        Err(Denial::WorkerChanged)
    );
    let mut s = f.snapshot();
    s.worker.as_mut().unwrap().workflow_revision = 4;
    assert_eq!(
        evaluate(&f.intent.binding, [2; 32], s, 100),
        Err(Denial::WorkerChanged)
    );
}

#[test]
fn rejects_revision_outside_native_integer_domain_and_overflowing_expiry() {
    let mut f = Fixture::new();
    let mut b = f.intent.binding.clone();
    b.workflow_revision = u64::MAX;
    assert_eq!(
        evaluate(&b, [2; 32], f.snapshot(), 100),
        Err(Denial::InvalidRevision)
    );
    f.intent.created_at_seconds = u64::MAX;
    assert_eq!(
        evaluate(&f.intent.binding, [2; 32], f.snapshot(), u64::MAX),
        Err(Denial::IntentTime)
    );
}

#[test]
fn preserves_http_operation_grammar_and_rejects_unbounded_names() {
    let mut f = Fixture::new();
    let op = OperationName::parse("GET /items/v1").unwrap();
    assert_eq!(op.as_str(), "GET /items/v1");
    f.intent.binding.scope.operation = op.clone();
    f.intent.binding.scope.worker_class = WorkerClass::Transport;
    f.ops = BTreeSet::from([op]);
    let mut s = f.snapshot();
    s.service.as_mut().unwrap().protocol = Protocol::Http;
    assert!(evaluate(&f.intent.binding, [2; 32], s, 100).is_ok());
    for op in [
        "",
        "/items",
        " GET /items",
        "GET\n/items",
        "GET /items?token",
    ] {
        assert!(OperationName::parse(op).is_none());
    }
    assert!(OperationName::parse(&"a".repeat(161)).is_none());
}

#[test]
fn zeroed_intent_binding_is_not_a_valid_advisory_input() {
    for clear_nonce in [false, true] {
        let mut fixture = Fixture::new();
        let binding = &mut fixture.intent.binding;
        if clear_nonce {
            binding.intent_nonce = [0; 16];
        } else {
            binding.payload_sha256 = [0; 32];
        }
        assert_eq!(
            evaluate(&fixture.intent.binding, [2; 32], fixture.snapshot(), 100),
            Err(Denial::IntentBinding)
        );
    }
}

#[test]
fn uninitialized_session_keys_and_timestamps_fail_closed_even_when_equal() {
    let mut fixture = Fixture::new();
    let mut snapshot = fixture.snapshot();
    snapshot.current_region_key = Some([0; 32]);
    assert_eq!(
        evaluate(&fixture.intent.binding, [0; 32], snapshot, 100),
        Err(Denial::RegionalIdentity)
    );
    fixture.intent.app_key = [0; 32];
    let mut snapshot = fixture.snapshot();
    snapshot.current_app_key = Some([0; 32]);
    assert_eq!(
        evaluate(&fixture.intent.binding, [2; 32], snapshot, 100),
        Err(Denial::ApplicationIdentity)
    );
    fixture.intent.app_key = [1; 32];
    fixture.intent.created_at_seconds = 0;
    assert_eq!(
        evaluate(&fixture.intent.binding, [2; 32], fixture.snapshot(), 1),
        Err(Denial::IntentTime)
    );
    fixture.intent.created_at_seconds = 1;
    assert_eq!(
        evaluate(&fixture.intent.binding, [2; 32], fixture.snapshot(), 0),
        Err(Denial::IntentTime)
    );
}

#[test]
fn known_not_ready_is_not_admission_or_missing_authority() {
    let f = Fixture::new();
    let b = &f.intent.binding;
    let evaluate_with = |snapshot, time| evaluate_policy(b, [2; 32], snapshot, time);
    let not_ready = || {
        let mut snapshot = f.snapshot();
        snapshot.worker.as_mut().unwrap().ready = false;
        snapshot
    };
    assert_eq!(evaluate_with(not_ready(), 144), Err(Denial::WorkerNotReady));
    assert_eq!(
        evaluate(b, [2; 32], not_ready(), 144),
        Err(Denial::WorkerChanged)
    );
    assert_eq!(evaluate_with(not_ready(), 145), Err(Denial::IntentTime));
    assert!(evaluate_with(f.snapshot(), 144).is_ok());

    let mut absent = not_ready();
    absent.worker = None;
    assert_eq!(evaluate_with(absent, 144), Err(Denial::WorkerChanged));
    let mut broken = not_ready();
    broken.current_region_key = None;
    assert_eq!(evaluate_with(broken, 144), Err(Denial::RegionalIdentity));
    let mut revoked = not_ready();
    revoked.grant.as_mut().unwrap().active = false;
    assert_eq!(evaluate_with(revoked, 144), Err(Denial::GrantChanged));
    let mut stale_worker = not_ready();
    stale_worker.worker.as_mut().unwrap().workflow_revision -= 1;
    assert_eq!(evaluate_with(stale_worker, 144), Err(Denial::WorkerChanged));
}
