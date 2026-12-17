#![forbid(unsafe_code)]

#[test]
fn exact_scope_replay_revocation_and_tenant_denial() {
    use mh_amf::{grant_for, invocation, LaboratoryGuard};
    let scope = invocation(
        "tenant-a", "shop", "items", "read", b"payload", 100, [1; 16], 1,
    )
    .unwrap();
    let guard = LaboratoryGuard::memory();
    let other_tenant = invocation(
        "tenant-b", "shop", "items", "read", b"payload", 100, [1; 16], 1,
    )
    .unwrap();
    let other_payload = invocation(
        "tenant-a",
        "shop",
        "items",
        "read",
        b"different",
        100,
        [1; 16],
        1,
    )
    .unwrap();
    guard.insert(&grant_for(scope.clone())).unwrap();
    assert!(guard.authorize(&other_tenant, 10).is_err());
    assert!(guard.authorize(&other_payload, 10).is_err());
    assert!(guard.authorize(&scope, 10).is_ok());
    assert!(guard.authorize(&scope, 10).is_err());

    let revoked = invocation(
        "tenant-a", "shop", "items", "read", b"payload", 100, [2; 16], 1,
    )
    .unwrap();
    guard.insert(&grant_for(revoked.clone())).unwrap();
    assert!(guard.revoke(&revoked).unwrap());
    assert!(guard.authorize(&revoked, 10).is_err());
}

#[test]
fn naive_mini_scope_omits_central_binding_fields() {
    use horizon_core::{
        advisory::{IntentBinding, OperationName, OperationScope, WorkerClass},
        catalogue::{AppKey, Name, ServiceKey, ZoneKey},
    };
    use mh_amf::invocation;
    let name = |s| Name::parse(s).unwrap();
    let zone = ZoneKey {
        tenant: name("tenant-a"),
        zone: name("eu-1"),
    };
    let original = IntentBinding {
        scope: OperationScope {
            service: ServiceKey {
                app: AppKey {
                    zone: zone.clone(),
                    app: name("shop"),
                    deployment: name("one"),
                },
                service: name("items"),
            },
            destination: zone,
            operation: OperationName::parse("read").unwrap(),
            worker_class: WorkerClass::Transport,
        },
        intent_nonce: [1; 16],
        // SHA-256("payload")
        payload_sha256: [
            0x23, 0x9f, 0x59, 0xed, 0x55, 0xe7, 0x37, 0xc7, 0x71, 0x47, 0xcf, 0x55, 0xad, 0x0c,
            0x1b, 0x03, 0x0b, 0x6d, 0x7e, 0xe7, 0x48, 0xa7, 0x42, 0x69, 0x52, 0xf9, 0xb8, 0x52,
            0xd5, 0xa9, 0x35, 0xe5,
        ],
        catalogue_revision: 1,
        grant_revision: 1,
        workflow_revision: 1,
        worker: name("worker-one"),
    };
    // This illustrative projection is deliberately not an integration API.
    let projection = |b: &IntentBinding| {
        invocation(
            b.scope.service.app.zone.tenant.as_str(),
            b.scope.service.app.app.as_str(),
            b.scope.service.service.as_str(),
            b.scope.operation.as_str(),
            b"payload",
            100,
            b.intent_nonce,
            b.grant_revision,
        )
        .unwrap()
    };
    let mut changed = original.clone();
    changed.scope.service.app.deployment = name("two");
    changed.scope.destination.zone = name("eu-2");
    changed.worker = name("worker-two");
    changed.catalogue_revision = 2;
    changed.workflow_revision = 2;
    assert!(original.check_shape().is_ok());
    assert!(changed.check_shape().is_ok());
    assert_ne!(original, changed);
    assert_eq!(projection(&original), projection(&changed));

    // A laboratory comparison of Central's actual immutable-intent digest as
    // the AMF argument. This is not an approved application-payload mapping.
    use horizon_core::advisory::RecordedIntent;
    use horizon_store::intent::intent_digest;
    use mh_amf::{grant_for, LaboratoryGuard};
    let record = |binding| RecordedIntent {
        binding,
        app_key: [4; 32],
        created_at_seconds: 55,
        payload_bytes: 7,
        eligible: true,
    };
    let exact = intent_digest(&record(original)).unwrap();
    let retargeted = intent_digest(&record(changed)).unwrap();
    assert_ne!(exact, retargeted);
    let scope = |digest: &[u8; 32]| {
        invocation("tenant-a", "shop", "items", "read", digest, 100, [3; 16], 1).unwrap()
    };
    let guard = LaboratoryGuard::memory();
    let allowed = scope(&exact);
    guard.insert(&grant_for(allowed.clone())).unwrap();
    assert!(guard.authorize(&scope(&retargeted), 60).is_err());
    assert!(guard.authorize(&allowed, 60).is_ok());
    assert!(guard.authorize(&allowed, 60).is_err());
}
