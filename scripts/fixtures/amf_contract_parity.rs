#![forbid(unsafe_code)]
#[cfg(test)]
use amf_contracts::Identifier;
#[cfg(test)]
use horizon_core::{advisory::OperationName, catalogue::Name};

#[test]
fn identifier_acceptance_matches_pinned_amf() {
    let mut examples = vec![
        String::new(),
        "a".repeat(128),
        "a".repeat(129),
        "café".into(),
    ];
    examples.extend((0u8..=127).map(|b| (b as char).to_string()));
    for value in examples {
        assert_eq!(
            Name::parse(&value).is_ok(),
            Identifier::parse(value.clone()).is_ok(),
            "{value:?}"
        );
    }
}

#[test]
fn operation_acceptance_matches_pinned_amf() {
    let mut examples = vec![
        String::new(),
        "A".repeat(160),
        "A".repeat(161),
        "GET /items".into(),
        "A café".into(),
    ];
    examples.extend((0u8..=127).map(|b| format!("A{}", b as char)));
    examples.extend((0u8..=127).map(|b| format!("{}A", b as char)));
    for value in examples {
        assert_eq!(
            OperationName::parse(&value).is_some(),
            Identifier::parse_operation(value.clone()).is_ok(),
            "{value:?}"
        );
    }
}

#[test]
fn invocation_shape_has_additional_central_invariants() {
    use amf_contracts::InvocationScope;
    use horizon_core::{
        advisory::{IntentBinding, OperationScope, WorkerClass},
        catalogue::{AppKey, ServiceKey, ZoneKey},
    };
    let name = |s| Name::parse(s).unwrap();
    let zone = ZoneKey {
        tenant: name("tenant"),
        zone: name("eu"),
    };
    let mut central = IntentBinding {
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
            operation: OperationName::parse("GET /items").unwrap(),
            worker_class: WorkerClass::Transport,
        },
        intent_nonce: [1; 16],
        payload_sha256: [2; 32],
        catalogue_revision: 1,
        grant_revision: 1,
        workflow_revision: 1,
        worker: name("worker"),
    };
    let mut amf = InvocationScope {
        tenant: Identifier::parse("tenant").unwrap(),
        caller: Identifier::parse("shop").unwrap(),
        service: Identifier::parse("items").unwrap(),
        operation: Identifier::parse_operation("GET /items").unwrap(),
        argument_digest: "02".repeat(32),
        expires_at_unix: 100,
        nonce: [1; 16],
        policy_revision: 1,
    };
    assert!(central.check_shape().is_ok());
    assert!(amf.validate().is_ok());
    central.intent_nonce = [0; 16];
    amf.nonce = [0; 16];
    assert!(central.check_shape().is_err());
    assert!(amf.validate().is_err());
    central.intent_nonce = [1; 16];
    amf.nonce = [1; 16];
    central.grant_revision = 0;
    amf.policy_revision = 0;
    assert!(central.check_shape().is_err());
    assert!(amf.validate().is_err());
    central.grant_revision = 1;
    amf.policy_revision = 1;
    central.payload_sha256 = [0; 32];
    amf.argument_digest = "00".repeat(32);
    assert!(central.check_shape().is_err());
    assert!(amf.validate().is_ok());
    central.payload_sha256 = [2; 32];
    central.scope.destination.tenant = name("other");
    assert!(central.check_shape().is_err());
    assert!(amf.validate().is_ok());
}
