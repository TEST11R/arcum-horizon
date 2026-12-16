//! Lab fixture, fixed synthetic subject and operation; never takes real credentials.
use horizon_auth::{Client, GatewayAction, Proofs, RegionalAction};
use horizon_core::catalogue::{AppKey, Name, ServiceKey, ZoneKey};
use std::{env, fs, net::Ipv4Addr};

fn name(value: &str) -> Name {
    Name::parse(value).unwrap()
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    assert!(matches!(args.len(), 2 | 3));
    let publish = args.get(2).is_some_and(|mode| mode == "--publish");
    let withdraw = args.get(2).is_some_and(|mode| mode == "--withdraw");
    let revision = args.get(2).is_some_and(|mode| mode == "--revision");
    let membership = args
        .get(2)
        .is_some_and(|mode| mode.starts_with("--membership"));
    let gateway = args.get(2).and_then(|mode| {
        Some(match mode.as_str() {
            "--gateway-reserve" => GatewayAction::ReserveDomain,
            "--gateway-renew" => GatewayAction::RenewDomain,
            "--gateway-revoke-reused" => GatewayAction::RevokeDomain,
            "--gateway-publish" => GatewayAction::PublishRoute,
            "--gateway-withdraw" => GatewayAction::WithdrawRoute,
            "--gateway-read" => GatewayAction::ReadDomain,
            "--gateway-inspect" => GatewayAction::ReadRoute,
            "--gateway-app" => GatewayAction::AppAccess,
            "--gateway-owner" => GatewayAction::OwnerAccess,
            _ => return None,
        })
    });
    let regional = args.get(2).and_then(|mode| match mode.as_str() {
        "--regional-preflight" | "--regional-preflight-reused" => Some(RegionalAction::Preflight),
        "--regional-receipt" => Some(RegionalAction::ReceiptRead),
        _ => None,
    });
    assert!(
        args.len() == 2
            || publish
            || withdraw
            || revision
            || membership
            || gateway.is_some()
            || regional.is_some()
    );
    let addr: std::net::SocketAddrV4 = args[0].parse().expect("loopback address");
    assert_eq!(*addr.ip(), Ipv4Addr::LOCALHOST);
    let origin = format!("https://{addr}");
    let audience = "https://central.example.test/catalogue";
    let client = if args[1] == "--untrusted" {
        Client::new(&origin, audience, name("arcum.local"))
    } else {
        Client::with_ca(
            &origin,
            audience,
            name("arcum.local"),
            &fs::read(&args[1]).unwrap(),
        )
    }
    .expect("valid fixture config");
    let key = ServiceKey {
        app: AppKey {
            zone: ZoneKey {
                tenant: name("owner"),
                zone: name("EU1"),
            },
            app: name("shop"),
            deployment: name("one"),
        },
        service: name("items"),
    };
    let proofs = Proofs {
        introspect: Some("proof-introspect"),
        authorize: Some(
            if args.get(2).is_some_and(|mode| {
                matches!(
                    mode.as_str(),
                    "--membership-reused"
                        | "--gateway-revoke-reused"
                        | "--regional-preflight-reused"
                )
            }) {
                "proof-introspect"
            } else {
                "proof-authorize"
            },
        ),
    };
    let result = if let Some(action) = regional {
        client
            .regional_authorize(
                "at_fixture",
                &name("app-1"),
                &key.app.zone.tenant,
                (action, [11; 32]),
                proofs,
            )
            .map(|decision| {
                assert!(decision.is_unexpired());
                "regional".to_owned()
            })
    } else if let Some(action) = gateway {
        let digest = if matches!(
            action,
            GatewayAction::AppAccess | GatewayAction::OwnerAccess
        ) {
            [9; 32]
        } else if action.route_scope() {
            [8; 32]
        } else {
            [7; 32]
        };
        client
            .gateway_authorize(
                "at_fixture",
                &name("app-1"),
                &key.app.zone.tenant,
                (action, digest),
                proofs,
            )
            .map(|decision| {
                assert!(decision.is_unexpired());
                "gateway".to_owned()
            })
    } else if publish {
        client
            .catalogue_publish("at_fixture", &name("app-1"), &key, proofs)
            .map(|decision| {
                assert!(decision.is_unexpired());
                decision.id().to_owned()
            })
    } else if membership {
        client
            .catalogue_membership_read("at_fixture", &name("app-1"), &key.app, proofs)
            .map(|decision| {
                assert!(decision.is_unexpired());
                "membership".to_owned()
            })
    } else if revision {
        client
            .catalogue_revision_read("at_fixture", &name("app-1"), &key.app, proofs)
            .map(|decision| {
                assert!(decision.is_unexpired());
                "revision".to_owned()
            })
    } else if withdraw {
        client
            .catalogue_withdraw("at_fixture", &name("app-1"), &key, proofs)
            .map(|decision| {
                assert!(decision.is_unexpired());
                "withdraw".to_owned()
            })
    } else {
        client
            .check_readiness_canary("at_fixture", &name("app-1"), &key, proofs)
            .map(|decision| {
                assert!(decision.is_unexpired());
                decision.id().to_owned()
            })
    };
    match result {
        Ok(id) => println!("allow:{id}"),
        Err(denial) => println!("deny:{denial:?}"),
    }
}
