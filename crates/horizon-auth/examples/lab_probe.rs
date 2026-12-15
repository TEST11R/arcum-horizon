//! Lab fixture, fixed synthetic subject and operation; never takes real credentials.
use horizon_auth::{Client, Proofs};
use horizon_core::catalogue::{AppKey, Name, ServiceKey, ZoneKey};
use std::{env, fs, net::Ipv4Addr};

fn name(value: &str) -> Name {
    Name::parse(value).unwrap()
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    assert_eq!(args.len(), 2);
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
    match client.check_readiness_canary(
        "at_fixture",
        &name("app-1"),
        &key,
        Proofs {
            introspect: Some("proof-introspect"),
            authorize: Some("proof-authorize"),
        },
    ) {
        Ok(decision) => {
            assert!(decision.is_unexpired());
            println!("allow:{}", decision.id());
        }
        Err(denial) => println!("deny:{denial:?}"),
    }
}
