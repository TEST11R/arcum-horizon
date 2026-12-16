//! Disposable cross-process fixture, never a production collector.
use horizon_core::catalogue::{Name, ZoneKey};
use horizon_sentinel::{collector::SampleRequest, collector_io, Denial, Placement, Verifier};
use sentinel_core::{Enrollment, IdentityMaterial, NodeId, TenantId};
use std::{
    io::{self, Read, Write},
    num::NonZeroU64,
    process::{Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

fn main() {
    let node = NodeId([2; 16]);
    let tenant = TenantId([1; 16]);
    if std::env::args().nth(1).as_deref() == Some("fixture-child") {
        let key = IdentityMaterial::generate(node, tenant, 1);
        let mut out = io::stdout().lock();
        out.write_all(&key.enrollment.public_key).unwrap();
        if collector_io::serve_one(node, tenant, io::stdin().lock(), &mut out, |bytes| {
            Ok(key.sign(bytes))
        })
        .is_err()
        {
            std::process::exit(2);
        }
        return;
    }

    let mut request = SampleRequest {
        node,
        tenant,
        sequence: NonZeroU64::new(42).unwrap(),
    };
    let mut child = child_process();
    collector_io::write_request(request, child.stdin.take().unwrap()).unwrap();
    let mut output = child.stdout.take().unwrap();
    let mut public_key = [0; 32];
    output.read_exact(&mut public_key).unwrap();
    let wire = collector_io::read_response(output).unwrap();
    assert!(child.wait().unwrap().success());
    let sample = request.decode_response(&wire).unwrap();
    let zone = ZoneKey {
        tenant: Name::parse("owner").unwrap(),
        zone: Name::parse("EU1").unwrap(),
    };
    let mut verifier = Verifier::new(
        &zone.tenant,
        tenant,
        vec![Placement {
            zone: zone.clone(),
            enrollment: Enrollment {
                node,
                tenant,
                public_key,
                generation: 1,
                revoked: false,
            },
        }],
        5000,
    )
    .unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let mut other_zone = zone.clone();
    other_zone.zone = Name::parse("EU2").unwrap();
    assert_eq!(
        verifier.observe(
            &other_zone,
            sample.header(),
            sample.payload(),
            sample.signature(),
            now,
        ),
        Err(Denial::WrongScope)
    );
    assert_eq!(
        verifier.observe(
            &zone,
            sample.header(),
            sample.payload(),
            sample.signature(),
            sample.header().observed_unix_ms + 5001,
        ),
        Err(Denial::Freshness)
    );
    assert!(verifier
        .observe(
            &zone,
            sample.header(),
            sample.payload(),
            sample.signature(),
            now
        )
        .is_ok());

    assert!(matches!(
        verifier.observe(
            &zone,
            sample.header(),
            sample.payload(),
            sample.signature(),
            now,
        ),
        Err(Denial::Sentinel(_))
    ));

    request.node = NodeId([9; 16]);
    let mut child = child_process();
    collector_io::write_request(request, child.stdin.take().unwrap()).unwrap();
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(
        output.stdout.len() <= 32,
        "wrong-scope child leaked a sample"
    );
    println!("HZ-COLLECTOR-PIPE-PASS: independently signed kernel sample; cross-zone, stale, replay and wrong-scope requests denied");
}

fn child_process() -> std::process::Child {
    Command::new(std::env::current_exe().unwrap())
        .arg("fixture-child")
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap()
}
