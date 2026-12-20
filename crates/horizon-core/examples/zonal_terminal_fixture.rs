//! Disposable handoff only. Zone and host observations here are synthetic;
//! they are not a live registry, an installed identity or permission to execute.
#![forbid(unsafe_code)]

use horizon_core::catalogue::{Name, Zone, ZoneKey};
use horizon_core::zonal_v2::{HostPin, Mismatch};
use std::cell::Cell;
use std::num::NonZeroU64;
use std::path::Path;
use std::process::{Command, ExitCode, Stdio};

const EXPECTED: &[u8] =
    b"sandbox-v2-shared terminal=13 second=23 retired_terminal=denied second_after=33\n";

#[derive(Debug, Eq, PartialEq)]
enum FixtureError {
    Placement(Mismatch),
    Child,
}

fn after_zone_check(
    pin: &HostPin<'_>,
    zone: Option<(&Zone, NonZeroU64)>,
    installed_host: Option<&str>,
    launch: impl FnOnce() -> Result<(), FixtureError>,
) -> Result<(), FixtureError> {
    pin.compare(zone, installed_host)
        .map_err(FixtureError::Placement)?;
    launch()
}

fn fixture(pilot: &Path) -> Result<(), FixtureError> {
    let name = |x| Name::parse(x).unwrap();
    let zone = Zone {
        key: ZoneKey {
            tenant: name("fixture.tenant"),
            zone: name("fixture-zone"),
        },
        zero_id: name("fixture-zero"),
        mini_id: name("fixture-mini-record"),
    };
    let revision = NonZeroU64::new(8).unwrap();
    let pin = HostPin {
        zone: &zone,
        placement_revision: revision,
        native_host_id: "fixture.v2-native",
    };
    let mut other_zone = zone.clone();
    other_zone.key.zone = name("unrelated-zone");
    let counters = Cell::new(0);
    let launch = || {
        counters.set(counters.get() + 1);
        let reply = Command::new(pilot)
            .arg("fixture-shared")
            .env_clear()
            .stdin(Stdio::null())
            .output()
            .map_err(|_| FixtureError::Child)?;
        if !reply.status.success() || reply.stdout != EXPECTED || !reply.stderr.is_empty() {
            return Err(FixtureError::Child);
        }
        Ok(())
    };
    assert_eq!(
        after_zone_check(&pin, None, Some("fixture.v2-native"), launch),
        Err(FixtureError::Placement(Mismatch::InactivePlacement))
    );
    assert_eq!(
        after_zone_check(
            &pin,
            Some((&other_zone, revision)),
            Some("fixture.v2-native"),
            launch
        ),
        Err(FixtureError::Placement(Mismatch::PlacementChanged))
    );
    assert_eq!(
        after_zone_check(
            &pin,
            Some((&zone, NonZeroU64::MIN)),
            Some("fixture.v2-native"),
            launch
        ),
        Err(FixtureError::Placement(Mismatch::PlacementChanged))
    );
    assert_eq!(
        after_zone_check(&pin, Some((&zone, revision)), None, launch),
        Err(FixtureError::Placement(Mismatch::HostUnobserved))
    );
    assert_eq!(
        after_zone_check(
            &pin,
            Some((&zone, revision)),
            Some("fixture.v2-replacement"),
            launch
        ),
        Err(FixtureError::Placement(Mismatch::HostChanged))
    );
    assert_eq!(counters.get(), 0);
    after_zone_check(
        &pin,
        Some((&zone, revision)),
        Some("fixture.v2-native"),
        launch,
    )?;
    assert_eq!(counters.get(), 1);
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [pilot] = args.as_slice() else {
        return ExitCode::from(2);
    };
    let pilot = Path::new(pilot);
    if !pilot.is_absolute() {
        return ExitCode::from(2);
    }
    match fixture(pilot) {
        Ok(()) => {
            println!("arcum-zone-fixture-launches=1 terminal=13 second=23 retired_terminal=denied second_after=33");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("joint fixture failed: {error:?}");
            ExitCode::from(1)
        }
    }
}
