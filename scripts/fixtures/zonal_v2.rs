//! Offline composition of the published Mini Horizon V2 library. Authority
//! and observation sources below are inert fixtures, not deployment adapters.

use horizon_core::catalogue::{Name, Zone, ZoneKey};
use horizon_core::zonal_v2::{HostPin, Mismatch, TimedHostObservation};
use mini_horizon_v2::bindings::{
    BindRequest, BindingError, OperationAuthority, ProviderState, ResourceScope, Scope,
};
use mini_horizon_v2::bootstrap::{AppVerifier, BootstrapError, Manifest, Requirement, VerifiedApp};
use mini_horizon_v2::contracts::{
    AppResourceId, CapabilityDescriptor, CapabilityId, ClientDescriptor, ClientId, NativeHostId,
    OperationId, ProviderDescriptor, ProviderId, PublisherId, SupportedVersions, TenantId, Version,
};
use mini_horizon_v2::host_request::CheckedAddRequest;
use mini_horizon_v2::host_startup::HostStartupConfig;
use mini_horizon_v2::local_runtime::LocalRuntime;
use mini_horizon_v2::native_host::ReservationError;
use mini_horizon_v2::provider_wire::Health;
use mini_horizon_v2::tasks::{CheckedAdd, Start, TaskError, TaskState, Ticket};
use std::cell::Cell;
use std::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
use std::time::{Duration, Instant};

struct Authority {
    terminal_enabled: Cell<bool>,
    counter_generation: Cell<NonZeroU64>,
}

impl AppVerifier for Authority {
    fn verify(&self, evidence: &[u8], _: &Manifest) -> Result<VerifiedApp, BootstrapError> {
        let id = match evidence {
            b"terminal-synthetic" => "fixture.terminal",
            b"second-app-synthetic" => "fixture.second",
            _ => return Err(BootstrapError::Denied),
        };
        Ok(VerifiedApp {
            tenant: TenantId::new("fixture.tenant").unwrap(),
            client: ClientId::new(id).unwrap(),
            publisher: PublisherId::new("fixture.publisher").unwrap(),
        })
    }
}

impl OperationAuthority for Authority {
    fn grant_revision(&self, scope: &Scope) -> Result<NonZeroU64, BindingError> {
        if scope.tenant.as_str() == "fixture.tenant"
            && scope.operation.as_str() == "checked-add"
            && matches!(scope.client.as_str(), "fixture.terminal" | "fixture.second")
            && (scope.client.as_str() != "fixture.terminal" || self.terminal_enabled.get())
        {
            Ok(NonZeroU64::MIN)
        } else {
            Err(BindingError::Denied)
        }
    }
    fn resource_grant_revision(&self, scope: &Scope) -> Result<NonZeroU64, BindingError> {
        if scope.client.as_str() != "fixture.second"
            || !scope.resource.as_ref().is_some_and(|resource| {
                resource.id.as_str() == "fixture.counter"
                    && resource.generation == self.counter_generation.get()
            })
        {
            return Err(BindingError::Denied);
        }
        self.grant_revision(scope)
    }
}

fn manifest(app: &str, version: Version) -> Manifest {
    Manifest {
        client: ClientDescriptor {
            id: ClientId::new(app).unwrap(),
            publisher: PublisherId::new("fixture.publisher").unwrap(),
            manifest_version: version,
        },
        requirements: vec![Requirement {
            capability: CapabilityId::new("arcum.host.arithmetic").unwrap(),
            versions: SupportedVersions::new(NonZeroU32::MIN, 0, 0).unwrap(),
            required: true,
            operations: [OperationId::new("checked-add").unwrap()].into(),
        }],
    }
}

fn submit(
    runtime: &mut LocalRuntime<'_>,
    manifest: &Manifest,
    evidence: &[u8],
    request_id: u64,
) -> Result<Ticket, String> {
    let failure = |e: &dyn std::fmt::Debug| format!("{e:?}");
    let wire = CheckedAddRequest {
        request_id: NonZeroU64::new(request_id).unwrap(),
        operands: CheckedAdd { left: 6, right: 7 },
    }
    .encode();
    let request = CheckedAddRequest::decode(&wire).map_err(|e| failure(&e))?;
    let requirement = &manifest.requirements[0];
    let mut app = runtime
        .client(manifest, evidence)
        .map_err(|e| failure(&e))?;
    let binding = app
        .bind(BindRequest {
            capability: &requirement.capability,
            operation: requirement.operations.first().unwrap(),
        })
        .map_err(|e| failure(&e))?;
    app.submit(
        binding,
        request.request_id,
        request.operands,
        Instant::now() + Duration::from_secs(5),
    )
    .map_err(|e| failure(&e))
}

fn execute(
    runtime: &mut LocalRuntime<'_>,
    manifest: &Manifest,
    evidence: &[u8],
    request_id: u64,
) -> Result<u64, String> {
    let failure = |e: &dyn std::fmt::Debug| format!("{e:?}");
    let ticket = submit(runtime, manifest, evidence, request_id)?;
    let Start::Started(attempt) = runtime
        .start_native(manifest, evidence, &ticket)
        .map_err(|e| failure(&e))?
    else {
        return Err("did not start".into());
    };
    runtime
        .finish_native(manifest, evidence, &attempt)
        .map_err(|e| failure(&e))?;
    let mut app = runtime
        .client(manifest, evidence)
        .map_err(|e| failure(&e))?;
    match app.observe(&ticket).map_err(|e| failure(&e))? {
        (TaskState::Completed, Some(value)) => Ok(value),
        other => Err(failure(&other)),
    }
}

#[test]
fn exact_zone_and_installed_v2_host_then_separate_app_grants() {
    let zone = Zone {
        key: ZoneKey {
            tenant: Name::parse("fixture.tenant").unwrap(),
            zone: Name::parse("zone-a").unwrap(),
        },
        zero_id: Name::parse("fixture.zero").unwrap(),
        mini_id: Name::parse("central-mini-record").unwrap(),
    };
    let revision = NonZeroU64::new(8).unwrap();
    let pin = HostPin {
        zone: &zone,
        placement_revision: revision,
        native_host_id: "fixture.v2-native",
    };
    let native = NativeHostId::new("fixture.v2-native").unwrap();
    let replacement = NativeHostId::new("fixture.v2-replacement").unwrap();
    assert_eq!(
        pin.compare(None, Some(native.as_str())),
        Err(Mismatch::InactivePlacement)
    );
    assert_eq!(
        pin.compare(Some((&zone, revision)), None),
        Err(Mismatch::HostUnobserved)
    );
    assert_eq!(
        pin.compare(Some((&zone, NonZeroU64::MIN)), Some(native.as_str())),
        Err(Mismatch::PlacementChanged)
    );
    assert_eq!(
        pin.compare(Some((&zone, revision)), Some(replacement.as_str())),
        Err(Mismatch::HostChanged)
    );
    let mut other_zone = zone.clone();
    other_zone.key.zone = Name::parse("zone-b").unwrap();
    assert_eq!(
        pin.compare(Some((&other_zone, revision)), Some(native.as_str())),
        Err(Mismatch::PlacementChanged)
    );
    pin.compare(Some((&zone, revision)), Some(native.as_str()))
        .unwrap();

    let placement = Cell::new(Some((&zone, revision)));
    assert_eq!(
        pin.observe(
            || placement.get(),
            || {
                placement.set(None);
                Some(native.as_str())
            }
        ),
        Err(Mismatch::InactivePlacement)
    );
    assert_eq!(
        pin.observe(
            || placement.get(),
            || panic!("unplaced zone must not read its host")
        ),
        Err(Mismatch::InactivePlacement)
    );
    placement.set(Some((&zone, revision)));
    assert_eq!(
        pin.observe(
            || placement.get(),
            || {
                placement.set(Some((&other_zone, revision)));
                Some(native.as_str())
            }
        ),
        Err(Mismatch::PlacementChanged)
    );
    pin.observe(|| Some((&zone, revision)), || Some(native.as_str()))
        .unwrap();

    let mut stable = [Some(native.as_str()), Some(native.as_str())].into_iter();
    pin.observe_confirmed(|| Some((&zone, revision)), || stable.next().unwrap())
        .unwrap();
    assert!(stable.next().is_none());
    for (second, mismatch) in [
        (Some(replacement.as_str()), Mismatch::HostChanged),
        (None, Mismatch::HostUnobserved),
    ] {
        let mut readback = [Some(native.as_str()), second].into_iter();
        assert_eq!(
            pin.observe_confirmed(|| Some((&zone, revision)), || readback.next().unwrap()),
            Err(mismatch)
        );
    }
    let mut placement_reads = [
        Some((&zone, revision)),
        Some((&zone, revision)),
        Some((&zone, NonZeroU64::MIN)),
    ]
    .into_iter();
    assert_eq!(
        pin.observe_confirmed(|| placement_reads.next().unwrap(), || Some(native.as_str())),
        Err(Mismatch::PlacementChanged)
    );

    use std::time::Duration;
    let d = Duration::from_secs;
    let check_fresh = |times: [Duration; 2]| {
        let mut readback = times.into_iter();
        pin.observe_confirmed_fresh(
            || Some((&zone, revision)),
            || {
                Some(TimedHostObservation {
                    native_host_id: native.as_str(),
                    observed_at: readback.next().unwrap(),
                })
            },
            || d(100),
            d(5),
        )
    };
    assert_eq!(check_fresh([d(95), d(100)]), Ok(()));
    for times in [
        [d(95) - Duration::from_nanos(1), d(99)],
        [d(96), d(101)],
        [d(99), d(98)],
    ] {
        assert_eq!(check_fresh(times), Err(Mismatch::HostOutsideWindow));
    }

    for (times, expected) in [
        ([d(100), d(100), d(105)], Ok(())),
        (
            [d(100), d(100), d(105) + Duration::from_nanos(1)],
            Err(Mismatch::HostOutsideWindow),
        ),
        ([d(100), d(104), d(103)], Err(Mismatch::HostOutsideWindow)),
    ] {
        let mut clock = times.into_iter();
        assert_eq!(
            pin.observe_confirmed_fresh(
                || Some((&zone, revision)),
                || Some(TimedHostObservation {
                    native_host_id: native.as_str(),
                    observed_at: d(100)
                }),
                || clock.next().unwrap(),
                d(5),
            ),
            expected
        );
    }

    let config = b"mini-horizon-host/1\ncpu_slots=1\nmemory_bytes=1048576\nstorage_bytes=1048576\n";
    let native_host = HostStartupConfig::read(config.as_slice())
        .unwrap()
        .prepare()
        .unwrap();
    let auth = Authority {
        terminal_enabled: Cell::new(true),
        counter_generation: Cell::new(NonZeroU64::MIN),
    };
    let mut runtime =
        LocalRuntime::with_native_host(&auth, &auth, native_host, NonZeroUsize::new(16).unwrap());
    let version = Version {
        major: NonZeroU32::MIN,
        minor: 0,
        patch: 0,
    };
    let terminal = manifest("fixture.terminal", version);
    let second = manifest("fixture.second", version);
    let tenant = TenantId::new("fixture.tenant").unwrap();
    let provider = ProviderId::new("arcum.host.native").unwrap();
    let requirement = &terminal.requirements[0];
    let (catalogue, state) = runtime.configure();
    catalogue
        .register_capability(
            &tenant,
            CapabilityDescriptor {
                id: requirement.capability.clone(),
                contract_version: version,
                dependencies: Default::default(),
            },
        )
        .unwrap();
    catalogue
        .register_provider(
            &tenant,
            ProviderDescriptor {
                id: provider.clone(),
                implementation_version: version,
                capability: requirement.capability.clone(),
                supports: requirement.versions,
            },
        )
        .unwrap();
    state
        .register(&tenant, &provider, requirement.operations.clone())
        .unwrap();
    state
        .observe(&tenant, &provider, NonZeroU64::MIN, true, true)
        .unwrap();
    let enabled = state
        .transition(&tenant, &provider, NonZeroU64::MIN, ProviderState::Enabled)
        .unwrap();
    runtime
        .register_client(b"terminal-synthetic", terminal.clone())
        .unwrap();
    runtime
        .register_client(b"second-app-synthetic", second.clone())
        .unwrap();

    assert_eq!(
        execute(&mut runtime, &terminal, b"terminal-synthetic", 1),
        Ok(13)
    );
    assert_eq!(
        execute(&mut runtime, &second, b"second-app-synthetic", 1),
        Ok(13)
    );
    assert!(execute(&mut runtime, &second, b"terminal-synthetic", 2).is_err());
    let ticket = submit(&mut runtime, &terminal, b"terminal-synthetic", 2).unwrap();
    let Start::Started(attempt) = runtime
        .start_native(&terminal, b"terminal-synthetic", &ticket)
        .unwrap()
    else {
        panic!("first app must hold the sole native slot");
    };
    assert_eq!(runtime.native_usage().active_reservations, 1);
    assert_eq!(runtime.native_usage().cpu_reserved, 1);

    // Isolate ownership while both applications still have their own grant.
    assert!(
        runtime
            .finish_native(&second, b"second-app-synthetic", &attempt)
            .is_err()
    );
    {
        let mut other = runtime.client(&second, b"second-app-synthetic").unwrap();
        assert!(other.observe(&ticket).is_err());
    }
    {
        let mut owner = runtime.client(&terminal, b"terminal-synthetic").unwrap();
        assert_eq!(owner.observe(&ticket).unwrap(), (TaskState::Running, None));
    }
    assert_eq!(runtime.native_usage().active_reservations, 1);
    assert_eq!(runtime.native_usage().cpu_reserved, 1);

    auth.terminal_enabled.set(false);
    assert!(matches!(
        runtime.finish_native(&terminal, b"terminal-synthetic", &attempt),
        Err(TaskError::Binding(BindingError::Denied))
    ));
    {
        let mut app = runtime.client(&terminal, b"terminal-synthetic").unwrap();
        assert!(matches!(
            app.observe(&ticket),
            Err(TaskError::Binding(BindingError::Denied))
        ));
    }
    // A refusal is not a completed task or automatic reservation cleanup.
    assert_eq!(runtime.native_usage().active_reservations, 1);
    let waiting = submit(&mut runtime, &second, b"second-app-synthetic", 2).unwrap();
    assert!(matches!(
        runtime.start_native(&second, b"second-app-synthetic", &waiting),
        Err(TaskError::Native(ReservationError::Saturated))
    ));
    assert_eq!(runtime.native_usage().active_reservations, 1);
    runtime.abandon_native(&attempt).unwrap();
    assert_eq!(runtime.native_usage().active_reservations, 0);
    assert_eq!(runtime.native_usage().cpu_reserved, 0);

    assert!(execute(&mut runtime, &terminal, b"terminal-synthetic", 3).is_err());
    let Start::Started(next) = runtime
        .start_native(&second, b"second-app-synthetic", &waiting)
        .unwrap()
    else {
        panic!("existing waiting ticket must become runnable");
    };
    assert_eq!(runtime.native_usage().active_reservations, 1);
    assert!(runtime.abandon_native(&attempt).is_err());
    assert_eq!(runtime.native_usage().active_reservations, 1);
    assert_eq!(runtime.native_usage().cpu_reserved, 1);
    assert!(
        runtime
            .finish_native(&terminal, b"terminal-synthetic", &next)
            .is_err()
    );
    assert_eq!(runtime.native_usage().active_reservations, 1);
    runtime
        .finish_native(&second, b"second-app-synthetic", &next)
        .unwrap();
    let mut observer = runtime.client(&second, b"second-app-synthetic").unwrap();
    assert_eq!(
        observer.observe(&waiting).unwrap(),
        (TaskState::Completed, Some(13))
    );
    assert_eq!(runtime.native_usage().active_reservations, 0);
    let previous = submit(&mut runtime, &second, b"second-app-synthetic", 3).unwrap();
    let (_, state) = runtime.configure();
    let disabled = state
        .transition(&tenant, &provider, enabled, ProviderState::Disabled)
        .unwrap();
    state
        .observe(&tenant, &provider, disabled, true, true)
        .unwrap();
    let successor = state
        .transition(&tenant, &provider, disabled, ProviderState::Enabled)
        .unwrap();
    assert!(successor > enabled);
    assert!(
        runtime
            .start_native(&second, b"second-app-synthetic", &previous)
            .is_err()
    );
    assert_eq!(runtime.native_usage().active_reservations, 0);
    assert_eq!(
        execute(&mut runtime, &second, b"second-app-synthetic", 4),
        Ok(13)
    );
    // Trusted qualification withdrawal fences both running and queued work.
    let running = submit(&mut runtime, &second, b"second-app-synthetic", 5).unwrap();
    let Start::Started(withdrawn_attempt) = runtime
        .start_native(&second, b"second-app-synthetic", &running)
        .unwrap()
    else {
        panic!("the successor must serve before qualification is withdrawn");
    };
    let queued = submit(&mut runtime, &second, b"second-app-synthetic", 6).unwrap();
    assert_eq!(runtime.native_usage().cpu_reserved, 1);
    let result = runtime
        .observe_provider_health(&tenant, &provider, successor, false, false)
        .unwrap();
    assert!(result.disabled_by_observation);
    assert!(result.provider_generation > successor);
    // Includes the older queued ticket that was refused at start above.
    assert_eq!(result.native_cleanup.cancelled, 3);
    assert_eq!(result.native_cleanup.pending, 0);
    assert_eq!(runtime.native_usage().active_reservations, 0);
    assert_eq!(runtime.native_usage().cpu_reserved, 0);

    assert!(
        runtime
            .observe_provider_health(&tenant, &provider, successor, true, true)
            .is_err()
    );
    runtime
        .observe_provider_health(&tenant, &provider, result.provider_generation, true, true)
        .unwrap();
    let (_, state) = runtime.configure();
    let reenabled = state
        .transition(
            &tenant,
            &provider,
            result.provider_generation,
            ProviderState::Enabled,
        )
        .unwrap();
    assert!(
        runtime
            .start_native(&second, b"second-app-synthetic", &queued)
            .is_err()
    );
    assert!(
        runtime
            .finish_native(&second, b"second-app-synthetic", &withdrawn_attempt)
            .is_err()
    );
    assert_eq!(runtime.native_usage().active_reservations, 0);
    assert_eq!(
        execute(&mut runtime, &second, b"second-app-synthetic", 7),
        Ok(13)
    );
    // A transient provider report can withhold availability, not restore it.
    let paused = submit(&mut runtime, &second, b"second-app-synthetic", 8).unwrap();
    assert!(
        runtime
            .observe_reported_provider_status(&tenant, &provider, reenabled, Health::Unhealthy)
            .unwrap()
    );
    assert!(
        !runtime
            .observe_reported_provider_status(&tenant, &provider, reenabled, Health::Healthy)
            .unwrap()
    );
    assert!(
        runtime
            .start_native(&second, b"second-app-synthetic", &paused)
            .is_err()
    );
    assert_eq!(runtime.native_usage().active_reservations, 0);
    let restored = runtime
        .observe_provider_health(&tenant, &provider, reenabled, true, true)
        .unwrap();
    assert_eq!(restored.provider_generation, reenabled);
    assert!(!restored.disabled_by_observation);
    let Start::Started(resumed) = runtime
        .start_native(&second, b"second-app-synthetic", &paused)
        .unwrap()
    else {
        panic!("independent health confirmation must restore a qualified provider");
    };
    runtime
        .finish_native(&second, b"second-app-synthetic", &resumed)
        .unwrap();
    let mut app = runtime.client(&second, b"second-app-synthetic").unwrap();
    assert_eq!(
        app.observe(&paused).unwrap(),
        (TaskState::Completed, Some(13))
    );
    let exact = ResourceScope {
        id: AppResourceId::new("fixture.counter").unwrap(),
        generation: NonZeroU64::MIN,
    };
    let old_or_other = ResourceScope {
        generation: NonZeroU64::new(2).unwrap(),
        ..exact.clone()
    };
    let request = || BindRequest {
        capability: &requirement.capability,
        operation: requirement.operations.first().unwrap(),
    };
    let input = CheckedAdd { left: 6, right: 7 };
    let deadline = Instant::now() + Duration::from_secs(5);
    let request_id = NonZeroU64::new(9).unwrap();
    let app_wide = app.bind(request()).unwrap();
    let (_, state) = runtime.configure();
    state.require_resources(&tenant, &[request()]).unwrap();
    let mut app = runtime.client(&second, b"second-app-synthetic").unwrap();
    assert!(app.bind(request()).is_err());
    assert!(app.bind_resource(request(), old_or_other.clone()).is_err());
    assert!(
        app.submit_for_resource(&exact, app_wide, request_id, input, deadline)
            .is_err()
    );
    let scoped = app.bind_resource(request(), exact.clone()).unwrap();
    let scoped_ticket = app
        .submit_for_resource(&exact, scoped, request_id, input, deadline)
        .unwrap();
    assert!(
        runtime
            .start_native(&second, b"second-app-synthetic", &scoped_ticket)
            .is_err()
    );
    assert!(
        runtime
            .start_native_for_resource(
                &second,
                b"second-app-synthetic",
                &old_or_other,
                &scoped_ticket
            )
            .is_err()
    );
    assert_eq!(runtime.native_usage().active_reservations, 0);
    let Start::Started(scoped_attempt) = runtime
        .start_native_for_resource(&second, b"second-app-synthetic", &exact, &scoped_ticket)
        .unwrap()
    else {
        panic!("the scoped request must start only for its exact resource");
    };
    assert!(
        runtime
            .finish_native_for_resource(
                &second,
                b"second-app-synthetic",
                &old_or_other,
                &scoped_attempt
            )
            .is_err()
    );
    assert_eq!(runtime.native_usage().active_reservations, 1);
    assert_eq!(
        runtime.finish_native_for_resource(
            &second,
            b"second-app-synthetic",
            &exact,
            &scoped_attempt
        ),
        Ok(TaskState::Completed)
    );
    assert_eq!(runtime.native_usage().active_reservations, 0);
    let scoped_submit = |runtime: &mut LocalRuntime<'_>, resource: &ResourceScope, id| {
        let mut client = runtime.client(&second, b"second-app-synthetic").unwrap();
        let binding = client.bind_resource(request(), resource.clone()).unwrap();
        client
            .submit_for_resource(
                resource,
                binding,
                NonZeroU64::new(id).unwrap(),
                input,
                Instant::now() + Duration::from_secs(5),
            )
            .unwrap()
    };
    let pending = scoped_submit(&mut runtime, &exact, 10);
    let Start::Started(pending_attempt) = runtime
        .start_native_for_resource(&second, b"second-app-synthetic", &exact, &pending)
        .unwrap()
    else {
        panic!("the original resource must start before replacement");
    };
    auth.counter_generation.set(old_or_other.generation);

    assert!(
        runtime
            .finish_native_for_resource(&second, b"second-app-synthetic", &exact, &pending_attempt)
            .is_err()
    );
    let successor_ticket = scoped_submit(&mut runtime, &old_or_other, 11);
    assert!(matches!(
        runtime.start_native_for_resource(
            &second,
            b"second-app-synthetic",
            &old_or_other,
            &successor_ticket
        ),
        Err(TaskError::Native(ReservationError::Saturated))
    ));
    runtime.abandon_native(&pending_attempt).unwrap();
    let Start::Started(successor_attempt) = runtime
        .start_native_for_resource(
            &second,
            b"second-app-synthetic",
            &old_or_other,
            &successor_ticket,
        )
        .unwrap()
    else {
        panic!("trusted cleanup must free the slot for the replacement");
    };
    assert!(runtime.abandon_native(&pending_attempt).is_err());
    assert_eq!(runtime.native_usage().active_reservations, 1);
    assert_eq!(
        runtime.finish_native_for_resource(
            &second,
            b"second-app-synthetic",
            &old_or_other,
            &successor_attempt
        ),
        Ok(TaskState::Completed)
    );
    assert_eq!(runtime.native_usage().active_reservations, 0);
    // Identical app code at a new deployment revision has a different pin.
    let old_install = runtime
        .client(&second, b"second-app-synthetic")
        .unwrap()
        .registration()
        .unwrap();
    let old_ticket = scoped_submit(&mut runtime, &old_or_other, 12);
    let Start::Started(old_install_attempt) = runtime
        .start_native_for_resource(&second, b"second-app-synthetic", &old_or_other, &old_ticket)
        .unwrap()
    else {
        panic!("the original install must hold the slot");
    };
    let wrong_revision = old_install.deployment_revision.checked_add(1).unwrap();
    assert!(
        runtime
            .replace_client_with_receipt(second.clone(), b"second-app-synthetic", wrong_revision)
            .is_err()
    );
    assert!(
        runtime
            .replace_client_with_receipt(
                second.clone(),
                b"terminal-synthetic",
                old_install.deployment_revision
            )
            .is_err()
    );
    assert_eq!(runtime.native_usage().active_reservations, 1);
    assert!(
        runtime
            .client_for_pinned_deployment(&second, b"second-app-synthetic", &old_install)
            .is_ok()
    );
    let (new_install, cutover) = runtime
        .replace_client_with_receipt(
            second.clone(),
            b"second-app-synthetic",
            old_install.deployment_revision,
        )
        .unwrap();
    assert!(new_install.deployment_revision > old_install.deployment_revision);
    assert_eq!(cutover.native_cleanup.cancelled, 1);
    assert_eq!(cutover.native_cleanup.pending, 0);
    assert_eq!(runtime.native_usage().active_reservations, 0);
    assert!(
        runtime
            .client_for_pinned_deployment(&second, b"second-app-synthetic", &old_install)
            .is_err()
    );
    assert!(
        runtime
            .finish_native_for_resource(
                &second,
                b"second-app-synthetic",
                &old_or_other,
                &old_install_attempt
            )
            .is_err()
    );
    let mut successor = runtime
        .client_for_pinned_deployment(&second, b"second-app-synthetic", &new_install)
        .unwrap();
    let binding = successor
        .bind_resource(request(), old_or_other.clone())
        .unwrap();
    let fresh = successor
        .submit_for_resource(
            &old_or_other,
            binding,
            NonZeroU64::new(13).unwrap(),
            input,
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap();
    let Start::Started(fresh_attempt) = runtime
        .start_native_for_resource(&second, b"second-app-synthetic", &old_or_other, &fresh)
        .unwrap()
    else {
        panic!("a freshly pinned install must admit fresh work");
    };
    assert!(
        runtime
            .retire_client(
                &second,
                b"second-app-synthetic",
                old_install.deployment_revision
            )
            .is_err()
    );
    assert_eq!(runtime.native_usage().active_reservations, 1);
    assert_eq!(
        runtime.finish_native_for_resource(
            &second,
            b"second-app-synthetic",
            &old_or_other,
            &fresh_attempt
        ),
        Ok(TaskState::Completed)
    );
    assert_eq!(runtime.native_usage().active_reservations, 0);
}
