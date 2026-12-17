# Central Horizon managed deployment

Owner direction, 2026-12-15: Horizon operates and manages the complete Central deployment. Arcum Auth and Arcum Sentinel ship with it as first-party components, not separately installed products that the operator must assemble by hand. The Horizon runtime, management code, and integration adapters are Rust. SSDB-GRID is the sole authoritative database. No legacy runtime, file-rack fallback, SQL service, or second engine is allowed.

| Component | Managed by Horizon | Authority it retains |
| --- | --- | --- |
| SSDB-GRID | Package selection, isolated process lifecycle, typed schema provisioning, native readiness, maintenance | Authoritative storage, per-component credentials and custody, crash recovery |
| Arcum Auth | Package, private service startup/configuration, health, upgrades | Standalone identity, token, key, scope and revocation authority. Horizon does not issue substitute credentials. |
| Arcum Sentinel | Package, canonical collector and verifier integration, health and upgrades | Evidence origin, freshness, replay semantics and independent verification. An observation is not permission. |
| Central Horizon | Single operator surface and reconciler, dependency orchestration, guarded rolling operations and rollback reporting | Registry, advisory coordination, and explicitly scoped operator actions; no unscoped bypass of Auth, Sentinel or SSDB |

The Rust readiness planner in `horizon_core::managed` is the initial decision layer. The initial `horizon_central::supervisor` now manages owned child handles and has passed local process tests. It has Linux SSDB start/stop/canary adapters and a bundled Auth launch adapter that requires a private native enrollment. The Linux binary adapters now require a verified release receipt; live probes, graceful Auth shutdown, and a qualified Sentinel runtime are still pending; neither the process fixtures nor schema-only tests are a deployed release.

## First-party and inbuilt does not mean shared authority

- Arcum Auth remains a standalone process bundled in the Central release. Its deployment must explicitly supply the private `ARCUM_SSDB_CONNECTION`; build-time components or a launch error must never cause it to fall back to the standalone application's air-gap file rack. Readiness requires a real native round trip as well as Auth reporting normal, bootstrapped and backed by SSDB-GRID, not merely the child PID or an HTTP 200.
- Reuse the exact pinned Arcum Sentinel libraries and original components. The pinned `sentinel` binary provides diagnostics such as `version`, `sample`, and `posture`, not a long-running service command. `posture` opens a connection descriptor and can return exit 0 even when the store is down. Do not report a running collector/service, verified native persistence or a managed restart from those commands. The qualified collector/runtime composition is still to be built.
- Provision separate SSDB enrollments and state scopes for Central, Auth and Sentinel, with private connection files and no shared master password, shared signing secrets or component-accessible database socket beyond its scope. Horizon may manage lifecycle without receiving the components' signing authority or exposing their internals.
- Separate configured, started, ready, degraded, blocked and verified-upgrade states. Start SSDB first and prove the required native operations; then start eligible dependent components; gate readiness before reporting operational status. Shutdown and retirement follow dependency order. A verified lifecycle or upgrade needs supervised real processes, pinned signed manifests, readiness on the actual new build, fault/stop tests, and recovery evidence. A staged filesystem tree or a synthetic fixture alone is not deployment.

## Managed Linux package admission

For the current SSDB-GRID and standalone Auth launch adapters, Central first
verifies a detached Ed25519 signature using an independently provisioned
release public key. The operator pins one exact positive release sequence
outside the package. The signed message is exactly 80 bytes: ASCII
`AHZREL01`, eight unsigned big-endian sequence bytes, 32 SHA-256 bytes for
the SSDB-GRID ELF, and 32 SHA-256 bytes for the Auth ELF, in that order.
The signature is 64 raw bytes. Empty digests, identical role digests, stale or
unexpected sequences, and extra or missing manifest bytes are rejected.

The adapter selects a digest by role from the verified receipt, checks the
root-controlled canonical path and the opened executable, and carries the
role into the component constructor. It launches via the already verified
descriptor rather than reopening the pathname. Root-controlled package files
must be immutable in place and replaced by atomic rename. This envelope is a
Central composition boundary, not the SSDB-GRID release transition or a way
to bypass independent component signing and approval.

The Linux `SignedDeployment::open_confirmed_empty_scope` entry point now
loads the root-controlled manifest and signature as exact-length records.
It derives both binary approvals and the supervisor's allowed components
from one verified receipt before any launch. The two-component policy leaves
Sentinel and Horizon explicitly unconfigured; it never substitutes dummy
digests to start them. The operator must confirm the exclusive scope is
empty, separately provision its native SSDB canary and its Auth TLS
authorization canary, and supply the release key and exact sequence. No
backdoor process lookup or readiness assertion is exposed by this entry
point. An explicit Auth termination request uses a Linux pidfd for the exact
tracked child; it neither accepts a caller-supplied PID nor falls back to
numeric PIDs or forced kill. A signal request is not observed exit or an HTTP
drain. Unconfirmed stops are not reoffered, and SSDB's canonical stop still
requires dependent processes to be observed stopped. The supervisor retains
the last observed exit until it confirms ownership of a new child. An
unconfirmed launch retains that historical exit but still blocks retry; this
is in-memory evidence, not a durable shutdown audit. The pinned Auth service
does not provide a qualified graceful stop.

This adds neither a production signing key nor a signed distributable
bundle. The release sequence is configuration, not a durable anti-rollback
journal. The bundle producer, complete composition and compatibility
metadata, Sentinel executable packaging, installer, key rotation, actual
component startup and upgrade/rollback qualification remain open.

See [mandatory source references](REFERENCE-GUIDE.md); process lifecycle, package compatibility, actual startup, transactional policy publication, and release qualification remain open.

## Sentinel collector handoff

The Central worker allocates a node, tenant and sequence for each collection
attempt. The collector can return an exact 149-byte local record: node and
tenant (16 bytes each), big-endian sequence (8), nonce (16), big-endian
Unix milliseconds (8), the 21-byte memory payload, and the original 64-byte
Sentinel signature. The worker rejects length and identity mismatches and
invalid memory statistics before calling native admission. It still uses
canonical Sentinel verification and then an exact independent SSDB receipt
read. A known verifier rejection precedes persistence and is not an
ambiguous write; later uncertain storage outcomes still block writes until
read-only reconciliation. The adapter must bound I/O and authenticate its
collector; this contract installs no transport, daemon or signing key.

The versioned request is 48 bytes: ASCII `HZCOL001`, 16 node bytes, 16
tenant bytes, and an 8-byte unsigned big-endian sequence. One exchange is
one exact request followed by EOF and one exact response followed by EOF.
The collector may sign only for its configured node and tenant and closes
the exchange on malformed or mis-scoped input. Connect these helpers only
to authenticated, deadline-bounded streams controlled by the deployment;
they do not spawn a program or establish trust. A disposable real-process
pipe test exercises the exchange, but it is not a signed managed deployment.

The Linux deployment can additionally preflight a Sentinel companion. Its
72-byte signed record is ASCII `HZSCOL01`, SHA-256 of the exact Central base
manifest (32 bytes), then SHA-256 of the collector ELF (32 bytes), with a
detached 64-byte Ed25519 signature. The Sentinel public release key must be
separately pinned and must not equal Central's key. This is not a collector
observation key. Rights to install one Central release or sign observations
do not imply permission to publish a collector executable. Preflight holds
the verified binary descriptor and leaves the Sentinel slot unconfigured.

An admitted collector now has a Linux one-shot exchange using the held ELF
descriptor, an empty argument list and environment, and an operator-selected
private working directory owned by the collector service account. The deadline bounds nonblocking pipe I/O and
observation after spawn; it is not an operating-system spawn deadline. A
failure requests termination only of the owned child and requires observed
reap before another collection. It does not terminate process groups, force
kill, adopt external processes, or supply durable supervision across a
supervisor restart. A matching frame and zero exit still do not establish
signature authenticity, native persistence, or readiness.

The optional Linux `managed-collector` feature composes the admitted
process with the canonical Sentinel worker. It frames a worker-allocated
request, passes back only a bounded correlated sample, and returns a
confirmed observation only after exact native receipt readback. Process
errors leave the native write path untouched and are not considered commit
ambiguity. Receipt evidence is per tick, not cached readiness or a restart
journal. No signing private key passes through this adapter. Production
process provisioning and independence of the signing boundary remain
deployment requirements.

### Disposable collector qualification

The optional Rust `qualify_collector` example is a manual lab entry point,
not an installed service. Build it from `crates/horizon-sentinel/Cargo.toml`
with `--example qualify_collector --features managed-collector`. The
pinned `scripts/test-sentinel-verifier.sh` compatibility lane also compiles
it and verifies the no-consent and malformed-input denials.

Only on an approved disposable lab, give the binary the following arguments,
in order. Manifest and signature files are raw binary. Keys and identities
here are public, exact-length hex values; pass **no signing seeds**.

```text
--write-disposable-ledger BASE BASE_SIG BASE_KEY BASE_SEQUENCE
COMPANION COMPANION_SIG COLLECTOR_ELF COMPANION_KEY COLLECTOR_STATE
SSDB_DEPLOYMENT SSDB_ENROLLMENT TENANT ZONE SENTINEL_TENANT_ID
NODE_ID NODE_PUBLIC_KEY
KEY_GENERATION ROW1 ROW2
```

Pre-provision an exclusive active sequence-zero enrollment using official
SSDB tools. Provide the exact disposable deployment root and its protected
`apps/<app>/connection` path, a
previously signed collector ELF, and independently established observation
signing custody. The two positive receipt rows must be empty and reserved
for this exercise; arrange the established SSDB request budget for at least
16 sequential native calls without changing production policy. Never use
a production enrollment or point the run at an existing deployment.

The check validates both independent release pins and the exact collector
bytes, rejects a mismatched tenant binding, and requires an exact native
receipt at sequence one. It then drops and reopens the native client,
verifier and worker, requires the recovered checkpoint to be sequence one
before collecting, and requires a second exact receipt with sequence two
and a distinct nonce. This proves worker reopen only if actually run; it
does not restart SSDB or establish independent OS custody on its own.
Any failure halts; reconcile by reading the ledger before further attempts.
There is no automatic retry, registration, production listener, or daemon.

### Provider loss and restart

A provider is not replaceable while any dependent is still tracked as
running or has unknown process state. If SSDB exits while Auth survives,
Auth first loses readiness. Use the owned Auth termination path and observe
its actual exit before launching a new SSDB instance. No child is adopted,
no shutdown is resent on an uncertain response, and no stale probe is
accepted as evidence that a replacement serves the same data. A timed-out
SSDB stop helper receives an interruption request, not a blocking wait.
Its own exit is observed separately before replacing SSDB or reporting
shutdown complete. Reaping the helper never proves that SSDB stopped.

Invalidating a provider probe also clears cached readiness in dependents.
A missed freshness deadline or an observed lost or unknown provider clears
dependent evidence on observation. New dependent evidence is accepted only
while its required providers are ready. A fresh provider probe alone
cannot restore previously cached dependent readiness.

### Native endpoint ownership

Managed SSDB readiness and the standalone Auth enrollment must both point
inside the exact selected SSDB deployment. This follows the pinned
SSDB-GRID layout `<deployment>/apps/<app>/`. The engine's `connection`,
`seed`, and `nsoe.sock` must belong to exactly the selected application,
not merely to the same deployment. Auth checks the official private
descriptor at admission and again when constructing its launch. It checks
the descriptor's references and private seed path before asking libssdb
to validate that enrollment. For managed components, Central screens
private descriptors at 1 to 65,536 bytes and requires the native seed
file to be exactly 32 bytes before the official client reads it. These
are local metadata checks, not a guarantee against concurrent edits by
another writer with access to the same trusted state directory. SSDB checks the socket of the bound native
session before readiness traffic. Neither another engine nor a sibling
application can be substituted here.

The application directories must be canonical and private. The socket
may be absent at preflight; an existing path must be a socket, not a
symlink or other file. Path checks are not peer authentication, do not
replace the signed release or libssdb authority checks, and do not
make an untrusted or shared writable state directory safe. Auth checks its
managed SSDB enrollment before and after the TLS canary; a successful
remote decision cannot restore readiness if the local enrollment's
path or profile is no longer allowed. This check does not attest the
identity of the process behind the independently configured TLS origin.


The disposable qualification entry point loads its Central base manifest
and signature through the same protected record check as deployment.
Valid signatures do not waive the root-controlled path requirements.
It requires collector process state to be
disjoint from SSDB state in both directions. Before either phase uses the
native client, it checks the descriptor's exact application and seed
binding without reading the seed. It then verifies that the actual opened
socket is the canonical sibling of the selected enrollment. Before the second phase, it compares
the public enrollment metadata retained from the first client with that
of the reopened client. A changed principal, scope, epoch or table binding
halts the test before its second write. This is neither a signing-secret
comparison nor an OS custody proof.

### Standalone Auth negative startup proof (HZ-061)

`scripts/test-native-auth-refusal.sh` accepts only locally supplied
executables with the expected handoff digests. Use the pinned original Auth
and SSDB-GRID builds and a sandbox that supports their disposable CLI work.
For this pinned Auth revision, use Rust 1.95 for the match-guard syntax;
Central and its pinned SSDB CLI were built separately with Rust 1.89.
The fixture always supplies an explicit native connection; deliberately
unusable, sealed or unavailable-custody inputs must exit with the expected
diagnosis before listener startup. It checks that initial and repeat failure
leave no local file-backed rack or workload socket. Only disposable Auth
state is created. This proves neither positive native service startup
nor a signed managed deployment, shutdown or rollback.

### Exact binary pair in signed preflight (HZ-062)

The optional `AUTH_PACKAGE_BIN` lane in `scripts/test-central-read.sh`
requires `AUTH_PACKAGE_SHA256`; supplying `SSDB_BIN` always requires
`SSDB_PACKAGE_SHA256`, even without Auth. An optional standalone Sentinel
input similarly requires `SENTINEL_PACKAGE_SHA256`. Before building or
executing a fixture, the runner verifies the bytes in private package
copies, not just the source paths. Do not use separately computed digests
as a substitute for trusted package provenance.

The detached-signature fixture binds the separately verified Auth and SSDB digests to one disposable
release signing key. It checks real file handles, role assignment and
planned launch against an actual native private enrollment. The fixture
also checks that signature validity does not waive production path
ownership and that changing the staged bytes invalidates the file check.
Do not admit the fixture key as operator authority. Command construction
does not execute either binary or qualify managed startup.

Both deployment state roots must be private to the supervisor's effective
service account. The supervisor checks path identity, permissions, and
ownership on both held directories while the scope remains active. Losing
that boundary revokes readiness; it does not lose the tracked child or
waive observed-exit handling. This is not independent OS-user custody.

A dropped deployment scope explicitly unlocks the owned directory handle.
A briefly inherited descriptor does not extend the previous operator's
lease. This is cooperative locking only: unlocking does not prove that
owned processes have exited or let another operator skip empty-scope
confirmation.

### Sentinel diagnostics are not managed readiness (HZ-063)

The original Sentinel CLI can report a real local kernel signal when its
SSDB descriptor is missing. Conversely, its legacy `store Up` result only
means it constructed a client from the descriptor; the offline fixture
reproduces that line with no SSDB socket. Central must not use that
display label as native store readiness. Keep the managed collector's
fresh signed evidence and real native round trip separate from the
standalone CLI's diagnostic observations.

### Check the two-package bundle without touching service state

Use the Linux `horizon-package-check` binary with the independently
provisioned Central release public key (lowercase, 64 hex characters) and
exact sequence. For example:

```sh
horizon-package-check "$RELEASE_SEQUENCE" "$CENTRAL_RELEASE_PUBLIC_KEY" \
  /opt/arcum-horizon/release.manifest /opt/arcum-horizon/release.sig \
  /opt/arcum-horizon/ssdb /opt/arcum-horizon/arcum-auth
```

The command uses the same protected path and signed binary checks as
deployment admission. It reads no database, doesn't lock service state,
and launches nothing. Exit 0 reports only matched package bytes and the
manifest digest; exit 1 refuses the package, and exit 2 means bad invocation
or an unsupported platform. The actual launch opens and verifies again.
This does not check Sentinel, compatibility, upgrade state or health.

### Explicit local launch decision

For the signed two-component subset, `SignedDeployment::next_launch` offers
only the one currently eligible component. An operator can pass that exact
`LaunchTarget` to `launch_approved`, which rechecks the current offer before
using the existing signed-binary and private-state adapter. An absent or
different offer cannot be applied. The returned invocation tracks an owned
child; native canaries are still required before reporting readiness. This
API is local operator code, not a daemon, remote command service, or
automatic retry loop.

Pass `None` to `advance_shutdown` to observe without sending a signal.
Apply a stop only by selecting the exact component and invocation shown
by shutdown progress. If that invocation exits or a different component
becomes eligible, the old approval cannot authorize the next stop.

Managed native and Auth probes check that both locked state directories
still name the same private directories before and after the operation.
If either lock's path no longer names its directory, discard the probe
result and close the supervisor to new readiness and launches. This does
not cancel I/O already in progress or establish protection against a
malicious same-account operator.

The managed deployment takes ownership of the operator's dedicated Auth
TLS client when opening the signed scope. That client retains its original
origin, audience and trust roots. The per-probe challenge carries only the
identity and authorization inputs; it cannot replace the client. A mismatch
between its trust domain and managed Auth configuration is refused before
opening package files. The operator must still configure the private TLS
origin to reach the intended Auth instance; this does not attest the proxy
or prove that binding in the sandbox.

Provide the native SSDB catalogue canary when opening the managed scope.
It stays bound to the official private client session and exact expected
catalogue value. Its socket must belong to the selected SSDB deployment
and must be a different app path from Auth's enrollment, even if both apps
carry the same catalogue schema. This guards placement and use of separate
app endpoints; it does not attest independent OS custodians or a live
successful canary.

### Offline signature handoff

`horizon-signing-payload SEQUENCE SSDB_SHA256 AUTH_SHA256` emits only
the canonical 80-byte unsigned base record on standard output. Use
independently confirmed component digests in SSDB/Auth order. Redirect it
to a new staging file and discard output on nonzero exit. The command
never opens binaries, signs, handles private keys, or authorizes startup.
The independent signing operator reviews the two hashes and exact
sequence before signing the raw record. Keep using
`horizon-package-check` to verify the resulting signed bytes and the
actual root-controlled packages before any managed startup.

Before building a launch command, the held executable is rechecked for
unchanged size, content modification time, ownership, mode and absence
of file capabilities. Atomic path replacement does not change the held
inode. The recheck detects ordinary in-place edits; it is not a substitute
for immutable root-controlled files and cannot defeat malicious root or
prevent an edit after the check.

The optional form `horizon-signing-payload --check-staging SEQUENCE
SSDB_SHA256 AUTH_SHA256 SSDB_ELF AUTH_ELF` checks the private,
operator-owned staged ELF bytes against both independently recorded role
digests before emitting the same unsigned bytes. It refuses role swaps
and returns no launch handle. This does not replace the installed-file
custody and detached-signature checks.

After the independent signer returns a signature, use
`horizon-package-check --staging SEQUENCE KEY MANIFEST SIGNATURE SSDB_ELF AUTH_ELF`
to verify the exact sequence, detached signature and both staged files.
All staging inputs must be private to the local operator. Its output
begins with `SIGNED_STAGING_ONLY`; the normal command without
`--staging` still requires root-controlled files, and neither mode
starts a service.

For the separately signed Sentinel companion, the Rust
`collector_package::staged_companion_payload` function verifies the
private staged ELF against the operator's expected digest and binds its
unsigned record to an already verified Central base. It refuses the
Central signing key or either base binary digest as a Sentinel input.
It does not sign, run the candidate, or establish that it implements
the collector protocol. Keep the independent Sentinel custody and
existing companion verification step.

The local Rust `collector_package::check_staged_bundle` validates both
detached signatures and all three private staged binaries together,
including the companion's binding to the exact base manifest. It
reports digests only. A correctly signed test ELF does not establish
that a companion implements the collector protocol.

To run this check from the shell, use
`horizon-package-check --bundle-staging SEQUENCE BASE_KEY BASE_MANIFEST BASE_SIGNATURE SSDB_ELF AUTH_ELF SENTINEL_KEY COMPANION_MANIFEST COMPANION_SIGNATURE COMPANION_ELF`.
It emits both verified digests under `SIGNED_BUNDLE_STAGING_ONLY`.
This mode cannot produce an installed receipt or launch any binaries.

Auth readiness now samples the exact enrollment descriptor and seed's
metadata before and after the checked call. Even a new valid private
descriptor or seed at the same path makes the in-flight result unusable.
This does not print credentials, detect every possible race, or attest
the identity of any prior running Auth process.

A live managed SSDB catalogue check requires the selected app socket to
exist and belong to the engine's service account. Readiness is discarded
if its observed device/inode differs after the read. Provisioning can
still validate a private descriptor before its socket is created.
This metadata check does not attest a live peer or qualify startup on
its own.

A supervisor can also bound a probe by an independent monotonic deadline.
When observed at or after that deadline, the probe and dependent readiness
are cleared. Rewinding a passed-in observation time cannot restore them.

Managed Auth readiness cannot outlive the upstream read decision used by
its canary. At recording, Central pins both the upstream wall-time limit
and a steady-clock deadline for its remaining lifetime. Either can expire
the evidence. This is not a new revocation check.

A stale Auth or SSDB refresh cannot clear a newer reading or enter its
native probe path. A newly admitted refresh invalidates the older result
before any I/O and advances the supervisor's observation floor.

An Auth refresh now needs fresh SSDB readiness before entering its Auth
canary. A provider that times out while its child still exists does not
authorize further TLS checks. The supervisor still rechecks dependencies
when recording the result.

The explicit launch approval now rechecks both SSDB application
enrollments before either component is launched. A stale, missing,
public, shared or crossed descriptor is a refusal before spawn, not
an ambiguous process outcome. This is local provisioning validation
and does not replace the live catalogue and Auth canaries.

The managed SSDB adapter refuses to launch while any enrolled app's socket
pathname is occupied. It leaves existing files and dangling links in place.
The check does not prove the absence of outside processes or replace
the operator's confirmation of exclusive custody.

Likewise, the managed Auth adapter refuses to start while its exact
private workload socket path is occupied. The check does not touch
the existing path or assert that an earlier instance stopped.

`SignedDeployment::inspect_launch` reports the current operator-facing
refusal category (scope, launch order, enrollment or endpoint) or
eligibility. It starts nothing and reveals no private path. The separate
approval call repeats that diagnosis before routing to a signed adapter.

Managed probe freshness includes the real time spent in the check.
A slow result is refused if the probe budget elapsed before it was
recorded. An Auth decision can still expire it sooner. This is a
readiness boundary, not cancellation of I/O or automatic retry.

`SignedDeployment::inspect_components` reports the observed process,
effective readiness and last reaped exit separately for each component.
A previous exit can appear alongside an unknown replacement. The
snapshot is one local poll, not a durable record or proof of startup.

`SignedDeployment::inspect_base` binds readiness to the exact signed
manifest digest and sequence. It can report readiness of the running
SSDB/Auth pair only. An unknown child or missing scope cannot be ready,
and this result never qualifies Sentinel or the Horizon application.

Tracked child exits alone no longer give a signed deployment a
completed shutdown status. Both locked scopes must still match,
the stop helper must have exited, and reserved endpoints must be
unoccupied. An unresolved endpoint is reported without removing it.

The signed deployment no longer exposes the raw stop adapters as
separate operator calls. Begin shutdown, inspect the current progress,
then approve the exact eligible component and invocation through
`advance_shutdown`. Not-requested and unresolved states cannot
dispatch a stop. This does not change the lower-level local supervisor
used by component implementations.

The dry-run command is
`horizon-package-check --native-scope-only SSDB_DIR AUTH_DIR AUTH_CONNECTION CATALOGUE_CONNECTION TENANT classic|membership`.
It checks the private directories, distinct canonical enrollments, the
explicit descriptor layout, and absent reserved endpoints under temporary
cooperative locks. It neither admits a signed package nor sends a native
row request. The output says `NATIVE_SCOPE_SHAPE_ONLY`, not ready.

Local embedders can open an `operator::OperatorSession` for an explicitly
confirmed empty scope. It owns the signed deployment and supplies one
steady clock for status, launches and canaries; callers do not supply
observation times. It is not a daemon or remote interface, and dropping it
does not imply that children stopped.

The operator session issues a one-use launch offer for an eligible role.
The offer is local, expires after 30 seconds, and is consumed before
any launch result can occur. A new offer or a fresh probe invalidates
the previous offer. The signed deployment still checks eligibility again.

For shutdown, begin with a separate explicit request. The local session
then reports progress and issues a short-lived stop offer only for the
currently eligible owned invocation. A replacement child or another
component cannot use that offer. Applying it still does not prove exit.

An explicit operator-session close only releases the scope once shutdown
was requested and completion is confirmed. An unknown process, unresolved
endpoint or lost state scope returns the same session and its inspection
rather than claiming a closed deployment. No stop is sent by close.

`horizon-package-check --installed-native-check SEQUENCE KEY MANIFEST
SIGNATURE SSDB_ELF AUTH_ELF SSDB_DIR AUTH_DIR AUTH_CONNECTION
CATALOGUE_CONNECTION TENANT classic|membership` checks both the installed,
root-controlled signed release and the offline native provisioning. It
keeps verified package descriptors open during provisioning checks and
does not fall back to private staging. Its output is preflight evidence
only, not a startup or row test.

The strict `HZOPLAN1` parser accepts only ordered, non-secret fields for
the base manifest digest, signer, exact role paths and native scope. It
rejects extra fields (including credentials), path aliases and overlapping
roles. Parsing alone performs no I/O and supplies no operating authority.

`horizon-package-check --operator-plan-check PLAN` accepts only a
root-controlled, canonical plan path. Before checking native scope it
requires the already authenticated installed manifest to match both the
planned sequence and the independent full SHA-256. It never substitutes
a staging copy or issues a start permission.

An operator may open an explicitly confirmed empty local session from the
trusted plan and an independently recorded catalogue expectation. The
expectation's tenant must match the plan before any native descriptor
is opened. The exact planned manifest digest is checked on the verified
package handles again. This opens custody, not a child or listener.

The local Auth client constructor accepts an independently pinned CA on a
canonical root-controlled path. It checks exact SHA-256, caps the read at
16 KiB, validates the loopback bind policy, and constructs only the
normal HTTPS client with that CA and expected audience. It never
installs trust globally or falls back to public roots.

For a plan-owned session, construct `OperatorAuthSettings` through
`auth_from_pinned_ca` and independently pin the same base manifest
digest in `LocalAuthPin`. Settings from a different base are refused
before opening the catalogue. Neither the release plan nor its Auth
settings contain a bearer token or signing key.

Example `HZOPLAN1` field order (replace uppercase placeholders with
the real lowercase hex values; finish the file with a newline):

```text
HZOPLAN1
sequence=5
release_key=PUBLIC_SIGNER_64_HEX
manifest_sha256=BASE_MANIFEST_64_HEX
manifest=/opt/horizon/base.manifest
signature=/opt/horizon/base.signature
ssdb_binary=/opt/horizon/ssdb
auth_binary=/opt/horizon/arcum-auth
ssdb_state=/var/lib/horizon-ssdb
auth_state=/var/lib/horizon-auth
auth_connection=/var/lib/horizon-ssdb/apps/auth/connection
catalogue_connection=/var/lib/horizon-ssdb/apps/catalogue/connection
tenant=example
layout=classic
```

A local operator can call `OperatorSession::commissioning_step` to see the
next base-pair check. It distinguishes launch review from a native probe of
the exact owned process. The Auth probe still requires its separately
supplied scoped challenge. Unknown ownership is reported for reconciliation;
the method never authorizes a launch, sends credentials or implies that
Sentinel or Horizon is ready. Application readiness is verified separately.

The scoped Auth challenge must name the enrolled commissioning tenant. It
can name a separately authorized resource in that tenant, but a grant for a
different tenant cannot establish readiness and is rejected before Auth I/O.

For an independently recorded catalogue canary, a protected `HZCAT1` file
holds the expected release digest and typed service record (not a secret).
Its ordered fields after the header are `manifest_sha256`, `tenant`, `zone`,
`application`, `deployment`, `service`, `revision`, `protocol` (mcp, http
or custom), and `max_payload_bytes`, followed by one to sixteen distinct
`operation` lines in lexical order. Each line is `key=value` with LF.
Use `TrustedOperatorPlan::catalogue_expectation` to verify the file against
the release and native tenant before opening the descriptor. Never derive
this expectation from the response being qualified.

`TrustedOperatorPlan::auth_settings` opens a protected `HZAUTH1` profile.
After the header its exact ordered fields are `manifest_sha256`, `bind`
(loopback IPv4 and port), `trust_domain`, `tls_origin`, `audience`, `ca_pem`,
`ca_sha256` and `max_probe_age_ms` (1 to 60,000). Fields and the final line
use the same LF key-value syntax. No token, proof or signing key belongs in
this file. The profile must name the planned base before Central opens the
CA or constructs the existing pinned HTTPS client; the profile check does
not connect to Auth.

Use `horizon-package-check --commissioning-config-check PLAN AUTH_PROFILE
CATALOGUE_EXPECTATION` to verify the protected files and offline installed
package/descriptor checks together. Success is configuration preflight
only. The command does not claim an empty state scope, launch a service,
read the canary row or issue an Auth challenge. When actual exclusive empty
custody is independently confirmed, the local Rust entry point
`PreparedCommissioning::open_confirmed_empty_session` repeats the launch
scope checks and returns a session without starting a process.

`OperatorSession::shutdown_evidence` reports exact observed exit statuses
for the SSDB/Auth pair owned when shutdown began, only after both matching
exits and endpoint cleanup have been confirmed in the held scope. An
already-empty scope or an earlier invocation's exit is not this proof.
A signal status is preserved, never translated into successful drain or
durable recovery. The evidence is not authorization to restart.

`close_for_reopen` preserves the observed shutdown with held, read-only
references to both original directories. On refusal it returns the same
operator session and leaves its cooperative locks in place. Successful
close releases the locks. `ClosedBase::check_original_state` refuses
replaced directories but does not reacquire locks, inspect host processes
or constitute empty-scope confirmation.

`PreparedCommissioning::reopen_confirmed_empty_session` consumes that
shutdown baseline for the same signed base and signer and reacquires the original
SSDB and Auth directories in the same roles. It checks the acquired
directory identities, enrollment and endpoint clearance before returning.
The operator must independently confirm empty custody; the API neither
scans nor adopts host processes. It returns a fresh stopped session, not
a successful restart or proof of recovered native data.

Reopen must also keep the original native catalogue enrollment socket,
row family, exact scoped canary key, revision and manifest. A new expected
row or different storage enrollment requires a new commissioning run,
not a successful continuity observation. This comparison uses the
independent expectations, not a row returned by either process.

After an exact reopen, `OperatorSession::observe_recovery` reports the
prior observed exits and both fresh owned invocations only if the previous
pair was ready at shutdown and the current pair has fresh native catalogue
and Auth readiness for the same release and canary. Before those probes,
after a new shutdown request, or on lost scope it returns no observation.
This is process-local and does not prove crash recovery, graceful drain,
Sentinel, or whole-product acceptance.

The native catalogue descriptor can be inspected offline for its one
unambiguous private table binding: row family, exact table ID, column
count, and positive schema revision. It does not read the signing seed
or open the socket. It is not evidence of column types, recovered rows,
or live readiness.

`verify_private_backup` checks opaque native backup bytes against the
operator's independent length and SHA-256 pin without printing contents.
It requires exact private file custody, refuses aliases and observes a
stable file identity across the read. It does not authenticate the
engine envelope, authorize restore or certify the data inside.

`NativeProvisioning::catalogue_witness` combines the operator-selected
tenant and the exact admitted native descriptor schema with the stopped
scope checks. It holds both temporary cooperative locks until descriptor
and endpoint checks finish, and obtains schema metadata from that same
parsed session rather than opening the descriptor a second time.

A protected `HZBACK1` record supplies exact ordered fields
`manifest_sha256`, `tenant`, `layout`, `table_id`, `schema_revision`,
`backup` (canonical private artifact path), `backup_bytes`, and
`backup_sha256` as LF-ended key-value lines. Its authority is operator
custody, not data parsed from the archive. `TrustedOperatorPlan::backup_preflight`
verifies the signed base and compares the stopped source schema before and
after hashing. These are separate observations, not an atomic snapshot,
engine-level backup authentication, or permission to restore.

`horizon-package-check --catalogue-backup-check PLAN BACKUP_PIN` exposes
the protected check without invoking restore. The disposable pinned
fixture separately runs the official SSDB backup and restore into a new
application enrollment and compares the recovered descriptor's row
family and shape. Neither a matching hash nor that fixture proves live
row continuity or licenses restoring any existing application in place.

`stage_base` copies a signed base into a fresh private directory, checks
the copy against the independent manifest digest and fsyncs the files and
directories. All files are non-executable, and nothing is selected or
started. An incomplete staging directory is not a valid installation.

The offline signed candidate comparison requires a strictly newer release
from the same pinned signer for ordinary upgrade. An older release needs
an independent exact rollback pin naming both manifest digests and the
lowest permissible sequence. Same-sequence replacements, foreign signers,
and substituted rollback manifests are refused. This does not switch the
selected release or replace a durable anti-rollback journal.

Before comparing candidates against the current installed base,
`preflight_transition` verifies the independently pinned current package,
then reopens and verifies the inert staged copy. A prior staging result
cannot stand in for this fresh byte check. It returns only the exact
from/to comparison, not a deployment or upgrade receipt.

The offline selector encodes a fixed-length record with a compare-and-swap
generation, selected sequence and manifest, and previous high-water
sequence. An approved downgrade preserves that high water. A later
ordinary upgrade cannot replay an already-seen version, even if it is
newer than the currently rolled-back version.

The offline selector rehearsal writes only `sandbox-selection.record` in
an explicitly chosen private sandbox directory. It holds a directory
lock, rejects a stale generation, syncs the temporary record, atomically
renames it, and syncs the containing directory. An ambiguous sync result
must be reconciled by reading the existing record, never blind replay.
No production runtime consumes this selector. Cooperative locking does not
protect against another program with direct write access to that directory;
a production anti-rollback anchor remains separate.

The signed inert package can be materialized in a separate disposable
sandbox directory. The copied manifests remain owner-read-only and the
ELFs use owner-read-and-execute only; exact package bytes are rechecked and
synced. This does not choose the release, write service files, or run an ELF.

A prepared sandbox directory can be published to a fixed
`release-<manifest-sha256>` slot using no-replace rename and parent
directory sync. The slot may not overwrite an existing directory. A sync
failure after the rename requires an observation of the slot rather than
an automatic retry. Publishing a slot does not select or run it.

Offline observation resolves the sandbox selector against its exact
digest-named slot and re-verifies the owner-only modes and signed bytes.
A missing, altered or substituted slot, or a replaced selector root,
does not yield an installed-package observation. It is not live readiness.

The full sandbox rehearsal initializes from one verified installed slot,
switches to a distinct verified installed release, reopens the selector,
and uses a separately pinned rollback to select the original slot.
After a write, selected bytes are observed again. An observation failure
after publication is not reported as a refusal that can be blindly
retried. The fixture executes no binary and does not update production.

### Signed base commissioning console

On an authorized, locally operated deployment, build the Linux Rust
`horizon-commission` binary and run it in an interactive terminal:

```sh
horizon-commission "$OPERATOR_PLAN" "$AUTH_PROFILE" \
  "$CATALOGUE_EXPECTATION" "$PRIVATE_AUTH_CHALLENGE"
```

Use the existing independently pinned signed release and operator files.
The console checks the exact release before asking the operator to confirm
that the state directories are empty of live processes and under exclusive
custody. The process owns the same cooperative locks as the library
operator session. It does not provision, adopt or repair an existing
deployment, open a public listener, or change which release is selected.

Use `status` to inspect the tracked children, `next` to review or probe
one component, and `shutdown` to explicitly stop only this session's
children in order. A short-lived prompt separately approves starting each
exact signed component; it cannot be supplied by a pipe. SSDB's real
native check must succeed before the Auth launch is eligible. The Auth
probe reads a new four-line challenge from a canonical private regular
file owned by the operator (single link, no group or other access). The
lines are the expected Auth principal, access token, fresh introspection
DPoP proof and distinct authorization DPoP proof. Refresh them from the
authorized canary caller before probing. The request targets the exact
service in the independent catalogue expectation. Credentials are not
accepted from commands or printed. Remove the file securely when done.

An orderly console close requires observed exits and cleared managed
endpoints. The initial consent includes a bounded ordered shutdown attempt
if command input or output disappears. An unanswered launch prompt expires after
30 seconds, discards any partial answer, and takes that same shutdown path.
Do not leave a launch prompt open if you intend to keep the pair running.
This does not cover abrupt process
death or guarantee clean drain; a lost or unresolved stop is not retried
blindly and does not permit a restart. A signed base being ready does not
qualify Sentinel, Mini, workers, or public ingress.


Use `restart` for a currently ready, tracked signed base pair. The console
orders shutdown and holds the session if either exit or endpoint remains
unconfirmed. Once the pair is observed closed, the operator independently
confirms the scope is empty again and explicitly approves reacquisition within
30 seconds. If that prompt expires, the stopped pair stays stopped and the
console exits without reacquiring it.
The console reloads the protected configuration and reopens only the exact
original release, canary binding and state directory identities. It does
not start either process on reacquisition: use `next` to separately approve
each start and run fresh probes. `status` only reports reopened-pair evidence
after both new instances are currently ready. This is an orderly same-release
restart, not a crash-recovery, database upgrade or rollback guarantee.

### Offline release command

Build `horizon-release-sandbox` for an owner-private disposable directory.
Supply the pre-verified public signer key, sequence, and manifest SHA-256
from a separate release record. Keep both input and sandbox directories
private. The two input ELFs must have owner execute permission; the inert
staging copies do not. This command copies and verifies files and writes only the sandbox
selector; it never starts or installs services, changes production, or
creates release signing keys.

```text
horizon-release-sandbox stage ROOT SIGNER SEQ DIGEST MANIFEST SIG SSDB AUTH
horizon-release-sandbox place ROOT SIGNER SEQ DIGEST INERT_DIRECTORY
horizon-release-sandbox verify-slot ROOT SIGNER SEQ DIGEST
horizon-release-sandbox initialize ROOT SIGNER SEQ DIGEST
horizon-release-sandbox inspect ROOT SIGNER
horizon-release-sandbox select ROOT SIGNER SEQ DIGEST EXPECTED_GENERATION
horizon-release-sandbox rollback ROOT SIGNER SEQ DIGEST EXPECTED_GENERATION CURRENT_DIGEST MIN_SEQUENCE
```

`stage` returns the inert directory. `place` creates an exact digest slot
without replacing an existing slot. `initialize` selects a first verified
slot; later changes need the generation read from `inspect`. Rollback also
requires an independently approved exact source digest and minimum sequence;
the target digest is mandatory. An unconfirmed write exits with 4. Run
`verify-slot` or `inspect` before any further action; do not retry from a
failed or ambiguous write. Observe the selected signed bytes and compare
to the expected manifest, not just a filesystem path or exit code.
