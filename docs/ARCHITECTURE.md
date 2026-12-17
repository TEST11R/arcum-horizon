# Global and zonal architecture — owner direction, integration target

```mermaid
flowchart TD
  Internet[External networks]
  Edge[Optional Cloudflare ingress / explicit egress adapters]
  subgraph Global[Central Arcum Horizon — one logical control plane]
    Router[Master router and exit policy]
    Auth[Arcum Auth]
    Sentinel[Arcum Sentinel]
    Arc[Arcum catalogue: workers / nodes / providers / adapters]
    SC[Sentinel catalogue: collectors / probes / analytics / verification]
    WF[Global workforce and zone manager]
    MCP[Master MCP registry and gateway]
    AMF[Master AMF coordination]
    ANP[ANP discovery and trust coordination]
    DB[SSDB-GRID: isolated service scopes]
    Router --- Auth & Sentinel & MCP & AMF & ANP
    WF --- Arc & SC & Auth & Sentinel
    WF --- DB
  end
  Internet <--> Edge <--> Router
  subgraph EU[Zero OS EU-1]
    E[One Mini Horizon: zonal router / MCP / AMF / ANP]
    EA[Applications and assigned workers]
    E <--> EA
  end
  subgraph US[Zero OS US-1]
    U[One Mini Horizon: zonal router / MCP / AMF / ANP]
    UA[Applications and assigned workers]
    U <--> UA
  end
  Router <--> E & U
  E <-->|Direct authorized ANP| U
  WF -. scoped assignments .-> E & U
```

EU-1, EU-2, US-1, US-2 are example zone IDs, not deployed locations. Each Zero OS zone has one Mini Horizon, with applications registering into it rather than embedding duplicate runtimes. One logical master need not be a single physical server. Central Horizon coordinates routes; direct traffic need not traverse it. Central relay and external exit are separate authorized data-plane roles, not a blanket proxy. Local/direct/relay path selection must never broaden authority or silently downgrade.

## Ownership

- Horizon owns zone registry, route orchestration, service discovery, approved resource catalogues and assignments.
- Auth owns identities, credentials, grants and revocation; distinct service keys, audience-bound scoped credentials, no root tenant bypass.
- Sentinel owns monitoring, telemetry, analytics, independent verification, anti-cheat and metering evidence; edge collectors may execute locally with assigned scope. Evidence is not a grant.
- Canonical ANP owns protocol and transport; global coordination is not a second ANP implementation. AMF owns workflow planning/execution; master coordinates and zone executes only after exact destination authority. MCP discovery is not tool authorization.
- SSDB-GRID is authoritative via official libssdb with separate scoped application identities. Existing Vault/DBFE ownership stays unchanged.
- Terminal V4 owns Ship/Inventory/Bridge operational authority; uses Mini as carrier, not an authorization substitute.

## Preserve previous catalogue sources

The two operational families are Arcum and Sentinel. In Arcum preserve existing Router Manager worker/profile/service contracts, NDM nodes/metrics, Socket Manager adapter types, Provider/Router Worker and Connector capabilities. Sentinel contributes collectors, health, analytics, verification, metering and other native capability types. Node and worker instances, type/version definitions, research references, assignments and grants are different records.

The exact 66-entry prior research catalogue is retained in catalogues/research/upstream-catalogue.json. It is reference-only, not an assignable worker pool. The owner-supplied full v3.7 archive is now present and inventoried; see [V37 source inventory](V37-SOURCE-INVENTORY.md). It has not been ported or activated. See pinned upstream Router Manager docs/HORIZON_LOGICAL_PIPELINE_V31.md for the 12-stage gate sequence; preserve the preflight advisory/authorization boundary.

## External connectivity

Cloudflare DNS/WAF/Tunnel is an optional public HTTPS ingress adapter, not an ANP mesh or general internet exit. Direct Internet egress, private gateways and future providers use distinct policy-qualified adapters; AGP external protocol boundary stays disabled pending acceptance. No provider credentials or public listeners are enabled by this specification.

## Application federation and public access

See [Application service federation](APPLICATION-SERVICE-FEDERATION.md) for dynamic application-owned MCP/HTTP/custom namespaces, versioned service registration, master versus zonal responsibilities and exact destination authorization. See [Public Gateway](PUBLIC-GATEWAY.md) for application domains, optional Cloudflare ingress, HTTP routing, multi-zone placement, explicit exposure and separate egress. These are required integration targets, not implemented services.

## Mandatory implementation sources

Follow [Reference guide](REFERENCE-GUIDE.md). All new Horizon-owned executable components are Rust; legacy Arcum and historical v3.7 behavior must be preserved through source mapping and tests, not by running a legacy backend. SSDB-GRID is the sole authoritative store. External applications and provider services are separate boundaries.

## Managed first-party deployment

Horizon manages the whole Central deployment in Rust, with SSDB-GRID as the only authoritative database. Bundled Arcum Auth runs as its own authority service, and bundled Arcum Sentinel retains its independent verification boundary. See [Managed deployment](MANAGED-DEPLOYMENT.md) for ownership, process boundaries and readiness requirements.

### Offline signed-package preparation inspection

For an interrupted **sandbox** preparation, pass its 32-digit lowercase
`install-…` suffix and separately verified public pins to the offline checker:

```sh
horizon-package-check --sandbox-preparation-check \
  "$PRIVATE_ROOT" "$PREPARATION_ID" "$SEQUENCE" "$SIGNER_HEX" "$MANIFEST_SHA256"
```

Exit 0 means the exact prepared bytes were observed. Exit 1 means the
preparation could not be verified; exit 2 means the arguments were invalid.
The checker does not adopt, clean up, select or launch the preparation.
Do not retry a write solely because inspection failed.

### Sentinel one-shot companion

The Linux Rust binary `horizon-sentinel-collector` uses the existing
bounded managed collector pipe and upstream Sentinel's canonical signed
memory evidence. It does not serve HTTP, accept command arguments, open
GRID or issue routing authority. It runs unprivileged with a dedicated
private working directory. The operator independently provisions the fixed
`collector.identity` record (magic `HZSCID01`, 16-byte node, 16-byte tenant,
32-byte signing seed). The file must be a regular single-link file owned
by that service account at mode 0400 or 0600, and the directory must be
mode 0700. No key is generated, returned or accepted via request arguments.
Independent enrollment/key matching remains the verifier's responsibility.

The sandbox tests use a synthetic seed to verify an actual child memory
sample. They also stage and independently test-sign the exact ELF. This
does not qualify root-controlled installation, service-account isolation
from Central, or a durable native ledger write.

## Ordered owned shutdown

The local signed deployment can latch shutdown before sending any request.
Latching inhibits new runs and probes for that supervisor instance and
clears ready evidence. It does not adopt or signal existing host
processes. Polling distinguishes an eligible stop, a child still awaiting
exit, an unresolved process, and completion. An unresolved or unobserved
process is never treated as stopped.

The signed two-component deployment advances at most one eligible action
per call: request termination of the tracked Auth child, observe its
actual exit, then request the canonical SSDB stop and observe that exit.
An adapter response is not completion, and an ambiguous stop is not
automatically resent. Auth termination is not a verified graceful drain.
The latch is in-memory, not a durable shutdown journal or a crash-recovery
claim. A new supervisor requires independently confirmed empty scope.

## Exclusive local state and ambiguous stop

A signed supervisor keeps nonblocking advisory locks on both private state
directories for its entire lifetime. Another cooperating supervisor cannot
claim either directory while those locks are held. This is local filesystem
coordination, not a distributed lease, process adoption, or a guarantee that
children exited after an owner crash. Independently verify empty scope before
opening again. Do not rename or replace state beneath a running deployment.

Before planning launches or reporting readiness, Central checks that both
configured paths still name their held directories. A detected mismatch latches
shutdown and revokes readiness. It will not send a pathname-based SSDB stop
to a replacement directory. Auth termination still uses its tracked child
handle; restoring a pathname does not undo the shutdown latch. These checks
do not protect against a hostile local owner mutating paths concurrently.

The supervisor keeps a monotonic clock high-water mark for readiness so
delayed probes and backward polls cannot resurrect expired readiness. If a
stop adapter returns an error, polling reports the unconfirmed request for that
exact invocation while it survives. That state never permits a second stop
request; only observed exit advances the dependency shutdown.

### Central workforce eligibility

The advisory calculation in `horizon-core::workforce` ports the v3.7
`arcum-workers-v9/server.py` rank matrix, 120-second heartbeat upper bound,
three-active-lease ceiling, duplicate check and exact existing lease check.
The owner concurrency limit can lower the ceiling. Workload classes and
named capabilities are checked separately. A future heartbeat, external
boundary, Sentinel definition or missing artifact digest fails closed.

The caller must supply fresh, independently verified approval, worker and
application data and a complete consistent worker lease snapshot. The
calculation cannot establish their provenance or reserve a slot. Its
result is advisory. H07 still requires signed package verification, live
Auth and owner authority, atomic idempotent assignment and revocation
under SSDB-GRID, resource enforcement, worker isolation and receipts.

### Signed worker preview and native approval revision

The isolated Central library `crates/horizon-workforce` checks the pinned
Mini Horizon `mh-release` ML-DSA-65 signature, version and actual package
bytes. The fixture signs synthetic bytes and never installs or runs them.

An independently provisioned Ed25519 owner key signs `signing_payload`.
Its HZWORK01 input binds the release-key digest, artifact digest, type,
version, tenant, zone, app, deployment, worker, capability, rank, workload,
sorted definition capabilities, revision, validity and budgets. Only
internal Arcum scopes are representable. Names and labels have one-byte
lengths. Capability count is big-endian u16. Revision, Unix seconds and
limits are big-endian u64. Signature generation stays outside Central.

Provision a distinct private operator enrollment for
`horizon-worker-approvals` with ordered columns `!text integer bytes boolean`.
These hold the unique scope key, positive owner revision, 32-byte commitment
and revoked flag. The commitment is SHA-256 over HZWFNC01, the owner public
key and verified signing payload. Package rotation keeps the same scope
key. Register starts at revision one. Revocation preserves the digest and
revision. Replacement requires a new commitment at exactly the next revision.
Updates consume an observation from that registry with the exact row
version. Never retry an uncertain write. Re-read the original key with
fresh request IDs and investigate any mismatch or intervening change.

The low-level registry trusts its operator. Use separate read and write
custody. A caller of `preview_current` must independently establish the
owner key, current revision, local ceilings, Auth, complete live worker
and lease evidence. The preview checks the owner record, Mini signature,
capability intersection and lease conditions before consulting SSDB. It
rejects a missing or revoked fence, a changed commitment, clock rewind,
expiry or insufficient remaining time. A single job must fit concurrency,
wall time, memory and output limits. It issues no token and reserves no
capacity. A later assignment requires fresh authority and atomic capacity
enforcement. Zonal isolation and destination approval remain mandatory.

The separate locked build uses `mh-release` and `mh-contracts` at
`2366bee760597e47dd683b11d387522b5d18d7a5`, aws-lc-rs 1.19.0,
aws-lc-sys 0.47.0 and ring 0.17.14. These include native dependencies.
Cargo resolved zeroize 1.8.2 after adding the pinned official client via
horizon-store. It matches both upstream lockfiles. No dependency override
or Central lockfile change was used. This does not resolve ANP compatibility.

### Authenticated workforce accounting

The isolated Central workforce library now calls the Arcum Auth client for
each preview, assignment, revocation and receipt read. The exact actions are
`mcp.horizon.workforce.preview`, `mcp.horizon.workforce.assign`,
`mcp.horizon.workforce.revoke` and `mcp.horizon.workforce.receipt`.
Each resource is its action, a slash and 64 lowercase SHA-256 hex digits.
Operators must provision exact grants independently. Auth performs its own
native health check, introspection and authorization with distinct proofs.
A receipt or a preview confers no grant for another action.

The HZWREQ01 digest binds the verified owner commitment, principal,
optional existing lease and requested concurrency, milliseconds, memory
bytes and output bytes. HZWLS001 binds that request digest to the lease
name and Unix expiry. Keep the original signed inputs, named lease and
original public pins available for reconstruction before submitting.
Never save bearer tokens or proof material in receipts. An independently
authorized revoker or reader can refer to the original assignment even
after the owner approval expires. The caller must still supply fresh
authoritative worker state and the complete lease snapshot.

The private approval table now reserves two additional key prefixes.
`|capacity|` binds tenant, zone and worker. Its positive revision advances
with occupancy changes. A slot holds the 32-byte assignment digest,
32-byte application/deployment/workload digest and signed big-endian
eight-byte Unix expiry. Up to three slots fit in one bytes column.
`|lease|` adds the permanent lease ID to the worker identity. It retains
expiry, assignment digest and terminal revocation bit. Neither prefix
can collide with the original approval keys, which start with a tenant.

One sorted native transaction checks the exact approval and worker row
versions, updates or inserts occupancy, and inserts a unique receipt. A separate
two-row transaction updates occupancy and marks the receipt revoked.
Both consume fresh request IDs and use exact observed update versions.
Use one authoritative enrollment and keep raw operator writes private.
A repeated matching operation can observe an existing receipt. A changed
lease digest conflicts, and revocation cannot be reversed. A stale or
expired receipt is historical only. After an unknown outcome, perform
only a separately authorized receipt read with new IDs. Absence alone
does not authorize another write.

This boundary accounts for capacity. It does not install software, run
a job, enforce OS quotas, deliver a destination permit or issue a result
receipt. Live Auth and native client concurrency, process isolation and
end-to-end recovery remain open.

References for new assignments use `HZWLS002` and bind Central's exact
enrolled worker identity, including its provisioned key and placement's
Zero and Mini identities. Keep the original independently pinned enrollment
with the reference for historical readback. Explicit `legacy_reference`
reconstructs `HZWLS001` for independently authorized receipt/readback or
revocation only. There is no fallback in new assignment or readback.

### Worker enrollment, heartbeat and retirement

Central uses the Mini Horizon `mh-workload::WorkerId` contract at
`2366bee760597e47dd683b11d387522b5d18d7a5`. The operator resolves
the current active zone, worker key, Auth principal and approved package
independently of the report. The HZWRKR01 identity digest includes tenant,
zone, physical Zero, Mini, worker, principal, type, version, rank, Ed25519
public key, artifact digest and the ordered declared capabilities and
workloads. A declaration must fit the catalogue definition. The heartbeat
key cannot act as the owner key for placement.

The operator inserts a private `|worker|tenant|zone|worker` row in the same
approval table. Only the worker identity digest is populated at enrollment.
The integer holds a nonnegative sequence. The 73-byte payload contains
32 identity bytes, an eight-byte big-endian Unix timestamp, a load byte
and the 32-byte signed-message digest. The boolean marks terminal retirement.
An empty sequence cannot establish readiness. Reusing the same identity key
after retirement is forbidden. No in-place key or package rotation is
implemented.

The signed input is exactly 57 bytes. HZWHBT01 is followed by the identity
digest, positive big-endian i64 sequence, big-endian u64 Unix timestamp and
load from 0 to 100. The sequence starts at one and advances by exactly one
as the replay nonce. Times must increase. The original v3.7 signed report
window is 90 seconds. Central also rejects future timestamps. Only the
enrolled principal can present a report with an exact Arcum Auth
`mcp.horizon.workforce.heartbeat` grant over the identity digest.
The worker signature and Auth checks serve different purposes. The reported
load is self-reported data, never independent Sentinel evidence.

After an uncertain write, inspect the latest row with fresh read IDs.
Compare the expected sequence, signed timestamp, load and payload digest.
A missing or later row cannot establish what happened to a prior request.
Do not resubmit. Raw enrollment, retirement, inspection and update functions
are for trusted private storage custody only.

A preview needs four fresh request IDs. An accounting attempt reserves
nine. New assignment checks the exact live worker row in the four-change
native commit, so a simultaneous heartbeat or retirement invalidates a
stale attempt. Placement requires a matching timestamp no more than 120
seconds old. The timestamp is checked with subsecond observation precision.
Revocation and historical receipt reads remain possible after retirement.
The caller still supplies trusted current zone data. This is separate
from proving a live Mini connection or enforcing worker isolation.
