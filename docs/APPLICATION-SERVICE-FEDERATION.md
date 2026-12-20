# Application service federation — target contract

Status: design requirement, not an implemented wire protocol or qualified service.

Terminal V4, SellxBuy and future applications are independent application principals. Any zone may host multiple applications, and an application may have multiple eligible zonal deployments. One Mini Horizon per Zero OS zone serves them all. Do not hardcode application names, create a second Mini per application, or move application business logic into Horizon.

## Registration and ownership

An application registers its versioned service manifest with its local Mini Horizon through an authenticated local boundary. Mini validates the deployment and forwards an authenticated, revision-fenced announcement to Central Horizon. Central owns the global directory; Mini owns the local endpoint inventory; the application owns its actual tools and operation authority. Application identity is issued by Arcum Auth. A workload name or caller-supplied grant is not identity.

A manifest records tenant, stable application ID, deployment/instance ID, zone, namespace, manifest revision and expiry, service ID, protocol (MCP, HTTP or approved custom adapter), version and schema/digest references, operation names and risk classes, scoped permission requirements, endpoint reference, route restrictions, workforce dependencies and freshness. Endpoint secrets and raw credentials never appear in the directory. Service names are unique within their tenant/application namespace; an untrusted application cannot overwrite another application's records. Health and capacity are separately sourced, time-bounded observations, not permissions. Registration, approval, availability, assignment, public exposure and execution are distinct states.

Examples (illustrative, not actual published tools or domains): Terminal V4 advertises terminal.servers, terminal.files, terminal.monitoring and terminal.inventory; SellxBuy advertises sellxbuy.products, sellxbuy.orders, sellxbuy.sellers and sellxbuy.inventory. Adding an approved service or a compatible manifest revision should not require a Horizon software release. Existing application-owned MCP servers and their real schemas remain authoritative.

## Logical master and local services

- Master MCP: federated catalogue, scoped discovery, gateway/orchestration; not one monolithic implementation of every tool. Zonal MCP: authorized local discovery and dispatch. Reuse canonical MCP mechanisms; do not invent an incompatible wire protocol.
- Master AMF: global workflow coordination and placement; local AMF executes only admitted steps with exact tool/argument/destination authorization.
- ANP: canonical secure peer/session transport; Central coordinates discovery/trust, Mini can select eligible direct or central relay paths. Do not treat a transport session or signed advisory as execution permission.
- Arcum Auth owns identity, scoped grants and revocation; destination application's own resource-level checks remain required (e.g., Terminal Ship/Inventory authority).
- Sentinel supplies health, security and provenance evidence; catalogues supply eligible workers. Neither grants execution.

## Request path

```mermaid
sequenceDiagram
  participant A as Source application
  participant M as Source Mini Horizon
  participant H as Central Horizon / Master MCP
  participant I as Arcum Auth
  participant D as Destination Mini Horizon
  participant B as Destination application MCP
  A->>M: Authenticated exact service and operation intent
  M->>H: Scoped discovery / route request
  H->>I: Resolve current identity and grants
  I-->>H: Scoped decision
  H-->>M: Eligible destination / route decision (not execution)
  M->>D: Authorized direct or central-relayed ANP request
  D->>D: Recheck grant, audience, revision, freshness and replay
  D->>B: Exact operation and input under destination policy
  B-->>D: Bounded result / receipt
  D-->>M: Bound response
  M-->>A: Result
```

For an approved same-zone request the Mini can resolve and dispatch locally without central data transit, subject to valid current policy. Central unavailability cannot widen cached authority. Direct and relay paths enforce equivalent authorization and revocation; stale/unknown/unreachable conditions deny new work unless an explicitly qualified bounded offline policy permits it. No automatic replay of uncertain mutations.

## Acceptance under H02/H03/H06/H08/H09/H10

Demonstrate two independently registered application namespaces, dynamic versioned service discovery without rebuilding Horizon, duplicate/spoofed/cross-tenant/stale announcements denied, discovery without execution grant denied, wrong audience/operation/schema/arguments denied, revoked and replayed requests denied, local/direct/relay path equivalence, and a real destination-authorized typed operation with bounded receipt. Test with actual canonical upstream gates; do not activate ANP or ZERO before their release conditions pass. No public MCP exposure by default.

## Central exact-operation metadata lookup

The Rust Central catalogue can now resolve a declared operation against one
exact service key, catalogue revision, protocol and proposed payload length.
It checks the same Arcum Auth catalogue-read grant as ordinary discovery
and reads the native SSDB service row before projecting a metadata match.
Expired grants cannot release either a match or an absence. Unpublished,
withdrawn and nonmatching rows return no match after authorization.
The regional advisory reuses the same operation listing predicate; its
separate worker, grant and intent checks are still required.

This API does not validate payload contents, expose an endpoint or grant
execution. It is not a listener, catalogue announcement receiver or
replacement for destination authorization. The historical signed snapshot
announcement, native anti-replay write and live multi-zone tests remain
separate work.

### Local application command

`horizon-catalogue` is the local executable entry point for exact-operation
lookup. Install it alongside the application adapter, not as a remote
command. The adapter supplies the trusted Auth HTTPS origin, audience,
trust domain, root-controlled private CA and its independently configured
SHA-256, tenant-private native enrollment path and catalogue
layout from deployment configuration. It must obtain the expected principal
from its bound application session. Do not take the expected principal or
deployment configuration from an unverified incoming request.

```sh
horizon-catalogue "$AUTH_ORIGIN" "$AUTH_AUDIENCE" "$AUTH_TRUST_DOMAIN" \
  "$AUTH_CA_PEM" "$AUTH_CA_SHA256" "$CATALOGUE_CONNECTION" membership \
  "$TENANT" "$SESSION_PRINCIPAL" "$ZONE" "$APP" "$DEPLOYMENT" \
  "$SERVICE" mcp "$OPERATION" "$EXPECTED_REVISION" "$PAYLOAD_BYTES" \
  <&3
```

Here FD 3 is an already-open protected stream from the application session,
not a credential in the command line. It carries exactly three
newline-terminated ASCII lines: access token, introspection DPoP proof, and
a distinct authorization DPoP proof. Generate both proofs for their exact
issuer endpoints using the existing Auth client flow; this command does not
mint, refresh, cache or print credentials. Do not use a terminal for secrets.

Exit 0 prints `LISTED revision=…` for the exact operation and revision. Exit
1 means an authorized lookup found no match, 2 means invalid invocation or
credential framing, 3 means denied and 4 means unavailable. A listing is
metadata only, never intent admission or permission to dispatch.

## Scoped catalogue publication

The Linux Rust directory now offers operator-wired, per-service
`publish_metadata`. Its caller must provide a trusted publisher binding
for the exact tenant/zone/application/deployment and current public signing
key, plus an independently received actor token and the separate Auth
proofs. Arcum Auth must affirm the exact
`mcp.horizon.catalogue.publish` action and resource; read scope is not enough.
The operator must configure that policy separately. No policy was enabled
by adding this adapter.

The deterministic `HZPUB001` signature input covers the complete service
coordinates, publisher principal, revision, issue/expiry, nonce, protocol,
payload limit and sorted operation names. It is a local signed object,
not an ANP wire format. It accepts a signed freshness window of at most
45 seconds, and expiry is rechecked immediately before native submission.
The window admits the announcement; it is not a lifetime for the stored
row. The metadata has no route, destination capability, tools, or public
exposure flags.

Creation requires revision one and an operator-reserved service row.
Revision requires the immediately preceding active version. Both also need
a separate operator-reserved receipt row. The existing native
`horizon-services` table stores the service mutation and an app-scoped
nonce receipt in one sorted, atomic batch. The reserved receipt key space
cannot collide with normal service keys; the same nonce is rejected even
when reused for a different service of the same deployment. A receipt
stores the revision and SHA-256 of the exact signed announcement bytes,
not the signing credential or its payload.

Central reports confirmation only after an independent exact receipt
read. An uncertain write or missing/conflicting receipt is never retried
automatically. A separately authenticated inspection can reconcile an
expired signed announcement without writing: it returns exact, absent or
conflicting. No result grants permission to replay or proves that the
former revision is still active. Retain receipts until an explicitly
reviewed safe retention policy exists. This is per-service atomicity,
not whole-snapshot replacement.

### Atomic publication deltas

A local Central caller can submit one to eight individually signed service
updates for one exact application deployment as a single metadata delta.
All entries are validated before writes, each gets its own current exact
Auth publication decision and distinct proofs, and all decisions and signed
windows are checked again immediately before the native commit. Each
update carries its own app-scoped nonce receipt. The resulting transaction
contains at most 16 strictly ordered rows and never splits into chunks.

Central confirms this batch only when every receipt matches. An
unconfirmed receipt does not suggest retrying the batch or any item;
inspect the original signed entries read-only instead. The application
enrollment must be provisioned with native request/size budgets sufficient
for the chosen batch; there is no automatic budget expansion. Omitted
services are unaffected. This is not an app-wide snapshot or an
execution grant.

### Explicit service withdrawal

Central treats withdrawal as its own signed object (`HZWDW001`) and
requires an exact `mcp.horizon.catalogue.withdraw` decision, not a
directory-read or metadata-publish grant. The signature binds the
publisher, complete service identity, successor revision, nonce and
freshness window. The caller supplies the distinct Auth proofs and a
trusted reserved receipt row. An omitted service is never withdrawn.

The native write compares the currently active row version, keeps the
existing manifest, changes the row to a tombstone, and reserves the
app-scoped nonce in the same atomic transaction. Withdrawal does not
remove a deployment, revoke destination credentials, change routes or
make the service name reusable. Inspections need fresh withdrawal
authorization and are read-only; none of their outcomes permit replay.
No withdrawal policy, listener, snapshot replacement or external
gateway is enabled by this change.

### Opt-in deployment revision fence

A fenced publication is still an explicit metadata delta. The signed
`HZBDL001` envelope binds one publisher, the exact tenant/zone/application/
deployment, a positive monotonically increasing revision, the short
admission window, and the exact set of individually signed announcements.
Entry order is canonical; omissions, duplicates and changes have
different handling: omission leaves existing services alone, duplicate
names are rejected, and a modified signed entry invalidates the envelope.
Individual signatures and current exact Arcum Auth decisions remain
mandatory. This does not add an app-wide authorization scope.

The native transaction writes one CAS-protected deployment fence, one
historical envelope receipt, and the service/nonce pair for each entry.
That permits at most seven entries per native Commit. The first accepted
revision may be positive; later ones must strictly increase. A stale
read, duplicate nonce or row collision cannot advance only the fence.
The receipt is independent of the current fence and only confirms the
exact historical batch, not current membership or permissions. Inspect
it with the original envelope and items plus fresh service permissions;
do not retry an uncertain commit automatically.

The existing unfenced publication APIs are not controlled by this
opt-in fence. It is not a global membership snapshot, deployment
ownership grant, route/no-route decision, or automatic withdrawal.

### Revision-fenced withdrawals

An explicit withdrawal delta can share the same monotone deployment fence
as a fenced publication. A separate signed `HZBWD001` envelope binds the
exact set of independently signed withdrawals, with a maximum of seven
services. The publisher must also obtain a current withdrawal decision
and distinct Auth proofs for every named service. Neither a publication
signature nor a publication permission is enough.

Central submits all tombstones, all service nonce receipts, the fence
advance and the immutable envelope receipt in one native transaction.
It checks the envelope and individual receipts independently after
commit. Historical receipt inspection needs fresh withdrawal permission
for every original service; it does not require unexpired original write
windows and does not permit a retry.

Omission never withdraws a service. This remains a bounded explicit
delta, not mixed publication/withdrawal, whole-snapshot replacement,
public route revocation or a grant of execution authority.

### Explicit mixed replacement delta

A single `HZMIX001` envelope can name both publications and withdrawals.
At least one member of each action is required, with at most seven total.
Each name and nonce may occur only once, including across action kinds.
The distinct envelope domain and individually signed member objects make
the exact action set part of the signature. Every member still needs a
fresh grant for its own action: publication grants do not authorize any
withdrawal in a mixed delta.

The native commit advances the same deployment fence once and writes
the active rows, tombstones, and all receipts together. Historical
inspection authenticates the exact same signed action set under fresh
per-service decisions. Nothing in this workflow interprets omission as
withdrawal, certifies a full current membership snapshot, or authorizes
routing or execution.

### Read the current deployment fence

Central can read the latest committed **opt-in fence revision** for one
exact tenant, zone, app and deployment. It requires distinct Auth proofs
and a fresh `mcp.horizon.catalogue.revision.read` decision for
`horizon.catalogue.revision/<tenant>/<zone>/<app>/<deployment>`.
Service discovery and write grants don't imply this scope. Central checks
the grant before the native lookup and again before returning either a
revision or absence.

The same original private table is queried by its exact unique key.
There is no scan, new database, or public listener. A missing fence means
no opted-in fenced delta has been recorded for the exact deployment, not
that it has no services. The result discloses only the positive observed
revision, not service data, rows, signatures or digests. Unfenced writes
are not represented. This is not a complete membership read or authority
to roll back, sign a route, or execute.

### Read an explicit set of service names

Central can read up to eight exact, distinct names from one app deployment
in a single Rust call. The caller supplies separate proofs for each name.
Every name must receive a fresh exact service-read decision before the
first store lookup. A deployment-revision grant, even for the same app,
does not grant access to these services. Central checks every decision
again before returning any result.

The native client performs exact indexed lookups, without listing or
scanning services. It returns observations in request order. At the
Central boundary, missing names and tombstones both produce an absent
entry, and a denied grant, expired grant or native failure suppresses the
whole result. Individual reads can observe different transaction moments.
This does not claim complete membership, an atomic snapshot, a live
route, or permission to execute an operation.

## Opt-in native membership query (HZ-043)

Fresh private catalogue deployments provision the seven-column
`horizon-members` layout exposed as `horizon_store::MEMBERSHIP_SCHEMA` and
explicitly choose `Catalogue::open_membership`. Use one authoritative table;
the existing six-column layout is unchanged and does not answer membership.
Do not attach this interface to a partially backfilled or migrated catalogue.
No dual-write or auto-cutover path exists. The trusted operator must
provision the exact schema and the tenant's private Rack with
complete row coverage; a failure is not an empty catalogue.

Every active service row carries an exact tenant/zone/application/deployment
discriminator. All write paths change it with the existing service mutation;
withdrawn rows, nonce receipts and deployment fences use a disjoint sentinel.
The reader uses official libssdb's single native equality Match, projecting
only the key, active flag and matching discriminator. The pinned engine
runs the Match inside one table transaction, with its normal table scan,
field/row policy and resource budgets. Horizon does not issue client-side
scans, enumerate other deployments, use projection pages, or maintain a
second membership index. It returns at most 32 names; overflow, incomplete
authorization, corrupt projections and native budget failure yield no
partial answer. No mutation or service-operation permission follows from
receiving the names.

Require distinct Arcum Auth proofs and the exact grant
`mcp.horizon.catalogue.membership.read` on
`horizon.catalogue.membership/<tenant>/<zone>/<application>/<deployment>`.
Service and revision grants are not interchangeable with membership.
Central checks the decision before the Match and checks expiry again before
disclosure. This is not a second revocation check, a manifest grant, or a
network endpoint. Only the Rust path, its units and the Auth loopback
protocol fixture have been verified; live native qualification is open.

### Read-only legacy migration audit (HZ-044)

The separately provisioned local operator can verify a six-column source
with `migration_audit::LegacyCatalogueAudit`. It is deliberately not exposed
through `Catalogue`, MCP, HTTP, or the application membership grant. Use
only the dedicated private catalogue Rack for the operator's tenant. Row
keys claiming another tenant are rejected rather than skipped, and no
record keys, proofs, manifests, nonces, or digest values leave the audit
through its public result. This operation must not be used to enumerate
applications or another owner's data.

The pinned legacy client cannot filter on NULL: both client and NSOE reject
a NULL filter, and text comparisons exclude null values. For this reason an
empty normal membership query is not backfill evidence. Instead, the audit
takes native true/false counts of the original non-null active column and
validates every page against their one shared Rack generation, row counts,
unique keys, exact continuation cursor, and a confirmed terminal page. A
native policy/budget failure or unstable generation aborts. The operator
audit is bounded to 128 rows, including tombstones and receipts. This differs
from the ordinary exact-deployment Match path, which never projects the
whole table. Use a fully covered Rack; a limited or incomplete reply is
not an empty catalogue.

The optional in-memory source snapshot can compare a separately performed
backfill against the same Rack, epoch, and native table with a newer
descriptor schema revision. It requires exactly the original row IDs and
six logical values, plus the derived marker on every row. Aggregate counts
alone are not a comparison. This is diagnostic only: it does not take
exclusive write custody, mutate data, persist a release marker, or activate
the membership API. No upgrade is authorized because this check passes.

### Quiesced, one-shot native backfill (HZ-045)

Fresh online membership now binds only the distinct native table name
`horizon-members` under its private enrollment. Legacy `horizon-services`
may be six columns or a seven-column migration candidate. A candidate never
opens as a fresh layout, even when its column count is correct. Online
catalogue opening rejects enrollments advertising both names; a deployment
must have only one authoritative catalogue. No online admission or automatic
switch is provided for backfilled legacy tables.

For a separately authorized maintenance window, quiesce all writers, take
the complete before-image in memory through `LegacyCatalogueAudit`, and use
the pinned engine's offline schema migration for the same table with the
nullable `?text` column. This command is exercised only by the disposable
test harness; there is no generic command runner. The captured before-image
contains no exported raw rows, and must remain trusted and available through
the maintenance window. A process crash does not establish durable adoption
or rollback.

The operator can preview the candidate, then prepare a one-shot native
batch with up to 16 existing rows. A batch fills only NULL markers, preserves
the original six fields exactly, and uses the latest candidate row versions.
Correct existing markers are skipped; conflicting markers or changed logical
content fail closed. Use the trusted, separately enrolled write authority and
a fresh request ID. Candidate reads must not reuse the in-memory source
audit IDs, and a prepared commit cannot reuse either of its audit's IDs.
Allocate fresh IDs for every operation; this is not a durable replay ledger.
Any response consumes that prepared batch. On lost or
rejected results, take fresh full evidence; never replay an old commit. After
all NULL rows are filled, independently compare full before/after contents and
observe reopen. These checks do not authorize cutover, and the sandbox run
did not exercise a real engine.

### Portable migration evidence (HZ-046)

A complete legacy audit can emit a fixed SHA-256 commitment instead of retaining
its raw rows. It binds the tenant, private Rack identity/epoch, native table,
schema revision, generation, row count, and canonical ordered row contents.
The digest covers the six logical fields and stable row IDs; native CAS
versions and the new tag may change during the migration. The required tag
on every candidate row is derived and checked separately. The codec can
describe an empty source for diagnostics, but neither a decoded empty
commitment nor a signed empty source can certify backfill: the native
descriptor does not attest column type and there are no decoded values.

The operator can keep the commitment in a protected signed checkpoint.
Central's reader independently pins a maintenance signer (not the deployment
release key), the exact attempt, and the signed release digest. A bounded
window is checked before the candidate is opened and again before releasing
the comparison. A wrong Rack, changed or missing row, unfinished tag, wrong
signature, mismatched release, or expired window denies reconciliation.

This permits an exact **read-only comparison** after re-opening; it does not
prove a process restarted, resume commits after a crash, write the checkpoint
file automatically, or turn a backfilled catalogue into a serving catalogue.
Keep the signed record outside the database it describes. Basic signature,
scope, expiry and content checks were exercised locally; real engine startup
and recovery require qualification.

### Physical schema qualification without serving (HZ-059)

The schema-only catalogue fixture builds against the pinned libssdb and
uses a separately built canonical `ssdb` CLI. It initializes a private
disposable deployment; verifies physical nullable migration, refusal of
non-nullable migration, enrollment isolation and mixed-layout denial; and
checks the schema again after sealed backup, restore and reconnect to a new
test enrollment. The fixture never makes these rows active. No service
listener or application-row operations, audited backfill, or cutover are
verified by this lane. Use the full, separately authorized native fixture
to qualify row-level behavior and restart where actual serving is supported.

### Offline catalogue recovery checks

With a full SSDB-GRID Git checkout in SSDB_SOURCE, a separately built
SSDB_BIN, its verified SSDB_PACKAGE_SHA256 and cached locked dependencies,
run from the Horizon root:

```sh
HZ_EXACT_SCHEMA=1 sh scripts/test-ssdb-catalogue.sh --schema-only
sh scripts/test-ssdb-catalogue.sh --offline-recovery
```

Both commands use a disposable Git archive of the reference pin for an
engine-side test. Only the test module is added to the archive. Horizon
continues to use the client alone. Without HZ_EXACT_SCHEMA the schema-only
lane checks descriptor shape and CLI behavior only. Nullable integer and
nullable text have indistinguishable widths. The engine test checks all
ordered kinds, unique flags and nullability against the physical schema.
The CLI requires a backup matching the source Rack and current generation.
A legacy backup restored before migration cannot be assumed usable for
rollback once that source advances. A failed restore can leave a directory.

The second command also exercises synthetic rows inside GRID. In the
pinned forward migration, the engine rewrites existing rows with NULL
before it publishes the schema. A marker write must follow publication.
Both Horizon audits reject versions inconsistent with that ordering,
including a NULL rewritten after publication. Stop for investigation on
such a mismatch. A restored epoch requires a new assessment. Never reuse
the old write plan or infer cutover authority from an offline pass.

### Backfill after a lost reply

A snapshot that receives an uncertain submission result stays read-only.
Use fresh audit IDs to preview or verify the entire candidate. Neither a
successful preview nor a remaining NULL authorizes another submission from
that snapshot. Acknowledged batches bind the affected row IDs to the exact
commit generation. A later read must find those versions and their expected
markers before another batch can be prepared. These checks are in memory.
After process loss, the portable commitment permits comparison only.

The offline recovery fixture also exercises two independent disposable
Racks. Each writer stages an active and a tombstone update, checks that a
competing process receives Busy, then exits without running destructors.
One writer exits before commit and one after commit. The observer receives
the same exit status in both cases and reopens each Rack read-only to check
the six original fields, marker state, row versions and indexes. This covers
storage lock release and commit boundaries. Service restart and lost replies
over the signed client transport still need a socket-capable lab.

### Read-only progress after restart

Use `VerifiedMigrationBaseline::preview` with the verified signed baseline,
tenant, private descriptor and fresh request IDs. Central applies the same
maintenance deadline and clock checks as `reconcile`. The store checks
the Rack, epoch, table, ordered row IDs, six original fields, versions and
each existing marker before returning the candidate generation and pending
count. The count includes publication receipts, revision fences and
historical revision receipts. All three require the inactive marker,
as do tombstones. An unchanged logical digest alone cannot prove this.

A pending count of zero is an observation. Use `reconcile` for the separate
completion check. Neither call reconstructs a write plan, certifies a
physical type, retries an operation or enables serving.

For sandbox checks without a listener, run
`sh scripts/test-central-read.sh --offline-only` with the pinned catalogue
fixture environment. This runs the Central tests, package checks and
Clippy, then exits before the loopback TLS contract. With the verified
SSDB executable it also exercises disposable Auth descriptor isolation.
The default invocation still includes the TLS contract.


## Regional advisory uses the original native intent

Before contacting Arcum Auth, Central checks that the supplied active policy
stamp belongs to the exact destination and enrolled libssdb fence session.
The Auth resource remains bound to the original app, principal, request,
nonce and policy stamp. Under that grant, Central reads the immutable
`horizon-intents` record using distinct native IDs, verifies the full scope
and application key again, and evaluates the v3.7 advisory. A caller cannot
supply a replacement intent through the policy projection.

The same-table policy and nonce CAS is still required. Publishing a policy
stamp may be guarded by independent producer authority at submit time and
after the reply; losing that authority after a successful native mutation
reports an unknown outcome. Read back with fresh IDs; do not retry a write
or convert a historical receipt into a grant. The producer must provide the
complete authoritative zone policy; neither a request projection nor an
offline descriptor closes that integration or enables routing.


Central's regional writer consumes a verified whole-zone declaration:
`HZPOL003` commits the complete typed facts, exact source revisions,
exact active Zero/Mini placement and registry revision, and each active or
inactive application deployment’s exact Arcum Auth principal. A legacy digest
is not accepted in its place; a new declaration must be signed.
`HZPSIG01` binds its digest, independent operator-pinned Ed25519 producer,
native business revision and validity window. Central derives the projection
from those facts; a standalone request projection is no longer accepted by
the writer. Publication is an exact-next SSDB CAS, never a rebasing of old
signed policy onto a later row. A signature authenticates provenance, not
the producer's deployment or the completeness of its collection procedure.
The production collector for these sources and a live native rehearsal
remain pending, and no operation dispatch is enabled by this declaration.


The catalogue part of the producer observation uses bounded native Match
queries on the membership-aware private Rack. Every independently
enumerated app must have a matching observation, including an explicitly
observed empty app. A guarded fresh confirmation checks row versions and
manifests immediately before the signed policy mutation and after its
reply. Drift before the write stops it; drift after an acknowledged reply
leaves the outcome unknown. This does not supply the app-enrollment
inventory, attest visibility, or turn sequential reads into a transaction
across applications. Grants and AMF readiness still need independent
authoritative source collection.

### Native zone placement evidence

The signed policy commits the exact destination tenant/zone, physical Zero ID,
Mini ID, and registry business revision separately from the enrollment-source
revision. Regional advisory uses the operator's configured Registry, not one
chosen per request. Confirmations compare the native row and row version before
and after the mutation with distinct request IDs; a lost confirmation after
submission never authorizes replay. Native placement is identity metadata, not
a peer signature, grant, atomic cross-table fence, or carrier authorization.
Historical receipt reconciliation remains separately authorized and does not
require the retired placement to become active again.


### Original signed application intents

An offline signature check can now bind an exact immutable intent and
the exact current signed policy stamp. Central validates signatures
against the active application key in the independently pinned producer's
policy, then reuses the canonical service, grant and workflow checks.
Regional preflight and receipt reads require a separate action-bound peer
signature that commits to the exact pair of Arcum Auth proofs. Neither
signature creates an Auth permission, native write authorization, transport
credential or dispatch path. Live application key provenance and Mini
connectivity must be qualified separately.


The standalone intent writer requires a dedicated Arcum Auth action and an
exact signed application subject before it can attempt an insert. The
operator supplies the independent native registry and policy fence. Their
placement and business stamp are observed immediately before and after the
insert; this is not atomic across tables. Loss of either observation after a
native acknowledgement leaves an unknown result. Reconciliation is an
independently authorized read with fresh request IDs and reports exact,
conflicting, or not observed. No result permits automatic resubmission.

The standalone historical reconciliation path uses
`mcp.horizon.application.intent.read` over the exact immutable intent
digest. The record action is separate. Central obtains the read principal and
continuing authority from trusted independent context and uses distinct native
request IDs. A missing observation remains unresolved because an in-flight
insert may still commit. A successful historical read neither establishes
application key provenance nor permits a write or dispatch. The issuer must
independently provision and qualify the read scope before a real exchange.

### Rust application submission

A local application adapter can construct
`application_submission::ApplicationSubmission` from its operator-wired
`Catalogue`, `IntentWriter` and a dedicated `IntentRecovery` directory. Call `submit` with the signed
`RecordedIntent`, the exact application payload bytes, the two scoped Auth
requests (catalogue lookup and intent record, four distinct DPoP proofs),
the current independently verified signed policy, and the preallocated native
write attempt. The adapter obtains the expected Auth subject from policy,
not from the app's assertion. It checks the payload and signed intent locally
before sending Auth credentials for catalogue lookup. The exact service
revision, operation and protocol come from that signed policy stamp; an
app cannot direct the lookup to a different protocol. The catalogue read
checks both its scoped Auth grant and the continuing intent authority around
native Locate and Read; expiry or revocation prevents disclosure and
submission. Even at the same revision, the active native catalogue entry
must match the entire signed service definition, including its allowed
operations and maximum payload size. This is a checked observation, not
an atomic lock across the catalogue and intent tables. The native writer then independently rechecks signature,
grant, policy and placement before inserting.

After validating the exact signature and obtaining the scoped Auth grant,
but before the native insert, the adapter creates an owner-private recovery
file for the exact nonce and syncs the file and directory. Requests denied
by signature or Auth do not reserve a nonce. After the sync, the writer
rechecks continuing authority and the exact native placement and policy.
A later denial may leave the reservation; it is never silently removed. The file records only the immutable intent digest and original
native request IDs, not payload bytes, keys, proof headers or tokens.
An existing or interrupted reservation refuses a new submission. On
restart, reopen the same directory and pass the exact original request,
fresh distinct read IDs and independently authorized read credentials to
`reconcile`. The file is not an authority or proof of a write; an absent
native row may mean the original operation is still pending. Do not
resubmit from a missing or uncertain result. Keep the original request
under trusted caller custody; this API does not retain the payload.

The adapter returns the exact digest and native row version on a
confirmed insert. It does not mint credentials, create a worker grant,
transmit the payload, or substitute for Mini's independent admission.
SSDB-GRID remains authoritative and no listener is added.

### Pinned Mini and AMF identity boundary

Mini `2366bee760597e47dd683b11d387522b5d18d7a5` exposes descriptive
identity kinds and a laboratory wrapper around AMF's durable guard. Its
membership and catalogue records do not establish application signing-key
ownership. The pinned AMF `a71d5aa57d01c752aba6074050e9cb1c13415643`
`arcum_auth_mcp` contract delegates token verification and normalized claims
to the independent Arcum Auth authority. It expressly does not define a
signing-key discovery mechanism. Its `VerifiedArcumAuthClaims` structure
contains principal, tenant, audience and scope data but no application intent
verification key. Its `InvocationScope` binds tenant, caller, service,
operation, payload digest, expiry, nonce and policy revision, but does not
supply an independently verified application signing key. These inspected
interfaces cannot alone establish the key provenance required by the intent
writer. A separately qualified issuer-owned binding is still required.

The pinned Arcum Auth `92272950898602ae463ea1f7c25468e409ca6694`
introspection implementation returns active status, tenant, principal, scope,
expiry and audience. Its DPoP path validates a token-bound proof and its
thumbprint; that proof alone does not establish the independently approved
application intent signing key. Its PQ statement implementation binds a
SPIFFE identifier to the authority's ML-DSA-65 key and marks the result
unqualified. The inspected contracts do not establish the Ed25519 application
intent key binding. Issuer-owned provenance and live policy remain open.

The offline `scripts/test-amf-contract-parity.sh` fixture compares Central's
name and operation parsers with AMF's exact pinned `Identifier` contract.
It covers ASCII character positions, empty and boundary lengths, and selected
UTF-8 and HTTP examples. It is a bounded compatibility check and does not
establish transport, issuer identity, authorization or complete language
parity. The fixture runs the AMF crate in an isolated temporary workspace.

The pinned AMF invocation shape check rejects an all-zero nonce and zero
policy revision. Central's intent shape also rejects zero nonces and zero
revisions, and independently rejects an all-zero payload digest and a
cross-tenant destination. The inspected AMF shape validation accepts a
64-character zero digest and has no destination-tenant field to compare.
These are distinct shape contracts. A revision in one must not be assumed to
be the same authority or meaning as a revision in the other. A valid shape
is not an AMF grant or authorization to dispatch.


### Prepare a signature and authorization request offline

Application builders can use `horizon-intent-prepare` without reimplementing
the canonical record encoding. Use the same payload file and unchanged
arguments in both calls:

```sh
horizon-intent-prepare signing-bytes TENANT ORIGIN_ZONE APP DEPLOYMENT SERVICE \
  DESTINATION_ZONE OPERATION WORKER_CLASS WORKER NONCE_HEX APP_PUBLIC_KEY_HEX \
  CATALOGUE_REV GRANT_REV WORKFLOW_REV CREATED_AT POLICY_REV POLICY_FINGERPRINT_HEX \
  < payload > intent-to-sign.bin
# Rerun with auth-resource in place of signing-bytes for the exact Auth resource.
```

Quote the operation if it contains spaces. Use a fresh nonce, current epoch
seconds, and revision/fingerprint values from the trusted policy. The body
is hashed exactly as read (up to 65,536 bytes). Pass the raw 80-byte output
to the application's existing Ed25519 signer, keeping its private key
outside this tool. The Auth resource is a request target, not a permission.
Neither output authorizes or submits the intent, and neither implies that
the worker or the destination app is reachable.

### Wire the native submission boundary in Central

Trusted Central code can open `managed_submission::ManagedSubmission` from
operator provisioning: tenant, policy producer key, HTTPS issuer with exact
CA SHA-256, one database deployment, four private app descriptors (services,
intents, zones and policy fence), and a separate owner-private recovery
directory. Each descriptor and seed must be a distinct private file in its
own managed app directory. The constructors check the native table bindings.
Opening the assembly does not test service availability or provision anything.

Call `submit` with independently verified current policy, the signed
prepared intent and exact payload, the separate scoped credentials, a trusted
Central row allocation, and the continuing authorization callback supplied
by the authenticated operator/session adapter. The assembly allocates all
native request IDs and observes the signed zone's exact Zero/Mini placement
itself. Its independent `reconcile` entry point allocates fresh read IDs
and uses the existing recovery record without resubmitting. Keep this as an
operator-owned service dependency; applications cannot supply configuration,
policy-producer pins, callbacks or row IDs directly. This is not an app
listener, Mini transport, execution grant, or evidence of a live job.


For a protected release-bound operator configuration, use
`TrustedOperatorPlan::application_submission` or check the same construction
without submitting a request:

```sh
horizon-package-check --application-submission-check PLAN AUTH_PROFILE SUBMISSION_PROFILE
```

The new non-secret `HZSUBMIT1` profile has these ordered fields:

```text
HZSUBMIT1
manifest_sha256=<exact base manifest digest>
tenant=example
policy_producer=<independently pinned Ed25519 public key hex>
intent_connection=/var/lib/central-db/apps/intents/connection
zone_connection=/var/lib/central-db/apps/zones/connection
policy_fence_connection=/var/lib/central-db/apps/fence/connection
recovery=/var/lib/central-intent-recovery
```

Replace the placeholders with lowercase 64-digit hex. Use canonical paths and a
final newline. The files must meet the existing root-controlled plan custody
rules. The tenant, release, Auth issuer, catalogue and database are inherited
or checked against the existing Central plan. The submission enrollments must
not reuse Auth or catalogue custody, and the recovery directory must not be
nested in either managed state directory. A successful check means the
construction bound the native descriptors; it does not certify a row, service
readiness or worker execution.

### Reconcile one unresolved attempt

Use the read-only command on an authorized Central operator deployment.
Keep the exact original request fields and a copy of its body in private
custody. With the original preparation arguments, `horizon-intent-prepare
intent-digest` prints the native immutable request digest. The owner
independently pins that digest and the permitted Auth principal in a
root-controlled approval file:

```text
HZIREAD1
manifest_sha256=<exact base manifest digest>
tenant=example
intent_sha256=<native immutable intent digest>
principal=reviewer
not_before=<epoch seconds>
not_after=<epoch seconds, at most 60 seconds later>
```

`horizon-intent-reconcile` takes the regular plan, Auth and submission
profiles, that approval, a private retained-payload path, and the original
15 intent fields (through `CREATED_AT`; no policy-stamp arguments). Supply
the independently scoped read access token, introspection proof and
authorization proof as three lines on stdin, not as command arguments. The
approval is rechecked as the scoped read proceeds. Neither a current app
grant nor an old write credential can substitute for this historical read
grant. Return codes are 0 for an exact observation, 5 for not observed,
6 for a conflict, 4 for refusal/unavailability, and 2 for usage.
Not observed remains unresolved; the command never replays an insertion.

### Authorize one native app submission from the operator boundary

Trusted Central code can call `TrustedOperatorPlan::submit_application_intent`
with the existing mutable operator session, the protected Auth and submission
profiles, the original signed request, the independently verified current
zone policy, and a root-controlled
`HZIWRITE1` approval. Use these ordered fields:

```text
HZIWRITE1
manifest_sha256=<exact base manifest digest>
tenant=example
intent_sha256=<native digest of the exact prepared intent>
policy_revision=<signed policy revision>
policy_fingerprint=<signed policy fingerprint>
principal=<app issuer subject bound by that policy>
row=<one nonzero row allocated by trusted Central>
not_before=<epoch seconds>
not_after=<epoch seconds, at most 45 seconds after not_before>
```

The session must own the current ready SSDB and Auth instances for the exact
release signer, sequence, digest and private state paths. The submission holds
that original pair fixed and repeats the local readiness observation during
the existing authority checks; a replacement, lost custody or shutdown cannot
refresh it. The Auth TLS origin, audience, trust domain, pinned CA and bind
settings must also match the protected profile that opened the session. Central
uses that captured profile to create the submission client, rereads the
protected file during authority checks, and refuses a change rather than
retargeting an active request. This is a non-listening Rust boundary, not a process launcher, Auth
decision or dispatch permit. The caller must still provide its continuing
authorization check, exact app signature and separate scoped Auth proofs. The
approved row is never taken from app input. Central uses its own clock
and rereads the approval through native submission. Removing or changing it
denies the next check; if a mutation may already have committed, use only the
independent historical reconciliation path. This approval cannot authorize
a different row, signed policy, request, issuer subject, or a worker job.

### Transporting the signed zone policy to a Central operator

An independent policy producer exports one private artifact: concatenate the
96 bytes from `zone_policy::signing_payload`, its raw 64-byte Ed25519 signature,
and `ZonePolicy::canonical_bytes()` in that order. The body is the existing
`HZPOL003` fingerprint input, not a second policy representation. Keep the
producer key on the producer side and the artifact in operator-controlled
storage. Imports are capped at 16 MiB; the artifact must use canonical ordering.

The Central operator loads it with
`TrustedOperatorPlan::load_application_policy(submission_profile, artifact, expected_zone)`
and gives the verified policy to `submit_application_intent`. The profile's
producer pin and the expected zone are independent of the artifact. A verified
file is not proof that SSDB has published the policy, that the same placement
is active, or that any app has permission to write or execute. The existing
short-lived write approval, scoped Auth, native fencing, and separate dispatch
restrictions continue to apply.

The independent producer can use `PreparedZonePolicy::observe` rather than
retyping service definitions or Zero/Mini identity and revision. Supply an
independently enumerated app inventory and authority facts for enrollment, Auth
grants and workforce, with fresh distinct request IDs. The producer reads the
exact active placement and the complete selected native app catalogue, then
rechecks placement. Sign `policy()` outside Central. The exact observations can
then be carried into the guarded native fence write with `publish_signed()`.
The method reuses the native revision comparison, same-source confirmations
on both sides, and continuing producer authorization. The caller
still has to establish authority provenance and inventory completeness outside
the catalogue.

After a Central restart, the recovery-directory custodian can locate work that
needs review without knowing each nonce in advance:

    horizon-intent-reconcile --local-inventory /absolute/private/recovery - 32

The optional cursor is the last printed `NEXT_AFTER` nonce, not an offset or
timestamp. Results are local locators, not a native outcome: even a valid
locator does not say whether a write happened. A partial, linked, or otherwise
unsafe record is shown as unreadable, without a digest. Run under the recovery
directory's owning account and keep the output private. The inventory performs
no Auth or SSDB calls, no cleanup, and no replay. Use the separately authorized
historical reconcile command to determine what SSDB actually recorded.
