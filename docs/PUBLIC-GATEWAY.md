# Public access, domains and external gateway architecture

Status: H05/H09/H10/H11 integration requirements only. No domains, DNS, Cloudflare account, tunnel, listeners, egress or public deployment are configured by this document.

The public visits an application's own domain through a browser, mobile app or HTTP API. Users need not know the zone, node or Mini Horizon. Central Arcum Horizon owns the domain registry and route policy. One logical global router may have multiple qualified regional ingress instances; central decisions do not require every byte to traverse one machine.

```mermaid
flowchart TD
  U[Public browser / mobile / API] --> DNS[Application domain]
  DNS --> EDGE[Optional Cloudflare DNS / CDN / WAF / Tunnel]
  EDGE --> GW[Horizon public HTTP ingress]
  DNS -. alternative approved provider .-> GW
  GW --> R[Master route policy and eligible deployment selection]
  R --> E[EU-1 Zero OS / one Mini Horizon]
  R --> S[US-1 Zero OS / one Mini Horizon]
  E --> T[Terminal V4 HTTP backend]
  S --> B[SellxBuy HTTP backend]
  E <-->|Private authorized ANP| S
  AUTH[Arcum Auth] -. identity / grants .-> GW
  SEN[Sentinel] -. health evidence .-> R
  REG[Public Gateway Registry] -. approved mappings .-> R
```

The gateway is an HTTP ingress role, not the ANP protocol itself. A qualified private carrier to the zone and a typed HTTP destination adapter are needed; do not assume a Cloudflare tunnel implements canonical ANP or that a control advisory is a stream ticket. Cloudflare is replaceable and optional. The default master has no public listener until qualification and explicit approval.

## Public Gateway Registry

A route is a distinct versioned record binding verified domain ownership, normalized hostname/path/method policy, tenant/application/service/deployment identity, eligible zones, exposure class, authentication policy, approved upstream endpoint reference, TLS/origin trust, rate/body/time/concurrency limits, health/freshness requirements, residency and session/consistency constraints, revision, publisher identity, lifecycle and audit evidence. A public web route is not an MCP, database, worker or ANP grant.

Example mappings only, not live DNS or verified domain ownership:

| Host | Application | Eligible zones | Exposure |
|---|---|---|---|
| sellxbuy.com | SellxBuy web | US-1 / US-2 | Public web |
| api.sellxbuy.com | SellxBuy API | US-1 / US-2 | Application-scoped API |
| terminal.example.com | Terminal V4 | EU-1 | Authenticated |
| vault.example.com | Vault | EU-2 | Restricted |
| auth.example.com | Arcum Auth sign-in | Central | Selected authentication endpoints only |
| horizon.example.com | Horizon administration | Central | Restricted administrators; private access preferred |

## Publish and revoke lifecycle

Register application and service; verify owner/domain control; approve exact route and eligible deployments; configure authentication, TLS, trusted origin and limits; stage the selected provider adapter; verify DNS/origin reachability and negative access cases; explicitly publish a revision; monitor using Sentinel; drain/revoke or roll back safely. Pending or unhealthy is not active. Provider failures or uncertain mutations require reconciliation, not blind retry. Preserve earlier route/audit evidence.

Cloudflare may provide public DNS, proxy/CDN, WAF and Tunnel to a qualified private origin, using separately scoped operator credentials. Verify provider-specific configuration against actual supported capabilities during implementation. The origin should accept only approved ingress; no direct-origin bypass. Public DNS/HTTPS ingress does not provide general outbound Internet routing. Egress/AGP is a separate disabled-by-default boundary requiring explicit destination policy and qualification. No arbitrary proxy, open relay or anonymous internal-service access.

## Routing and isolation

Resolve exact approved host/path/method; reject unknown, ambiguous or unauthorized routes. Enforce TLS, trusted forwarding headers, origin authentication, resource limits, safe redirects and application authorization. Strip untrusted identity/forwarded headers; never choose arbitrary upstreams from caller input. Use separate namespaces/listeners/policies for public HTTP, private MCP, internal ANP and egress. AMF is workflow coordination, not a public transport. Public route publication must never expose internal tools, SSDB, administrative interfaces or worker endpoints implicitly. Central Auth remains one logical authority, but applications retain their own resource-level authorization; public customers do not receive administrator identity.

Select only healthy eligible deployments using approved geography, capacity, policy and fresh evidence. For multi-zone replicas require explicit application eligibility, data residency, session handling and write consistency. Do not automatically replicate data or replay writes on failover. No eligible route means explicit unavailable response. Regional ingress can scale later while the master registry/policy remains logically unified.

## Acceptance

H05: versioned domain registry with ownership proof and authorized publish/revoke; approved HTTP gateway and replaceable provider adapter; duplicate/cross-tenant/unknown-host rejection; trusted origin and TLS checks; spoofed headers, origin bypass and internal-route exposure denied; bounded requests, rate limits and health-aware eligibility. Prove public HTTP independently of egress; keep Cloudflare optional and egress gated.
H09/H10: verify a real request through an approved public test hostname to an exact zonal HTTP backend, separate private MCP/ANP access, healthy replica selection and fail-closed outage, revocation and no unsafe write replay. Test real application auth and data boundaries.
H11: record DNS/TLS/provider configuration, rollback and revocation evidence, lab load/failure tests and owner-approved deployment. No production claim before acceptance.

## Sandbox request-policy slice (HZ-047)

The Rust `horizon_core::gateway` module evaluates a bounded local snapshot.
It is not a listener, an Auth adapter, proof of domain control, a publish
command, or forwarding authority.

- Route keys are exact canonical ASCII DNS host, origin-form path, and HTTP
  method. Ambiguous authorities, URL/port spellings, encoded paths, dot
  segments, unknown methods and alternate prefixes do not match. IDN,
  query parsing, and noncanonical normalization are intentionally outside
  this slice. HEAD/OPTIONS do not inherit GET.
- Each host has one owner. An owner cannot attach another tenant's service,
  add an unrelated app/service as a replica, or use private protocol
  definitions as HTTP backends. Duplicate routes, revoked and pending
  routes, and expired verification are denied; there is no default route.
- Candidate selection uses facts from a configured trusted adapter, never
  plain forwarded headers, and requires TLS host/ingress identity to match
  the approved mapping. It then applies body limits and exact fresh health
  observations for the declared service revision. Side-effecting methods
  do not choose a secondary deployment. Nothing executes or retries here.

Domain ownership verification, Arcum Auth, signed Sentinel facts, durable
route publication, HTTP transport, limits at stream boundaries, and actual
provider and application access are not wired or qualified here. Public
egress and provider configuration remain separate and disabled.

### Signed domain-control input (HZ-048)

Central can now verify one exact domain challenge using an independently
pinned Ed25519 observer key. The fixed record binds the canonical host,
tenant owner, revision, nonce, issue time, signed observation and expiry.
An expired, premature, changed, or mismatched observation cannot create a
current domain binding. The challenge window is bounded to five minutes.
The trusted local snapshot constructor checks freshness again, then applies
the existing duplicate-owner and route isolation checks.

This path consumes evidence supplied by an independent observer. It does not
perform DNS challenges, verify provider ownership directly, publish a route,
obtain provider credentials, or open a public listener. It does not provide a
durable nonce ledger, route publication authority, or application access.

### Private native publication fence (HZ-049)

A dedicated private SSDB-GRID enrollment can provision `horizon-gateway`
using `horizon_store::gateway_registry::SCHEMA`. Use one authoritative
registry for the administrative domain. The native unique key is the
exact hostname, not the owner/hostname pair. An indexed precheck catches a
missing unique index before reservation; the native unique insert, not
the precheck, decides concurrent reservations.

One row retains the current ownership-control revision and expiry plus a
small bounded set of exact method/path configuration digests. A current
owner may renew only with later control evidence and a later expiry. Route
updates take the next route revision; withdrawal keeps its tombstone.
Revoking the domain leaves all the old evidence in place but makes every
route in the image ineligible in one native version-checked update. There
is no transfer, expired-claim resurrection, or blind retry.

The registry is only local administrative storage. It neither verifies
the operator's Arcum Auth grant nor cryptographically ties a submitted
configuration digest to an approved live route. Do not give its enrollment
to applications. Separate write authorization and verified readback are
required before using the snapshot as runtime input. No listener, public
DNS, application credentials or provider configuration was created.

### Separately authorized private gateway management (HZ-050)

The local Central coordinator uses Arcum Auth for each private registry call.
Tokens and independent proofs are required for the exact action and exact
resource. The tenant/principal and configured Auth audience come from trusted
local session configuration, not caller-controlled headers.

- Domain actions: `mcp.horizon.gateway.domain.read`, `.reserve`, `.renew`,
  and `.revoke`. Route actions: `mcp.horizon.gateway.route.publish` and
  `.withdraw`. Tokens for one action cannot authorize another.
- The policy resource is `horizon.gateway.domain/<hex scope digest>` or
  `horizon.gateway.route/<hex scope digest>`. Central hashes bounded,
  length-framed tenant and canonical host; the route scope additionally
  includes its exact method and path. This keeps resource identifiers under
  the pinned Auth limit without merging distinct names or long paths.
- Reservation and renewal also require current signed ownership evidence
  for the exact owner and hostname. Store callbacks check current evidence
  immediately before sending each native write. A read checks expiry before
  and after obtaining the row. A lost or rejected write is not replayed.

This is not an actual transport authorization or a signed route-configuration
admission. A digest pointer cannot grant forwarding, domain administration
cannot publish arbitrary routes, and no public endpoint was opened. The
independent Auth client protocol is tested with loopback TLS; actual policy
installation, running Auth/SSDB, and provider and application qualification
remain outstanding.

### Exact signed route configuration (HZ-051)

A complete route manifest binds the canonical HTTP key, owner, revision and
expiry, ingress identity, service revision, ordered exact primary/replicas,
body limit, header/time/concurrency/rate limits, and exposure/authentication
policy. Anonymous manifests cannot approve write methods. The serving
adapter would still have to enforce those limits and application policy;
the Rust type alone does not do so.

The private publication call now requires an approved manifest from the
configured route-signing key in addition to its exact Arcum Auth grant.
Before a persisted route configuration may be considered for local readback,
its exact method/path, revision, owner/host, and digest must match the active
native fence. Revoked or expired fences and stale configuration commitments
deny matching. This checked metadata is not an execution grant or a cached
authorization. Signed Sentinel readiness, actual transport/ingress
authentication, and real native readback are separate open work.

### Exact Sentinel readiness input (HZ-052)

An independently enrolled Sentinel producer can provide a bounded HTTP
service-readiness observation in the existing canonical signed evidence
frame. The payload binds tenant, zone, application, deployment, service,
service revision and full approved configuration digest. Local producer
configuration also restricts exact enrolled node/key/generation and age.
A report remains usable only under the shorter of the probe and Sentinel
verifier freshness windows; the longer one cannot extend a receipt.
No host-memory report, other service, earlier enrollment, replay, or signed
negative result becomes a healthy route. An unavailable Unix clock cannot
authorize a publication read, and an observation with no timestamp cannot
be used for readiness even in the standalone local evaluator.

The managed composition can evaluate a candidate from a recent native
publication readback plus these narrow Sentinel observations. The
publication's domain expiry and route expiry are checked again, and its
readback window is only one second. This is local advisory policy,
not a transfer token, durable replay guard, actual HTTP probe producer,
revocation fence for downstream transfer, or permission to forward.
The application, trusted transport and runtime resource limits remain
separate. No connection to a provider or public listener was created.

### Checked HTTP request metadata (HZ-053)

The pure adapter boundary uses the existing locked Rust HTTP types. It
accepts one canonical HTTP/1.1 origin-form request key, exactly one Host,
and a matching service name from independently authenticated TLS facts.
Absolute targets, query/upgrade/forwarded-header inputs, alternate methods,
and ambiguous body framing are denied under this intentionally narrow
profile. A request cannot supply proxy identity or routing hints.

The boundary bounds normalized header size and checks one canonical content
length against the trusted transport's counted bytes, approved body limit,
and request deadline. A counted request is bound to the exact approved
native route digest before the Sentinel advisory path can consume it. It
retains no raw Authorization, Cookie, or forwarded data in its result.

These checks happen over already parsed headers and observed body metadata.
Any future transport must enforce raw head/body limits before allocating or
buffering input, establish the actual TLS identity, implement the signed
rate/concurrency limits, and independently authorize application access.
There is no listener, HTTP forwarding, or provider configuration.

### Local admission budgets (HZ-054)

A concurrency denial does not charge the rate budget. It still preserves
the clock floor for the exact checked route revision, so freeing a slot
cannot admit a timestamp earlier than that observation.

The private gateway can account for the approved per-route concurrency and
sliding 60-second request budget after exact checked publication. Slots are
non-cloneable and released on completion or cancellation; the rate charge
is not refunded. A newer approved revision retains the existing window and
active count, and stale revisions, same-revision digest changes, clock
rewinds, and excess route cardinality fail closed.

The optional Sentinel composition returns local advice with its accounting
slot only after the route is eligible. These counters are process-local,
must be shared by the local worker pool, and reset across process restarts.
They neither apply fleet-wide limits nor authorize any actual HTTP traffic.

### Application access and one-shot local advice (HZ-055)

A checked request needs the exposure policy of its exact approved route.
Anonymous requests are allowed only by the anonymous-read policy; supplied
credentials never fall back to anonymous access. Authenticated applications
and owner-restricted routes use separate Arcum Auth actions
`mcp.horizon.gateway.app.access` and `mcp.horizon.gateway.owner.access`.
The resource identifier binds owner, exact signed route manifest digest,
and the configured application policy. Tenant and principal must come
from an independently bound session. Management authority cannot be used
as application access.

The optional Sentinel composition consumes a per-request access observation,
rechecks it before and after selecting current signed health and reserving a
local budget slot, and returns only local advice. It does not mint a
downstream credential or send a packet. Real application authorization,
network transport, failure recovery and end-to-end qualification still
require independent verification.

### Authorized native route readback (HZ-056)

The local coordinator can resolve one exact approved route with a separate
`mcp.horizon.gateway.route.read` grant over the method/path resource. A
domain read or publication grant is not interchangeable with route read.
It checks the configured approval key, exact scope and the current
native stored pointer, then validates the signed manifest before exposing
a checked publication. Only the independently authenticated operator-bound
caller supplies this management credential. Application access remains
separate.

The observation starts immediately before the native lookup/read; elapsed
or wall-clock time over 500 ms, clock rewind, expiry, revoked state or a
changed digest/revision denies the result. The native observation keeps its
start timestamp; a delayed reply cannot extend it. The checked request
retains the exact publication by value and is validated again before local
advice. No body is sent, and no global revocation, transport or live latency
qualification is claimed by this rule.

### Local gateway time limits (HZ-057)

The counted request and published configuration must be current on the
local monotonic clock as well as the wall clock. Native observation age
starts before the read; signed readiness has only the time remaining at
verification. Accounting may hold up an otherwise valid request, so
Central/Sentinel advice checks readiness again after taking the slot.
If the selection changes or evidence becomes stale, no advisory is
released; dropping its slot does not refund that attempt's rate charge.
These rules neither make a listener live nor replace destination authority.
