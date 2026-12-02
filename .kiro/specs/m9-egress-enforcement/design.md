# M9 Egress Enforcement — Design

- **Status:** Draft — awaiting owner approval (BUILD not authorized).
- **Authoritative references:** `.kiro/specs/mvp/plan.md` (M9, M17, M18, M21), `.kiro/steering/security.md` (§2, §4), `.kiro/steering/architecture.md` (D-32, D-39, D-40, D-41, D-47, D-54, D-72, D-88, D-89, O-07, O-34), `.kiro/steering/structure.md` (§5.6, §12), `docs/security/feasibility/egress-spike.md`, `docs/development/tech-verification/security-libraries-and-data.md` (§4, §5).
- **Baseline verified (read-only):** Branch `feat/m9-egress-enforcement`, HEAD `bc5aba25d318a83a2a58a2a17c9733dc14424092` (matches `main`, PR #13 merged; clean working tree).
- **Dependency status:**
  - **M1 (`domain/scope`):** Merged and complete (ASCII host/IP/CIDR/port canonicalization; M1b IDNA is separate).
  - **M8 (`sandbox launcher`):** Preparation PR #13 is merged on `main` with default production worker still fail-closed (`unavailable.Runner{}` / `unavailable.ScopeInputs{}`). M8 closure, ambiguous Stop/Remove automatic settlement, and full `G-revoke` remain **OPEN** (see `.local/m8-start-recovery-verification/PR-DRAFT.md` and `PR-GATE.md`).
  - **M17 (`lab registration and lifecycle`):** **NOT IMPLEMENTED** (depends on M16, also not implemented; only M3/M4 SQL tables and recovery-reset revocation exist).
  - **Consequence:** M9 BUILD is **not authorized** until the owner approves this design, the implementation plan, and the consolidated dependency/phasing decision in §8.

---

## 1. Intent, Goals, Non-Goals, and Anti-Goals

### Intent
Provide one fail-closed defensive egress enforcement boundary for MORN1NGST4R so that:
1. Every outbound network decision — first-party HTTP requests, sandboxed-process proxy traffic, and future target/asset/lab validation in M17, M18, and M21 — consults a single authoritative address policy derived from pinned IANA special-purpose registries plus D-72 cloud metadata entries and D-54 application-owned endpoints (D-39, D-72, D-54, D-89).
2. First-party HTTP traffic resolves once, pins the validated IP on dial, re-checks the connected address in `Dialer.ControlContext`, and re-evaluates every redirect hop manually (D-40, D-41).
3. Sandboxed processes without direct network access reach permitted targets only through a per-job private Unix-socket policy proxy and an in-namespace Go relay that closes the two gaps identified in `docs/security/feasibility/egress-spike.md`: (a) raw `Host` header override detection, refusal, and audit, and (b) active tunnel revocation within the ≤ 30 s revocation budget (D-41, E6, E9).

### Goals
- **G1 — Single fail-closed address policy (D-39, D-72, D-54, D-88, D-89):** One shared `AddressPolicy` outbound port and one generated IANA-backed implementation with committed CSV snapshots, SHA-256 provenance manifest, explicit multicast/non-`2000::/3`/embedded-IPv4/SIIT rules, D-72 five named metadata addresses, local-interface protection, D-54 application-owned endpoint protection, and fail-closed behavior when policy inputs or own-endpoint sets are incomplete or unavailable.
- **G2 — First-party HTTP enforcement transport (D-40, D-41):** Pure enforcement client (`egressclient`) strictly separated from target selection or tool execution. Single DNS resolution, all A+AAAA answers evaluated (one denied denies the whole target), pinned IP dial, `Dialer.ControlContext` defense-in-depth re-check, TLS `ServerName` bound to canonical host, `DisableKeepAlives: true`, manual per-hop redirect loop with raw `Location` validation, and strict initial-target-only lab exemption enforcement.
- **G3 — Policy proxy and in-namespace Go relay (D-41, E6–E9):** Per-job private Unix socket (`0600` in `0700` per-job directory), minimal Go loopback-to-Unix-socket relay (replacing `socat`), raw HTTP/1.1 request-line and header inspection before `net/http` to detect/refuse/audit `Host` header overrides, `CONNECT` authority/port/mixed-answer enforcement, active connection/tunnel registry with `Revoke(jobID)` for immediate teardown, and bounded connections/timeouts.
- **G4 — Explicit M8 and M17 contracts:** Clean port boundaries so M9 core can be verified offline with fake resolvers, in-memory/loopback listeners, synthetic fixtures, and zero external egress, while keeping `G-egress` explicitly **OPEN** until live M8 sandbox and M17 lab integration pass.

### Non-Goals
- No tool adapter, manifest schema, scanner, target selection, option-injection guard, or process launch (M10, M11).
- No live M16/M17 persistence or HTTP routes; M9 defines only the consumer-owned `LabAuthorizer` port and fail-closed default.
- No changes to the default fail-closed worker wiring (`services/core/internal/bootstrap/worker.go` keeps `unavailable.Runner{}` and `unavailable.ScopeInputs{}`).
- No new third-party Go modules; Go standard library only (`net/netip`, `net`, `net/http`, `crypto/tls`, `bufio`, `crypto/sha256`, `encoding/csv`).
- No external network calls during generation, build, or testing.

### Anti-Goals (Explicit Prohibitions)
- Never bypass, widen, or weaken scope, address-policy, or lab-exemption checks for tests or demos.
- Never allow a second private-IP list in M17, M18, M21, or any adapter (D-89).
- Never trust IANA's `Globally Reachable` column alone to authorize an address (D-39).
- Never allow a lab registration to override D-72 metadata, link-local, unspecified, multicast, broadcast, reserved, or D-54 application-owned endpoints, or to survive a redirect hop (D-32, D-47, D-54, D-72).
- Never run active tests against any external or unregistered target.

---

## 2. Architecture Constraints and `G-arch` Impact

From `services/core/tests/architecture/deps_test.go` and `.kiro/steering/structure.md` §5.6:

| Layer | Package | Allowed internal imports | Forbidden stdlib | Notes |
|---|---|---|---|---|
| Port | `internal/ports/outbound` (`egress.go`) | `internal/domain`, `internal/ports` | `os/exec`, `syscall`, `plugin`, `net/http`, `database/sql` | Pure value types (`net/netip`) and interfaces (`AddressPolicy`, `LabAuthorizer`, `OwnEndpointRegistry`, `DNSResolver`, `EgressAuditor`). |
| Pure Policy Adapter | `internal/adapters/outbound/addresspolicy` | `internal/ports/outbound`, `internal/domain`, `internal/platform`, `internal/infrastructure` | `os/exec`, `syscall`, `plugin`, `net/http` | Default `internal/adapters/outbound` rule already fits! Uses `net/netip` and `net.InterfaceAddrs` (injected for deterministic tests). |
| HTTP Client & Proxy Adapters | `internal/adapters/outbound/egressclient`, `internal/adapters/outbound/egressproxy` | `internal/ports/outbound`, `internal/domain`, `internal/platform`, `internal/infrastructure` | `os/exec`, `syscall`, `plugin` | Needs a narrow `deps_test.go` rule (identical pattern to `podmanexecutor`) permitting `net/http` solely for egress enforcement. Zero `os/exec`, `syscall`, `plugin`. |
| In-Namespace Relay | `internal/adapters/outbound/egressrelay` (library) + `cmd/egress-relay` (tiny static-friendly binary, only when M8/M10 wires it) | `egressrelay`: stdlib `net`, `io`, `context`, `sync`, `time` only; `cmd/egress-relay`: `internal/adapters/outbound/egressrelay` or `internal/bootstrap` | `os/exec`, `plugin`, `net/http` | No `socat` dependency. Tested in-process in Phase A via `egressrelay`; `cmd/egress-relay` binary wiring deferred to Phase B (M8 integration) unless approved earlier. |

**Why not a new `internal/domain/egress` package?**
`domainOrder` in `structure.md` §5.6 and `deps_test.go` is a closed, owner-approved table. Placing the value types (`AddressVerdict`, `AddressClass`, `DenyReason`, `LabGrant`, `TargetOrigin`, `Endpoint`) in `internal/ports/outbound/egress.go` and the deterministic IANA evaluator in `internal/adapters/outbound/addresspolicy` avoids modifying `structure.md` §5.6 or `domainOrder` while keeping `AddressPolicy` reachable from `internal/application/*` (M17, M18, M21) and `internal/adapters/outbound/*` (M9) through one single port (D-89).

---

## 3. Approaches Considered

### Approach A (Recommended): Narrow Outbound Adapters Behind One Shared Port + Phased Offline Verification
- **Structure:**
  1. `internal/ports/outbound/egress.go`: shared `AddressPolicy`, `LabAuthorizer`, `OwnEndpointProvider`, `DNSResolver`, `EgressAuditSink` interfaces and typed verdicts/errors.
  2. `internal/adapters/outbound/addresspolicy`: generated IANA IPv4/IPv6 deny table from committed offline CSV snapshots (`services/core/internal/adapters/outbound/addresspolicy/iana/`), D-72 metadata, multicast, non-`2000::/3`, embedded-IPv4/SIIT, local-interface + D-54 own-endpoint checks, and lab-grant evaluation.
  3. `internal/adapters/outbound/egressclient`: first-party HTTP enforcement client (resolve-once, pinned dial, `ControlContext`, manual redirect loop, TLS SNI binding).
  4. `internal/adapters/outbound/egressproxy` + `internal/adapters/outbound/egressrelay`: per-job Unix-socket policy proxy (raw HTTP/1.1 `Host` check, `CONNECT` guard, active tunnel revocation registry, bounded limits) and pure-Go loopback-to-Unix-socket relay.
- **Phasing:**
  - **Phase A (Offline-testable M9 core):** Build and verify all four components + E1–E9 product unit/component regressions using fake resolvers, in-memory/loopback listeners, synthetic fixtures, and a fail-closed `LabAuthorizer` stub. `G-egress` stays **OPEN** until Phase B.
  - **Phase B (Full `G-egress` closure):** Wire `egressproxy` + `egressrelay` into M8's network-isolated Podman sandbox (`--network=none` + per-job Unix socket bind mount) and wire M17's live `LabAuthorizer` + revocation hook; run full `G-egress` and `G-revoke` ≤ 30 s end-to-end.
- **Tradeoffs:** Smallest surface, zero `structure.md` domain-order churn, zero new third-party dependencies, unblocks offline review & testing of M9 controls immediately while strictly honoring M8/M17 dependency gates.

### Approach B: Wait for M16, M17, and M8 Closure Before Building Any M9 Code
- **Tradeoffs:** Strict linear waterfall; avoids stubbing `LabAuthorizer` in Phase A, but delays verification of IANA table generation, pinned-dial/redirect invariants, raw `Host`-override refusal, and tunnel revocation until M8 closure, M16, and M17 are all merged.

**Recommendation:** **Approach A**, gated on owner approval in §8.

---

## 4. Detailed Design

### 4.1 Pillar 1 — Single Fail-Closed Address Policy & IANA Provenance (D-39, D-72, D-54, D-88, D-89)

#### Offline IANA Snapshot & Provenance
Committed under `services/core/internal/adapters/outbound/addresspolicy/iana/`:
- `iana-ipv4-special-registry-1.csv`
- `iana-ipv6-special-registry-1.csv`
- `MANIFEST.json`: records `source_url`, `iana_last_updated` (expected `2025-10-09` or verified newer snapshot recorded at fetch time), `retrieved_at_utc`, `sha256` of each CSV, and `generator_version`.
- `tools/gen_iana_deny.go` (`//go:build ignore` or `scripts/gen-iana-egress.py` — stdlib only, zero runtime network access): parses both CSVs deterministically and emits `iana_tables_gen.go` with embedded `ManifestSHA256` and `RegistryLastUpdated` constants.
- **Provenance test (`TestIANASnapshotIntegrityAndGenerationParity`):** verifies SHA-256 of both committed CSVs against `MANIFEST.json`, re-runs the parser in-memory against the committed CSVs, and fails if the generated table drifts by even one prefix or classification.

#### Address Evaluation Rules (Fail-Closed Precedence)
Every address `addr` (`netip.Addr`) is normalized first:
1. **Invalid / Zone check:** If `!addr.IsValid()` or `addr.Zone() != ""`, **DENY** (`deny_invalid_address`).
2. **IPv4-mapped IPv6 (`::ffff:0:0/96`):** Unmap to IPv4 (`addr.Unmap()`) and evaluate against all IPv4 rules; record `was_mapped_v4 = true` for audit.
3. **Embedded-IPv4 & SIIT IPv6 forms (D-39, D-88):**
   - `::ffff:0:0:0/96` (SIIT IPv4-translated, D-88) → **DENY** (`deny_embedded_ipv4_siit`).
   - `::/96` (deprecated IPv4-compatible, including `::` and `::1` when not explicitly handled as loopback) → **DENY** (`deny_embedded_ipv4_compat` / `deny_loopback` / `deny_unspecified`).
   - `64:ff9b::/96` (NAT64 well-known), `64:ff9b:1::/48` (NAT64 local), `2002::/16` (6to4), `2001::/32` (Teredo) → **DENY** (`deny_embedded_ipv4_tunnel`).
   - **No lab exemption may ever override embedded-IPv4/SIIT forms.**
4. **D-72 Never-Authorize Cloud Metadata (Absolute Deny — precedes lab exemption):**
   - `169.254.169.254/32` (AWS/GCP/Azure IMDS)
   - `fd00:ec2::254/128` (AWS IMDSv2 IPv6)
   - `168.63.129.16/32` (Azure WireServer — public IP outside IANA special-purpose CSV)
   - `fd20:ce::254/128` (GCP IPv6 metadata)
   - `100.100.100.200/32` (Alibaba Cloud metadata)
   - Result: **DENY** (`deny_cloud_metadata`), `lab_overridable = false`.
5. **D-54 Application-Owned Endpoints (Absolute Deny — precedes lab exemption):**
   - Query `OwnEndpointProvider.Snapshot()`. If provider is `nil`, returns an error, or reports `Complete == false`, **DENY ALL** (`deny_own_endpoints_incomplete`, fail closed).
   - If any owned listener binds a wildcard (`0.0.0.0` or `::`), protect **all local interface addresses** (IPv4 and IPv6, enumerated via injected `InterfaceAddrProvider`) on that port, plus loopback (`127.0.0.0/8`, `::1`).
   - Match `(addr, port)` against every registered application-owned endpoint (API server, web app, PostgreSQL, per-job policy proxy listeners, local AI model endpoints). If matched → **DENY** (`deny_application_owned_endpoint`), `lab_overridable = false`.
6. **Non-Overridable Special Classes (Absolute Deny — precedes lab exemption):**
   - Unspecified (`0.0.0.0/8`, `::/128`), link-local (`169.254.0.0/16`, `fe80::/10`), multicast (`224.0.0.0/4`, `ff00::/8`), limited broadcast (`255.255.255.255/32`), reserved (`240.0.0.0/4`), benchmark/documentation/non-unicast/service-anycast/deprecated/N/A/blank IANA rows, and IPv6 addresses outside `2000::/3` unless matched by an explicit lab-eligible class (loopback `::1`, ULA `fc00::/7`).
   - Result: **DENY** with specific class reason, `lab_overridable = false`.
7. **Lab Exemption Evaluation (D-32, D-47 — before general non-public denial):**
   - Eligible classes ONLY: loopback (`127.0.0.0/8`, `::1/128`), RFC 1918 private (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), CGNAT/shared (`100.64.0.0/10`), IPv6 ULA (`fc00::/7`), and non-owned local-interface addresses.
   - Allowed **ONLY IF ALL** of the following hold:
     a. `RequestContext.Origin == OriginInitialTarget` (redirect hops, `OriginRedirect`, and discovered sub-requests **NEVER** qualify).
     b. `LabAuthorizer` is non-nil and returns an active, non-expired, non-revoked `LabGrant` bound to `(ProgramID, AssessmentID, InitialTarget)`.
     c. If target was specified as a hostname, `LabGrant.Kind == LabKindHostname` and `LabGrant.Hostname == canonicalHost` (a public hostname resolving into a lab CIDR does **NOT** inherit a CIDR/IP lab grant).
     d. `addr` is contained in `LabGrant.PermittedRange`, and `LabGrant.PermittedRange` meets CIDR minimum (`/24` IPv4, `/48` IPv6) unless exact host (`/32`, `/128`).
     e. If `addr` is loopback or a local-interface address, `port` MUST be in `LabGrant.AllowedPorts` (explicit non-empty port list required; wildcard port denied).
     f. `LabAuthorizer` error or unavailable state → **DENY** (`deny_lab_authority_unavailable`, fail closed).
8. **General Non-Public / IANA Longest-Prefix Match (D-39):**
   - Longest-prefix match over the generated IANA IPv4 / IPv6 special-purpose tables.
   - Explicit rule: any row with `Globally Reachable != "True"` OR non-unicast/anycast/service/deprecated/blank/N/A is **DENY**.
   - IPv6 outside `2000::/3` → **DENY** (`deny_ipv6_non_global_unicast`).
   - Local-interface addresses (even if assigned a public-looking IP on a host interface) without valid lab grant → **DENY** (`deny_local_interface`).
9. **Default:** Only a validated global unicast address passing all checks above returns **ALLOW** (`allow_global_unicast` or `allow_lab_exemption`).

#### Shared Outbound Port (`internal/ports/outbound/egress.go`, D-89)
```go
type AddressPolicy interface {
    Evaluate(ctx context.Context, req AddressCheckRequest) (AddressDecision, error)
}

type LabAuthorizer interface {
    AuthorizeInitialTarget(ctx context.Context, req LabCheckRequest) (LabGrant, bool, error)
}
```
- `AddressPolicy` is the **single** port consumed by M9 (`egressclient`, `egressproxy`), M17 (lab range validation), M18 (target authorization validation), and M21 (assessment ready/start/resume).
- A `nil` `AddressPolicy` or an error from `Evaluate` is treated as **DENY** at every consumer.
- `internal/adapters/outbound/unavailable` exposes `unavailable.LabAuthorizer{}` (always returns `ErrLabAuthorityUnavailable`, fail-closed) until M17 is implemented.

---

### 4.2 Pillar 2 — First-Party HTTP Enforcement Transport (D-40, D-41)

Package: `services/core/internal/adapters/outbound/egressclient`

Strictly an enforcement transport: accepts an already-authorized `RequestSpec` (caller-provided `ScopeCheck` hook, `JobID`, `ProgramID`, `AssessmentID`, initial target, canonical URL, method, headers, bounded body). It performs **no** target selection, **no** tool invocation, and **no** retry/crawl logic.

#### Execution Pipeline per Hop (`hop = 0 .. MaxRedirects`, default `MaxRedirects = 5`, hard cap `10`)
1. **Strict URL & Authority Canonicalization:**
   - Reject raw URLs containing backslashes (`\`), userinfo (`user:pass@`), control bytes, fragments, or schemes other than `http` / `https`.
   - Reject numeric IP shorthand (octal `0177.0.0.1`, hex `0x7f000001`, decimal integer `2130706433`, shortened `127.1`) by reusing M1 `scope.ParseHost` / `scope.ParseAddr` (canonical dotted-quad IPv4 or RFC 5952 IPv6 only).
   - Resolve port explicitly (default 80 for `http`, 443 for `https`; reject port 0 or > 65535).
2. **Scope Re-Evaluation:**
   - Invoke the injected `ScopeChecker` for the hop's canonical `(host, port, scheme)`. Missing/nil `ScopeChecker` → fail closed.
3. **Single DNS Resolution & All-Answer Validation (D-40):**
   - If authority is a literal IP, skip DNS and evaluate `[ip]`.
   - Otherwise call injected `DNSResolver.LookupNetIP(ctx, host)` **once**. Empty result or resolver error → **DENY**.
   - Evaluate **every** returned A and AAAA address through `AddressPolicy.Evaluate` with `Origin = OriginInitialTarget` (for `hop == 0`) or `Origin = OriginRedirect` (for `hop > 0`).
   - **Mixed-answer rule:** If **any** returned address is denied, **DENY the entire request** (never fall through to a public IP in a mixed public+private answer).
   - Pin the validated IP list (preferring the first validated IP; no fallback to unvalidated IPs, no second DNS lookup).
4. **Pinned Dial + `Dialer.ControlContext` Defense-in-Depth:**
   - Custom `http.Transport` per hop with:
     - `Proxy: nil` (never reads `HTTP_PROXY`/`HTTPS_PROXY` env vars)
     - `DisableKeepAlives: true` (prevents cross-hop/cross-job socket reuse)
     - `DialContext`: dials **only** `netip.AddrPortFrom(pinnedIP, port)` — never passes hostname to `net.Dialer`.
     - `Dialer.ControlContext`: parses the OS-level `address` string handed to `connect(2)` and re-runs `AddressPolicy.Evaluate` (including D-54 own-endpoint check) before the kernel connects.
     - `TLSClientConfig`: `MinVersion: tls.VersionTLS12`, `ServerName: canonicalHost` (explicitly bound to the validated hostname, never the pinned IP string unless the target itself was an IP literal).
5. **Manual Redirect Loop (`CheckRedirect = http.ErrUseLastResponse`):**
   - Never let `net/http` follow redirects automatically.
   - On `301/302/303/307/308`: read raw `Location` header; reject multiple `Location` headers, empty `Location`, backslashes, userinfo, non-`http(s)` schemes, or redirect count > `MaxRedirects`.
   - Resolve relative `Location` against the current canonical URL, then re-run steps 1–4 with `Origin = OriginRedirect` (which **forbids lab exemptions** per D-32/D-47).
   - Strip sensitive headers (`Authorization`, `Cookie`, `Proxy-Authorization`) on cross-origin redirects.
6. **Audit Emission:**
   - Every denied hop, mixed-answer denial, redirect denial, and allowed hop emits a structured `EgressEvent` through `EgressAuditSink` (never logging secrets or raw credentials).

---

### 4.3 Pillar 3 — Policy Proxy & In-Namespace Go Relay (D-41, E6–E9)

Packages:
- `services/core/internal/adapters/outbound/egressproxy` (host-side per-job Unix-socket policy proxy)
- `services/core/internal/adapters/outbound/egressrelay` (in-namespace loopback TCP → Unix-socket byte relay, pure Go, no `socat`)

#### Per-Job Unix Socket Ownership & Lifecycle
- One dedicated Unix domain socket per running job attempt: `<runtimeDir>/egress/<jobID>-<attemptID>.sock`.
- Parent directory mode `0700`, socket mode `0600` (applied atomically before accepting connections; `umask` or `os.Chmod` verified before `Serve`).
- On `StartJobProxy(ctx, JobProxySpec)`:
  - Validates `JobProxySpec` (`JobID`, `AttemptID`, `ProgramID`, `AssessmentID`, `InitialTarget`, `AddressPolicy != nil`, `ScopeChecker != nil`, `DNSResolver != nil`, `OwnEndpoints` complete). Any missing dependency fails closed.
  - Registers the socket in the proxy's `JobRegistry` and cleans up socket + directory on `Close()` or `Revoke(jobID)`.
- **M8 boundary:** M8 runs the sandbox with `--network=none` and bind-mounts only that job's Unix socket into the container; the in-namespace `egressrelay` listens on `127.0.0.1:<ephemeral>` inside the container's network namespace and forwards bytes to the mounted Unix socket.

#### Closing Spike Gap 1 — Raw `Host` Header Override Detection, Refusal, and Audit (E6)
In Go's `net/http`, `http.ReadRequest` discards/replaces the `Host` header when parsing an absolute-URI proxy request (`GET http://allowed.example/ HTTP/1.1` with `Host: 169.254.169.254`), which is why `egress-spike.md` E6 observed `Host` override as a gap.

**Fix in `egressproxy`:**
- Accept raw `net.Conn` on the Unix socket and read the HTTP/1.1 request head with a bounded `bufio.Reader` (max header bytes e.g. 16 KiB, max header lines e.g. 100, strict read deadline).
- Parse the request line (`METHOD SP request-target SP HTTP/1.1`) and every raw header line **before** constructing any outbound request:
  - Reject multiple `Host` headers (`400`/`403`, audited as `host_header_duplicate`).
  - Reject malformed/smuggled `Transfer-Encoding` + `Content-Length` combinations (`400`, audited as `request_smuggling_rejected`).
  - For absolute-URI HTTP proxy requests (`GET http://target:port/path`):
    - Extract canonical `(targetHost, targetPort)` from the request-URI.
    - If a `Host` header is present, canonicalize its `(hostHeaderHost, hostHeaderPort)` and compare strictly against `(targetHost, targetPort)` (accounting for default port 80/443).
    - If they differ → **immediately return `403 Forbidden`**, close the client connection, and emit a `egress.host_override_denied` audit event. **Zero upstream dial.**
  - For `CONNECT authority:port HTTP/1.1`:
    - Validate `authority:port` via canonical host/IP + port rules; if `Host` header is present and differs from `authority:port` → **403 + audit `egress.host_override_denied`**.
    - Enforce `ScopeChecker`, `DNSResolver` (single lookup, all A+AAAA checked via `AddressPolicy`), pinned dial + `ControlContext`.
    - Register the bidirectional tunnel in the job's active connection set (`connTracker`) **before** writing `HTTP/1.1 200 Connection Established`.
  - Forwarded plain HTTP requests use `egressclient` (with `MaxRedirects = 0` so the proxy never silently follows redirects on the client's behalf; `3xx` is returned to the sandboxed client so any next hop re-enters the proxy and is re-evaluated with `OriginRedirect` — or if configured as single-hop proxy, every request after the initial target is evaluated strictly).

#### Closing Spike Gap 2 — Active Tunnel Revocation Hook (≤ 30 s, E6/E9)
- `egressproxy.Manager` tracks every live client connection and active `CONNECT` tunnel per `JobID` in a mutex-protected `map[string]map[net.Conn]struct{}`.
- `Revoke(jobID string, reason string)`:
  1. Marks `jobID` as revoked (refuses all new requests immediately with `403`).
  2. Closes the job's Unix listener.
  3. Immediately calls `Close()` on **every** active client `net.Conn` and upstream `net.Conn` (including long-lived `CONNECT` tunnels) for `jobID`.
  4. Removes the per-job Unix socket file and emits `egress.job_revoked` audit event.
- Measured teardown latency in-process: milliseconds (well within the 30 s `G-revoke` objective).

#### Bounded Resource Controls
- Max concurrent connections per job (default `32`, configurable with hard ceiling).
- Max request header size (`16 KiB`), header read timeout (`5 s`), dial timeout (`10 s`), idle tunnel timeout (`30 s`), max total tunnel lifetime (bounded by job context).
- `egressrelay` enforces matching bounded concurrency and cancels all relayed connections immediately when its context is cancelled or the Unix socket closes.

#### Residual `CONNECT` Limitations (Documented per D-41)
- For HTTPS `CONNECT` tunnels, TLS is end-to-end between the sandboxed process and the remote peer; the proxy does **not** MITM TLS. Therefore:
  - Inner HTTP paths, inner `Host` headers, inner `3xx` redirects, and TLS SNI inside an established `CONNECT` tunnel are not visible to the proxy.
  - Mitigation: (1) `CONNECT` authority + port + every DNS answer are validated before tunneling; (2) no lab exemption is granted to any non-initial target; (3) `Revoke(jobID)` tears down active tunnels immediately; (4) first-party HTTP flows (M22b replay, etc.) use `egressclient` directly with full per-hop visibility.

---

### 4.4 Pillar 4 — Integration Contracts (M8, M17) & `G-egress` Verification Matrix

#### M17 Integration Contract (`LabAuthorizer`)
- M9 defines `outbound.LabAuthorizer` and `outbound.LabGrant` (`ID`, `ProgramID`, `AssessmentID`, `Kind` [`ip`|`cidr`|`hostname`], `Target`, `PermittedRange`, `AllowedPorts`, `ExpiresAt`, `RevokedAt`).
- In **Phase A**, `unavailable.LabAuthorizer{}` is the default production adapter (fails closed). Offline tests inject a fake `LabAuthorizer` to verify all D-32/D-47 positive and negative rules (including expiry, revocation, loopback explicit-port requirement, redirect refusal, public-name-to-lab-range refusal, and metadata/own-endpoint non-overridability).
- In **Phase B** (after M16+M17), M17 implements `LabAuthorizer` backed by `morningstar.lab_registrations` and calls `egressproxy.Manager.Revoke(jobID)` whenever a lab registration expires or is revoked.

#### M8 Integration Contract (Sandbox + Proxy + Relay)
- M9 defines `outbound.JobEgressHandle` (`SocketPath() string`, `Revoke(reason string) error`, `Close() error`).
- In **Phase A**, M9 does **not** modify `bootstrap/worker.go` or `podmanexecutor`; worker remains fail-closed (`unavailable.Runner{}`).
- In **Phase B** (after M8 closure), M8's sandbox launcher accepts an optional `JobEgressHandle` for network-requiring jobs, bind-mounts only `SocketPath()` into the `--network=none` container, runs `egressrelay` inside the container namespace, and triggers `Revoke` on job stop/cancel/lease-expiry.

#### E-Suite (E1–E9) → Product Verification Matrix (Zero External Egress)
All Phase A tests run offline with fake `DNSResolver`, local loopback/in-memory `httptest`/raw TCP fixtures (explicitly permitted only via test-injected policy fixtures where appropriate, or asserted blocked before dial), synthetic data, and **zero external traffic**:

| Spike ID | Threat / Scenario | Phase A Product Verification (Offline, Zero Egress) | Phase B Closure Requirement (`G-egress`) |
|---|---|---|---|
| **E1** | Direct SSRF to private, loopback, link-local, metadata, ULA, CGNAT, multicast, broadcast, reserved, non-`2000::/3`, `::ffff:0:0/96`, `::ffff:0:0:0/96`, 6to4, Teredo, NAT64, D-72 five cloud metadata IPs | `addresspolicy` full table + property tests + `egressclient` & `egressproxy` deny before dial (`0` dial attempts) | Re-verify inside M8 `--network=none` container via proxy+relay |
| **E2** | DNS rebinding (TOCTOU: 1st lookup public, 2nd lookup `127.0.0.1` / `169.254.169.254`) | `egressclient` & `egressproxy` fake resolver returning public on call 1 and private on call 2 → prove `LookupNetIP` called **once**, dial hits pinned public IP only; `ControlContext` test proves connect-time re-check denies if OS target is private | Re-verify with live relay + proxy |
| **E3** | Mixed DNS answers (e.g., `93.184.216.34` + `10.0.0.1` or `169.254.169.254`) | Fake resolver returns mixed A/AAAA → whole request denied (`0` dials) in both `egressclient` and `egressproxy` | Same |
| **E4** | Redirect SSRF (302 to `http://169.254.169.254/`, `http://127.0.0.1/`, `file://`, `http://user@host/`, backslash `\`, numeric shorthand `http://0x7f000001/`, redirect into registered lab target, redirect loop > max) | `egressclient` manual loop tests against local synthetic redirect server → every disallowed hop denied before dial, `OriginRedirect` refuses lab grant, cross-origin strips `Authorization`/`Cookie` | Same |
| **E5** | Lab exemption boundaries (D-32, D-47): initial target allowed with valid grant; loopback requires explicit port; public hostname resolving to lab IP denied; redirect to lab denied; expired/revoked lab denied; lab cannot override D-72 metadata or D-54 own endpoints | `addresspolicy` + `egressclient` + `egressproxy` with injected fake `LabAuthorizer` | Re-verify against real M17 PostgreSQL lab registration + revocation |
| **E6** | Proxy `Host` header override (`GET http://allowed.example/ HTTP/1.1` + `Host: 169.254.169.254` or `Host: other.example`) + duplicate `Host` + smuggling | `egressproxy` raw wire test over Unix socket → `403 Forbidden`, `0` upstream dials, `egress.host_override_denied` audit event recorded (**closes spike E6 gap**) | Re-verify through `egressrelay` inside M8 sandbox |
| **E7** | Application-owned endpoint protection (D-54): API/web/DB/proxy/local-model ports, wildcard `0.0.0.0`/`::` protecting all local interfaces, incomplete own-endpoint set fails closed | `addresspolicy` + `egressclient` `ControlContext` + `egressproxy` tests | Re-verify with real server/DB/proxy startup registrations |
| **E8** | Per-job Unix socket isolation & permissions (`0600` socket, `0700` dir, cleanup on close, bounded concurrency/header/timeout limits) | `egressproxy` + `egressrelay` filesystem mode & limit tests | Re-verify bind-mount isolation inside M8 Podman container |
| **E9** | Active tunnel revocation (`CONNECT` tunnel open when job is stopped or lab revoked) | `egressproxy` + `egressrelay` active `CONNECT` tunnel test → `Revoke(jobID)` closes both ends immediately (< 1 s, well under 30 s) and blocks subsequent requests (**closes spike E6/E9 gap**) | Re-verify end-to-end with M8 worker stop + M17 lab revocation (`G-revoke` ≤ 30 s) |

---

## 5. Security Invariants & Failure Modes

| Failure Condition | Required Behavior |
|---|---|
| `AddressPolicy` is `nil` or returns error | **DENY** (fail closed) |
| `OwnEndpointProvider` is `nil`, errors, or `Complete == false` | **DENY ALL** (D-54) |
| `LabAuthorizer` is `nil` or returns error on non-public target | **DENY** (fail closed) |
| `ScopeChecker` is `nil` or returns error | **DENY** (fail closed) |
| `DNSResolver` returns empty set, error, or any denied IP in mixed set | **DENY** (`0` dials) |
| Raw HTTP request has mismatched/duplicate `Host` or ambiguous framing | **403/400 + close + audit** (`0` dials) |
| `EgressAuditSink` fails on required denial/override audit | Denial still takes effect; error surfaced / alert hook triggered |
| IANA CSV snapshot hash mismatches `MANIFEST.json` | Test & generator fail immediately |

---

## 6. Open Decisions for Owner Approval (Consolidated)

All decisions needed before M9 BUILD are consolidated into **one** owner decision package:

1. **Design & Plan Approval:** Approve `.kiro/specs/m9-egress-enforcement/design.md` and `.kiro/specs/m9-egress-enforcement/plan.md`.
2. **Dependency & Phasing Decision (M8 / M17):**
   - **Option 1 (Recommended):** Authorize **Phase A BUILD** now (offline-testable M9 core: `egress.go` port, IANA-backed `addresspolicy`, `egressclient`, `egressproxy`, `egressrelay`, and E1–E9 offline regressions using fake resolvers/fixtures and fail-closed `unavailable.LabAuthorizer{}`). Keep **M8 closure**, **M17 dependency**, and **`G-egress`** explicitly **OPEN** until Phase B (post-M8-closure + M17 integration). Do not modify default worker wiring (`bootstrap/worker.go`).
   - **Option 2:** Defer all M9 BUILD until M8 closure, M16, and M17 are completed and merged.
3. **`G-arch` (`deps_test.go`) & IANA Snapshot Provenance Approval:**
   - Permit narrow `deps_test.go` rules for `internal/adapters/outbound/egressclient` and `internal/adapters/outbound/egressproxy` allowing `net/http` (while keeping `os/exec`, `syscall`, `plugin` forbidden — same narrow pattern used for `podmanexecutor`).
   - Approve committing the two IANA Special-Purpose Address Registry CSV snapshots (`iana-ipv4-special-registry-1.csv`, `iana-ipv6-special-registry-1.csv`) + `MANIFEST.json` (SHA-256 + URL + Last-Updated) under `services/core/internal/adapters/outbound/addresspolicy/iana/` with a deterministic stdlib generator and zero runtime network fetches or third-party dependencies.

---

## 7. Self-Check Against Authoritative Steering

- **D-63 hierarchy respected:** No steering doc or `.kiro/specs/mvp/plan.md` modified.
- **D-39, D-72, D-88, D-89 covered:** Single port, IANA provenance, five named cloud metadata IPs, `::ffff:0:0:0/96` SIIT, non-`2000::/3`, embedded-IPv4, multicast.
- **D-32, D-47, D-54 covered:** Initial-target-only lab exemption, explicit ports for loopback/local-interface, no redirect-into-lab, no public-name-to-lab inheritance, D-54 incomplete-set fail-closed.
- **D-40, D-41 covered:** Resolve-once, pinned dial, `ControlContext`, manual redirects, raw `Host` override refusal & audit, active tunnel revocation hook, pure-Go relay (no `socat`).
- **Scope discipline:** Zero scanner/tool adapter/target selection/automated assessment code; default worker stays fail-closed; zero external egress in tests.
