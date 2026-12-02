# M9 Egress Enforcement — Implementation Plan

- **Approval status:** Draft — awaiting owner approval. **Do not execute BUILD until the owner explicitly approves this plan, `.kiro/specs/m9-egress-enforcement/design.md`, and the consolidated dependency/phasing decision.**
- **Authoritative spec:** `.kiro/specs/m9-egress-enforcement/design.md`
- **Milestone map reference:** `.kiro/specs/mvp/plan.md` (M9, M17, M18, M21 — **never overwrite `.kiro/specs/mvp/plan.md`**).
- **Baseline:** Branch `feat/m9-egress-enforcement`, HEAD `bc5aba25d318a83a2a58a2a17c9733dc14424092` (matches `main`, PR #13 merged; clean working tree).

## Goal
Implement and offline-verify **Phase A** of M9 Egress Enforcement — one shared fail-closed `AddressPolicy` port backed by pinned IANA special-purpose snapshots, a first-party HTTP enforcement client (`egressclient`), a per-job Unix-socket policy proxy (`egressproxy`) closing the spike E6 `Host`-override and E6/E9 active-tunnel-revocation gaps, and an in-namespace Go relay (`egressrelay`) — with zero external network egress and zero new third-party dependencies. Keep **`G-egress`**, **M8 closure**, and **M17 dependency** explicitly **OPEN** until **Phase B** integrates live M8 sandbox and M17 lab lifecycle.

## Architecture
- `services/core/internal/ports/outbound/egress.go`: single shared outbound port (`AddressPolicy`, `LabAuthorizer`, `OwnEndpointProvider`, `DNSResolver`, `EgressAuditSink`, `JobEgressHandle`) and typed verdicts/requests/grants (D-89).
- `services/core/internal/adapters/outbound/unavailable/egress.go`: fail-closed `unavailable.LabAuthorizer{}` default until M17.
- `services/core/internal/adapters/outbound/addresspolicy/`: committed IANA IPv4/IPv6 CSV snapshots + `MANIFEST.json` + stdlib generator + generated deny table + evaluator covering D-39, D-72, D-88, D-54, D-32, D-47.
- `services/core/internal/adapters/outbound/egressclient/`: first-party HTTP transport enforcement (resolve once, all A+AAAA checked, pinned dial, `Dialer.ControlContext`, TLS SNI pinning, `DisableKeepAlives: true`, manual per-hop redirect loop).
- `services/core/internal/adapters/outbound/egressproxy/`: per-job `0600` Unix-socket policy proxy with raw HTTP/1.1 request-line & `Host`-override detection/refusal/audit, `CONNECT` guard, active tunnel registry + `Revoke(jobID)`, and bounded limits.
- `services/core/internal/adapters/outbound/egressrelay/`: pure-Go loopback TCP ↔ Unix-socket relay (replaces `socat`).

## Tech Stack
- Go 1.26 standard library only (`net/netip`, `net`, `net/http`, `crypto/tls`, `bufio`, `crypto/sha256`, `encoding/csv`, `encoding/json`, `io`, `sync`, `time`).
- Zero new third-party modules (`go.mod` / `go.sum` untouched).
- Verification: `make test-go` (includes `G-arch` `deps_test.go`), `go test -race -count=1 ./internal/adapters/outbound/addresspolicy/... ./internal/adapters/outbound/egressclient/... ./internal/adapters/outbound/egressproxy/... ./internal/adapters/outbound/egressrelay/...`, `make build-go`, `make validate`.

## Global Constraints
- **Fail closed** on any nil dependency, error, incomplete own-endpoint set, ambiguous host/IP/URL, mixed DNS answer, or unavailable lab authority.
- **No external network calls** in generator, build, or tests (fake `DNSResolver`, local loopback/in-memory fixtures, synthetic data only).
- **No modifications** to `services/core/internal/bootstrap/worker.go`, `podmanexecutor`, `.kiro/specs/mvp/plan.md`, or `.kiro/steering/*.md`.
- **No scanner, tool adapter, target selection, or automated assessment workflow.**
- **Manual Git ownership:** never stage, commit, push, merge, switch branches, or touch worktrees.

## Review Focus
1. Precedence in `addresspolicy`: D-72 metadata, D-54 own endpoints, embedded-IPv4/SIIT (`::ffff:0:0:0/96`), link-local, unspecified, multicast, broadcast, and reserved **must** beat lab exemptions; lab exemptions **must** beat general RFC 1918/loopback/ULA/CGNAT denial **only** for `OriginInitialTarget`.
2. Raw wire parsing in `egressproxy`: `Host` header comparison happens **before** `net/http` canonicalization/discarding; duplicate `Host` and ambiguous framing rejected with `0` upstream dials.
3. Active tunnel revocation: `Revoke(jobID)` closes both client and upstream `net.Conn` of active `CONNECT` tunnels immediately without deadlocks under `-race`.
4. `G-arch` (`deps_test.go`): only `egressclient` and `egressproxy` gain narrow `net/http` allowance; `os/exec`, `syscall`, `plugin` stay forbidden everywhere.

---

## Phase A — Offline-Testable M9 Core (Authorized Only After Owner Approval)

### Task 1: Shared Outbound Egress Port & Fail-Closed Unavailable Stub
- **Files:**
  - Create `services/core/internal/ports/outbound/egress.go`
  - Create `services/core/internal/adapters/outbound/unavailable/egress.go`
  - Create `services/core/internal/adapters/outbound/unavailable/egress_test.go`
- **Interfaces & Types:**
  - `TargetOrigin` (`OriginInitialTarget`, `OriginRedirect`, `OriginValidation`, `OriginAssetPromotion`)
  - `AddressCheckRequest` (`ProgramID`, `AssessmentID`, `JobID`, `Origin`, `CanonicalHost`, `Addr netip.Addr`, `Port uint16`, `WasLiteralIP bool`)
  - `AddressDecision` (`Allowed bool`, `Reason DenyReason`, `MatchedPrefix netip.Prefix`, `WasMappedV4 bool`, `LabGrantID string`)
  - `AddressPolicy` (`Evaluate(ctx, AddressCheckRequest) (AddressDecision, error)`)
  - `LabKind` (`LabKindIP`, `LabKindCIDR`, `LabKindHostname`), `LabGrant`, `LabCheckRequest`, `LabAuthorizer` (`AuthorizeInitialTarget(ctx, LabCheckRequest) (LabGrant, bool, error)`)
  - `OwnEndpoint` (`Addr netip.Addr`, `Port uint16`, `Wildcard bool`, `Label string`), `OwnEndpointSnapshot` (`Complete bool`, `Endpoints []OwnEndpoint`), `OwnEndpointProvider`
  - `DNSResolver` (`LookupNetIP(ctx, host string) ([]netip.Addr, error)`)
  - `ScopeChecker` (`Check(ctx, ScopeCheckRequest) error`)
  - `EgressEvent`, `EgressAuditSink` (`RecordEgress(ctx, EgressEvent) error`)
  - `JobEgressHandle` (`SocketPath() string`, `Revoke(reason string) error`, `Close() error`)
- **TDD:**
  - RED: write `TestUnavailableLabAuthorizerFailsClosed` asserting `unavailable.LabAuthorizer{}.AuthorizeInitialTarget` returns `(LabGrant{}, false, ErrLabAuthorityUnavailable)`.
  - GREEN: implement `egress.go` and `unavailable/egress.go`.
- **Verify:** `cd services/core && go test -race -count=1 ./internal/ports/outbound/... ./internal/adapters/outbound/unavailable/... ./tests/architecture/...`

### Task 2: IANA Special-Purpose Snapshot, Provenance Manifest, and Deterministic Generator
- **Files:**
  - Create `services/core/internal/adapters/outbound/addresspolicy/iana/iana-ipv4-special-registry-1.csv`
  - Create `services/core/internal/adapters/outbound/addresspolicy/iana/iana-ipv6-special-registry-1.csv`
  - Create `services/core/internal/adapters/outbound/addresspolicy/iana/MANIFEST.json`
  - Create `services/core/internal/adapters/outbound/addresspolicy/tools/gen_iana.go` (`//go:build ignore`, stdlib only)
  - Create `services/core/internal/adapters/outbound/addresspolicy/iana_tables_gen.go`
  - Create `services/core/internal/adapters/outbound/addresspolicy/provenance_test.go`
- **Rules enforced by generator:**
  - Parses every row of both CSVs (including multi-prefix cells and footnotes), strips bracketed footnotes (`[1]`), marks any row with `Globally Reachable != "True"` OR non-unicast/anycast/service/deprecated/blank/N/A as denied, and emits sorted canonical `netip.Prefix` entries + `ManifestSHA256` + `RegistryLastUpdated`.
- **TDD:**
  - RED: write `TestIANASnapshotIntegrityAndGenerationParity` (verifies SHA-256 of both CSVs against `MANIFEST.json` and re-parses CSVs to assert exact parity with `iana_tables_gen.go`).
  - GREEN: commit verified offline snapshots + manifest + generator + generated table.
- **Verify:** `cd services/core && go test -race -count=1 -run TestIANASnapshotIntegrityAndGenerationParity ./internal/adapters/outbound/addresspolicy/...`

### Task 3: Single Fail-Closed Address Policy Evaluator (D-39, D-72, D-88, D-54, D-32, D-47, D-89)
- **Files:**
  - Create `services/core/internal/adapters/outbound/addresspolicy/policy.go`
  - Create `services/core/internal/adapters/outbound/addresspolicy/policy_test.go`
- **TDD (E1, E5, E7 coverage):**
  - RED tests first:
    - `TestAddressPolicyDeniesAllSpecialPurposeAndEmbeddedClasses`: every IANA special-purpose IPv4/IPv6 class, multicast (`224.0.0.0/4`, `ff00::/8`), broadcast (`255.255.255.255`), reserved (`240.0.0.0/4`), IPv6 outside `2000::/3`, `::ffff:0:0/96` mapped private/loopback/metadata, `::ffff:0:0:0/96` SIIT (D-88), `::/96`, `64:ff9b::/96`, `64:ff9b:1::/48`, `2002::/16`, `2001::/32`, zoned IPv6 (`fe80::1%eth0`), invalid `netip.Addr{}`.
    - `TestAddressPolicyDeniesAllFiveD72CloudMetadataEvenWithLabGrant`: `169.254.169.254`, `fd00:ec2::254`, `168.63.129.16`, `fd20:ce::254`, `100.100.100.200` denied even when a matching lab grant is injected.
    - `TestAddressPolicyProtectsD54OwnEndpointsAndWildcardBinds`: explicit own endpoint denied even with lab grant; wildcard `0.0.0.0:8080` / `[::]:8080` protects every local interface address on port 8080; incomplete (`Complete: false`), `nil`, or erroring `OwnEndpointProvider` denies **all** addresses (including `93.184.216.34`).
    - `TestAddressPolicyLabExemptionBoundaries`: initial target allowed for valid loopback (explicit port), RFC 1918, CGNAT, ULA; denied on `OriginRedirect`; denied when loopback port not listed; denied when public hostname resolves into a CIDR lab grant; denied when lab expired/revoked/unavailable; denied when CIDR below `/24` or `/48`; global unicast (`93.184.216.34`, `2606:2800:220:1:248:1893:25c8:1946`) allowed when not own/local-interface.
  - GREEN: implement `policy.go` with exact precedence from design §4.1.
- **Verify:** `cd services/core && go test -race -count=1 ./internal/adapters/outbound/addresspolicy/...`

### Task 4: Narrow `G-arch` Rule Update for M9 Outbound HTTP Adapters
- **Files:**
  - Edit `services/core/tests/architecture/deps_test.go` (add narrow rules for `internal/adapters/outbound/egressclient` and `internal/adapters/outbound/egressproxy` permitting `net/http` while forbidding `os/exec`, `syscall`, `plugin` — identical to `podmanexecutor`).
- **Verify:** `cd services/core && go test -race -count=1 ./tests/architecture/...`

### Task 5: First-Party HTTP Enforcement Client (`egressclient`) (D-40, D-41, E1–E5, E7)
- **Files:**
  - Create `services/core/internal/adapters/outbound/egressclient/client.go`
  - Create `services/core/internal/adapters/outbound/egressclient/urlcheck.go`
  - Create `services/core/internal/adapters/outbound/egressclient/client_test.go`
- **TDD:**
  - RED tests first (all offline with fake `DNSResolver` and local test servers / custom dialer capture, zero external traffic):
    - `TestEgressClientFailsClosedOnMissingDependencies` (nil policy, scope checker, resolver).
    - `TestEgressClientRejectsAmbiguousURLsAndShorthandIPs` (`\`, `user@`, `file://`, `0x7f000001`, `0177.0.0.1`, `2130706433`, `127.1`).
    - `TestEgressClientResolvesOnceAndPinsIPAgainstRebinding` (E2: resolver returns allowed IP on call 1 and `127.0.0.1` on call 2; asserts `LookupNetIP` called once, dial hits pinned IP, TLS `ServerName` equals canonical host).
    - `TestEgressClientDeniesMixedDNSAnswers` (E3: resolver returns `[allowed, 169.254.169.254]` → denied with `0` dials).
    - `TestEgressClientControlContextRechecksConnectTarget` (E2/E7 defense-in-depth: `ControlContext` refuses denied/own IP:port at connect time).
    - `TestEgressClientManualRedirectReevaluatesEveryHopAndBlocksLabRedirect` (E4/E5: 302 to metadata/loopback/backslash/userinfo/shorthand/lab-target denied before dial; redirect loop > max denied; cross-origin strips `Authorization` and `Cookie`).
  - GREEN: implement `urlcheck.go` and `client.go`.
- **Verify:** `cd services/core && go test -race -count=1 ./internal/adapters/outbound/egressclient/...`

### Task 6: Policy Proxy (`egressproxy`) & In-Namespace Go Relay (`egressrelay`) (D-41, E6, E8, E9)
- **Files:**
  - Create `services/core/internal/adapters/outbound/egressproxy/rawhttp.go` (bounded raw HTTP/1.1 request-line + header parser)
  - Create `services/core/internal/adapters/outbound/egressproxy/proxy.go` (per-job `0600` Unix socket, HTTP forward + `CONNECT` guard, `connTracker`, `Revoke(jobID)`, audit emission, bounded limits)
  - Create `services/core/internal/adapters/outbound/egressproxy/proxy_test.go`
  - Create `services/core/internal/adapters/outbound/egressrelay/relay.go` (pure-Go loopback TCP ↔ Unix-socket relay with bounded concurrency & context cancellation)
  - Create `services/core/internal/adapters/outbound/egressrelay/relay_test.go`
- **TDD:**
  - RED tests first (all offline over `t.TempDir()` Unix sockets + local synthetic listeners, zero external traffic):
    - `TestEgressProxySocketPermissionsAndLifecycle` (E8: `0700` dir, `0600` socket, removed on `Close()`).
    - `TestEgressProxyRefusesAndAuditsHostHeaderOverride` (E6: raw wire `GET http://allowed.test/ HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n` → `403`, `0` upstream dials, `egress.host_override_denied` audited; duplicate `Host` and conflicting `Content-Length`/`Transfer-Encoding` rejected).
    - `TestEgressProxyConnectEnforcesPolicyAndMixedAnswers` (E1/E3/E6: `CONNECT` to denied IP, mixed DNS, or mismatched `Host` header → `403`, `0` dials).
    - `TestEgressProxyRevokeClosesActiveConnectTunnelImmediately` (E9: open bidirectional `CONNECT` tunnel through `egressrelay` → Unix socket → `egressproxy` → local synthetic echo target; call `Revoke(jobID)` → both client and upstream read/write unblock with EOF/error in < 1 s, subsequent requests refused, zero goroutine leaks under `-race`).
    - `TestEgressProxyEnforcesHeaderAndConcurrencyBounds` (E8: oversized header rejected, excess concurrent connections bounded).
    - `TestEgressRelayForwardsAndCancelsCleanly` (pure-Go relay positive + cancellation teardown).
  - GREEN: implement `rawhttp.go`, `proxy.go`, and `relay.go`.
- **Verify:** `cd services/core && go test -race -count=1 ./internal/adapters/outbound/egressproxy/... ./internal/adapters/outbound/egressrelay/...`

### Task 7: Phase A Full Offline Verification & Debt Assessment
- **Commands:**
  - `make test-go` (full Go suite + `G-arch` `deps_test.go`)
  - `cd services/core && go test -race -count=1 ./internal/adapters/outbound/addresspolicy/... ./internal/adapters/outbound/egressclient/... ./internal/adapters/outbound/egressproxy/... ./internal/adapters/outbound/egressrelay/... ./internal/adapters/outbound/unavailable/... ./tests/architecture/...`
  - `make build-go`
  - `make validate`
- **Stop & Report:** Record Phase A evidence, keep **`G-egress` OPEN** (explicitly noting Phase B items below), keep default worker fail-closed, and stop for owner review.

---

## Phase B — Full `G-egress` Closure (Blocked Until M8 Closure + M17 Implementation)

Not authorized to start in Phase A. Requires:
1. **M8 closure:** Wire `JobEgressHandle` + `cmd/egress-relay` into M8's `--network=none` Podman sandbox launcher (bind-mounting only the per-job `0600` Unix socket) and verify E1–E9 from inside an inert rootless container with zero direct network egress.
2. **M17 implementation:** Replace `unavailable.LabAuthorizer{}` with M17's PostgreSQL-backed `LabAuthorizer`, wire lab expiry/revocation to `egressproxy.Manager.Revoke(jobID)`, and verify live `G-revoke` ≤ 30 s.
3. **M18/M21 wiring:** Confirm M18 target validation and M21 assessment ready/start/resume consume the exact same `outbound.AddressPolicy` port (D-89) with zero duplicate deny tables.
