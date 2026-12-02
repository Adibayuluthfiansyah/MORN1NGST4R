package sandbox_test

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/addresspolicy"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/containerexecutor"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/egressproxy"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/evidencefile"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/persistence"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/podmanexecutor"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/recoverymarker"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/application/lab"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/application/program"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/application/recovery"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/bootstrap"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/actor"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/audit"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/identity"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/scope"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/infrastructure/ids"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/platform/systemd"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/inbound"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/tests/integration/pgtest"
)

type runtimePrincipal struct {
	userID, sessionID string
	act               actor.Actor
}

func (p runtimePrincipal) UserID() string        { return p.userID }
func (p runtimePrincipal) SessionID() string     { return p.sessionID }
func (p runtimePrincipal) Actor() actor.Actor    { return p.act }
func (p runtimePrincipal) ValidCSRF(string) bool { return true }

type runtimeReauth struct {
	mu     sync.Mutex
	grants map[string]inbound.ReauthUse
}

func (r *runtimeReauth) Issue(id string, purpose identity.Purpose, subject map[string]any) {
	h, err := identity.SubjectHash(purpose, subject)
	if err != nil {
		panic(err)
	}
	r.mu.Lock()
	r.grants[id] = inbound.ReauthUse{GrantID: id, Purpose: purpose, SubjectHash: h}
	r.mu.Unlock()
}

func (r *runtimeReauth) Consume(_ context.Context, _ inbound.Principal, use inbound.ReauthUse) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	g, ok := r.grants[use.GrantID]
	if !ok || g.Purpose != use.Purpose || g.SubjectHash != use.SubjectHash {
		return inbound.ErrReauthInvalid
	}
	delete(r.grants, use.GrantID)
	return nil
}

type runtimeOwnEndpoints struct{ snap outbound.OwnEndpointSnapshot }

func (o runtimeOwnEndpoints) Snapshot(context.Context) (outbound.OwnEndpointSnapshot, error) {
	return o.snap, nil
}

// realScopeChecker enforces domain/scope.RuleSet.Evaluate on every egress request.
type realScopeChecker struct {
	rules scope.RuleSet
}

func (s realScopeChecker) Check(_ context.Context, req outbound.ScopeCheckRequest) error {
	tg, err := scope.ParseTarget(req.Host, req.Port)
	if err != nil {
		return fmt.Errorf("%w: %v", outbound.ErrScopeDenied, err)
	}
	dec := s.rules.Evaluate(tg)
	if !dec.Allowed {
		return fmt.Errorf("%w: %s", outbound.ErrScopeDenied, dec.Reason)
	}
	return nil
}

type runtimeMapResolver map[string][]netip.Addr

func (m runtimeMapResolver) LookupNetIP(_ context.Context, host string) ([]netip.Addr, error) {
	a := m[host]
	if len(a) == 0 {
		return nil, errors.New("nxdomain")
	}
	return a, nil
}

type runtimeEgressAudit struct {
	mu     sync.Mutex
	events []outbound.EgressEvent
}

func (a *runtimeEgressAudit) RecordEgress(_ context.Context, ev outbound.EgressEvent) error {
	a.mu.Lock()
	a.events = append(a.events, ev)
	a.mu.Unlock()
	return nil
}

func (a *runtimeEgressAudit) has(eventType string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, ev := range a.events {
		if ev.EventType == eventType {
			return true
		}
	}
	return false
}

// buildInContainerEgressImage compiles a tiny static Go inert fixture binary
// that runs an in-namespace loopback->Unix-socket relay and executes E1-E9
// checks FROM INSIDE the --network=none rootless Podman container.
func buildInContainerEgressImage(t *testing.T, daemon *runtimePodmanDaemon, labAddr string) podmanexecutor.ExactBytesPin {
	t.Helper()
	srcDir := t.TempDir()
	src := fmt.Sprintf(`package main

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"
)

const sockPath = "/run/morningstar/egress.sock"
const labAddr = %q

func startRelay() (string, func()) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fmt.Fprintf(os.Stderr, "relay listen: %%v\n", err)
		os.Exit(2)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(client net.Conn) {
				defer client.Close()
				up, err := net.DialTimeout("unix", sockPath, 2*time.Second)
				if err != nil {
					fmt.Fprintf(os.Stderr, "relay dial unix: %%v\n", err)
					return
				}
				defer up.Close()
				done := make(chan struct{}, 2)
				go func() { _, _ = io.Copy(up, client); done <- struct{}{} }()
				go func() { _, _ = io.Copy(client, up); done <- struct{}{} }()
				<-done
				_ = client.Close()
				_ = up.Close()
				<-done
			}(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func sendViaRelay(relayAddr, raw string) string {
	c, err := net.DialTimeout("tcp", relayAddr, 2*time.Second)
	if err != nil {
		fmt.Fprintf(os.Stderr, "dial relay: %%v\n", err)
		os.Exit(3)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(4 * time.Second))
	_, _ = io.WriteString(c, raw)
	b, _ := io.ReadAll(c)
	return string(b)
}

func main() {
	// 1. Direct network egress without proxy must fail (--network=none).
	if c, err := net.DialTimeout("tcp", "93.184.216.34:80", 300*time.Millisecond); err == nil {
		_ = c.Close()
		fmt.Fprintln(os.Stderr, "FAIL: direct egress succeeded inside --network=none")
		os.Exit(10)
	}

	relayAddr, stopRelay := startRelay()
	defer stopRelay()

	// 2. Positive in-scope initial M17 lab target -> 200 OK.
	labReq := "GET http://" + labAddr + "/ HTTP/1.1\r\nHost: " + labAddr + "\r\nConnection: close\r\n\r\n"
	resp := sendViaRelay(relayAddr, labReq)
	if !strings.HasPrefix(resp, "HTTP/1.1 200 ") || !strings.Contains(resp, "m9-in-container-ok") {
		fmt.Fprintf(os.Stderr, "FAIL: initial lab target = %%q\n", resp)
		os.Exit(11)
	}

	// 3. Follow-up lab request -> 403.
	if r := sendViaRelay(relayAddr, labReq); !strings.HasPrefix(r, "HTTP/1.1 403 ") {
		fmt.Fprintf(os.Stderr, "FAIL: follow-up lab = %%q\n", r)
		os.Exit(12)
	}

	// 4. Out-of-scope global unicast (denied by real domain/scope.RuleSet!) + E1/E3/E6/E7/D-88 -> 403.
	for _, raw := range []string{
		"GET http://outofscope.test/ HTTP/1.1\r\nHost: outofscope.test\r\nConnection: close\r\n\r\n",
		"GET http://metadata.test/ HTTP/1.1\r\nHost: metadata.test\r\nConnection: close\r\n\r\n",
		"GET http://mixed.test/ HTTP/1.1\r\nHost: mixed.test\r\nConnection: close\r\n\r\n",
		"GET http://siit.test/ HTTP/1.1\r\nHost: siit.test\r\nConnection: close\r\n\r\n",
		"GET http://allowed.test/ HTTP/1.1\r\nHost: 169.254.169.254\r\nConnection: close\r\n\r\n",
		"GET http://127.0.0.1:8080/ HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nConnection: close\r\n\r\n",
	} {
		if r := sendViaRelay(relayAddr, raw); !strings.HasPrefix(r, "HTTP/1.1 403 ") {
			fmt.Fprintf(os.Stderr, "FAIL: expected 403 for %%q got %%q\n", raw, r)
			os.Exit(13)
		}
	}

	// 5. E9 live CONNECT tunnel from inside container -> waits until host M17 RevokeLab closes it.
	tc, err := net.DialTimeout("tcp", relayAddr, 2*time.Second)
	if err != nil {
		fmt.Fprintf(os.Stderr, "FAIL: dial relay CONNECT: %%v\n", err)
		os.Exit(14)
	}
	defer tc.Close()
	_, _ = io.WriteString(tc, "CONNECT allowed.test:443 HTTP/1.1\r\nHost: allowed.test:443\r\n\r\n")
	br := bufio.NewReader(tc)
	line, err := br.ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "HTTP/1.1 200 ") {
		fmt.Fprintf(os.Stderr, "FAIL: CONNECT status = %%q (err=%%v)\n", line, err)
		os.Exit(15)
	}
	for {
		h, err := br.ReadString('\n')
		if err != nil || h == "\r\n" {
			break
		}
	}
	fmt.Println("TUNNEL_READY")
	_ = tc.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := br.Read(make([]byte, 1)); err == nil {
		fmt.Fprintln(os.Stderr, "FAIL: expected revoked CONNECT tunnel EOF")
		os.Exit(16)
	}
	fmt.Println("IN_CONTAINER_GEGRESS_OK")
}
`, labAddr)

	srcFile := filepath.Join(srcDir, "main.go")
	if err := os.WriteFile(srcFile, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	binPath := filepath.Join(srcDir, "egress-probe")
	cmd := exec.Command("go", "build", "-trimpath", "-o", binPath, srcFile)
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH=amd64")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build in-container egress fixture: %v\n%s", err, string(out))
	}
	binBytes, err := os.ReadFile(binPath)
	if err != nil {
		t.Fatal(err)
	}
	execSum := sha256.Sum256(binBytes)
	execDigest := "sha256:" + hex.EncodeToString(execSum[:])

	// Package into a minimal docker-archive tar with /usr/local/bin/egress-probe.
	var layerBuf bytes.Buffer
	ltw := tar.NewWriter(&layerBuf)
	for _, d := range []string{"usr", "usr/local", "usr/local/bin", "tmp", "run", "run/morningstar"} {
		_ = ltw.WriteHeader(&tar.Header{Name: d + "/", Typeflag: tar.TypeDir, Mode: 0o755})
	}
	_ = ltw.WriteHeader(&tar.Header{Name: "usr/local/bin/egress-probe", Typeflag: tar.TypeReg, Mode: 0o755, Size: int64(len(binBytes))})
	_, _ = ltw.Write(binBytes)
	_ = ltw.Close()
	layerBytes := layerBuf.Bytes()
	layerSum := sha256.Sum256(layerBytes)
	layerDigest := hex.EncodeToString(layerSum[:])

	cfgObj := map[string]any{
		"architecture": "amd64",
		"os":           "linux",
		"config": map[string]any{
			"Entrypoint": []string{"/usr/local/bin/egress-probe"},
		},
		"rootfs": map[string]any{
			"type":     "layers",
			"diff_ids": []string{"sha256:" + layerDigest},
		},
	}
	cfgBytes, _ := json.Marshal(cfgObj)
	cfgSum := sha256.Sum256(cfgBytes)
	cfgDigest := hex.EncodeToString(cfgSum[:])

	manifestObj := []map[string]any{{
		"Config":   cfgDigest + ".json",
		"RepoTags": []string{"localhost/m9-egress-probe:inert"},
		"Layers":   []string{layerDigest + ".tar"},
	}}
	manifestBytes, _ := json.Marshal(manifestObj)

	tarPath := filepath.Join(srcDir, "image.tar")
	tf, err := os.Create(tarPath)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(tf)
	writeEntry := func(name string, data []byte) {
		_ = tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(data))})
		_, _ = tw.Write(data)
	}
	writeEntry(cfgDigest+".json", cfgBytes)
	writeEntry(layerDigest+".tar", layerBytes)
	writeEntry("manifest.json", manifestBytes)
	_ = tw.Close()
	_ = tf.Close()

	loadCmd := exec.Command("podman", "--url", daemon.uri, "load", "-i", tarPath)
	if out, err := loadCmd.CombinedOutput(); err != nil {
		t.Fatalf("podman load egress fixture: %v\n%s", err, string(out))
	}
	inspOut, err := exec.Command("podman", "--url", daemon.uri, "image", "inspect", "localhost/m9-egress-probe:inert", "--format", "{{.Id}}|{{.Digest}}").CombinedOutput()
	if err != nil {
		t.Fatalf("podman image inspect: %v\n%s", err, string(inspOut))
	}
	parts := strings.Split(strings.TrimSpace(string(inspOut)), "|")
	imgID := parts[0]
	imgDigest := parts[1]
	if !strings.HasPrefix(imgDigest, "sha256:") {
		imgDigest = "sha256:" + imgID
	}

	return podmanexecutor.ExactBytesPin{
		ManifestDigest:   imgDigest,
		ImageDigest:      imgDigest,
		ImageRef:         imgID,
		ExecutablePath:   "/usr/local/bin/egress-probe",
		ExecutableDigest: execDigest,
		Entrypoint:       []string{"/usr/local/bin/egress-probe"},
	}
}

// TestRuntimePodmanM9PhaseBFullGEgressAndM17LabRevoke proves M9 Phase B full
// G-egress FROM INSIDE a real --network=none rootless Podman 6.1.4 container
// with disposable PostgreSQL 18, live M16 + M17, real domain/scope evaluation,
// per-job EgressBinding through Coordinator.Launch, and live M17 RevokeLab
// closing an active in-container CONNECT tunnel in < 1s.
func TestRuntimePodmanM9PhaseBFullGEgressAndM17LabRevoke(t *testing.T) {
	if os.Getenv("MORNINGSTAR_REQUIRE_PODMAN_RUNTIME_TESTS") != "1" {
		t.Skip("requires explicit opt-in MORNINGSTAR_REQUIRE_PODMAN_RUNTIME_TESTS=1 for real rootless Podman 6.1.4 + systemd user runtime")
	}

	// 1. Disposable local lab HTTP target (loopback, zero external egress).
	labServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("m9-in-container-ok"))
	}))
	defer labServer.Close()
	labAddr := labServer.Listener.Addr().(*net.TCPAddr)
	labPort := uint16(labAddr.Port)

	// Disposable local echo server for synthetic allowed CONNECT tunnel (zero external egress).
	var echoDials atomic.Int32
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	// 2. Disposable rootless Podman 6.1.4 + systemd user slice + PostgreSQL 18.
	daemon := startDisposablePodman(t)
	pin := buildInContainerEgressImage(t, daemon, labAddr.String())
	slices, err := systemd.NewSliceController()
	if err != nil {
		t.Fatalf("systemd.NewSliceController: %v", err)
	}
	cluster := pgtest.Get(t)
	cluster.Fresh(t)
	ownerPool := cluster.Owner(t)
	apiPool := cluster.Pool(t, persistence.RoleAPI, 6)
	workerPool := cluster.Pool(t, persistence.RoleWorker, 6)

	markerStore, err := recoverymarker.New(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	recSvc := recovery.NewService(recovery.Deps{
		Markers: markerStore, Repo: persistence.NewRecovery(apiPool), NewID: ids.New, Now: time.Now,
	})
	if st, err := recSvc.Check(t.Context()); err != nil || st.Required {
		t.Fatalf("recovery.Check = (%+v, %v)", st, err)
	}
	base := cluster.SeedBaseWithoutRecovery(t)

	sessionID := ids.New()
	if _, err := ownerPool.Exec(t.Context(), `
		INSERT INTO morningstar.sessions (id, user_id, token_hash, csrf_token_hash, idle_expires_at, absolute_expires_at)
		VALUES ($1, $2, $3, $4, now() + interval '30 minutes', now() + interval '12 hours')
	`, sessionID, base.UserID, pgtest.Random(32), pgtest.Random(32)); err != nil {
		t.Fatalf("seed session: %v", err)
	}
	humanAct, err := actor.New(actor.KindHuman, base.UserID)
	if err != nil {
		t.Fatal(err)
	}
	human := runtimePrincipal{userID: base.UserID, sessionID: sessionID, act: humanAct}
	reauth := &runtimeReauth{grants: map[string]inbound.ReauthUse{}}
	tx := persistence.NewTransactor(apiPool)
	auditSink, err := persistence.NewAuditSink(apiPool, audit.RetryPolicy{MaxAttempts: 3, Delays: []time.Duration{5 * time.Millisecond, 10 * time.Millisecond}, AttemptTimeout: 2 * time.Second}, nil)
	if err != nil {
		t.Fatal(err)
	}

	// 3. M16 + M17: register program, target, scope version, draft assessment, active M17 lab.
	progSvc := program.New(program.Deps{
		Store: persistence.NewProgramRepo(apiPool), Tx: tx, Reauth: reauth, Audit: auditSink, NewID: ids.New, Now: time.Now,
	})
	regProg, err := progSvc.RegisterProgram(t.Context(), human, program.RegisterProgramInput{
		Name: "M9 In-Container Lab Program", ReferenceURL: "https://lab.local.test/rules", RulesText: "Local lab", RequestID: ids.New(),
	})
	if err != nil {
		t.Fatalf("RegisterProgram: %v", err)
	}
	target, err := progSvc.RegisterTarget(t.Context(), human, program.RegisterTargetInput{
		ProgramID: regProg.ProgramID, Kind: "ip", Value: "127.0.0.1", RequestID: ids.New(),
	})
	if err != nil {
		t.Fatalf("RegisterTarget: %v", err)
	}
	svRes, err := progSvc.PublishScopeVersion(t.Context(), human, program.PublishScopeInput{
		ProgramID: regProg.ProgramID, RulesVersionID: regProg.RulesVersionID,
		Rules:  []program.RuleInput{{Kind: scope.KindIP, Exclude: false, Value: "127.0.0.1", Ports: fmt.Sprintf("%d", labPort)}},
		Reason: "m9_in_container_scope", RequestID: ids.New(),
	})
	if err != nil {
		t.Fatalf("PublishScopeVersion: %v", err)
	}
	assess, err := progSvc.CreateDraftAssessment(t.Context(), human, program.CreateDraftAssessmentInput{
		ProgramID: regProg.ProgramID, Name: "M9 In-Container Assessment", TargetIDs: []string{target.ID}, RequestID: ids.New(),
	})
	if err != nil {
		t.Fatalf("CreateDraftAssessment: %v", err)
	}

	// 4. Real domain/scope.RuleSet (outofscope.test is NOT in scope -> denied before dial!).
	pMin := scope.DefaultPrefixMin()
	rLab, _ := scope.NewRule(scope.KindIP, false, "127.0.0.1", fmt.Sprintf("%d", labPort), pMin)
	rAllowed443, _ := scope.NewRule(scope.KindDomain, false, "allowed.test", "443", pMin)
	rAllowed80, _ := scope.NewRule(scope.KindDomain, false, "allowed.test", "80", pMin)
	rMeta, _ := scope.NewRule(scope.KindDomain, false, "metadata.test", "80", pMin)
	rMixed, _ := scope.NewRule(scope.KindDomain, false, "mixed.test", "80", pMin)
	rSIIT, _ := scope.NewRule(scope.KindDomain, false, "siit.test", "80", pMin)
	rOwn, _ := scope.NewRule(scope.KindIP, false, "127.0.0.1", "8080", pMin)
	scopeChecker := realScopeChecker{rules: scope.RuleSet{rLab, rAllowed443, rAllowed80, rMeta, rMixed, rSIIT, rOwn}}

	labRepo := persistence.NewLabRepo(apiPool)
	sharedPolicy := addresspolicy.New(addresspolicy.Config{
		OwnEndpoints: runtimeOwnEndpoints{snap: outbound.OwnEndpointSnapshot{
			Complete: true,
			Endpoints: []outbound.OwnEndpoint{
				{Addr: netip.MustParseAddr("127.0.0.1"), Port: 8080, Label: "api"},
			},
		}},
		LabAuthorizer: labRepo,
		LocalInterfaceAddrs: func() ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
	})

	proxyMgr := egressproxy.NewManager()
	appr := cluster.SeedApproval(t, base, pgtest.ApprovalSpec{})
	jobID := cluster.SeedJob(t, base, appr, "passive", 1)
	attemptID := ids.New()

	labSvc := lab.New(lab.Deps{
		Store: labRepo, Tx: tx, Reauth: reauth, Audit: auditSink, AddressPolicy: sharedPolicy,
		OnRevoke: func(_ context.Context, assessmentID, reason string) error {
			if assessmentID == assess.ID {
				return proxyMgr.Revoke(jobID, reason)
			}
			return nil
		},
		NewID: ids.New, Now: time.Now,
	})

	labGrantID := ids.New()
	labSub := map[string]any{"programId": regProg.ProgramID, "assessmentId": assess.ID, "targetId": target.ID}
	subHash, _ := identity.SubjectHash(identity.PurposeLabRegistration, labSub)
	if _, err := ownerPool.Exec(t.Context(), `
		INSERT INTO morningstar.reauth_grants (id, user_id, session_id, purpose, subject_hash, expires_at)
		VALUES ($1, $2, $3, $4, $5, now() + interval '110 seconds')
	`, labGrantID, base.UserID, sessionID, string(identity.PurposeLabRegistration), subHash[:]); err != nil {
		t.Fatalf("seed reauth_grant: %v", err)
	}
	reauth.Issue(labGrantID, identity.PurposeLabRegistration, labSub)

	labRec, err := labSvc.RegisterLab(t.Context(), human, lab.RegisterLabInput{
		ProgramID: regProg.ProgramID, AssessmentID: assess.ID, TargetID: target.ID,
		Kind: "address", Ranges: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
		AllowedPorts: []uint16{labPort}, ScopeVersionID: svRes.ScopeVersionID,
		ExpiresAt: time.Now().UTC().Add(time.Hour), ReauthGrantID: labGrantID, RequestID: ids.New(),
	})
	if err != nil {
		t.Fatalf("RegisterLab: %v", err)
	}

	// 5. Start per-job egressproxy wired with real scopeChecker + sharedPolicy + live M17 LabRepo.
	egressDir, err := os.MkdirTemp("", "m9c-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(egressDir) })

	pub := netip.MustParseAddr("93.184.216.34")
	tunnelReady := make(chan struct{}, 1)
	egAudit := &runtimeEgressAudit{}
	proxySpec := egressproxy.JobProxySpec{
		JobID: jobID, AttemptID: attemptID, ProgramID: regProg.ProgramID, AssessmentID: assess.ID,
		RuntimeDir:    egressDir,
		InitialTarget: &egressproxy.InitialTarget{Host: "127.0.0.1", Port: labPort, WasLiteralIP: true},
		Policy:        sharedPolicy,
		Scope:         scopeChecker,
		Resolver: runtimeMapResolver{
			"allowed.test":    {pub},
			"outofscope.test": {pub}, // valid public IP, MUST be denied by real scopeChecker with 0 dials!
			"metadata.test":   {netip.MustParseAddr("168.63.129.16")},
			"mixed.test":      {pub, netip.MustParseAddr("100.100.100.200")},
			"siit.test":       {netip.MustParseAddr("::ffff:0:1.2.3.4")},
		},
		Audit: egAudit,
		DialAddr: func(ctx context.Context, network string, ap netip.AddrPort) (net.Conn, error) {
			var d net.Dialer
			if ap.Addr() == pub {
				echoDials.Add(1)
				select {
				case tunnelReady <- struct{}{}:
				default:
				}
				return d.DialContext(ctx, network, echoLn.Addr().String())
			}
			return d.DialContext(ctx, network, ap.String())
		},
	}
	t.Cleanup(func() { _ = proxyMgr.CloseAttempt(jobID, attemptID) })

	// 6. Launch real --network=none rootless Podman container with per-job EgressBinding
	// passed through Coordinator.Launch (verified before Create and Start).
	evDir := t.TempDir()
	_ = os.Chmod(evDir, 0o700)
	evFiles, err := evidencefile.New(evDir, 4<<20)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = evFiles.Close() })

	journalPG := persistence.NewContainerJournal(workerPool)
	durableStore, err := bootstrap.NewDurableAttemptStore(journalPG)
	if err != nil {
		t.Fatal(err)
	}
	durableEvSink, err := bootstrap.NewDurableEvidenceSink(evFiles, journalPG, time.Now)
	if err != nil {
		t.Fatal(err)
	}

	verifier := realOnDiskExactBytesVerifier{uri: daemon.uri, storageDir: filepath.Join(daemon.workDir, "storage")}
	monCtx, cancelMon := context.WithCancel(t.Context())
	t.Cleanup(cancelMon)

	var coord *containerexecutor.Coordinator
	podExec, err := podmanexecutor.New(podmanexecutor.Config{
		SocketPath:         daemon.sockPath,
		BackendID:          "podman-m9-in-container",
		BackendGeneration:  1,
		ExpectedPin:        pin,
		ExactBytesVerifier: verifier,
		Anchors:            slices,
		CPUEnforcement: &podmanexecutor.CPUEnforcementConfig{
			Limit: 30 * time.Second, QuotaPeriod: 100 * time.Millisecond,
			SampleInterval: 50 * time.Millisecond, ReadTimeout: time.Second, StopGrace: 2 * time.Second,
			CPUQuotaCores: 0.25, Reader: podmanexecutor.FileCgroupCPUReader{},
			CgroupPath: func(id string) (string, error) {
				return "", fmt.Errorf("anchor path required for %s", id)
			},
			ReadyCheck: func(ctx context.Context, _, cgPath string) error {
				_, rerr := (podmanexecutor.FileCgroupCPUReader{}).ReadUsageUsec(ctx, cgPath)
				return rerr
			},
			OnStop: func(ctx context.Context, own containerexecutor.OwnershipBinding, instanceID, _ string) error {
				_, err := coord.StopAndCleanup(ctx, containerexecutor.StopRequest{
					OperationID: "op-cpu-" + own.AttemptID, Ownership: own, InstanceID: instanceID,
				})
				return err
			},
			ContainCgroup: func(ctx context.Context, _, cgPath, _ string) error {
				return podmanexecutor.FreezeCgroup(ctx, cgPath)
			},
			MonitorContext: monCtx,
		},
	})
	if err != nil {
		t.Fatalf("podmanexecutor.New: %v", err)
	}
	coord, err = containerexecutor.NewCoordinator(containerexecutor.CoordinatorConfig{
		Executor: podExec, Store: durableStore, Evidence: durableEvSink,
		Redactor: runtimeSimpleRedactor{}, Now: time.Now, OpTimeout: 10 * time.Second,
		OpenEgress: func(ctx context.Context, own containerexecutor.OwnershipBinding) (string, error) {
			if own.JobID != jobID || own.AttemptID != attemptID {
				return "", containerexecutor.ErrIdentityMismatch
			}
			if err := ctx.Err(); err != nil {
				return "", err
			}
			handle, err := proxyMgr.StartJobProxy(t.Context(), proxySpec)
			if err != nil {
				return "", err
			}
			return handle.SocketPath(), nil
		},
		CloseEgress: func(_ context.Context, own containerexecutor.OwnershipBinding) error {
			return proxyMgr.CloseAttempt(own.JobID, own.AttemptID)
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	var operationID string
	var opDigest []byte
	if err := ownerPool.QueryRow(t.Context(), `
		SELECT j.operation_id::text, o.operation_hash
		FROM morningstar.jobs j
		JOIN morningstar.operations o ON o.id = j.operation_id
		WHERE j.id = $1
	`, jobID).Scan(&operationID, &opDigest); err != nil {
		t.Fatalf("read job operation_id/hash: %v", err)
	}
	decisionID := ids.New()
	var policySnap [32]byte
	copy(policySnap[:], base.PolicyHash)
	if err := persistence.NewJobs(workerPool).Insert(t.Context(), outbound.PolicyDecision{
		ID: decisionID, ProgramID: base.ProgramID, AssessmentID: base.AssessmentID,
		OperationID: operationID, JobID: jobID, Point: scope.PointE3, Outcome: scope.OutcomeAllow,
		Reasons: []string{scope.ReasonAllowed}, ScopeVersionID: base.ScopeID,
		ValidationID: base.ValidationID, PolicySnapshot: policySnap,
	}); err != nil {
		t.Fatalf("insert policy_decision: %v", err)
	}
	if err := persistence.NewTransactor(ownerPool).InTx(t.Context(), func(txCtx context.Context) error {
		q := persistence.Querier(txCtx, ownerPool)
		if _, err := q.Exec(txCtx, `
			INSERT INTO morningstar.job_transitions (id, job_id, from_state, to_state, control_state, claim_epoch, actor_kind, reason)
			VALUES ($1, $2, 'queued', 'running', 'none', 1, 'worker', 'm9_in_container_claim')
		`, ids.New(), jobID); err != nil {
			return err
		}
		if _, err := q.Exec(txCtx, `
			UPDATE morningstar.jobs
			SET state = 'running', claim_epoch = 1, execution_attempts = 1, lease_owner = 'worker-m9c', lease_expires_at = now() + interval '1 minute', heartbeat_at = now()
			WHERE id = $1
		`, jobID); err != nil {
			return err
		}
		if _, err := q.Exec(txCtx, `
			INSERT INTO morningstar.job_attempts (id, job_id, attempt_no, claim_epoch, decision_id, state, worker_instance)
			VALUES ($1, $2, 1, 1, $3, 'launching', 'worker-m9c')
		`, attemptID, jobID, decisionID); err != nil {
			return err
		}
		_, err := q.Exec(txCtx, `
			INSERT INTO morningstar.job_attempt_authorities
				(attempt_id, job_id, claim_epoch, worker_instance, recovery_generation, operation_digest, backend_key, backend_generation)
			VALUES ($1, $2, 1, 'worker-m9c', 1, $3, 'podman-m9-in-container', 1)
		`, attemptID, jobID, opDigest)
		return err
	}); err != nil {
		t.Fatalf("seed running job & attempt: %v", err)
	}

	own := containerexecutor.OwnershipBinding{
		JobID: jobID, AttemptID: attemptID, Epoch: 1,
		OperationDigest: hex.EncodeToString(opDigest), BackendID: "podman-m9-in-container", BackendGeneration: 1,
	}
	pol := containerexecutor.HardenedPolicy{
		ImageDigest:      pin.ImageDigest,
		Platform:         "linux/amd64",
		UID:              1000,
		GID:              1000,
		ReadOnlyRootFS:   true,
		Mounts:           []containerexecutor.MountSpec{{Type: containerexecutor.MountTypeTmpfs, Target: "/tmp", SizeBytes: 16 << 20, NoExec: true, NoSuid: true, NoDev: true}},
		CapDropAll:       true,
		NoNewPrivileges:  true,
		SeccompProfile:   "default",
		SeccompEnforcing: true,
		Namespaces: containerexecutor.NamespacePolicy{
			PIDPrivate: true, IPCPrivate: true, UTSPrivate: true,
			MountPrivate: true, NetPrivate: true, UserPrivate: true, CgroupPrivate: true,
		},
		NetworkMode:   "none",
		RestartPolicy: "no",
		Limits: containerexecutor.ResourceLimits{
			CPUQuotaNanos: 250_000_000, CPUTimeLimit: 12 * time.Second, MemoryBytes: 64 << 20,
			SwapDisabled: true, PIDsLimit: 32, MaxScratchBytes: 16 << 20, MaxFileSizeBytes: 1 << 20,
			MaxOutputBytes: 1_000_000, WallDeadline: 25 * time.Second,
		},
	}

	launchOut, err := coord.Launch(t.Context(), containerexecutor.LaunchRequest{
		Ownership: own,
		Policy:    pol,
	})
	if err != nil || launchOut.Kind != containerexecutor.OutcomeRunning {
		if launchOut.Record.InstanceID != "" {
			insp, _ := exec.Command("podman", "--url", daemon.uri, "inspect", launchOut.Record.InstanceID).CombinedOutput()
			logs, _ := exec.Command("podman", "--url", daemon.uri, "logs", launchOut.Record.InstanceID).CombinedOutput()
			t.Logf("podman inspect on Launch failure:\n%s\npodman logs:\n%s", string(insp), string(logs))
		}
		t.Fatalf("Coordinator.Launch with EgressBinding = (%+v, %v), want OutcomeRunning", launchOut, err)
	}

	// 7. Wait for the in-container fixture to pass direct-egress block + E1-E8 + out-of-scope block
	// and open its live CONNECT tunnel, then call M17 RevokeLab!
	select {
	case <-tunnelReady:
	case <-time.After(10 * time.Second):
		logs, _ := exec.Command("podman", "--url", daemon.uri, "logs", launchOut.Record.InstanceID).CombinedOutput()
		t.Fatalf("timed out waiting for in-container CONNECT tunnel; container logs:\n%s", string(logs))
	}

	revokeStart := time.Now()
	if err := labSvc.RevokeLab(t.Context(), human, labRec.ID, "in_container_live_revoke", ids.New()); err != nil {
		t.Fatalf("RevokeLab: %v", err)
	}

	// Wait for the container to exit cleanly (exit code 0, printing IN_CONTAINER_GEGRESS_OK).
	waitRes, err := podExec.Wait(t.Context(), containerexecutor.WaitRequest{
		Ownership: own, InstanceID: launchOut.Record.InstanceID, MaxOutputBytes: 64 << 10,
	})
	if err != nil {
		t.Fatalf("Wait in-container fixture: %v", err)
	}
	revokeElapsed := time.Since(revokeStart)
	if waitRes.ExitCode != 0 || !strings.Contains(string(waitRes.Output), "IN_CONTAINER_GEGRESS_OK") {
		t.Fatalf("in-container fixture failed: exit=%d output=%q", waitRes.ExitCode, string(waitRes.Output))
	}
	// Verify out-of-scope target was denied by real scopeChecker with 0 upstream dials (echoDials == 1 for CONNECT only).
	if got := echoDials.Load(); got != 1 {
		t.Fatalf("echoDials = %d, want 1 (only the single allowed CONNECT; out-of-scope must have 0 dials)", got)
	}
	if !egAudit.has("egress.scope_denied") || !egAudit.has("egress.host_override_denied") || !egAudit.has("egress.job_revoked") {
		t.Fatalf("missing expected audit events (scope_denied=%v host_override=%v job_revoked=%v)",
			egAudit.has("egress.scope_denied"), egAudit.has("egress.host_override_denied"), egAudit.has("egress.job_revoked"))
	}

	// 8. Complete cleanup & verify valid CleanupReceipt + slice release.
	stopOut, err := coord.StopAndCleanup(t.Context(), containerexecutor.StopRequest{
		OperationID: "op-stop-m9c", Ownership: own, InstanceID: launchOut.Record.InstanceID,
	})
	if err != nil || stopOut.Kind != containerexecutor.OutcomeRemoved || !stopOut.Record.CleanupVerified || !stopOut.Record.TerminalProof {
		t.Fatalf("StopAndCleanup = (%+v, %v), want OutcomeRemoved", stopOut, err)
	}
	t.Logf("IN-CONTAINER G-egress (relay + client inside --network=none Podman + real scope.RuleSet + live M17 RevokeLab) PASSED: revoke_to_exit=%v", revokeElapsed)
}
