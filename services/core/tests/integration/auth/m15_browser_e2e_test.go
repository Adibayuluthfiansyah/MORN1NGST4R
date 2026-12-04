package auth_test

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/persistence"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/tests/integration/pgtest"
)

// completeInertOwnEndpoints is the explicit complete endpoint fixture for the
// E2E. Production serverOwnEndpoints stays incomplete; this fixture adds inert
// loopback peers only so the address policy can reach its allow path.
type completeInertOwnEndpoints struct{ api netip.AddrPort }

func (s completeInertOwnEndpoints) Snapshot(context.Context) (outbound.OwnEndpointSnapshot, error) {
	return outbound.OwnEndpointSnapshot{Complete: true, Endpoints: []outbound.OwnEndpoint{
		{Addr: s.api.Addr().Unmap(), Port: s.api.Port(), Label: "api"},
		{Addr: netip.MustParseAddr("127.0.0.1"), Port: 3000, Label: "web"},
		{Addr: netip.MustParseAddr("127.0.0.1"), Port: 5432, Label: "db"},
		{Addr: netip.MustParseAddr("127.0.0.1"), Port: 8081, Label: "worker"},
	}}, nil
}

type staticTestResolver map[string][]netip.Addr

func (r staticTestResolver) LookupNetIP(_ context.Context, host string) ([]netip.Addr, error) {
	addrs, ok := r[strings.ToLower(strings.TrimSpace(host))]
	if !ok {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return append([]netip.Addr(nil), addrs...), nil
}

// TestM15BrowserEndToEndWorkflow proves the full local browser workflow from an
// empty disposable PostgreSQL 18 database through Next.js -> Go API -> Postgres:
// bootstrap setup -> login -> program -> target -> scope -> assessment ->
// target validation -> ready -> start -> finding -> review -> denied cases ->
// report draft/generate/finalize/download Markdown, with zero SQL business seeding.
func TestM15BrowserEndToEndWorkflow(t *testing.T) {
	_ = browserBinary(t)

	nodeBin := findNode24BinDir()
	if nodeBin == "" {
		t.Fatal("Node.js binary not found for Next.js M15 E2E test")
	}
	webDir := repoWebDir(t)

	nextLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	nextPort := fmt.Sprintf("%d", nextLn.Addr().(*net.TCPAddr).Port)
	_ = nextLn.Close()
	nextOrigin := "http://127.0.0.1:" + nextPort

	// 1. Fresh empty disposable PostgreSQL 18 cluster + real Go server with inert local DNS.
	c := pgtest.Get(t)
	c.Fresh(t)
	api := start(t, c, options{
		origins: []string{nextOrigin},
		hosts:   []string{"127.0.0.1:" + nextPort},
		// example.com is a reserved documentation hostname (RFC 2606). The static
		// resolver means no live lookup, and this workflow never opens a
		// connection to the target. TEST-NET cannot be used here: the shared
		// address policy deliberately denies IANA documentation prefixes, so an
		// allowed target must be global unicast.
		resolver: staticTestResolver{
			"app.example.test": {netip.MustParseAddr("93.184.216.34")},
		},
		ownEndpoints: func(listen netip.AddrPort) outbound.OwnEndpointProvider {
			return completeInertOwnEndpoints{api: listen}
		},
	})
	secretBytes, err := os.ReadFile(api.secretPath())
	if err != nil {
		t.Fatalf("read bootstrap secret: %v", err)
	}
	bootstrapSecret := strings.TrimSpace(string(secretBytes))

	// 2. Start real Next.js production server proxying /api/v1/* to the Go server.
	env := append(os.Environ(),
		"PATH="+nodeBin+":"+os.Getenv("PATH"),
		"MORNINGSTAR_API_ORIGIN="+api.url,
		"MORNINGSTAR_WEB_ALLOWED_HOSTS=127.0.0.1:"+nextPort,
		"NEXT_TELEMETRY_DISABLED=1",
	)
	buildCmd := exec.Command("npm", "run", "build")
	buildCmd.Dir = webDir
	buildCmd.Env = env
	if out, bErr := buildCmd.CombinedOutput(); bErr != nil {
		t.Fatalf("next build failed: %v\n%s", bErr, out)
	}

	nextCmd := exec.Command("npx", "next", "start", "-H", "127.0.0.1", "-p", nextPort)
	nextCmd.Dir = webDir
	nextCmd.Env = env
	nextCmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	var nextLogs safeBuffer
	nextCmd.Stdout = &nextLogs
	nextCmd.Stderr = &nextLogs
	if err := nextCmd.Start(); err != nil {
		t.Fatalf("next start failed: %v", err)
	}
	t.Cleanup(func() {
		killProcessGroup(nextCmd)
		_ = nextCmd.Wait()
	})

	client := &http.Client{Timeout: 3 * time.Second}
	deadline := time.Now().Add(20 * time.Second)
	ready := false
	for time.Now().Before(deadline) {
		resp, gErr := client.Get(nextOrigin + "/workflow")
		if gErr == nil {
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK && strings.Contains(string(body), "MORN1NGST4R") {
				ready = true
				break
			}
		}
		time.Sleep(150 * time.Millisecond)
	}
	if !ready {
		t.Fatalf("Next.js /workflow did not become ready on %s:\n%s", nextOrigin, nextLogs.String())
	}

	// 3. Drive real headless Chromium through Next.js /api/v1/* from empty DB to Markdown download.
	harnessLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	harnessOrigin := "http://" + harnessLn.Addr().String()
	nextTarget, _ := url.Parse(nextOrigin)
	proxy := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(nextTarget)
			r.Out.Host = "127.0.0.1:" + nextPort
			if r.In.Header.Get("Origin") == harnessOrigin {
				r.Out.Header.Set("Origin", nextOrigin)
			}
		},
	}

	harnessHTML := fmt.Sprintf(`<!doctype html><meta charset="utf-8"><pre id="out">pending</pre><script>
(async () => {
  const res = {};
  const fail = (step, status, body) => {
    res.error = { step, status, body };
    document.getElementById('out').textContent = JSON.stringify(res);
  };
  async function api(method, path, body, csrf, extraHeaders) {
    const headers = Object.assign({}, extraHeaders || {});
    if (csrf) headers['X-CSRF-Token'] = csrf;
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const r = await fetch(path, {
      method,
      credentials: 'same-origin',
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const text = await r.text();
    let json = null;
    try { json = JSON.parse(text); } catch {}
    return { status: r.status, json, text };
  }

  // A. Verify empty DB requires bootstrap setup, then create account
  const s0 = await api('GET', '/api/v1/session');
  if (s0.status !== 200 || !s0.json || s0.json.state !== 'setup_required') return fail('session_init', s0.status, s0.text);
  res.initialState = s0.json.state;

  const setup = await api('POST', '/api/v1/setup/account', {
    username: %q,
    password: %q,
    bootstrapSecret: %q
  }, s0.json.csrfToken);
  if (setup.status !== 201) return fail('bootstrap_setup', setup.status, setup.text);

  const s1 = await api('GET', '/api/v1/session');
  if (s1.status !== 200 || !s1.json || s1.json.state !== 'authenticated') return fail('session_auth', s1.status, s1.text);
  const csrf = s1.json.csrfToken;
  res.authenticated = true;

  // B. Denied case 1: missing CSRF token must be rejected with 403
  const noCsrf = await api('POST', '/api/v1/programs', { name: 'Should Fail' }, '');
  res.noCsrfStatus = noCsrf.status;

  // C. Create Program -> Target -> Scope Version
  const prog = await api('POST', '/api/v1/programs', {
    name: 'M15 Browser Demo Program',
    description: 'Inert local browser E2E program',
    referenceUrl: 'https://example.test/policy',
    rulesText: 'Authorized scope only.'
  }, csrf);
  if (prog.status !== 201) return fail('create_program', prog.status, prog.text);
  const programId = prog.json.id;
  res.programId = programId;

  const target = await api('POST', '/api/v1/programs/' + programId + '/targets', {
    kind: 'hostname',
    value: 'app.example.test'
  }, csrf);
  if (target.status !== 201) return fail('create_target', target.status, target.text);
  const targetId = target.json.id;

  const scope = await api('POST', '/api/v1/programs/' + programId + '/scope-versions', {
    rulesVersionId: prog.json.rulesVersionId,
    rules: [{ kind: 'domain', exclude: false, value: 'app.example.test', ports: '443' }],
    reason: 'Initial authorized scope'
  }, csrf);
  if (scope.status !== 201) return fail('publish_scope', scope.status, scope.text);

  // D. Create Assessment -> Record Target Validation -> Ready -> Start
  const ass = await api('POST', '/api/v1/programs/' + programId + '/assessments', {
    name: 'M15 Browser E2E Assessment',
    description: 'End-to-end browser verification',
    targetIds: [targetId]
  }, csrf);
  if (ass.status !== 201) return fail('create_assessment', ass.status, ass.text);
  const assessmentId = ass.json.id;
  res.assessmentId = assessmentId;

  const tval = await api('POST', '/api/v1/assessments/' + assessmentId + '/target-validations', {
    attestationKind: 'standard',
    port: 443
  }, csrf);
  if (tval.status !== 201) return fail('target_validation', tval.status, tval.text);

  const readyRes = await api('POST', '/api/v1/assessments/' + assessmentId + '/ready', { reason: 'Ready for review' }, csrf);
  if (readyRes.status !== 200) return fail('assessment_ready', readyRes.status, readyRes.text);

  const startRes = await api('POST', '/api/v1/assessments/' + assessmentId + '/start', { reason: 'Start assessment' }, csrf);
  if (startRes.status !== 200) return fail('assessment_start', startRes.status, startRes.text);
  res.assessmentStatus = startRes.json.status;

  // E. Create Candidate Finding -> Submit -> Review Outcome -> Denied Verify (no evidence)
  const unrelatedFinding = await api('POST', '/api/v1/assessments/' + assessmentId + '/findings', {
    title: 'Unrelated fixture', vulnerabilityClass: 'bola', canonicalTarget: 'unrelated.example.test'
  }, csrf);
  if (unrelatedFinding.status !== 422) return fail('finding_target_not_in_assessment', unrelatedFinding.status, unrelatedFinding.text);
  const finding = await api('POST', '/api/v1/assessments/' + assessmentId + '/findings', {
    title: 'Missing authorization on invoice export',
    vulnerabilityClass: 'bola',
    canonicalTarget: 'app.example.test',
    description: 'Candidate finding for M15 browser verification'
  }, csrf);
  if (finding.status !== 201) return fail('create_finding', finding.status, finding.text);
  const findingId = finding.json.id;

  // A client-supplied asset id must be bound to this assessment; an unknown or
  // foreign asset is a not-found, never a finding on another assessment.
  const foreignAssetFinding = await api('POST', '/api/v1/assessments/' + assessmentId + '/findings', {
    title: 'Foreign asset fixture', vulnerabilityClass: 'bola',
    assetId: '01950000-0000-7000-8000-000000000999'
  }, csrf);
  if (foreignAssetFinding.status !== 404 || ((foreignAssetFinding.json || {}).error || {}).code !== 'not_found') {
    return fail('finding_asset_must_bind_to_assessment', foreignAssetFinding.status, foreignAssetFinding.text);
  }

  const sub = await api('POST', '/api/v1/findings/' + findingId + '/submit-for-review', { reason: 'Ready for human triage' }, csrf);
  if (sub.status !== 200) return fail('submit_finding', sub.status, sub.text);

  const rev = await api('POST', '/api/v1/findings/' + findingId + '/review-outcome', {
    outcome: 'awaiting_human_verification',
    reason: 'Needs intact evidence before verify'
  }, csrf);
  if (rev.status !== 200) return fail('review_outcome', rev.status, rev.text);

  const markerReview = await api('POST', '/api/v1/findings/' + findingId + '/validations', {
    kind: 'manual_review', result: 'reproduced', expectedMarker: 'inert fixture', evidenceIds: []
  }, csrf);
  if (markerReview.status !== 201 || !markerReview.json.isRecommendation || markerReview.json.result !== 'inconclusive') {
    return fail('marker_review_is_non_authoritative', markerReview.status, markerReview.text);
  }

  const evidencePath = '/api/v1/assessments/' + assessmentId + '/evidence';
  const noCsrfUpload = await api('POST', evidencePath, { content: 'inert fixture' }, '');
  if (noCsrfUpload.status !== 403) return fail('upload_requires_csrf', noCsrfUpload.status, noCsrfUpload.text);
  const evidence = await api('POST', evidencePath, { content: 'An inert fixture for a human evidence review.' }, csrf);
  if (evidence.status !== 201 || evidence.json.origin !== 'human_entered' || evidence.json.redactionState !== 'redacted') {
    return fail('save_evidence', evidence.status, evidence.text);
  }
  const evidenceId = evidence.json.id;
  const check = await api('POST', '/api/v1/evidence/' + evidenceId + '/integrity-checks', undefined, csrf);
  if (check.status !== 201 || check.json.result !== 'match') return fail('check_evidence', check.status, check.text);
  const match = await api('POST', '/api/v1/findings/' + findingId + '/validations', {
    expectedMarker: 'inert fixture', evidenceIds: [evidenceId]
  }, csrf);
  if (match.status !== 201 || !match.json.isRecommendation || match.json.result !== 'reproduced') {
    return fail('marker_match_is_recommendation', match.status, match.text);
  }
  const denyRecommendation = await api('POST', '/api/v1/findings/' + findingId + '/verify', {
    validationId: match.json.id, evidenceIds: [evidenceId], notes: 'Recommendation is insufficient'
  }, csrf);
  if (denyRecommendation.status !== 409) return fail('recommendation_cannot_verify', denyRecommendation.status, denyRecommendation.text);

  const importPath = '/api/v1/assessments/' + assessmentId + '/observations/import';
  const foreignImport = await api('POST', importPath, {
    rootDomain: 'unregistered.example.test', hosts: ['one.unregistered.example.test']
  }, csrf);
  if (foreignImport.status !== 403) return fail('import_requires_assessment_root', foreignImport.status, foreignImport.text);
  const imported = await api('POST', importPath, {
    rootDomain: 'app.example.test', hosts: ['one.app.example.test', 'one.app.example.test']
  }, csrf);
  if (imported.status !== 201 || imported.json.observations !== 1) return fail('save_observations', imported.status, imported.text);
  const assets = await api('GET', '/api/v1/programs/' + programId + '/assets');
  if (assets.status !== 200 || !assets.json.items.some(a => a.canonicalValue === 'one.app.example.test' && a.scopeDecision === 'unevaluated')) {
    return fail('import_is_observation_only', assets.status, assets.text);
  }

  // Denied case 2: Verify without valid validation/evidence must be rejected
  const denyVerify = await api('POST', '/api/v1/findings/' + findingId + '/verify', {
    validationId: '01950000-0000-7000-8000-000000000999',
    evidenceIds: [],
    notes: 'Should fail without evidence'
  }, csrf);
  res.denyVerifyStatus = denyVerify.status;
  res.denyVerifyCode = denyVerify.json && denyVerify.json.error ? denyVerify.json.error.code : '';

  // Denied case 3: Unverified finding in confirmed report section must be rejected
  const denyDraft = await api('POST', '/api/v1/assessments/' + assessmentId + '/reports', {
    title: 'Invalid Confirmed Report'
  }, csrf, { 'Idempotency-Key': 'm15-deny-confirmed-00000001' });
  if (denyDraft.status !== 201) return fail('deny_report_draft', denyDraft.status, denyDraft.text);
  const denyReport = await api('PUT', '/api/v1/reports/' + denyDraft.json.id + '/findings', {
    findings: [{ findingId: findingId, section: 'confirmed' }]
  }, csrf);
  res.denyConfirmedReportStatus = denyReport.status;
  res.denyConfirmedReportCode = denyReport.json && denyReport.json.error ? denyReport.json.error.code : '';

  const manual = await api('POST', '/api/v1/findings/' + findingId + '/validations', {
    kind: 'manual_review', result: 'reproduced', evidenceIds: [evidenceId], notes: 'Human review of inert fixture'
  }, csrf);
  if (manual.status !== 201 || manual.json.isRecommendation) return fail('record_human_review', manual.status, manual.text);
  const humanVerified = await api('POST', '/api/v1/findings/' + findingId + '/verify', {
    validationId: manual.json.id, evidenceIds: [evidenceId], notes: 'Human review confirmed the fixture'
  }, csrf);
  if (humanVerified.status !== 200 || humanVerified.json.status !== 'verified') return fail('human_verify', humanVerified.status, humanVerified.text);

  // F. Create Draft Report -> Generate -> Finalize -> Download Markdown
  const rep = await api('POST', '/api/v1/assessments/' + assessmentId + '/reports', {
    title: 'M15 Browser E2E Report'
  }, csrf, { 'Idempotency-Key': 'm15-valid-report-00000001' });
  if (rep.status !== 201) return fail('create_report', rep.status, rep.text);
  const reportId = rep.json.id;
  res.reportId = reportId;

  const gen = await api('POST', '/api/v1/reports/' + reportId + '/generate', { reason: 'Generate redacted report' }, csrf);
  if (gen.status !== 200) return fail('generate_report', gen.status, gen.text);

  const fin = await api('POST', '/api/v1/reports/' + reportId + '/finalize', { reason: 'Human finalize' }, csrf);
  if (fin.status !== 200) return fail('finalize_report', fin.status, fin.text);
  res.reportState = fin.json.state;

  const md = await api('GET', '/api/v1/reports/' + reportId + '/content');
  if (md.status !== 200) return fail('download_report', md.status, md.text);
  res.markdownHasTitle = md.text.includes('M15 Browser E2E Report') && md.text.includes(evidenceId);
  res.markdownBytes = md.text.length;

  document.getElementById('out').textContent = JSON.stringify(res);
})();
</script>`, username, goodPass, bootstrapSecret)

	harnessSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/e2e.html" {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				_, _ = io.WriteString(w, harnessHTML)
				return
			}
			proxy.ServeHTTP(w, r)
		}),
	}
	go func() { _ = harnessSrv.Serve(harnessLn) }()
	t.Cleanup(func() { _ = harnessSrv.Close() })

	out := dumpDOM(t, harnessOrigin+"/e2e.html", "")
	if out["error"] != nil {
		t.Fatalf("M15 browser E2E step failed: %#v\napi logs:\n%s\nnext logs:\n%s", out["error"], api.logs.String(), nextLogs.String())
	}
	if out["initialState"] != "setup_required" {
		t.Fatalf("initialState = %v, want setup_required", out["initialState"])
	}
	if out["authenticated"] != true {
		t.Fatalf("authenticated = %v, want true", out["authenticated"])
	}
	if out["noCsrfStatus"] != float64(http.StatusForbidden) {
		t.Fatalf("missing CSRF status = %v, want 403", out["noCsrfStatus"])
	}
	if out["assessmentStatus"] != "running" {
		t.Fatalf("assessmentStatus = %v, want running", out["assessmentStatus"])
	}
	if out["denyVerifyStatus"] != float64(http.StatusConflict) || out["denyVerifyCode"] != "conflict_state" {
		t.Fatalf("denyVerify = (%v, %v), want (409, conflict_state)", out["denyVerifyStatus"], out["denyVerifyCode"])
	}
	if out["denyConfirmedReportStatus"] != float64(http.StatusConflict) || out["denyConfirmedReportCode"] != "finding_not_verified" {
		t.Fatalf("denyConfirmedReport = (%v, %v), want (409, finding_not_verified)", out["denyConfirmedReportStatus"], out["denyConfirmedReportCode"])
	}
	if out["reportState"] != "final" || out["markdownHasTitle"] != true {
		t.Fatalf("report export failed: state=%v hasTitle=%v bytes=%v", out["reportState"], out["markdownHasTitle"], out["markdownBytes"])
	}

	// 4. Verify report and audit records persisted in PostgreSQL.
	pool := c.Pool(t, persistence.RoleAPI, 2)
	reportID, _ := out["reportId"].(string)
	var dbState, dbSHA string
	if err := pool.QueryRow(context.Background(), `SELECT state, COALESCE(encode(sha256, 'hex'), '') FROM reports WHERE id = $1`, reportID).Scan(&dbState, &dbSHA); err != nil {
		t.Fatalf("query persisted report: %v", err)
	}
	if dbState != "final" || dbSHA == "" {
		t.Fatalf("persisted report state=%q sha256=%q, want final + non-empty digest", dbState, dbSHA)
	}

	var auditCount int
	if err := pool.QueryRow(context.Background(), `SELECT count(*) FROM audit_events`).Scan(&auditCount); err != nil {
		t.Fatalf("query audit_events: %v", err)
	}
	if auditCount < 5 {
		t.Fatalf("audit_events count = %d, expected >= 5 persisted audit records", auditCount)
	}
	t.Logf("M15 real browser E2E PASSED: report=%s state=%s sha256=%s audit_events=%d markdown_bytes=%v",
		reportID, dbState, dbSHA[:12], auditCount, out["markdownBytes"])
}
