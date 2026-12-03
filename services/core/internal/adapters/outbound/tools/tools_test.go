package tools_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/tools"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/actor"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/approval"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/operation"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/scope"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

func writeFakeBinary(t *testing.T, content []byte) (string, string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "inert-tool")
	if err := os.WriteFile(p, content, 0o755); err != nil {
		t.Fatalf("write fake binary: %v", err)
	}
	sum := sha256.Sum256(content)
	return p, hex.EncodeToString(sum[:])
}

func sampleManifest(binPath, binSHA string) tools.Manifest {
	return tools.Manifest{
		ToolKey:                       "inert-fixture",
		Version:                       "1.0.0",
		Source:                        "local-fixture",
		BinaryPath:                    binPath,
		BinarySHA256:                  binSHA,
		StaticallyLinked:              true,
		SupportsDoubleDash:            true,
		UpdateCheckDisabled:           true,
		TelemetryDisabled:             true,
		CallbackDisabled:              true,
		SecretDelivery:                tools.SecretDeliveryProtectedFile,
		SandboxSecretDeliveryVerified: true,
		SecretFlag:                    "-auth-file",
		Destinations: tools.DestinationPolicy{
			Declared:       true,
			TargetAllowed:  true,
			PassiveSources: []string{"crtsh.test"},
		},
		Operations: map[string]tools.OperationSpec{
			"passive_enum": {
				Kind:       "passive_enum",
				Category:   operation.CategoryPassiveRecon,
				FixedFlags: []string{"-duc", "-silent", "-json"},
				Idempotent: true,
				Parameters: map[string]tools.ParameterSpec{
					"host":    {Type: tools.ParamHost, Flag: "-d", Required: true},
					"port":    {Type: tools.ParamPort, Flag: "-p"},
					"mode":    {Type: tools.ParamEnum, Flag: "-m", Enum: []string{"fast", "deep"}},
					"threads": {Type: tools.ParamIntRange, Flag: "-t", Min: 1, Max: 10},
					"out":     {Type: tools.ParamJobPath, Flag: "-o"},
					"tpl":     {Type: tools.ParamPinnedID, Flag: "-id", AllowIDs: []string{"tpl-safe-1"}},
				},
			},
			"auth_probe": {
				Kind:         "auth_probe",
				Category:     operation.CategorySafeReplay,
				FixedFlags:   []string{"-json"},
				Idempotent:   true,
				NeedsSecrets: true,
				Parameters: map[string]tools.ParameterSpec{
					"host": {Type: tools.ParamHost, Flag: "-u", Required: true},
				},
			},
		},
	}
}

func TestRegistryKeepsAnIndependentManifestSnapshot(t *testing.T) {
	path, hash := writeFakeBinary(t, []byte("inert fixture"))
	m := sampleManifest(path, hash)
	want, err := m.Digest()
	if err != nil {
		t.Fatal(err)
	}
	registry, err := tools.NewRegistry(m)
	if err != nil {
		t.Fatal(err)
	}
	mutate := func(m tools.Manifest, op tools.OperationSpec) {
		m.Destinations.PassiveSources[0] = "changed.test"
		op.FixedFlags[0] = "-changed"
		op.Parameters["mode"].Enum[0] = "changed"
		op.Parameters["tpl"].AllowIDs[0] = "changed"
		delete(op.Parameters, "host")
		delete(m.Operations, "auth_probe")
	}
	assertSnapshot := func() (tools.Manifest, tools.OperationSpec) {
		t.Helper()
		got, op, digest, err := registry.Lookup(m.ToolKey, "passive_enum")
		if err != nil {
			t.Fatal(err)
		}
		actual, err := got.Digest()
		if err != nil || digest != want || actual != want {
			t.Fatalf("registry snapshot changed: stored=%x actual=%x want=%x err=%v", digest, actual, want, err)
		}
		return got, op
	}
	mutate(m, m.Operations["passive_enum"])
	got, op := assertSnapshot()
	mutate(got, op)
	assertSnapshot()
}

func TestManifestValidationDigestAndDeclaredDestinations(t *testing.T) {
	binPath, binSHA := writeFakeBinary(t, []byte("inert-fixture-binary-v1"))
	valid := sampleManifest(binPath, binSHA)
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid manifest rejected: %v", err)
	}

	// Missing destination declaration, updates/telemetry/callbacks enabled, unverified secret delivery,
	// non-absolute binary path, Host header param, non-static without runtime pin -> all refused.
	badCases := []struct {
		name   string
		mutate func(*tools.Manifest)
	}{
		{"missing_destinations_declared", func(m *tools.Manifest) { m.Destinations.Declared = false }},
		{"updates_enabled", func(m *tools.Manifest) { m.UpdateCheckDisabled = false }},
		{"telemetry_enabled", func(m *tools.Manifest) { m.TelemetryDisabled = false }},
		{"callbacks_enabled", func(m *tools.Manifest) { m.CallbackDisabled = false }},
		{"update_server_listed", func(m *tools.Manifest) { m.Destinations.UpdateServers = []string{"updates.vendor.test"} }},
		{"callback_listed", func(m *tools.Manifest) { m.Destinations.CallbackServices = []string{"oast.test"} }},
		{"unverified_secret_delivery", func(m *tools.Manifest) { m.SandboxSecretDeliveryVerified = false }},
		{"relative_binary_path", func(m *tools.Manifest) { m.BinaryPath = "bin/tool" }},
		{"bad_sha256", func(m *tools.Manifest) { m.BinarySHA256 = "not-a-sha" }},
		{"non_static_without_tree_pin", func(m *tools.Manifest) { m.StaticallyLinked = false; m.RuntimeTreeSHA256 = "" }},
		{"host_header_override_param", func(m *tools.Manifest) {
			op := m.Operations["passive_enum"]
			op.Parameters["host_header"] = tools.ParameterSpec{Type: tools.ParamHost, Flag: "-host"}
			m.Operations["passive_enum"] = op
		}},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			m := sampleManifest(binPath, binSHA)
			tc.mutate(&m)
			if err := m.Validate(); err == nil {
				t.Fatalf("expected invalid manifest %s to be rejected", tc.name)
			}
		})
	}

	reg, err := tools.NewRegistry(valid)
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	// Unknown tool & unknown operation denied (TD-M2-04).
	if _, err := reg.BuildOperation(tools.BuildOperationInput{
		AssessmentID: "a1", ToolKey: "unknown-tool", Kind: "passive_enum", Target: "app.test", Port: 443,
		Destinations: []string{"app.test:443"}, Limits: operation.Limits{MaxConcurrency: 1, MaxDuration: time.Minute, RequestsPerMinute: 10},
	}); !errors.Is(err, tools.ErrUnknownTool) {
		t.Fatalf("unknown tool = %v, want ErrUnknownTool", err)
	}
	if _, err := reg.BuildOperation(tools.BuildOperationInput{
		AssessmentID: "a1", ToolKey: "inert-fixture", Kind: "unknown_op", Target: "app.test", Port: 443,
		Destinations: []string{"app.test:443"}, Limits: operation.Limits{MaxConcurrency: 1, MaxDuration: time.Minute, RequestsPerMinute: 10},
	}); !errors.Is(err, tools.ErrUnknownOperation) {
		t.Fatalf("unknown op = %v, want ErrUnknownOperation", err)
	}

	// Undeclared destination refused (TD-M2-03 Part B, S1.5).
	if _, err := reg.BuildOperation(tools.BuildOperationInput{
		AssessmentID: "a1", ToolKey: "inert-fixture", Kind: "passive_enum", Target: "app.test", Port: 443,
		Destinations: []string{"app.test:443", "undeclared.evil.test:443"},
		Limits:       operation.Limits{MaxConcurrency: 1, MaxDuration: time.Minute, RequestsPerMinute: 10},
	}); !errors.Is(err, tools.ErrUndeclaredDestination) {
		t.Fatalf("undeclared destination = %v, want ErrUndeclaredDestination", err)
	}

	// Valid BuildOperation gets category and digest strictly from trusted manifest;
	// changing the manifest changes Digest() and operation.Hash() (TD-M2-04).
	op1, err := reg.BuildOperation(tools.BuildOperationInput{
		AssessmentID: "a1", ToolKey: "inert-fixture", Kind: "passive_enum", Target: "app.test", Port: 443,
		Params:       map[string]string{"host": "app.test"},
		Destinations: []string{"app.test:443", "crtsh.test:443"},
		Limits:       operation.Limits{MaxConcurrency: 1, MaxDuration: time.Minute, RequestsPerMinute: 10},
	})
	if err != nil {
		t.Fatalf("BuildOperation valid: %v", err)
	}
	if op1.Category() != operation.CategoryPassiveRecon {
		t.Fatalf("category = %s, want passive_recon from manifest", op1.Category())
	}

	changed := sampleManifest(binPath, binSHA)
	changed.Version = "1.0.1"
	reg2, err := tools.NewRegistry(changed)
	if err != nil {
		t.Fatalf("NewRegistry(changed): %v", err)
	}
	op2, err := reg2.BuildOperation(tools.BuildOperationInput{
		AssessmentID: "a1", ToolKey: "inert-fixture", Kind: "passive_enum", Target: "app.test", Port: 443,
		Params:       map[string]string{"host": "app.test"},
		Destinations: []string{"app.test:443", "crtsh.test:443"},
		Limits:       operation.Limits{MaxConcurrency: 1, MaxDuration: time.Minute, RequestsPerMinute: 10},
	})
	if err != nil {
		t.Fatalf("BuildOperation changed: %v", err)
	}
	if op1.ManifestDigest() == op2.ManifestDigest() || op1.Hash() == op2.Hash() {
		t.Fatalf("changed manifest did not change ManifestDigest/OperationHash")
	}
}

func TestS14InvocationHygieneOptionInjectionAndSecretDelivery(t *testing.T) {
	binPath, binSHA := writeFakeBinary(t, []byte("inert-fixture-binary-v1"))
	reg, err := tools.NewRegistry(sampleManifest(binPath, binSHA))
	if err != nil {
		t.Fatal(err)
	}
	jobDir := t.TempDir()

	// 1. S1.4 option-injection & path-escape corpus: EVERY case must be rejected.
	injections := []struct {
		name   string
		params map[string]string
		want   error
	}{
		{"leading_dash_config", map[string]string{"host": "-config /etc/passwd"}, tools.ErrOptionInjection},
		{"double_dash_output", map[string]string{"host": "--output=/x"}, tools.ErrOptionInjection},
		{"leading_dash_iL", map[string]string{"host": "-iL /etc/passwd"}, tools.ErrOptionInjection},
		{"at_file", map[string]string{"host": "@/etc/passwd"}, tools.ErrOptionInjection},
		{"file_keyword", map[string]string{"host": "file:/etc/passwd"}, tools.ErrOptionInjection},
		{"crlf_injection", map[string]string{"host": "app.test\r\nX-Evil: 1"}, tools.ErrOptionInjection},
		{"nul_byte", map[string]string{"host": "app.test\x00"}, tools.ErrOptionInjection},
		{"host_header_override", map[string]string{"host": "Host: 169.254.169.254"}, tools.ErrHostOverrideParam},
		{"path_escape_parent", map[string]string{"host": "app.test", "out": "../escape.jsonl"}, tools.ErrPathEscape},
		{"path_escape_abs", map[string]string{"host": "app.test", "out": "/etc/passwd"}, tools.ErrPathEscape},
		{"unknown_param", map[string]string{"host": "app.test", "extra": "x"}, tools.ErrInvalidParameter},
		{"bad_enum", map[string]string{"host": "app.test", "mode": "aggressive"}, tools.ErrInvalidParameter},
		{"bad_int_range", map[string]string{"host": "app.test", "threads": "99"}, tools.ErrInvalidParameter},
		{"unpinned_id", map[string]string{"host": "app.test", "tpl": "cve-evil"}, tools.ErrInvalidParameter},
	}
	for _, tc := range injections {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := reg.PrepareInvocation(tools.InvocationInput{
				ToolKey: "inert-fixture", Kind: "passive_enum", JobDir: jobDir, Params: tc.params,
			}); !errors.Is(err, tc.want) {
				t.Fatalf("%s: got %v, want %v", tc.name, err, tc.want)
			}
		})
	}

	// 2. Inherited proxy variables from host env must NOT leak into safe env.
	t.Setenv("HTTP_PROXY", "http://evil-inherited.test:3128")
	t.Setenv("HTTPS_PROXY", "http://evil-inherited.test:3128")
	inv, err := reg.PrepareInvocation(tools.InvocationInput{
		ToolKey: "inert-fixture", Kind: "passive_enum", JobDir: jobDir,
		Params: map[string]string{"host": "app.test", "port": "443", "mode": "fast", "threads": "2", "out": "res.jsonl", "tpl": "tpl-safe-1"},
	})
	if err != nil {
		t.Fatalf("valid PrepareInvocation: %v", err)
	}
	defer inv.Cleanup()
	for _, kv := range inv.Env {
		if strings.Contains(kv, "evil-inherited.test") {
			t.Fatalf("inherited proxy leaked into safe env: %q", kv)
		}
	}
	if !slices.Contains(inv.Env, "HOME="+jobDir) {
		t.Fatalf("HOME not pointed into jobDir: %v", inv.Env)
	}

	// 3. Secret delivery via 0600 protected file: raw secret NEVER in argv, redacted argv, or env;
	// file deleted by Cleanup (S1.4 rule 3, D-52, G-redact).
	rawSecret := "super-secret-token-xyz-98765"
	authInv, err := reg.PrepareInvocation(tools.InvocationInput{
		ToolKey: "inert-fixture", Kind: "auth_probe", JobDir: jobDir,
		Params:        map[string]string{"host": "app.test"},
		PlatformProxy: "http://127.0.0.1:18080",
		SecretPayload: []byte(rawSecret),
	})
	if err != nil {
		t.Fatalf("auth_probe PrepareInvocation: %v", err)
	}
	if err := tools.ScanForSecrets([]string{rawSecret}, authInv.Argv, authInv.RedactedArgv, authInv.Env); err != nil {
		t.Fatalf("raw secret leaked into argv/redacted/env: %v", err)
	}
	if !slices.Contains(authInv.RedactedArgv, "[REDACTED_SECRET_FILE]") {
		t.Fatalf("RedactedArgv missing [REDACTED_SECRET_FILE]: %v", authInv.RedactedArgv)
	}
	fi, err := os.Stat(authInv.SecretFile)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("secret file stat = (%v, %v), want mode 0600", fi, err)
	}
	if err := authInv.Cleanup(); err != nil {
		t.Fatalf("secret file Cleanup: %v", err)
	}
	if _, err := os.Stat(authInv.SecretFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("secret file survived Cleanup: %v", err)
	}
}

func TestExactBytesVerificationAndPostHashSwapDetection(t *testing.T) {
	origBytes := []byte("verified-exact-bytes-payload-v1")
	binPath, binSHA := writeFakeBinary(t, origBytes)

	vb, err := tools.ReadAndVerifyBinary(binPath, binSHA)
	if err != nil {
		t.Fatalf("ReadAndVerifyBinary valid: %v", err)
	}
	if string(vb.Bytes) != string(origBytes) {
		t.Fatalf("verified bytes mismatch")
	}

	// Wrong digest rejected.
	if _, err := tools.ReadAndVerifyBinary(binPath, strings.Repeat("0", 64)); !errors.Is(err, tools.ErrBinaryDigestMismatch) {
		t.Fatalf("wrong digest = %v, want ErrBinaryDigestMismatch", err)
	}

	// Symlink rejected.
	sym := filepath.Join(t.TempDir(), "sym-tool")
	if err := os.Symlink(binPath, sym); err != nil {
		t.Fatal(err)
	}
	if _, err := tools.ReadAndVerifyBinary(sym, binSHA); !errors.Is(err, tools.ErrBinaryNotRegular) {
		t.Fatalf("symlink = %v, want ErrBinaryNotRegular", err)
	}

	// Post-hash in-place overwrite & rename swap: already-read vb.Bytes stay immutable,
	// while re-reading the swapped file fails closed.
	if err := os.WriteFile(binPath, []byte("tampered-in-place"), 0o755); err != nil {
		t.Fatal(err)
	}
	if string(vb.Bytes) != string(origBytes) {
		t.Fatalf("in-memory verified bytes mutated after disk overwrite")
	}
	if _, err := tools.ReadAndVerifyBinary(binPath, binSHA); !errors.Is(err, tools.ErrBinaryDigestMismatch) {
		t.Fatalf("overwritten binary = %v, want ErrBinaryDigestMismatch", err)
	}
}

func TestJSONLHostileOutputCorpus(t *testing.T) {
	type record struct {
		Host string `json:"host"`
		Port int    `json:"port,omitempty"`
	}
	limits := tools.JSONLLimits{MaxLineBytes: 128, MaxRecords: 3, MaxTotalBytes: 256, MaxDepth: 4}

	// Valid corpus.
	validIn := "{\"host\":\"a.test\",\"port\":443}\n\n{\"host\":\"b.test\"}\n"
	recs, err := tools.ParseJSONL[record](strings.NewReader(validIn), limits)
	if err != nil || len(recs) != 2 || recs[0].Host != "a.test" || recs[1].Host != "b.test" {
		t.Fatalf("valid JSONL = (%+v, %v)", recs, err)
	}

	hostile := []struct {
		name  string
		input string
		want  error
	}{
		{"oversized_line", "{\"host\":\"" + strings.Repeat("a", 200) + "\"}\n", tools.ErrJSONLLineTooLong},
		{"too_many_records", "{\"host\":\"1\"}\n{\"host\":\"2\"}\n{\"host\":\"3\"}\n{\"host\":\"4\"}\n", tools.ErrJSONLTooManyRecords},
		{"total_too_large", strings.Repeat("{\"host\":\""+strings.Repeat("x", 80)+"\"}\n", 4), tools.ErrJSONLTotalTooLarge},
		{"deep_nesting_bomb", "{\"a\":{\"b\":{\"c\":{\"d\":{\"e\":1}}}}}\n", tools.ErrJSONLDepthExceeded},
		{"unknown_field", "{\"host\":\"a.test\",\"unexpected\":true}\n", tools.ErrJSONLMalformed},
		{"duplicate_key", "{\"host\":\"a.test\",\"host\":\"evil.test\"}\n", tools.ErrJSONLDuplicateKey},
		{"trailing_garbage", "{\"host\":\"a.test\"}{\"host\":\"b.test\"}\n", tools.ErrJSONLMalformed},
		{"non_object_array", "[1,2,3]\n", tools.ErrJSONLMalformed},
		{"nul_byte", "{\"host\":\"a\x00b\"}\n", tools.ErrJSONLMalformed},
		{"invalid_utf8", "{\"host\":\"\xff\xfe\"}\n", tools.ErrJSONLMalformed},
		{"truncated_json", "{\"host\":\"a.test\"\n", tools.ErrJSONLMalformed},
	}
	for _, tc := range hostile {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := tools.ParseJSONL[record](strings.NewReader(tc.input), limits); !errors.Is(err, tc.want) {
				t.Fatalf("hostile %s: got %v, want %v", tc.name, err, tc.want)
			}
		})
	}
}

type fakeSandboxRunner struct {
	starts atomic.Int32
}

func (f *fakeSandboxRunner) Preflight(context.Context, outbound.LaunchSpec) error { return nil }
func (f *fakeSandboxRunner) Start(context.Context, outbound.LaunchSpec) (outbound.Process, error) {
	f.starts.Add(1)
	return fakeProc{}, nil
}
func (f *fakeSandboxRunner) Terminate(context.Context, string, string) (bool, error) {
	return true, nil
}

type fakeProc struct{}

func (fakeProc) Ref() string { return "fake-proc-ref" }
func (fakeProc) Done() <-chan outbound.ProcessExit {
	ch := make(chan outbound.ProcessExit, 1)
	ch <- outbound.ProcessExit{Code: 0}
	return ch
}
func (fakeProc) Stop(context.Context) error { return nil }

func TestLauncherPreLaunchAuthorizationE3AndApprovalGate(t *testing.T) {
	binPath, binSHA := writeFakeBinary(t, []byte("inert-fixture-binary-v1"))
	m := sampleManifest(binPath, binSHA)
	reg, err := tools.NewRegistry(m)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 3, 2, 0, 0, 0, time.UTC)
	rule, err := scope.NewRule(scope.KindDomain, false, "app.test", "", scope.DefaultPrefixMin())
	if err != nil {
		t.Fatal(err)
	}
	polState := scope.PolicyState{ScopeVersionID: "00000000-0000-4000-8000-000000000001", PolicySnapshot: sha256.Sum256([]byte("p"))}
	valState := scope.ValidationState{ID: "00000000-0000-4000-8000-000000000002", Current: true}
	jobID := "00000000-0000-4000-8000-000000000010"
	otherJob := "00000000-0000-4000-8000-000000000099"

	passiveOp, err := reg.BuildOperation(tools.BuildOperationInput{
		AssessmentID: "a1", ToolKey: "inert-fixture", Kind: "passive_enum", Target: "app.test", Port: 443,
		Params:       map[string]string{"host": "app.test"},
		Destinations: []string{"app.test:443"},
		Limits:       operation.Limits{MaxConcurrency: 1, MaxDuration: time.Minute, RequestsPerMinute: 10},
	})
	if err != nil {
		t.Fatal(err)
	}
	decideAt := func(pt scope.Point, op operation.Operation, j string, appr *approval.Approval) scope.Verdict {
		return scope.Decide(scope.DecisionInput{
			Point: pt, DecisionID: "00000000-0000-4000-8000-000000000055", Now: now,
			Operation: op, Rules: scope.RuleSet{rule}, Policy: polState, Validation: valState,
			Job: approval.JobID(j), Approval: appr, PreviousTreeConfirmed: true,
		})
	}

	e3Pass := decideAt(scope.PointE3, passiveOp, jobID, nil)
	if e3Pass.Outcome != scope.OutcomeAllow {
		t.Fatalf("E3 passive decide = %+v", e3Pass)
	}
	e2Pass := decideAt(scope.PointE2, passiveOp, jobID, nil)
	otherOp, err := reg.BuildOperation(tools.BuildOperationInput{
		AssessmentID: "a1", ToolKey: "inert-fixture", Kind: "passive_enum", Target: "app.test", Port: 443,
		Params:       map[string]string{"host": "app.test", "mode": "deep"},
		Destinations: []string{"app.test:443"},
		Limits:       operation.Limits{MaxConcurrency: 1, MaxDuration: time.Minute, RequestsPerMinute: 10},
	})
	if err != nil {
		t.Fatal(err)
	}
	e3OtherOp := decideAt(scope.PointE3, otherOp, jobID, nil)
	if e3OtherOp.Outcome != scope.OutcomeAllow {
		t.Fatalf("E3 otherOp decide = %+v", e3OtherOp)
	}
	e3OtherJob := decideAt(scope.PointE3, passiveOp, otherJob, nil)

	// 1. Valid passive E3 launch succeeds.
	runner := &fakeSandboxRunner{}
	launcher := &tools.Launcher{Registry: reg, Runner: runner, Now: func() time.Time { return now }}
	res, err := launcher.Launch(context.Background(), tools.LaunchRequest{
		LaunchSpec: outbound.LaunchSpec{
			JobID: jobID, AttemptID: "att-1", OperationDigest: passiveOp.Hash(),
			Operation: passiveOp, Authorized: e3Pass.Authorized,
		},
		JobDir: t.TempDir(),
	})
	if err != nil || runner.starts.Load() != 1 || res.Binary.SHA256 != binSHA {
		t.Fatalf("valid passive Launch = (%+v, %v, starts=%d)", res, err, runner.starts.Load())
	}
	_ = res.Invocation.Cleanup()

	// 2. TD-M2-10 denials: zero, expired, E2 (not E3), wrong job, wrong op, changed digest -> 0 starts!
	denials := []struct {
		name string
		req  tools.LaunchRequest
		at   time.Time
		want error
	}{
		{"zero_auth", tools.LaunchRequest{
			LaunchSpec: outbound.LaunchSpec{JobID: jobID, OperationDigest: passiveOp.Hash(), Operation: passiveOp, Authorized: scope.AuthorizedOperation{}},
			JobDir:     t.TempDir(),
		}, now, scope.ErrZeroAuthorization},
		{"expired_auth", tools.LaunchRequest{
			LaunchSpec: outbound.LaunchSpec{JobID: jobID, OperationDigest: passiveOp.Hash(), Operation: passiveOp, Authorized: e3Pass.Authorized},
			JobDir:     t.TempDir(),
		}, now.Add(scope.AuthorizationTTL + time.Second), scope.ErrAuthorizationExpired},
		{"non_e3_point", tools.LaunchRequest{
			LaunchSpec: outbound.LaunchSpec{JobID: jobID, OperationDigest: passiveOp.Hash(), Operation: passiveOp, Authorized: e2Pass.Authorized},
			JobDir:     t.TempDir(),
		}, now, scope.ErrAuthorizationPoint},
		{"wrong_job", tools.LaunchRequest{
			LaunchSpec: outbound.LaunchSpec{JobID: jobID, OperationDigest: passiveOp.Hash(), Operation: passiveOp, Authorized: e3OtherJob.Authorized},
			JobDir:     t.TempDir(),
		}, now, scope.ErrAuthorizationMismatch},
		{"wrong_op", tools.LaunchRequest{
			LaunchSpec: outbound.LaunchSpec{JobID: jobID, OperationDigest: passiveOp.Hash(), Operation: passiveOp, Authorized: e3OtherOp.Authorized},
			JobDir:     t.TempDir(),
		}, now, scope.ErrAuthorizationMismatch},
		{"changed_digest", tools.LaunchRequest{
			LaunchSpec: outbound.LaunchSpec{JobID: jobID, OperationDigest: [32]byte{9}, Operation: passiveOp, Authorized: e3Pass.Authorized},
			JobDir:     t.TempDir(),
		}, now, tools.ErrManifestDigestChanged},
	}
	for _, tc := range denials {
		t.Run(tc.name, func(t *testing.T) {
			r := &fakeSandboxRunner{}
			l := &tools.Launcher{Registry: reg, Runner: r, Now: func() time.Time { return tc.at }}
			if _, err := l.Launch(context.Background(), tc.req); !errors.Is(err, tc.want) || r.starts.Load() != 0 {
				t.Fatalf("%s: got (err=%v, starts=%d), want (%v, 0)", tc.name, err, r.starts.Load(), tc.want)
			}
		})
	}

	// 3. Non-passive operation requires approval.AuthorizeLaunch in the same step (TD-M2-10).
	human, err := actor.New(actor.KindHuman, "00000000-0000-4000-8000-000000000077")
	if err != nil {
		t.Fatal(err)
	}
	probeOp, err := reg.BuildOperation(tools.BuildOperationInput{
		AssessmentID: "a1", ToolKey: "inert-fixture", Kind: "auth_probe", Target: "app.test", Port: 443,
		Params:       map[string]string{"host": "app.test"},
		Destinations: []string{"app.test:443"},
		Limits:       operation.Limits{MaxConcurrency: 1, MaxDuration: time.Minute, RequestsPerMinute: 10},
	})
	if err != nil {
		t.Fatal(err)
	}
	bind := approval.Binding{ScopeVersionID: polState.ScopeVersionID, ValidationID: valState.ID, PolicySnapshot: polState.PolicySnapshot}
	reqAppr, err := approval.Request("00000000-0000-4000-8000-000000000088", probeOp, human, bind, now.Add(-time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	appr, err := reqAppr.Approve(human, approval.Terms{ExpiresAt: now.Add(time.Hour), MaxUses: 2, MaxAttempts: 2}, now, approval.Ceilings{MaxUses: 5, MaxLifetime: 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	claimedAppr, _, err := appr.Claim(approval.JobID(jobID), 1, probeOp, bind, now)
	if err != nil {
		t.Fatal(err)
	}
	e3Probe := decideAt(scope.PointE3, probeOp, jobID, &claimedAppr)
	if e3Probe.Outcome != scope.OutcomeAllow {
		t.Fatalf("E3 probe decide = %+v", e3Probe)
	}

	rProbe := &fakeSandboxRunner{}
	// Missing durable approval recorder refused (0 starts).
	lNoRec := &tools.Launcher{Registry: reg, Runner: rProbe, Now: func() time.Time { return now }}
	if _, err := lNoRec.Launch(context.Background(), tools.LaunchRequest{
		LaunchSpec:            outbound.LaunchSpec{JobID: jobID, OperationDigest: probeOp.Hash(), Operation: probeOp, Authorized: e3Probe.Authorized},
		JobDir:                t.TempDir(),
		SecretPayload:         []byte("secret-value"),
		Approval:              &claimedAppr,
		ApprovalBinding:       bind,
		PreviousTreeConfirmed: true,
	}); !errors.Is(err, tools.ErrApprovalProofMissing) || rProbe.starts.Load() != 0 {
		t.Fatalf("missing approval recorder = (%v, starts=%d), want ErrApprovalProofMissing/0", err, rProbe.starts.Load())
	}

	// Failing durable approval recorder refused & cleans up secret file (0 starts).
	failDir := t.TempDir()
	lFailRec := &tools.Launcher{
		Registry: reg, Runner: rProbe, Now: func() time.Time { return now },
		RecordApprovalLaunch: func(context.Context, outbound.LaunchSpec, approval.Approval) error {
			return errors.New("db write failed")
		},
	}
	if _, err := lFailRec.Launch(context.Background(), tools.LaunchRequest{
		LaunchSpec:            outbound.LaunchSpec{JobID: jobID, OperationDigest: probeOp.Hash(), Operation: probeOp, Authorized: e3Probe.Authorized},
		JobDir:                failDir,
		SecretPayload:         []byte("secret-value-fail-rec"),
		Approval:              &claimedAppr,
		ApprovalBinding:       bind,
		PreviousTreeConfirmed: true,
	}); !errors.Is(err, tools.ErrApprovalRecordFailed) || rProbe.starts.Load() != 0 {
		t.Fatalf("failing approval recorder = (%v, starts=%d), want ErrApprovalRecordFailed/0", err, rProbe.starts.Load())
	}
	if entries, _ := os.ReadDir(failDir); len(entries) != 0 {
		t.Fatalf("secret file left behind after failed approval recording: %v", entries)
	}

	var recorded atomic.Int32
	lProbe := &tools.Launcher{
		Registry: reg, Runner: rProbe, Now: func() time.Time { return now },
		RecordApprovalLaunch: func(context.Context, outbound.LaunchSpec, approval.Approval) error {
			recorded.Add(1)
			return nil
		},
	}
	// Missing approval refused.
	if _, err := lProbe.Launch(context.Background(), tools.LaunchRequest{
		LaunchSpec:    outbound.LaunchSpec{JobID: jobID, OperationDigest: probeOp.Hash(), Operation: probeOp, Authorized: e3Probe.Authorized},
		JobDir:        t.TempDir(),
		SecretPayload: []byte("secret-value"),
	}); !errors.Is(err, tools.ErrApprovalRequired) || rProbe.starts.Load() != 0 {
		t.Fatalf("missing approval = (%v, starts=%d), want ErrApprovalRequired/0", err, rProbe.starts.Load())
	}
	// Valid approval passes AuthorizeLaunch + durable recording + secret hygiene + Runner.Start.
	probeRes, err := lProbe.Launch(context.Background(), tools.LaunchRequest{
		LaunchSpec:            outbound.LaunchSpec{JobID: jobID, OperationDigest: probeOp.Hash(), Operation: probeOp, Authorized: e3Probe.Authorized},
		JobDir:                t.TempDir(),
		SecretPayload:         []byte("secret-value-for-probe"),
		Approval:              &claimedAppr,
		ApprovalBinding:       bind,
		PreviousTreeConfirmed: true,
	})
	if err != nil || rProbe.starts.Load() != 1 || recorded.Load() != 1 || probeRes.Approval == nil {
		t.Fatalf("valid probe Launch = (%+v, %v, starts=%d, recorded=%d)", probeRes, err, rProbe.starts.Load(), recorded.Load())
	}
	if err := tools.ScanForSecrets([]string{"secret-value-for-probe"}, probeRes.RedactedArgv, probeRes.Invocation.Env); err != nil {
		t.Fatalf("secret leaked in probe launch: %v", err)
	}
	_ = probeRes.Invocation.Cleanup()

	// 4. Post-verification tampering of executable identity, invocation, operation, or job
	// MUST be refused before Runner.Start (0 starts, 0 approval records).
	tamperCases := []struct {
		name   string
		tamper func(*tools.DispatchBundle)
	}{
		{"executable_path", func(b *tools.DispatchBundle) { b.Binary.Path = "/tmp/evil-bin" }},
		{"executable_sha256", func(b *tools.DispatchBundle) { b.Binary.SHA256 = strings.Repeat("f", 64) }},
		{"executable_bytes", func(b *tools.DispatchBundle) { b.Binary.Bytes = []byte("swapped-bytes") }},
		{"invocation_argv", func(b *tools.DispatchBundle) { b.Invocation.Argv = append(b.Invocation.Argv, "--evil") }},
		{"invocation_env", func(b *tools.DispatchBundle) { b.Invocation.Env = append(b.Invocation.Env, "HTTP_PROXY=http://evil:3128") }},
		{"payload_nil", func(b *tools.DispatchBundle) { b.LaunchSpec.Payload = nil }},
		{"payload_bytes", func(b *tools.DispatchBundle) { b.LaunchSpec.Payload.Executable = []byte("swapped-payload-bytes") }},
		{"payload_argv", func(b *tools.DispatchBundle) { b.LaunchSpec.Payload.Argv = append(b.LaunchSpec.Payload.Argv, "--evil") }},
		{"payload_env", func(b *tools.DispatchBundle) { b.LaunchSpec.Payload.Env = append(b.LaunchSpec.Payload.Env, "HTTP_PROXY=http://evil:3128") }},
		{"operation_mutated", func(b *tools.DispatchBundle) { b.LaunchSpec.Operation = otherOp }},
		{"job_mutated", func(b *tools.DispatchBundle) { b.LaunchSpec.JobID = otherJob }},
	}
	for _, tc := range tamperCases {
		t.Run("post_verify_tamper_"+tc.name, func(t *testing.T) {
			r := &fakeSandboxRunner{}
			var recCount atomic.Int32
			l := &tools.Launcher{
				Registry:           reg,
				Runner:             r,
				BeforeDispatchHook: tc.tamper,
				RecordApprovalLaunch: func(context.Context, outbound.LaunchSpec, approval.Approval) error {
					recCount.Add(1)
					return nil
				},
				Now: func() time.Time { return now },
			}
			if _, err := l.Launch(context.Background(), tools.LaunchRequest{
				LaunchSpec: outbound.LaunchSpec{
					JobID: jobID, AttemptID: "att-tamper", OperationDigest: passiveOp.Hash(),
					Operation: passiveOp, Authorized: e3Pass.Authorized,
				},
				JobDir: t.TempDir(),
			}); !errors.Is(err, tools.ErrPostVerifyTamper) || r.starts.Load() != 0 || recCount.Load() != 0 {
				t.Fatalf("tamper %s: got (err=%v, starts=%d, rec=%d), want ErrPostVerifyTamper/0/0", tc.name, err, r.starts.Load(), recCount.Load())
			}
		})
	}
}
