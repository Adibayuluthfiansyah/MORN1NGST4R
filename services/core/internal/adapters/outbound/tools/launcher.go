package tools

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/approval"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/operation"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/scope"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

var (
	ErrApprovalRequired     = errors.New("tools: approval required for non-passive operation")
	ErrApprovalProofMissing = errors.New("tools: durable approval launch recorder is required")
	ErrApprovalRecordFailed = errors.New("tools: failed to record approval launch")
	ErrPostVerifyTamper     = errors.New("tools: post-verification launch payload modified before dispatch")
)

// DispatchBundle is the sealed pre-dispatch launch payload binding the verified
// executable identity/bytes, sanitized invocation, operation, and job together.
type DispatchBundle struct {
	LaunchSpec     outbound.LaunchSpec
	Binary         VerifiedBinary
	Invocation     Invocation
	ManifestDigest [32]byte
	Seal           [32]byte
}

// LaunchRequest carries everything needed to verify authorization immediately
// before launch, verify exact executable bytes, prepare a sanitized invocation,
// record approval launch durability, and dispatch to the sandbox runner
// (TD-M2-10, TD-M2-04, TD-M2-03 Part B, S1.4).
type LaunchRequest struct {
	LaunchSpec            outbound.LaunchSpec
	JobDir                string
	PlatformProxy         string
	SecretPayload         []byte
	Approval              *approval.Approval // Required for non-passive operations.
	ApprovalBinding       approval.Binding
	RunningCount          int
	PreviousTreeConfirmed bool
}

// LaunchResult returns the started process, updated approval (when approval was
// consumed at launch), verified binary metadata, and redacted invocation argv.
type LaunchResult struct {
	Process      outbound.Process
	Approval     *approval.Approval
	Binary       VerifiedBinary
	RedactedArgv []string
	Invocation   Invocation
}

// Launcher is the M10 pre-launch gate sitting between the worker/application
// and the M8 sandbox runner. It enforces manifest integrity, E3 authorization
// verification immediately before launch, approval.AuthorizeLaunch and durable
// launch recording in the same step, S1.4 invocation hygiene, exact-bytes
// executable verification, and tamper-evident sealing across the dispatch boundary.
type Launcher struct {
	Registry *Registry
	Runner   outbound.AttemptRunner
	// RecordApprovalLaunch durably records/verifies approval launch evidence for
	// non-passive operations BEFORE Runner.Start is dispatched (TD-M2-10).
	// Missing or failing recording fails closed with zero Runner.Start calls.
	RecordApprovalLaunch func(ctx context.Context, spec outbound.LaunchSpec, next approval.Approval) error
	// BeforeDispatchHook is an optional test-only hook invoked after sealing
	// and before final tamper verification + Runner.Start.
	BeforeDispatchHook func(bundle *DispatchBundle)
	Now                func() time.Time
}

// Launch performs all pre-launch security checks and starts the sandboxed process.
func (l *Launcher) Launch(ctx context.Context, req LaunchRequest) (LaunchResult, error) {
	if l == nil || l.Registry == nil || l.Runner == nil {
		return LaunchResult{}, errors.New("tools: launcher requires registry and sandbox runner")
	}
	nowFn := l.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn()

	op := req.LaunchSpec.Operation
	// 1. Trusted manifest lookup, digest check, and category enforcement (TD-M2-04, T-22).
	m, opSpec, dig, err := l.Registry.Lookup(op.ToolKey(), op.Kind())
	if err != nil {
		return LaunchResult{}, err
	}
	if op.ManifestDigest() != dig {
		return LaunchResult{}, ErrManifestDigestChanged
	}
	if op.Category() != opSpec.Category {
		return LaunchResult{}, fmt.Errorf("%w: got %s want %s", ErrCategoryMismatch, op.Category(), opSpec.Category)
	}
	if req.LaunchSpec.OperationDigest != op.Hash() {
		return LaunchResult{}, ErrManifestDigestChanged
	}

	// 2. Declared destination check (S1.5, TD-M2-03 Part B).
	for _, dest := range op.Destinations() {
		if err := m.CheckDestination(op.Target(), dest); err != nil {
			return LaunchResult{}, err
		}
	}

	// 3. E3 AuthorizedOperation verification immediately before process start (TD-M2-10, FR-POLICY-001 AC4, T-24).
	jobID := approval.JobID(req.LaunchSpec.JobID)
	if err := req.LaunchSpec.Authorized.Verify(op, jobID, now); err != nil {
		return LaunchResult{}, fmt.Errorf("tools: pre-launch E3 authorization refused: %w", err)
	}

	// 4. Verify and transition approval via approval.AuthorizeLaunch for
	// approval-bearing operations (TD-M2-10); fail closed if durable recorder is absent.
	var updatedAppr *approval.Approval
	if op.Class() != operation.ClassPassive {
		if req.Approval == nil {
			return LaunchResult{}, ErrApprovalRequired
		}
		if l.RecordApprovalLaunch == nil {
			return LaunchResult{}, ErrApprovalProofMissing
		}
		next, aerr := req.Approval.AuthorizeLaunch(jobID, op, req.ApprovalBinding, req.RunningCount, req.PreviousTreeConfirmed, now)
		if aerr != nil {
			return LaunchResult{}, fmt.Errorf("tools: approval.AuthorizeLaunch refused: %w", aerr)
		}
		updatedAppr = &next
	}

	// 5. Parameter validation, option-injection guards, safe env, and protected secret file (S1.4).
	inv, err := l.Registry.PrepareInvocation(InvocationInput{
		ToolKey:       op.ToolKey(),
		Kind:          op.Kind(),
		JobDir:        req.JobDir,
		Params:        op.Params(),
		PlatformProxy: req.PlatformProxy,
		SecretPayload: req.SecretPayload,
	})
	if err != nil {
		return LaunchResult{}, err
	}

	// 6. Exact-bytes executable verification from a single open FD (S1.4 rule 4, S11).
	bin, err := ReadAndVerifyBinary(m.BinaryPath, m.BinarySHA256)
	if err != nil {
		_ = inv.Cleanup()
		return LaunchResult{}, err
	}

	// 7. Attach exact verified executable bytes, argv, and sanitized environment
	// to LaunchSpec.Payload, then seal the dispatch bundle so any post-verification
	// mutation to executable identity/bytes, invocation, payload, operation, or job
	// is refused before dispatch.
	specWithPayload := req.LaunchSpec
	specWithPayload.Payload = &outbound.VerifiedToolPayload{
		ToolKey:        m.ToolKey,
		ToolVersion:    m.Version,
		ExecutablePath: bin.Path,
		ExecutableSHA:  bin.SHA256,
		Executable:     append([]byte(nil), bin.Bytes...),
		Argv:           append([]string(nil), inv.Argv...),
		RedactedArgv:   append([]string(nil), inv.RedactedArgv...),
		Env:            append([]string(nil), inv.Env...),
	}
	bundle := DispatchBundle{
		LaunchSpec:     specWithPayload,
		Binary:         bin,
		Invocation:     inv,
		ManifestDigest: dig,
	}
	expectedSeal := computeDispatchSeal(bundle)
	bundle.Seal = expectedSeal

	if l.BeforeDispatchHook != nil {
		l.BeforeDispatchHook(&bundle)
	}

	// 8. Final pre-dispatch integrity & E3 authorization verification.
	if err := verifyDispatchBundle(bundle, expectedSeal, m.BinaryPath, m.BinarySHA256, nowFn()); err != nil {
		_ = inv.Cleanup()
		return LaunchResult{}, err
	}

	// 9. Durably record approval launch evidence BEFORE dispatching Runner.Start.
	if updatedAppr != nil {
		if err := l.RecordApprovalLaunch(ctx, bundle.LaunchSpec, *updatedAppr); err != nil {
			_ = inv.Cleanup()
			return LaunchResult{}, fmt.Errorf("%w: %w", ErrApprovalRecordFailed, err)
		}
	}

	proc, err := l.Runner.Start(ctx, bundle.LaunchSpec)
	if err != nil {
		_ = inv.Cleanup()
		return LaunchResult{}, err
	}
	return LaunchResult{
		Process:      proc,
		Approval:     updatedAppr,
		Binary:       bundle.Binary,
		RedactedArgv: bundle.Invocation.RedactedArgv,
		Invocation:   bundle.Invocation,
	}, nil
}

func computeDispatchSeal(b DispatchBundle) [32]byte {
	h := sha256.New()
	writePart := func(label, val string) {
		h.Write([]byte(label))
		h.Write([]byte{0})
		h.Write([]byte(val))
		h.Write([]byte{0})
	}
	writePart("job", b.LaunchSpec.JobID)
	writePart("attempt", b.LaunchSpec.AttemptID)
	h.Write(b.LaunchSpec.OperationDigest[:])
	opHash := b.LaunchSpec.Operation.Hash()
	h.Write(opHash[:])
	h.Write(b.ManifestDigest[:])
	writePart("bin_path", b.Binary.Path)
	writePart("bin_sha", b.Binary.SHA256)
	binSum := sha256.Sum256(b.Binary.Bytes)
	h.Write(binSum[:])
	writePart("inv_bin", b.Invocation.BinaryPath)
	for _, a := range b.Invocation.Argv {
		writePart("argv", a)
	}
	for _, e := range b.Invocation.Env {
		writePart("env", e)
	}
	if p := b.LaunchSpec.Payload; p != nil {
		writePart("payload_tool", p.ToolKey)
		writePart("payload_ver", p.ToolVersion)
		writePart("payload_path", p.ExecutablePath)
		writePart("payload_sha", p.ExecutableSHA)
		pSum := sha256.Sum256(p.Executable)
		h.Write(pSum[:])
		for _, a := range p.Argv {
			writePart("payload_argv", a)
		}
		for _, e := range p.Env {
			writePart("payload_env", e)
		}
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func verifyDispatchBundle(b DispatchBundle, expectedSeal [32]byte, expectedBinPath, expectedBinSHA string, now time.Time) error {
	actualSeal := computeDispatchSeal(b)
	if subtle.ConstantTimeCompare(actualSeal[:], expectedSeal[:]) != 1 ||
		subtle.ConstantTimeCompare(b.Seal[:], expectedSeal[:]) != 1 {
		return ErrPostVerifyTamper
	}
	if b.Binary.Path != expectedBinPath || b.Invocation.BinaryPath != expectedBinPath {
		return ErrPostVerifyTamper
	}
	binSum := sha256.Sum256(b.Binary.Bytes)
	gotHex := hex.EncodeToString(binSum[:])
	if subtle.ConstantTimeCompare([]byte(gotHex), []byte(expectedBinSHA)) != 1 ||
		subtle.ConstantTimeCompare([]byte(b.Binary.SHA256), []byte(expectedBinSHA)) != 1 {
		return ErrPostVerifyTamper
	}
	p := b.LaunchSpec.Payload
	if p == nil || p.ExecutablePath != expectedBinPath || len(p.Executable) == 0 {
		return ErrPostVerifyTamper
	}
	pSum := sha256.Sum256(p.Executable)
	pHex := hex.EncodeToString(pSum[:])
	if subtle.ConstantTimeCompare([]byte(pHex), []byte(expectedBinSHA)) != 1 ||
		subtle.ConstantTimeCompare([]byte(p.ExecutableSHA), []byte(expectedBinSHA)) != 1 ||
		subtle.ConstantTimeCompare(p.Executable, b.Binary.Bytes) != 1 {
		return ErrPostVerifyTamper
	}
	if len(p.Argv) != len(b.Invocation.Argv) || len(p.Env) != len(b.Invocation.Env) {
		return ErrPostVerifyTamper
	}
	for i := range p.Argv {
		if p.Argv[i] != b.Invocation.Argv[i] {
			return ErrPostVerifyTamper
		}
	}
	for i := range p.Env {
		if p.Env[i] != b.Invocation.Env[i] {
			return ErrPostVerifyTamper
		}
	}
	op := b.LaunchSpec.Operation
	if b.LaunchSpec.OperationDigest != op.Hash() {
		return ErrPostVerifyTamper
	}
	if err := b.LaunchSpec.Authorized.Verify(op, approval.JobID(b.LaunchSpec.JobID), now); err != nil {
		return fmt.Errorf("tools: final pre-launch E3 authorization refused: %w", err)
	}
	return nil
}

// Ensure scope package reference is explicit for E3 verification semantics.
var _ = scope.PointE3
