package sandboxrunner

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/approval"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/job"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

// OutcomeKind classifies the fail-closed lifecycle outcome returned by a
// container controller.
type OutcomeKind string

const (
	OutcomeNoLaunch    OutcomeKind = "NO_LAUNCH"
	OutcomeRunning     OutcomeKind = "RUNNING"
	OutcomeRemoved     OutcomeKind = "REMOVED"
	OutcomeUnknown     OutcomeKind = "UNKNOWN"
	OutcomeCleanupOnly OutcomeKind = "CLEANUP_ONLY"
	OutcomeDenied      OutcomeKind = "DENIED"
)

// AttemptIdentity carries the full owner-bound attempt authority tuple.
type AttemptIdentity struct {
	JobID              string
	AttemptID          string
	ClaimEpoch         int
	Worker             string
	RecoveryGeneration uint64
	OperationID        string
	OperationDigest    [32]byte
	BackendID          string
	BackendGeneration  uint64
}

func (id AttemptIdentity) digestHex() string {
	return hex.EncodeToString(id.OperationDigest[:])
}

func (id AttemptIdentity) valid() bool {
	return isNonEmptyToken(id.JobID) &&
		isNonEmptyToken(id.AttemptID) &&
		id.ClaimEpoch >= 1 &&
		isNonEmptyToken(id.Worker) &&
		id.RecoveryGeneration >= 1 &&
		isNonEmptyToken(id.BackendID) &&
		id.BackendGeneration >= 1
}

// LaunchResult is returned by Controller.Launch.
type LaunchResult struct {
	Kind                OutcomeKind
	InstanceID          string
	InstanceBindingRef  string
	ObservedPolicy      ObservedPolicy
	OperationID         string
	Deadline            time.Time
	NoLaunchProofRef    string
	NoEarlierSideEffect bool
	ErrorClass          string
}

// WaitOutcome is returned by Controller.WaitAndCleanup when a running container
// exits, after bounded redacted evidence retention and verified container
// removal. ExitCode and TimedOut must come from the same receipt-bound record.
type WaitOutcome struct {
	Kind                 OutcomeKind
	InstanceID           string
	InstanceBindingRef   string
	OperationID          string
	ExitCode             *int
	TimedOut             bool
	RetryBlockReason     job.RetryBlockReason
	TerminationConfirmed bool
	CleanupVerified      bool
	EvidenceRef          string
	ReceiptRef           string
}

// CleanupOutcome is returned by Controller.StopAndCleanup or
// Controller.ReconcileAndCleanup.
type CleanupOutcome struct {
	Kind                 OutcomeKind
	InstanceID           string
	InstanceBindingRef   string
	NoLaunch             bool
	NoEarlierSideEffect  bool
	OperationID          string
	ExitCode             *int
	TimedOut             bool
	RetryBlockReason     job.RetryBlockReason
	TerminationConfirmed bool
	CleanupVerified      bool
	EvidenceRef          string
	ReceiptRef           string
}

// Controller is the narrow fail-closed container lifecycle backend consumed by
// Runner (implemented by Stage 1 containerexecutor.Coordinator bridges in tests
// and by a qualified OCI/Docker controller once approved).
type Controller interface {
	Launch(ctx context.Context, id AttemptIdentity, policy HardenedPolicy, deadline time.Time) (LaunchResult, error)
	WaitAndCleanup(ctx context.Context, id AttemptIdentity, instanceID string, wallDeadline time.Time, cleanupBudget time.Duration) (WaitOutcome, error)
	StopAndCleanup(ctx context.Context, id AttemptIdentity, instanceID string) (CleanupOutcome, error)
	LookupOwned(ctx context.Context, id AttemptIdentity, processRef string) (outbound.AttemptOwnedInstance, error)
	ReconcileAndCleanup(ctx context.Context, id AttemptIdentity, processRef string) (CleanupOutcome, error)
}

// ToolPayloadReceiver is optionally implemented by a Controller that stages or
// inspects the verified executable bytes, argv, and sanitized environment
// immediately before container launch (S1.4, S11).
type ToolPayloadReceiver interface {
	ReceiveToolPayload(ctx context.Context, id AttemptIdentity, payload outbound.VerifiedToolPayload) error
}

// Config configures Runner fail-closed.
type Config struct {
	Backend                outbound.BackendIdentity
	Policy                 HardenedPolicy
	Probe                  LayerProbe
	Controller             Controller
	Now                    func() time.Time
	CleanupTimeout         time.Duration
	RequireVerifiedPayload bool
}

// Runner implements outbound.AttemptRunner, outbound.ProofAttemptRunner, and
// outbound.BackendIdentityProvider.
type Runner struct {
	backend                outbound.BackendIdentity
	policy                 HardenedPolicy
	probe                  LayerProbe
	controller             Controller
	now                    func() time.Time
	cleanupTimeout         time.Duration
	requireVerifiedPayload bool
}

var (
	_ outbound.AttemptRunner           = (*Runner)(nil)
	_ outbound.ProofAttemptRunner      = (*Runner)(nil)
	_ outbound.BackendIdentityProvider = (*Runner)(nil)
)

// New constructs a Runner, failing closed on any missing collaborator, invalid
// backend identity, or invalid baseline policy.
func New(cfg Config) (*Runner, error) {
	if !isNonEmptyToken(cfg.Backend.ID) || cfg.Backend.Generation == 0 {
		return nil, fmt.Errorf("%w: backend identity and positive generation required", ErrInvalidConfig)
	}
	if cfg.Probe == nil || cfg.Controller == nil || cfg.Now == nil {
		return nil, fmt.Errorf("%w: probe, controller, and clock are required", ErrInvalidConfig)
	}
	if err := ValidatePolicy(cfg.Policy); err != nil {
		return nil, err
	}
	cleanupTimeout := cfg.CleanupTimeout
	if cleanupTimeout <= 0 {
		cleanupTimeout = 30 * time.Second
		if cfg.Policy.Limits.WallDeadline < cleanupTimeout {
			cleanupTimeout = cfg.Policy.Limits.WallDeadline
		}
	}
	return &Runner{
		backend:                cfg.Backend,
		policy:                 clonePolicy(cfg.Policy),
		probe:                  cfg.Probe,
		controller:             cfg.Controller,
		now:                    cfg.Now,
		cleanupTimeout:         cleanupTimeout,
		requireVerifiedPayload: cfg.RequireVerifiedPayload,
	}, nil
}

// ValidateToolPayload checks that a tool payload carries an absolute executable
// path, non-empty executable bytes matching ExecutableSHA in constant time, a
// sanitized argv whose argv[0] equals ExecutablePath, and a non-empty KEY=VAL
// environment free of NUL/CR/LF bytes (S1.4, S11).
func ValidateToolPayload(p *outbound.VerifiedToolPayload) error {
	_, err := cloneAndValidateToolPayload(p)
	return err
}

func cloneAndValidateToolPayload(p *outbound.VerifiedToolPayload) (outbound.VerifiedToolPayload, error) {
	if p == nil {
		return outbound.VerifiedToolPayload{}, fmt.Errorf("%w: payload is required", ErrInvalidToolPayload)
	}
	if !isNonEmptyToken(p.ToolKey) || !isNonEmptyToken(p.ToolVersion) {
		return outbound.VerifiedToolPayload{}, fmt.Errorf("%w: tool key and version are required", ErrInvalidToolPayload)
	}
	if p.ExecutablePath == "" || !strings.HasPrefix(p.ExecutablePath, "/") || path.Clean(p.ExecutablePath) != p.ExecutablePath || hasControlLineBreak(p.ExecutablePath) {
		return outbound.VerifiedToolPayload{}, fmt.Errorf("%w: executable path must be clean and absolute", ErrInvalidToolPayload)
	}
	if len(p.Executable) == 0 {
		return outbound.VerifiedToolPayload{}, fmt.Errorf("%w: executable bytes are empty", ErrInvalidToolPayload)
	}
	if !isLowerHexSHA256(p.ExecutableSHA) {
		return outbound.VerifiedToolPayload{}, fmt.Errorf("%w: invalid executable sha256", ErrInvalidToolPayload)
	}
	sum := sha256.Sum256(p.Executable)
	gotHex := hex.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(gotHex), []byte(p.ExecutableSHA)) != 1 {
		return outbound.VerifiedToolPayload{}, fmt.Errorf("%w: executable bytes do not match sha256", ErrInvalidToolPayload)
	}
	if len(p.Argv) == 0 || p.Argv[0] != p.ExecutablePath {
		return outbound.VerifiedToolPayload{}, fmt.Errorf("%w: argv[0] must match executable path", ErrInvalidToolPayload)
	}
	for _, a := range p.Argv {
		if hasControlLineBreak(a) {
			return outbound.VerifiedToolPayload{}, fmt.Errorf("%w: argv contains control or newline byte", ErrInvalidToolPayload)
		}
	}
	if len(p.Env) == 0 {
		return outbound.VerifiedToolPayload{}, fmt.Errorf("%w: environment is empty", ErrInvalidToolPayload)
	}
	for _, kv := range p.Env {
		eq := strings.IndexByte(kv, '=')
		if eq <= 0 || hasControlLineBreak(kv) {
			return outbound.VerifiedToolPayload{}, fmt.Errorf("%w: malformed environment entry", ErrInvalidToolPayload)
		}
	}
	return outbound.VerifiedToolPayload{
		ToolKey:        p.ToolKey,
		ToolVersion:    p.ToolVersion,
		ExecutablePath: p.ExecutablePath,
		ExecutableSHA:  p.ExecutableSHA,
		Executable:     append([]byte(nil), p.Executable...),
		Argv:           append([]string(nil), p.Argv...),
		RedactedArgv:   append([]string(nil), p.RedactedArgv...),
		Env:            append([]string(nil), p.Env...),
	}, nil
}

func isLowerHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func hasControlLineBreak(s string) bool {
	return strings.IndexAny(s, "\x00\r\n") >= 0
}

// BackendIdentity returns the authoritative backend identity and generation.
func (r *Runner) BackendIdentity() (outbound.BackendIdentity, bool) {
	if r == nil || !isNonEmptyToken(r.backend.ID) || r.backend.Generation == 0 {
		return outbound.BackendIdentity{}, false
	}
	return r.backend, true
}

// Preflight verifies operation digest parity, authorization, desired policy,
// and runtime isolation layers before an attempt is created (D-55). Any refusal
// returns ErrSandboxUnavailable or an authorization/digest error without
// creating an attempt.
func (r *Runner) Preflight(ctx context.Context, s outbound.LaunchSpec) error {
	if r == nil || ctx == nil {
		return fmt.Errorf("%w: %w", outbound.ErrSandboxUnavailable, ErrInvalidConfig)
	}
	if s.OperationDigest != s.Operation.Hash() {
		return fmt.Errorf("%w: launch operation digest disagrees with authorized operation", ErrOwnershipMismatch)
	}
	if err := s.Authorized.Verify(s.Operation, approval.JobID(s.JobID), r.now()); err != nil {
		return fmt.Errorf("sandboxrunner: preflight authorization refused: %w", err)
	}
	if r.requireVerifiedPayload || s.Payload != nil {
		if _, ok := r.controller.(ToolPayloadReceiver); !ok {
			return fmt.Errorf("%w: controller does not implement ToolPayloadReceiver", ErrInvalidToolPayload)
		}
		if err := ValidateToolPayload(s.Payload); err != nil {
			return err
		}
	}
	if _, err := r.SelfTest(ctx); err != nil {
		return err
	}
	return nil
}

type noLaunchError struct {
	err   error
	proof outbound.AttemptNoLaunchProof
}

func (e noLaunchError) Error() string { return e.err.Error() }
func (e noLaunchError) Unwrap() error { return e.err }
func (e noLaunchError) NoLaunchProof() (outbound.AttemptNoLaunchProof, bool) {
	return e.proof, true
}

// Start verifies operation digest parity and authorization immediately before
// launch, delegates to the controller, verifies observed effective isolation
// policy, and returns a ProofProcess bound to the exact owned instance.
//
// A local pre-check denial NEVER fabricates an attempt-wide NoLaunchProof;
// only an authoritative controller/journal OutcomeNoLaunch with empty instance
// bindings and NoEarlierSideEffect == true produces a NoLaunchProver error.
func (r *Runner) Start(ctx context.Context, s outbound.LaunchSpec) (outbound.Process, error) {
	if r == nil || ctx == nil {
		return nil, ErrInvalidConfig
	}
	id := r.identityFromLaunch(s)
	if !id.valid() {
		return nil, fmt.Errorf("%w: incomplete launch identity", ErrOwnershipMismatch)
	}
	if s.OperationDigest != s.Operation.Hash() {
		return nil, fmt.Errorf("%w: launch operation digest disagrees with authorized operation", ErrOwnershipMismatch)
	}
	if err := s.Authorized.Verify(s.Operation, approval.JobID(s.JobID), r.now()); err != nil {
		// Fail closed without synthesizing an attempt-wide no-launch proof:
		// local denial alone cannot prove no earlier operation had an effect.
		return nil, fmt.Errorf("sandboxrunner: launch authorization refused: %w", err)
	}

	startAt := r.now()
	policy := clonePolicy(r.policy)
	if s.MaxDuration > 0 && s.MaxDuration < policy.Limits.WallDeadline {
		policy.Limits.WallDeadline = s.MaxDuration
	}
	if err := ValidatePolicy(policy); err != nil {
		return nil, err
	}

	if r.requireVerifiedPayload || s.Payload != nil {
		recv, ok := r.controller.(ToolPayloadReceiver)
		if !ok {
			return nil, fmt.Errorf("%w: controller does not implement ToolPayloadReceiver", ErrInvalidToolPayload)
		}
		validatedPayload, err := cloneAndValidateToolPayload(s.Payload)
		if err != nil {
			return nil, err
		}
		if err := recv.ReceiveToolPayload(ctx, id, validatedPayload); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidToolPayload, err)
		}
	}

	wallDeadline := startAt.Add(policy.Limits.WallDeadline)
	res, err := r.controller.Launch(ctx, id, policy, wallDeadline)
	if res.Kind == OutcomeNoLaunch {
		// Only promote to NoLaunchProver when attempt-wide non-dispatch is
		// positively proved with zero contradictory instance references.
		if res.NoEarlierSideEffect && res.InstanceID == "" && res.InstanceBindingRef == "" &&
			isNonEmptyToken(res.NoLaunchProofRef) && isNonEmptyToken(res.OperationID) {
			cause := err
			if cause == nil {
				cause = outbound.ErrSandboxUnavailable
			}
			return nil, noLaunchError{
				err: cause,
				proof: outbound.AttemptNoLaunchProof{
					JobID:               id.JobID,
					AttemptID:           id.AttemptID,
					ClaimEpoch:          id.ClaimEpoch,
					Worker:              id.Worker,
					RecoveryGeneration:  id.RecoveryGeneration,
					OperationDigest:     id.OperationDigest,
					BackendID:           id.BackendID,
					BackendGeneration:   id.BackendGeneration,
					OperationID:         res.OperationID,
					NoEarlierSideEffect: true,
					ProofRef:            res.NoLaunchProofRef,
					ErrorClass:          res.ErrorClass,
				},
			}
		}
		return nil, fmt.Errorf("%w: contradictory or incomplete no-launch outcome", ErrAttemptUnknown)
	}
	if err != nil {
		// Ambiguous / lost backend response / partial failure: return bare error
		// (NO NoLaunchProver) so the worker keeps the attempt unresolved/UNKNOWN.
		return nil, fmt.Errorf("%w: %v", ErrAttemptUnknown, err)
	}
	if res.Kind != OutcomeRunning || !isNonEmptyToken(res.InstanceID) || !isNonEmptyToken(res.InstanceBindingRef) {
		return nil, fmt.Errorf("%w: launch outcome %q without bound running instance", ErrAttemptUnknown, res.Kind)
	}
	if err := VerifyEffectivePolicy(policy, id.digestHex(), res.ObservedPolicy); err != nil {
		// Effective policy drifted: attempt protective cleanup and fail closed
		// without returning a NoLaunchProof.
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), r.cleanupTimeout)
		_, _ = r.controller.StopAndCleanup(cleanupCtx, id, res.InstanceID)
		cancel()
		return nil, err
	}

	// The Coordinator sets the launch deadline before backend dispatch.
	// Reuse that deadline for waiting and for any timeout cleanup proof.
	if !res.Deadline.IsZero() && res.Deadline.Before(wallDeadline) {
		wallDeadline = res.Deadline
	}
	p := &activeProcess{
		runner:     r,
		id:         id,
		instanceID: res.InstanceID,
		bindingRef: res.InstanceBindingRef,
		done:       make(chan outbound.ProcessExit, 1),
	}
	go p.watch(wallDeadline, r.cleanupTimeout)
	return p, nil
}

// Terminate always fails closed; Stage 2A/2B requires ProofAttemptRunner
// (LookupOwnedInstance + ReconcileAttempt).
func (r *Runner) Terminate(_ context.Context, _, _ string) (bool, error) {
	return false, fmt.Errorf("%w: legacy Terminate is disabled; use ProofAttemptRunner", ErrCleanupUnverified)
}

// LookupOwnedInstance performs a read-only ownership lookup under the recorded
// attempt authority and backend identity/generation.
func (r *Runner) LookupOwnedInstance(ctx context.Context, req outbound.AttemptRecoveryRequest) (outbound.AttemptOwnedInstance, error) {
	if r == nil || ctx == nil {
		return outbound.AttemptOwnedInstance{}, ErrInvalidConfig
	}
	id, err := r.identityFromRecovery(req)
	if err != nil {
		return outbound.AttemptOwnedInstance{}, err
	}
	owned, err := r.controller.LookupOwned(ctx, id, req.ProcessRef)
	if err != nil {
		return outbound.AttemptOwnedInstance{}, err
	}
	if owned.JobID != id.JobID || owned.AttemptID != id.AttemptID || owned.ClaimEpoch != id.ClaimEpoch ||
		owned.Worker != id.Worker || owned.RecoveryGeneration != id.RecoveryGeneration ||
		owned.OperationDigest != id.OperationDigest || owned.BackendID != id.BackendID ||
		owned.BackendGeneration != id.BackendGeneration {
		return outbound.AttemptOwnedInstance{}, fmt.Errorf("%w: lookup result identity disagrees with request", ErrOwnershipMismatch)
	}
	if owned.NoLaunch {
		if !owned.NoEarlierSideEffect || owned.InstanceID != "" || owned.InstanceBindingRef != "" {
			return outbound.AttemptOwnedInstance{}, fmt.Errorf("%w: invalid no-launch lookup result", ErrOwnershipMismatch)
		}
		return owned, nil
	}
	if !isNonEmptyToken(owned.InstanceID) || !isNonEmptyToken(owned.InstanceBindingRef) {
		return outbound.AttemptOwnedInstance{}, fmt.Errorf("%w: lookup missing bound instance", ErrOwnershipMismatch)
	}
	if req.ProcessRef != "" && owned.InstanceID != req.ProcessRef {
		return outbound.AttemptOwnedInstance{}, fmt.Errorf("%w: lookup instance disagrees with ProcessRef", ErrOwnershipMismatch)
	}
	return owned, nil
}

// ReconcileAttempt reconciles and cleans up an owned attempt, emitting a
// TerminalCleanupReceipt ONLY when removal + post-remove absence (or proven
// attempt-wide no-launch) is positively verified. Ambiguous/UNKNOWN outcomes
// fail closed with an error.
func (r *Runner) ReconcileAttempt(ctx context.Context, req outbound.AttemptRecoveryRequest) (outbound.TerminalCleanupReceipt, error) {
	if r == nil || ctx == nil {
		return outbound.TerminalCleanupReceipt{}, ErrInvalidConfig
	}
	id, err := r.identityFromRecovery(req)
	if err != nil {
		return outbound.TerminalCleanupReceipt{}, err
	}
	out, err := r.controller.ReconcileAndCleanup(ctx, id, req.ProcessRef)
	if err != nil {
		return outbound.TerminalCleanupReceipt{}, err
	}
	return buildCleanupReceipt(id, req.ProcessRef, out)
}

func (r *Runner) identityFromLaunch(s outbound.LaunchSpec) AttemptIdentity {
	return AttemptIdentity{
		JobID:              s.JobID,
		AttemptID:          s.AttemptID,
		ClaimEpoch:         s.Epoch,
		Worker:             s.Worker,
		RecoveryGeneration: s.RecoveryGeneration,
		OperationID:        s.OperationID,
		OperationDigest:    s.OperationDigest,
		BackendID:          r.backend.ID,
		BackendGeneration:  r.backend.Generation,
	}
}

func (r *Runner) identityFromRecovery(req outbound.AttemptRecoveryRequest) (AttemptIdentity, error) {
	if req.BackendID != r.backend.ID || req.BackendGeneration != r.backend.Generation {
		return AttemptIdentity{}, fmt.Errorf("%w: recovery backend mismatch", ErrOwnershipMismatch)
	}
	id := AttemptIdentity{
		JobID:              req.JobID,
		AttemptID:          req.AttemptID,
		ClaimEpoch:         req.ClaimEpoch,
		Worker:             req.Worker,
		RecoveryGeneration: req.RecoveryGeneration,
		OperationID:        req.OperationID,
		OperationDigest:    req.OperationDigest,
		BackendID:          req.BackendID,
		BackendGeneration:  req.BackendGeneration,
	}
	if !id.valid() {
		return AttemptIdentity{}, fmt.Errorf("%w: incomplete recovery identity", ErrOwnershipMismatch)
	}
	return id, nil
}

func buildCleanupReceipt(id AttemptIdentity, expectedRef string, out CleanupOutcome) (outbound.TerminalCleanupReceipt, error) {
	switch out.Kind {
	case OutcomeNoLaunch:
		if !out.NoLaunch || !out.NoEarlierSideEffect || out.InstanceID != "" || out.InstanceBindingRef != "" || expectedRef != "" ||
			!out.TerminationConfirmed || !out.CleanupVerified || !isNonEmptyToken(out.OperationID) || !isNonEmptyToken(out.ReceiptRef) {
			return outbound.TerminalCleanupReceipt{}, fmt.Errorf("%w: invalid no-launch cleanup outcome", ErrCleanupUnverified)
		}
		return outbound.TerminalCleanupReceipt{
			JobID:                id.JobID,
			AttemptID:            id.AttemptID,
			ClaimEpoch:           id.ClaimEpoch,
			Worker:               id.Worker,
			RecoveryGeneration:   id.RecoveryGeneration,
			OperationDigest:      id.OperationDigest,
			BackendID:            id.BackendID,
			BackendGeneration:    id.BackendGeneration,
			NoLaunch:             true,
			NoEarlierSideEffect:  true,
			OperationID:          out.OperationID,
			TerminationConfirmed: true,
			CleanupVerified:      true,
			ReceiptRef:           out.ReceiptRef,
		}, nil
	case OutcomeRemoved:
		if out.NoLaunch || !out.TerminationConfirmed || !out.CleanupVerified || !isNonEmptyToken(out.OperationID) || !isNonEmptyToken(out.ReceiptRef) {
			return outbound.TerminalCleanupReceipt{}, fmt.Errorf("%w: removed outcome lacks verified confirmation/receipt", ErrCleanupUnverified)
		}
		if !isNonEmptyToken(out.InstanceID) || !isNonEmptyToken(out.InstanceBindingRef) || !isNonEmptyToken(out.EvidenceRef) {
			return outbound.TerminalCleanupReceipt{}, fmt.Errorf("%w: removed outcome missing instance, binding, or evidence ref", ErrCleanupUnverified)
		}
		if expectedRef != "" && out.InstanceID != expectedRef {
			return outbound.TerminalCleanupReceipt{}, fmt.Errorf("%w: removed instance disagrees with expected ref", ErrOwnershipMismatch)
		}
		var code *int
		if out.ExitCode != nil {
			c := *out.ExitCode
			code = &c
		}
		return outbound.TerminalCleanupReceipt{
			JobID:                id.JobID,
			AttemptID:            id.AttemptID,
			ClaimEpoch:           id.ClaimEpoch,
			Worker:               id.Worker,
			RecoveryGeneration:   id.RecoveryGeneration,
			OperationDigest:      id.OperationDigest,
			BackendID:            id.BackendID,
			BackendGeneration:    id.BackendGeneration,
			InstanceID:           out.InstanceID,
			InstanceBindingRef:   out.InstanceBindingRef,
			OperationID:          out.OperationID,
			TerminationConfirmed: true,
			CleanupVerified:      true,
			EvidenceRef:          out.EvidenceRef,
			ReceiptRef:           out.ReceiptRef,
			ExitCode:             code,
			TimedOut:             out.TimedOut,
			RetryBlockReason:     out.RetryBlockReason,
		}, nil
	default:
		// Never promote OutcomeUnknown, OutcomeDenied, OutcomeCleanupOnly, or any
		// non-terminal kind even when NoLaunch or TerminationConfirmed is set.
		return outbound.TerminalCleanupReceipt{}, fmt.Errorf("%w: non-terminal cleanup outcome %q", ErrAttemptUnknown, out.Kind)
	}
}

type activeProcess struct {
	runner     *Runner
	id         AttemptIdentity
	instanceID string
	bindingRef string
	done       chan outbound.ProcessExit

	mu      sync.Mutex
	receipt *outbound.TerminalCleanupReceipt
}

var (
	_ outbound.Process                 = (*activeProcess)(nil)
	_ outbound.ProofProcess            = (*activeProcess)(nil)
	_ outbound.TerminalReceiptProvider = (*activeProcess)(nil)
)

func (p *activeProcess) Ref() string                       { return p.instanceID }
func (p *activeProcess) Done() <-chan outbound.ProcessExit { return p.done }

func (p *activeProcess) watch(wallDeadline time.Time, cleanupBudget time.Duration) {
	out, err := p.runner.controller.WaitAndCleanup(context.Background(), p.id, p.instanceID, wallDeadline, cleanupBudget)
	if err != nil {
		p.done <- outbound.ProcessExit{Err: fmt.Errorf("%w: %v", ErrAttemptUnknown, err)}
		return
	}
	if out.ExitCode == nil {
		p.done <- outbound.ProcessExit{Err: fmt.Errorf("%w: wait outcome missing receipt-bound exit code", ErrCleanupUnverified)}
		return
	}
	code := *out.ExitCode
	rcpt, rerr := buildCleanupReceipt(p.id, p.instanceID, CleanupOutcome{
		Kind:                 out.Kind,
		InstanceID:           out.InstanceID,
		InstanceBindingRef:   out.InstanceBindingRef,
		OperationID:          out.OperationID,
		ExitCode:             &code,
		TimedOut:             out.TimedOut,
		RetryBlockReason:     out.RetryBlockReason,
		TerminationConfirmed: out.TerminationConfirmed,
		CleanupVerified:      out.CleanupVerified,
		EvidenceRef:          out.EvidenceRef,
		ReceiptRef:           out.ReceiptRef,
	})
	if rerr != nil {
		p.done <- outbound.ProcessExit{Err: rerr}
		return
	}
	p.mu.Lock()
	rcptCopy := rcpt
	p.receipt = &rcptCopy
	p.mu.Unlock()
	p.done <- outbound.ProcessExit{Code: code, TimedOut: out.TimedOut, Receipt: &rcptCopy}
}

func (p *activeProcess) Stop(ctx context.Context) error {
	_, err := p.StopWithReceipt(ctx)
	return err
}

func (p *activeProcess) StopWithReceipt(ctx context.Context) (outbound.TerminalCleanupReceipt, error) {
	out, err := p.runner.controller.StopAndCleanup(ctx, p.id, p.instanceID)
	if err != nil {
		return outbound.TerminalCleanupReceipt{}, err
	}
	rcpt, err := buildCleanupReceipt(p.id, p.instanceID, out)
	if err != nil {
		return outbound.TerminalCleanupReceipt{}, err
	}
	p.mu.Lock()
	rcptCopy := rcpt
	p.receipt = &rcptCopy
	p.mu.Unlock()
	return rcpt, nil
}

func (p *activeProcess) TerminalReceipt(_ context.Context) (outbound.TerminalCleanupReceipt, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.receipt == nil {
		return outbound.TerminalCleanupReceipt{}, ErrCleanupUnverified
	}
	return *p.receipt, nil
}
