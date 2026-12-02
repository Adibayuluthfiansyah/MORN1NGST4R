// Package containerexecutor defines the Stage 1 source-only isolation policy
// contract and fail-closed attempt lifecycle model for container execution.
//
// This package contains no network transport, socket client, subprocess
// invocation, or production bootstrap wiring. Fake executors and stores live
// exclusively in test files.
package containerexecutor

import (
	"context"
	"errors"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/job"
	"time"
)

var (
	// ErrInvalidDependency indicates a required collaborator or timeout is missing.
	ErrInvalidDependency = errors.New("containerexecutor: invalid dependency")
	// ErrNoLaunchRefused marks a proved pre-mutation refusal where zero external
	// container mutations were attempted. It is distinct from ErrUnknownState.
	ErrNoLaunchRefused = errors.New("containerexecutor: launch refused before mutation")
	// ErrPolicyViolation indicates the requested policy is missing, zero,
	// unsupported, or contradictory.
	ErrPolicyViolation = errors.New("containerexecutor: hardened policy violation")
	// ErrEffectivePolicyMismatch indicates the observed container policy
	// contradicts the desired immutable policy or approved digest.
	ErrEffectivePolicyMismatch = errors.New("containerexecutor: effective policy mismatch")
	// ErrIdentityMismatch indicates an ownership, epoch, digest, instance ID, or
	// backend generation mismatch.
	ErrIdentityMismatch = errors.New("containerexecutor: identity mismatch")
	// ErrDuplicateIdentity indicates a lookup returned multiple candidates.
	ErrDuplicateIdentity = errors.New("containerexecutor: duplicate identity")
	// ErrStaleState indicates an absent, default, or stale attempt record.
	ErrStaleState = errors.New("containerexecutor: stale or absent attempt state")
	// ErrConcurrentMutation indicates a compare-and-set conflict from a
	// concurrent or replayed attempt request.
	ErrConcurrentMutation = errors.New("containerexecutor: concurrent or replayed attempt mutation")
	// ErrUnknownState indicates an ambiguous, timed-out, or partially failed
	// mutation whose remote state is not yet proved. Retry remains blocked.
	ErrUnknownState = errors.New("containerexecutor: attempt state unknown")
	// ErrEvidenceRetentionFailed indicates bounded evidence could not be
	// durably retained before container removal.
	ErrEvidenceRetentionFailed = errors.New("containerexecutor: evidence retention failed")
	// ErrEvidenceConflict indicates a conflicting evidence payload or ownership
	// was submitted for an existing logical evidence identity.
	ErrEvidenceConflict = errors.New("containerexecutor: conflicting evidence for same identity")
	// ErrRedactionFailed indicates bounded output could not be safely redacted
	// at the trusted boundary before durable retention.
	ErrRedactionFailed = errors.New("containerexecutor: evidence redaction failed")
	// ErrCleanupUnverified indicates container removal or post-remove absence
	// verification failed.
	ErrCleanupUnverified = errors.New("containerexecutor: cleanup unverified")
	// ErrJournalWriteFailed indicates the attempt store failed to persist
	// intent or terminal proof.
	ErrJournalWriteFailed = errors.New("containerexecutor: journal write failed")
)

// AttemptState represents the durable lifecycle state of a single attempt.
type AttemptState string

const (
	StateNoLaunch AttemptState = "NO_LAUNCH"
	StateCreating AttemptState = "CREATING"
	StateCreated  AttemptState = "CREATED"
	StateStarting AttemptState = "STARTING"
	StateRunning  AttemptState = "RUNNING"
	StateStopping AttemptState = "STOPPING"
	StateExited   AttemptState = "EXITED"
	StateRemoving AttemptState = "REMOVING"
	StateRemoved  AttemptState = "REMOVED"
	StateUnknown  AttemptState = "UNKNOWN"
)

// DispatchOutcome separates the submission outcome of the last mutation intent
// from the attempt's settled lifecycle phase.
type DispatchOutcome string

const (
	DispatchNone          DispatchOutcome = ""
	DispatchInFlight      DispatchOutcome = "IN_FLIGHT"
	DispatchNotDispatched DispatchOutcome = "NOT_DISPATCHED"
	DispatchSettled       DispatchOutcome = "SETTLED"
	DispatchUnknown       DispatchOutcome = "UNKNOWN"
)

// Intent records the last mutation intent persisted before an executor call.
type Intent string

const (
	IntentNone   Intent = ""
	IntentCreate Intent = "CREATE"
	IntentStart  Intent = "START"
	IntentStop   Intent = "STOP"
	IntentRemove Intent = "REMOVE"
)

// OutcomeKind classifies the result of a coordinator operation.
type OutcomeKind string

const (
	// OutcomeNoLaunch proves no external mutation occurred.
	OutcomeNoLaunch OutcomeKind = "NO_LAUNCH"
	// OutcomeRunning proves the owned container was created, verified, started,
	// and observed running.
	OutcomeRunning OutcomeKind = "RUNNING"
	// OutcomeCreated indicates reconciliation proved a created but not-yet-started
	// owned container.
	OutcomeCreated OutcomeKind = "CREATED"
	// OutcomeExited indicates reconciliation proved an exited owned container
	// whose evidence retention and removal are still pending.
	OutcomeExited OutcomeKind = "EXITED"
	// OutcomeRemoved proves stop, wait, terminal inspect, bounded evidence
	// retention, exact removal, cleanup verification, and terminal journal proof.
	OutcomeRemoved OutcomeKind = "REMOVED"
	// OutcomeUnknown indicates an unresolved or ambiguous state; retry is blocked.
	OutcomeUnknown OutcomeKind = "UNKNOWN"
	// OutcomeCleanupOnly indicates reconciliation proved a settled, owned
	// instance whose effective policy drifted; only protective cleanup is allowed.
	OutcomeCleanupOnly OutcomeKind = "CLEANUP_ONLY"
	// OutcomeDenied indicates an authorization, identity, policy, or concurrency
	// refusal.
	OutcomeDenied OutcomeKind = "DENIED"
)

// OwnershipBinding binds an attempt to its job, fencing epoch, approved
// operation digest, and backend identity/generation.
type OwnershipBinding struct {
	JobID             string
	AttemptID         string
	Epoch             int
	OperationDigest   string
	BackendID         string
	BackendGeneration uint64
}

// MountType identifies the allowed mount category.
type MountType string

const (
	MountTypeTmpfs MountType = "tmpfs"
)

// MountSpec defines one task-private mount expectation.
type MountSpec struct {
	Type      MountType
	Target    string
	HostPath  string
	SizeBytes int64
	ReadOnly  bool
	NoExec    bool
	NoSuid    bool
	NoDev     bool
}

// NamespacePolicy requires every container namespace to be private.
type NamespacePolicy struct {
	PIDPrivate    bool
	IPCPrivate    bool
	UTSPrivate    bool
	MountPrivate  bool
	NetPrivate    bool
	UserPrivate   bool
	CgroupPrivate bool
}

// ResourceLimits models explicit positive resource ceilings and explicit
// no-swap constraints. No production default budgets are invented here.
type ResourceLimits struct {
	CPUQuotaNanos    int64
	CPUTimeLimit     time.Duration
	MemoryBytes      int64
	SwapDisabled     bool
	SwapBytes        int64
	PIDsLimit        int64
	MaxScratchBytes  int64
	MaxFileSizeBytes int64
	MaxOutputBytes   int64
	WallDeadline     time.Duration
}

// HardenedPolicy is the immutable desired isolation policy for an inert fixture.
type HardenedPolicy struct {
	ImageDigest      string
	Platform         string
	UID              uint32
	GID              uint32
	ReadOnlyRootFS   bool
	Mounts           []MountSpec
	CapDropAll       bool
	CapAdd           []string
	NoNewPrivileges  bool
	Privileged       bool
	SeccompProfile   string
	SeccompEnforcing bool
	Namespaces       NamespacePolicy
	NetworkMode      string
	PublishedPorts   []string
	HostBinds        []string
	HostSockets      []string
	Devices          []string
	RestartPolicy    string
	Limits           ResourceLimits
}

// ObservedPolicy is the distinct effective policy reported by container
// inspection. Wanted configuration and effective observation are separate types.
type ObservedPolicy struct {
	Enforced         bool
	OperationDigest  string
	ImageDigest      string
	Platform         string
	UID              uint32
	GID              uint32
	ReadOnlyRootFS   bool
	Mounts           []MountSpec
	CapDropAll       bool
	CapAdd           []string
	NoNewPrivileges  bool
	Privileged       bool
	SeccompProfile   string
	SeccompEnforcing bool
	Namespaces       NamespacePolicy
	NetworkMode      string
	PublishedPorts   []string
	HostBinds        []string
	HostSockets      []string
	Devices          []string
	RestartPolicy    string
	Limits           ResourceLimits
}

// SettlementProof attests that a specific recorded mutation operation has
// settled in the recorded ownership scope and backend generation and cannot
// still take effect later. NoEffect states that the settled operation was
// conclusively rejected without changing the instance.
type SettlementProof struct {
	Confirmed   bool
	OperationID string
	Intent      Intent
	Ownership   OwnershipBinding
	InstanceID  string
	NoEffect    bool
}

// ObservedInstance is one inspected container candidate.
type ObservedInstance struct {
	InstanceID      string
	Ownership       OwnershipBinding
	OwnershipProved bool
	State           AttemptState
	ExitCode        int
	Policy          ObservedPolicy
	Settlement      *SettlementProof
	CgroupParent    string
}

// CreateRequest requests creation of a single hardened container.
// EgressBinding binds a per-job private 0600 Unix egress proxy socket to the
// exact authorized (JobID, AttemptID) through the Launch -> Create -> Start
// path (M9 Phase B). Cross-job or missing bindings fail closed before Create
// and Start.
type EgressBinding struct {
	Required   bool
	JobID      string
	AttemptID  string
	SocketPath string
}

type CreateRequest struct {
	OperationID         string
	Ownership           OwnershipBinding
	Policy              HardenedPolicy
	AnchorInvocationRef string
	Egress              *EgressBinding
}

// CreateResult is the typed outcome of Create.
type CreateResult struct {
	InstanceID string
	Ownership  OwnershipBinding
}

// StartRequest starts a previously created and verified container.
type StartRequest struct {
	OperationID         string
	Ownership           OwnershipBinding
	InstanceID          string
	AnchorInvocationRef string
	Egress              *EgressBinding
}

// StartResult is the typed outcome of Start.
type StartResult struct {
	InstanceID string
}

// InspectRequest inspects by exact InstanceID when non-empty, or by the
// recorded attempt binding when InstanceID is empty.
type InspectRequest struct {
	OperationID string
	Ownership   OwnershipBinding
	InstanceID  string
}

// AbsenceProof positively attests that the queried instance does not exist in
// the recorded ownership scope, backend generation, and remove operation. A
// zero-value InspectResult never proves absence.
type AbsenceProof struct {
	Confirmed   bool
	OperationID string
	InstanceID  string
	Ownership   OwnershipBinding
}

// InspectResult carries all matching observed instances so callers can detect
// absence or duplicate identities.
type InspectResult struct {
	Instances []ObservedInstance
	Absence   *AbsenceProof
}

// StopRequest requests stopping one proven owned container.
type StopRequest struct {
	OperationID string
	Ownership   OwnershipBinding
	InstanceID  string
	// TimeoutDeadline identifies the expired attempt deadline when cleanup
	// follows a wall timeout. A zero value requests ordinary cleanup.
	TimeoutDeadline time.Time
}

// StopResult is the typed outcome of Stop.
type StopResult struct {
	InstanceID string
}

// WaitRequest waits for one proven owned container to reach terminal exit and
// bounds captured output at the executor interface.
type WaitRequest struct {
	Ownership      OwnershipBinding
	InstanceID     string
	MaxOutputBytes int64
}

// WaitResult reports exit code and captured output from the exited container.
type WaitResult struct {
	InstanceID  string
	ExitCode    int
	Output      []byte
	OutputBytes int64
}

// RemoveRequest removes one proven owned, exited container.
type RemoveRequest struct {
	OperationID string
	Ownership   OwnershipBinding
	InstanceID  string
}

// RemoveResult is the typed outcome of Remove.
type RemoveResult struct {
	InstanceID string
}

// ContainerExecutor is the narrow, context-bounded local contract standing in
// for the container engine API.
type ContainerExecutor interface {
	Create(ctx context.Context, req CreateRequest) (CreateResult, error)
	Start(ctx context.Context, req StartRequest) (StartResult, error)
	Inspect(ctx context.Context, req InspectRequest) (InspectResult, error)
	Stop(ctx context.Context, req StopRequest) (StopResult, error)
	Wait(ctx context.Context, req WaitRequest) (WaitResult, error)
	Remove(ctx context.Context, req RemoveRequest) (RemoveResult, error)
}

// AttemptRecord is the durable, versioned state of one attempt.
// A zero Version represents an absent record and cannot authorize mutations.
//
// LastIntent, LastOperationID, LastDispatch and LastSettledNoEffect describe
// the most recent operation whose outcome the journal still carries.
// NotDispatchedIntent and NotDispatchedOperationID record the latest operation
// proved never handed to the backend, kept separate so an aborted intent never
// relabels the outcome of an earlier operation.
type AttemptRecord struct {
	Version                  uint64
	Ownership                OwnershipBinding
	InstanceID               string
	AnchorInvocationRef      string
	State                    AttemptState
	LastIntent               Intent
	LastOperationID          string
	LastDispatch             DispatchOutcome
	LastSettledNoEffect      bool
	NotDispatchedIntent      Intent
	NotDispatchedOperationID string
	DesiredPolicy            HardenedPolicy
	ExitCode                 *int
	TimedOut                 bool
	RetryBlockReason         job.RetryBlockReason
	NoLaunchProof            bool
	NoLaunchReceipt          string
	PolicyDrift              bool
	EvidenceRetained         bool
	EvidenceID               string
	EvidenceDigest           string
	EvidenceProofRef         string
	CleanupVerified          bool
	CleanupReceipt           string
	TerminalProof            bool
	LastError                string
	Deadline                 time.Time
	UpdatedAt                time.Time
}

// AttemptStore provides minimal conditional persistence for attempt records.
// CompareAndSwap with expectedVersion == 0 inserts only if the attempt does not
// already exist.
type AttemptStore interface {
	Get(ctx context.Context, attemptID string) (AttemptRecord, bool, error)
	CompareAndSwap(ctx context.Context, expectedVersion uint64, next AttemptRecord) (bool, error)
}

// BoundedEvidence is the bounded, redacted, owner-bound evidence payload
// retained before container removal. EvidenceID and ContentDigest bind one
// logical record per attempt and instance.
type BoundedEvidence struct {
	EvidenceID    string
	Ownership     OwnershipBinding
	InstanceID    string
	ExitCode      int
	OutputBytes   int64
	Truncated     bool
	Redacted      bool
	Payload       []byte
	ContentDigest string
}

// EvidenceRedactor sanitizes bounded untrusted output at the trusted boundary
// before canonical digesting and durable retention. truncated reports that raw
// was clipped at the output bound, so its tail may hold an incomplete sensitive
// token; the redactor must remove such fragments or return an error.
type EvidenceRedactor interface {
	Redact(ctx context.Context, raw []byte, truncated bool) (sanitized []byte, redacted bool, err error)
}

// EvidenceReceipt is the durable proof returned by EvidenceSink.Retain.
// An exact replay for the same EvidenceID returns the same receipt; conflicting
// content or ownership for the same identity must fail.
type EvidenceReceipt struct {
	EvidenceID    string
	ContentDigest string
	ProofRef      string
	Durable       bool
	Replayed      bool
}

// EvidenceSink durably and idempotently retains bounded exit evidence before
// removal.
type EvidenceSink interface {
	Retain(ctx context.Context, ev BoundedEvidence) (EvidenceReceipt, error)
}

// LaunchRequest is the input to Coordinator.Launch.
type LaunchRequest struct {
	Ownership OwnershipBinding
	Policy    HardenedPolicy
	// Deadline optionally shortens the policy-derived wall deadline.
	Deadline time.Time
}

// ReconcileRequest is the input to Coordinator.Reconcile.
type ReconcileRequest struct {
	Ownership OwnershipBinding
	// CloseEgress is set by recovery callers preparing to terminate the attempt.
	CloseEgress bool
}

// Outcome is the structured result of Launch, Reconcile, or StopAndCleanup.
type Outcome struct {
	Kind   OutcomeKind
	Record AttemptRecord
}

// FenceRequest identifies the bound attempt anchor and container to verify and
// freeze during DEC-5 protective recovery or cleanup.
type FenceRequest struct {
	Ownership           OwnershipBinding
	InstanceID          string
	AnchorInvocationRef string
	OperationID         string
	Intent              Intent
}

// FenceProof attests that the original attempt-exclusive slice anchor matches
// the durable invocation, holds the workload scope with conmon outside it, and
// is confirmed frozen by kernel read-back. FenceProof separates pending-op
// containment from terminal cleanup and receipt proof.
type FenceProof struct {
	Confirmed           bool
	Ownership           OwnershipBinding
	InstanceID          string
	AnchorInvocationRef string
	SliceName           string
	SliceCgroup         string
	Frozen              bool
	ConmonOutsideSlice  bool
}
