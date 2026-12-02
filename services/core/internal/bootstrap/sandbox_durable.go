package bootstrap

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/containerexecutor"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/evidence"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

// NewDurableAttemptStore wraps an outbound.ContainerJournalStore as a Stage 1
// containerexecutor.AttemptStore. It preserves exact nanosecond wall-deadline
// precision (RFC3339Nano) for receipt digest verification across restarts and
// fails closed on identity, version, terminal-state, or ambiguous commit errors.
func NewDurableAttemptStore(store outbound.ContainerJournalStore) (containerexecutor.AttemptStore, error) {
	if store == nil {
		return nil, fmt.Errorf("%w: container journal store is required", containerexecutor.ErrInvalidDependency)
	}
	return &durableAttemptStore{store: store}, nil
}

type durableAttemptStore struct {
	store outbound.ContainerJournalStore
}

func (s *durableAttemptStore) Get(ctx context.Context, attemptID string) (containerexecutor.AttemptRecord, bool, error) {
	if strings.TrimSpace(attemptID) == "" {
		return containerexecutor.AttemptRecord{}, false, nil
	}
	row, found, err := s.store.GetContainerJournal(ctx, attemptID)
	if err != nil || !found {
		return containerexecutor.AttemptRecord{}, found, err
	}
	rec, err := journalRowToAttemptRecord(row)
	if err != nil {
		return containerexecutor.AttemptRecord{}, false, err
	}
	return rec, true, nil
}

func (s *durableAttemptStore) CompareAndSwap(ctx context.Context, expectedVersion uint64, next containerexecutor.AttemptRecord) (bool, error) {
	if next.Version != expectedVersion+1 {
		return false, fmt.Errorf("%w: CAS version must equal expectedVersion+1", containerexecutor.ErrJournalWriteFailed)
	}
	if err := containerexecutor.ValidateOwnership(next.Ownership); err != nil {
		return false, fmt.Errorf("%w: %v", containerexecutor.ErrIdentityMismatch, err)
	}
	row, err := attemptRecordToJournalRow(next)
	if err != nil {
		return false, err
	}
	swapped, err := s.store.CompareAndSwapContainerJournal(ctx, expectedVersion, row)
	if err != nil {
		// Fail closed on any ambiguous commit or transport error; callers must
		// read back via Get before assuming whether the transition committed.
		return false, err
	}
	return swapped, nil
}

func attemptRecordToJournalRow(r containerexecutor.AttemptRecord) (outbound.ContainerJournalRecord, error) {
	digestBytes, err := hex.DecodeString(r.Ownership.OperationDigest)
	if err != nil || len(digestBytes) != 32 {
		return outbound.ContainerJournalRecord{}, fmt.Errorf("%w: operation digest must be 32-byte hex", containerexecutor.ErrIdentityMismatch)
	}
	var opDigest [32]byte
	copy(opDigest[:], digestBytes)

	policyJSON, err := json.Marshal(r.DesiredPolicy)
	if err != nil {
		return outbound.ContainerJournalRecord{}, fmt.Errorf("%w: encode desired policy: %v", containerexecutor.ErrJournalWriteFailed, err)
	}
	var exitCopy *int
	if r.ExitCode != nil {
		c := *r.ExitCode
		exitCopy = &c
	}
	var deadlineNano string
	if !r.Deadline.IsZero() {
		deadlineNano = r.Deadline.UTC().Format(time.RFC3339Nano)
	}
	return outbound.ContainerJournalRecord{
		AttemptID:                 r.Ownership.AttemptID,
		JobID:                     r.Ownership.JobID,
		ClaimEpoch:                r.Ownership.Epoch,
		OperationDigest:           opDigest,
		BackendKey:                r.Ownership.BackendID,
		BackendGeneration:         r.Ownership.BackendGeneration,
		Version:                   r.Version,
		State:                     string(r.State),
		InstanceRef:               r.InstanceID,
		AnchorInvocationRef:       r.AnchorInvocationRef,
		LastIntent:                string(r.LastIntent),
		LastOperationKey:          r.LastOperationID,
		LastDispatch:              string(r.LastDispatch),
		LastSettledNoEffect:       r.LastSettledNoEffect,
		NotDispatchedIntent:       string(r.NotDispatchedIntent),
		NotDispatchedOperationKey: r.NotDispatchedOperationID,
		DesiredPolicyJSON:         policyJSON,
		ExitCode:                  exitCopy,
		TimedOut:                  r.TimedOut,
		RetryBlockReason:          r.RetryBlockReason,
		NoLaunchProof:             r.NoLaunchProof,
		NoLaunchReceipt:           r.NoLaunchReceipt,
		PolicyDrift:               r.PolicyDrift,
		EvidenceRetained:          r.EvidenceRetained,
		EvidenceKey:               r.EvidenceID,
		EvidenceDigest:            r.EvidenceDigest,
		EvidenceProofRef:          r.EvidenceProofRef,
		CleanupVerified:           r.CleanupVerified,
		CleanupReceipt:            r.CleanupReceipt,
		TerminalProof:             r.TerminalProof,
		LastError:                 r.LastError,
		WallDeadlineRFC3339Nano:   deadlineNano,
		UpdatedAt:                 r.UpdatedAt,
	}, nil
}

func journalRowToAttemptRecord(row outbound.ContainerJournalRecord) (containerexecutor.AttemptRecord, error) {
	var pol containerexecutor.HardenedPolicy
	if len(row.DesiredPolicyJSON) > 0 {
		if err := json.Unmarshal(row.DesiredPolicyJSON, &pol); err != nil {
			return containerexecutor.AttemptRecord{}, fmt.Errorf("%w: decode desired policy: %v", containerexecutor.ErrJournalWriteFailed, err)
		}
	}
	var deadline time.Time
	if row.WallDeadlineRFC3339Nano != "" {
		parsed, err := time.Parse(time.RFC3339Nano, row.WallDeadlineRFC3339Nano)
		if err != nil {
			return containerexecutor.AttemptRecord{}, fmt.Errorf("%w: decode wall deadline: %v", containerexecutor.ErrJournalWriteFailed, err)
		}
		deadline = parsed.UTC()
	}
	var exitCopy *int
	if row.ExitCode != nil {
		c := *row.ExitCode
		exitCopy = &c
	}
	return containerexecutor.AttemptRecord{
		Version: row.Version,
		Ownership: containerexecutor.OwnershipBinding{
			JobID:             row.JobID,
			AttemptID:         row.AttemptID,
			Epoch:             row.ClaimEpoch,
			OperationDigest:   hex.EncodeToString(row.OperationDigest[:]),
			BackendID:         row.BackendKey,
			BackendGeneration: row.BackendGeneration,
		},
		InstanceID:               row.InstanceRef,
		AnchorInvocationRef:      row.AnchorInvocationRef,
		State:                    containerexecutor.AttemptState(row.State),
		LastIntent:               containerexecutor.Intent(row.LastIntent),
		LastOperationID:          row.LastOperationKey,
		LastDispatch:             containerexecutor.DispatchOutcome(row.LastDispatch),
		LastSettledNoEffect:      row.LastSettledNoEffect,
		NotDispatchedIntent:      containerexecutor.Intent(row.NotDispatchedIntent),
		NotDispatchedOperationID: row.NotDispatchedOperationKey,
		DesiredPolicy:            pol,
		ExitCode:                 exitCopy,
		TimedOut:                 row.TimedOut,
		RetryBlockReason:         row.RetryBlockReason,
		NoLaunchProof:            row.NoLaunchProof,
		NoLaunchReceipt:          row.NoLaunchReceipt,
		PolicyDrift:              row.PolicyDrift,
		EvidenceRetained:         row.EvidenceRetained,
		EvidenceID:               row.EvidenceKey,
		EvidenceDigest:           row.EvidenceDigest,
		EvidenceProofRef:         row.EvidenceProofRef,
		CleanupVerified:          row.CleanupVerified,
		CleanupReceipt:           row.CleanupReceipt,
		TerminalProof:            row.TerminalProof,
		LastError:                row.LastError,
		Deadline:                 deadline,
		UpdatedAt:                row.UpdatedAt,
	}, nil
}

// NewDurableEvidenceSink composes filesystem evidence storage (D-62) with
// PostgreSQL metadata persistence (morningstar.evidence_items +
// morningstar.container_attempt_evidence) as an idempotent Stage 1
// containerexecutor.EvidenceSink.
//
// Files are published atomically with a deterministic lower-case UUID key
// derived from EvidenceID. Published files are NEVER deleted on ambiguous
// database commit errors; committed files are protected from M6 sweep via
// morningstar.evidence_items, while truly uncommitted orphans are left for the
// aged M6 orphan sweep.
func NewDurableEvidenceSink(fileStore outbound.EvidencePublicationStore, metaStore outbound.ContainerEvidenceStore, now func() time.Time) (containerexecutor.EvidenceSink, error) {
	if fileStore == nil || metaStore == nil || now == nil {
		return nil, fmt.Errorf("%w: file store, metadata store, and clock are required", containerexecutor.ErrInvalidDependency)
	}
	return &durableEvidenceSink{
		files: fileStore,
		meta:  metaStore,
		now:   now,
	}, nil
}

type durableEvidenceSink struct {
	files outbound.EvidencePublicationStore
	meta  outbound.ContainerEvidenceStore
	now   func() time.Time
}

func (s *durableEvidenceSink) Retain(ctx context.Context, ev containerexecutor.BoundedEvidence) (containerexecutor.EvidenceReceipt, error) {
	var receipt containerexecutor.EvidenceReceipt
	err := s.files.WithPublicationLock(ctx, func() error {
		var err error
		receipt, err = s.retain(ctx, ev)
		return err
	})
	if err != nil {
		return containerexecutor.EvidenceReceipt{}, err
	}
	return receipt, nil
}

func (s *durableEvidenceSink) retain(ctx context.Context, ev containerexecutor.BoundedEvidence) (containerexecutor.EvidenceReceipt, error) {
	if strings.TrimSpace(ev.EvidenceID) == "" || strings.TrimSpace(ev.InstanceID) == "" || strings.TrimSpace(ev.ContentDigest) == "" {
		return containerexecutor.EvidenceReceipt{}, fmt.Errorf("%w: incomplete evidence identity or digest", containerexecutor.ErrEvidenceRetentionFailed)
	}
	if err := containerexecutor.ValidateOwnership(ev.Ownership); err != nil {
		return containerexecutor.EvidenceReceipt{}, fmt.Errorf("%w: %v", containerexecutor.ErrIdentityMismatch, err)
	}
	if int64(len(ev.Payload)) > s.files.MaxBytes() {
		return containerexecutor.EvidenceReceipt{}, fmt.Errorf("%w: payload exceeds evidence store limit", containerexecutor.ErrEvidenceRetentionFailed)
	}
	opDigestBytes, err := hex.DecodeString(ev.Ownership.OperationDigest)
	if err != nil || len(opDigestBytes) != 32 {
		return containerexecutor.EvidenceReceipt{}, fmt.Errorf("%w: invalid operation digest", containerexecutor.ErrIdentityMismatch)
	}
	var opDigest [32]byte
	copy(opDigest[:], opDigestBytes)

	payloadSHA := sha256.Sum256(ev.Payload)
	payloadDigest := evidence.DigestFromBytes(payloadSHA[:])

	// Fast-path idempotent replay check against committed metadata.
	if existing, found, gerr := s.meta.GetContainerEvidence(ctx, ev.EvidenceID); gerr != nil {
		return containerexecutor.EvidenceReceipt{}, fmt.Errorf("%w: read evidence metadata: %v", containerexecutor.ErrEvidenceRetentionFailed, gerr)
	} else if found {
		return s.verifyReplay(ctx, ev, opDigest, payloadSHA, payloadDigest, existing)
	}

	ctxInfo, err := s.meta.ResolveContainerEvidenceContext(ctx, ev.Ownership.AttemptID)
	if err != nil {
		return containerexecutor.EvidenceReceipt{}, fmt.Errorf("%w: resolve evidence context: %v", containerexecutor.ErrEvidenceRetentionFailed, err)
	}
	if ctxInfo.JobID != ev.Ownership.JobID || ctxInfo.AttemptID != ev.Ownership.AttemptID {
		return containerexecutor.EvidenceReceipt{}, fmt.Errorf("%w: evidence context disagrees with attempt ownership", containerexecutor.ErrIdentityMismatch)
	}

	itemUUID := deterministicEvidenceUUID(ev.EvidenceID)
	w, perr := s.files.Put(ctx, itemUUID, ev.Payload)
	switch {
	case perr == nil:
		if w.Size != int64(len(ev.Payload)) || !w.Digest.Equal(payloadDigest) {
			return containerexecutor.EvidenceReceipt{}, fmt.Errorf("%w: published file digest mismatch", containerexecutor.ErrEvidenceRetentionFailed)
		}
	case errors.Is(perr, outbound.ErrEvidenceExists):
		// File already exists on disk (e.g., prior attempt crashed after Put or
		// saw an ambiguous DB commit). Never overwrite or delete it; verify its
		// exact bytes before proceeding.
		obs, oerr := s.files.Observe(ctx, itemUUID, int64(len(ev.Payload)))
		if oerr != nil || !obs.Found || !obs.Safe {
			return containerexecutor.EvidenceReceipt{}, fmt.Errorf("%w: existing evidence file unreadable or unsafe", containerexecutor.ErrEvidenceRetentionFailed)
		}
		if obs.Size != int64(len(ev.Payload)) || !obs.Digest.Equal(payloadDigest) {
			return containerexecutor.EvidenceReceipt{}, containerexecutor.ErrEvidenceConflict
		}
		if err := s.files.SyncPublication(ctx); err != nil {
			return containerexecutor.EvidenceReceipt{}, fmt.Errorf("%w: verify publication durability: %v", containerexecutor.ErrEvidenceRetentionFailed, err)
		}
	default:
		return containerexecutor.EvidenceReceipt{}, fmt.Errorf("%w: publish evidence file: %v", containerexecutor.ErrEvidenceRetentionFailed, perr)
	}

	proofRef := "ev-item:" + itemUUID
	rec := outbound.ContainerEvidenceRecord{
		EvidenceKey:       ev.EvidenceID,
		EvidenceItemID:    itemUUID,
		AttemptID:         ev.Ownership.AttemptID,
		JobID:             ev.Ownership.JobID,
		ClaimEpoch:        ev.Ownership.Epoch,
		OperationDigest:   opDigest,
		BackendKey:        ev.Ownership.BackendID,
		BackendGeneration: ev.Ownership.BackendGeneration,
		InstanceRef:       ev.InstanceID,
		ExitCode:          ev.ExitCode,
		OutputBytes:       ev.OutputBytes,
		Truncated:         ev.Truncated,
		Redacted:          ev.Redacted,
		ContentDigest:     ev.ContentDigest,
		PayloadSHA256:     payloadSHA,
		PayloadSizeBytes:  int64(len(ev.Payload)),
		StorageKey:        itemUUID,
		ProofRef:          proofRef,
		CapturedAt:        s.now().UTC().Truncate(time.Microsecond),
	}

	if err := s.meta.RecordContainerEvidence(ctx, rec, ctxInfo); err != nil {
		if errors.Is(err, outbound.ErrEvidenceExists) {
			existing, found, gerr := s.meta.GetContainerEvidence(ctx, ev.EvidenceID)
			if gerr != nil || !found {
				return containerexecutor.EvidenceReceipt{}, fmt.Errorf("%w: concurrent evidence metadata lookup failed", containerexecutor.ErrEvidenceRetentionFailed)
			}
			return s.verifyReplay(ctx, ev, opDigest, payloadSHA, payloadDigest, existing)
		}
		if errors.Is(err, outbound.ErrContainerEvidenceConflict) {
			return containerexecutor.EvidenceReceipt{}, containerexecutor.ErrEvidenceConflict
		}
		// Ambiguous commit or transport failure: NEVER delete the published
		// file here, because the transaction may have committed and referenced
		// it in morningstar.evidence_items. Fail closed so replay/recovery
		// resolves cleanly via GetContainerEvidence or aged M6 orphan sweep.
		return containerexecutor.EvidenceReceipt{}, fmt.Errorf("%w: record evidence metadata: %v", containerexecutor.ErrEvidenceRetentionFailed, err)
	}

	return containerexecutor.EvidenceReceipt{
		EvidenceID:    ev.EvidenceID,
		ContentDigest: ev.ContentDigest,
		ProofRef:      proofRef,
		Durable:       true,
		Replayed:      false,
	}, nil
}

func (s *durableEvidenceSink) verifyReplay(
	ctx context.Context,
	ev containerexecutor.BoundedEvidence,
	opDigest [32]byte,
	payloadSHA [32]byte,
	payloadDigest evidence.Digest,
	existing outbound.ContainerEvidenceRecord,
) (containerexecutor.EvidenceReceipt, error) {
	if existing.EvidenceKey != ev.EvidenceID ||
		existing.AttemptID != ev.Ownership.AttemptID ||
		existing.JobID != ev.Ownership.JobID ||
		existing.ClaimEpoch != ev.Ownership.Epoch ||
		existing.OperationDigest != opDigest ||
		existing.BackendKey != ev.Ownership.BackendID ||
		existing.BackendGeneration != ev.Ownership.BackendGeneration ||
		existing.InstanceRef != ev.InstanceID ||
		existing.ExitCode != ev.ExitCode ||
		existing.OutputBytes != ev.OutputBytes ||
		existing.Truncated != ev.Truncated ||
		existing.Redacted != ev.Redacted ||
		existing.ContentDigest != ev.ContentDigest ||
		existing.PayloadSHA256 != payloadSHA ||
		existing.PayloadSizeBytes != int64(len(ev.Payload)) {
		return containerexecutor.EvidenceReceipt{}, containerexecutor.ErrEvidenceConflict
	}
	obs, err := s.files.Observe(ctx, existing.StorageKey, existing.PayloadSizeBytes)
	if err != nil || !obs.Found || !obs.Safe || obs.Size != existing.PayloadSizeBytes || !obs.Digest.Equal(payloadDigest) {
		return containerexecutor.EvidenceReceipt{}, fmt.Errorf("%w: referenced evidence file missing or altered on disk", containerexecutor.ErrEvidenceRetentionFailed)
	}
	return containerexecutor.EvidenceReceipt{
		EvidenceID:    existing.EvidenceKey,
		ContentDigest: existing.ContentDigest,
		ProofRef:      existing.ProofRef,
		Durable:       true,
		Replayed:      true,
	}, nil
}

// deterministicEvidenceUUID derives a stable lower-case RFC 4122 v5-shaped UUID
// from a logical Stage 1 EvidenceID so crash-after-Put and ambiguous commits
// converge on the exact same write-once storage key in evidencefile.Store.
func deterministicEvidenceUUID(evidenceKey string) string {
	sum := sha256.Sum256([]byte("morningstar:container_evidence_v1:" + evidenceKey))
	var b [16]byte
	copy(b[:], sum[:16])
	b[6] = (b[6] & 0x0f) | 0x50 // version 5
	b[8] = (b[8] & 0x3f) | 0x80 // RFC 4122 variant
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
