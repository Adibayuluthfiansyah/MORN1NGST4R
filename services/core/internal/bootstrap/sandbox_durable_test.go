package bootstrap_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/containerexecutor"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/evidencefile"
	appevidence "github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/application/evidence"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/bootstrap"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/audit"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/evidence"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

// --- Controlled in-memory persistence fakes (100% daemon-free) ---

type fakeJournalStore struct {
	mu                 sync.Mutex
	authorities        map[string]outbound.AttemptAuthorityRecord
	rows               map[string]outbound.ContainerJournalRecord
	failAmbiguousAfter bool // commits row, then returns ambiguous transport error
}

func newFakeJournalStore() *fakeJournalStore {
	return &fakeJournalStore{
		authorities: map[string]outbound.AttemptAuthorityRecord{},
		rows:        map[string]outbound.ContainerJournalRecord{},
	}
}

func (s *fakeJournalStore) seedAuthority(a outbound.AttemptAuthorityRecord) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.authorities[a.AttemptID] = a
}

func (s *fakeJournalStore) GetContainerJournal(_ context.Context, attemptID string) (outbound.ContainerJournalRecord, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.rows[attemptID]
	return r, ok, nil
}

func (s *fakeJournalStore) CompareAndSwapContainerJournal(_ context.Context, expectedVersion uint64, next outbound.ContainerJournalRecord) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	auth, ok := s.authorities[next.AttemptID]
	if !ok {
		return false, outbound.ErrContainerJournalRejected
	}
	if auth.JobID != next.JobID || auth.ClaimEpoch != next.ClaimEpoch ||
		auth.OperationDigest != next.OperationDigest ||
		auth.BackendID != next.BackendKey || auth.BackendGeneration != next.BackendGeneration {
		return false, outbound.ErrContainerJournalRejected
	}
	cur, exists := s.rows[next.AttemptID]
	if expectedVersion == 0 {
		if exists {
			return false, nil
		}
		if next.Version != 1 {
			return false, outbound.ErrContainerJournalRejected
		}
		s.rows[next.AttemptID] = next
	} else {
		if !exists || cur.Version != expectedVersion {
			return false, nil
		}
		if cur.State == "NO_LAUNCH" || cur.State == "REMOVED" {
			return false, outbound.ErrContainerJournalRejected
		}
		if next.Version != cur.Version+1 {
			return false, outbound.ErrContainerJournalRejected
		}
		if cur.InstanceRef != "" && next.InstanceRef != cur.InstanceRef {
			return false, outbound.ErrContainerJournalRejected
		}
		s.rows[next.AttemptID] = next
	}
	if s.failAmbiguousAfter {
		s.failAmbiguousAfter = false
		return false, errors.New("connection reset by peer after commit")
	}
	return true, nil
}

type fakeEvidenceMetaStore struct {
	mu                 sync.Mutex
	ctxs               map[string]outbound.ContainerEvidenceContext
	rows               map[string]outbound.ContainerEvidenceRecord
	itemsByKey         map[string]evidence.Record
	failAmbiguousAfter bool // commits row, then returns ambiguous transport error
	failBeforeCommit   bool // fails before committing row
}

func newFakeEvidenceMetaStore() *fakeEvidenceMetaStore {
	return &fakeEvidenceMetaStore{
		ctxs:       map[string]outbound.ContainerEvidenceContext{},
		rows:       map[string]outbound.ContainerEvidenceRecord{},
		itemsByKey: map[string]evidence.Record{},
	}
}

func (s *fakeEvidenceMetaStore) GetContainerEvidence(_ context.Context, evidenceKey string) (outbound.ContainerEvidenceRecord, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.rows[evidenceKey]
	return r, ok, nil
}

func (s *fakeEvidenceMetaStore) ResolveContainerEvidenceContext(_ context.Context, attemptID string) (outbound.ContainerEvidenceContext, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.ctxs[attemptID]
	if !ok {
		return outbound.ContainerEvidenceContext{}, outbound.ErrEvidenceNotFound
	}
	return c, nil
}

func (s *fakeEvidenceMetaStore) RecordContainerEvidence(_ context.Context, rec outbound.ContainerEvidenceRecord, ctxInfo outbound.ContainerEvidenceContext) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failBeforeCommit {
		s.failBeforeCommit = false
		return errors.New("db unavailable before commit")
	}
	if _, exists := s.rows[rec.EvidenceKey]; exists {
		return outbound.ErrEvidenceExists
	}
	it, err := evidence.New(evidence.NewItem{
		ID:           rec.EvidenceItemID,
		ProgramID:    ctxInfo.ProgramID,
		AssessmentID: ctxInfo.AssessmentID,
		JobID:        rec.JobID,
		AttemptID:    rec.AttemptID,
		Kind:         evidence.KindToolOutput,
		ContentType:  "text/plain; charset=utf-8",
		Origin:       evidence.Observed,
		Redaction:    evidence.Redacted,
		Sensitivity:  evidence.Sensitive,
		SHA256:       evidence.DigestFromBytes(rec.PayloadSHA256[:]),
		Size:         rec.PayloadSizeBytes,
		CapturedAt:   rec.CapturedAt.UTC().Truncate(time.Microsecond),
		ToolKey:      ctxInfo.ToolKey,
	})
	if err != nil {
		return err
	}
	s.rows[rec.EvidenceKey] = rec
	s.itemsByKey[rec.StorageKey] = evidence.Record{
		Item:   it,
		Status: evidence.Status{Integrity: evidence.Unchecked, Retention: evidence.RetentionActive},
	}
	if s.failAmbiguousAfter {
		s.failAmbiguousAfter = false
		return errors.New("connection reset by peer after commit")
	}
	return nil
}

// Implement outbound.EvidenceRepository subset needed by M6 appevidence.Service.Sweep.
func (s *fakeEvidenceMetaStore) Assessment(context.Context, string) (outbound.EvidenceAssessment, error) {
	return outbound.EvidenceAssessment{}, outbound.ErrEvidenceNotFound
}
func (s *fakeEvidenceMetaStore) Insert(context.Context, evidence.Item) error { return nil }
func (s *fakeEvidenceMetaStore) Get(context.Context, string, string) (evidence.Record, error) {
	return evidence.Record{}, outbound.ErrEvidenceNotFound
}
func (s *fakeEvidenceMetaStore) List(context.Context, string, string, outbound.EvidenceFilter, outbound.EvidencePageQuery) ([]evidence.Record, error) {
	return nil, nil
}
func (s *fakeEvidenceMetaStore) RecordCheck(_ context.Context, c evidence.CheckRecord) (evidence.CheckRecord, evidence.Status, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, r := range s.itemsByKey {
		if r.Item.ID() == c.EvidenceID {
			r.Status.Integrity = evidence.NextState(r.Status.Integrity, c.Result)
			s.itemsByKey[k] = r
			return c, r.Status, nil
		}
	}
	return evidence.CheckRecord{}, evidence.Status{}, outbound.ErrEvidenceNotFound
}
func (s *fakeEvidenceMetaStore) ListChecks(context.Context, string, string, outbound.EvidencePageQuery) ([]evidence.CheckRecord, error) {
	return nil, nil
}
func (s *fakeEvidenceMetaStore) LinksBelong(context.Context, outbound.EvidenceLinks) (bool, error) {
	return true, nil
}
func (s *fakeEvidenceMetaStore) KnownKeys(_ context.Context, keys []string) (map[string]bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]bool{}
	for _, k := range keys {
		if _, ok := s.itemsByKey[k]; ok {
			out[k] = true
		}
	}
	return out, nil
}
func (s *fakeEvidenceMetaStore) DueForCheck(_ context.Context, _ time.Time, _ int) ([]evidence.Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []evidence.Record
	for _, r := range s.itemsByKey {
		out = append(out, r)
	}
	return out, nil
}

type noopTx struct{}

func (noopTx) InTx(ctx context.Context, fn func(context.Context) error) error { return fn(ctx) }

type noopAudit struct{}

func (noopAudit) Require(context.Context, audit.Event) error { return nil }
func (noopAudit) Record(context.Context, audit.Event) error  { return nil }
func (noopAudit) Gate(context.Context) error                 { return nil }

func sampleOwnership(attID, jobID string) (containerexecutor.OwnershipBinding, [32]byte) {
	d := sha256.Sum256([]byte("op-" + attID))
	return containerexecutor.OwnershipBinding{
		JobID:             jobID,
		AttemptID:         attID,
		Epoch:             1,
		OperationDigest:   hex.EncodeToString(d[:]),
		BackendID:         "oci-rootless-1",
		BackendGeneration: 1,
	}, d
}

func samplePolicy() containerexecutor.HardenedPolicy {
	return containerexecutor.HardenedPolicy{
		ImageDigest:      "sha256:" + strings.Repeat("a", 64),
		Platform:         "linux/amd64",
		UID:              10001,
		GID:              10001,
		ReadOnlyRootFS:   true,
		Mounts:           []containerexecutor.MountSpec{{Type: containerexecutor.MountTypeTmpfs, Target: "/tmp", SizeBytes: 64 << 20, NoExec: true, NoSuid: true, NoDev: true}},
		CapDropAll:       true,
		NoNewPrivileges:  true,
		SeccompProfile:   "morn1ngst4r-default-v1",
		SeccompEnforcing: true,
		Namespaces: containerexecutor.NamespacePolicy{
			PIDPrivate: true, IPCPrivate: true, UTSPrivate: true,
			MountPrivate: true, NetPrivate: true, UserPrivate: true, CgroupPrivate: true,
		},
		NetworkMode:   "none",
		RestartPolicy: "no",
		Limits: containerexecutor.ResourceLimits{
			CPUQuotaNanos: 500_000_000, CPUTimeLimit: 30 * time.Second, MemoryBytes: 256 << 20,
			SwapDisabled: true, PIDsLimit: 64, MaxScratchBytes: 64 << 20, MaxFileSizeBytes: 16 << 20,
			MaxOutputBytes: 1 << 20, WallDeadline: time.Minute,
		},
	}
}

func TestDurableAttemptStoreCASInvariantsAndNanosecondDeadline(t *testing.T) {
	jStore := newFakeJournalStore()
	attID := "00000000-0000-4000-8000-000000000201"
	jobID := "00000000-0000-4000-8000-000000000101"
	own, digest := sampleOwnership(attID, jobID)
	jStore.seedAuthority(outbound.AttemptAuthorityRecord{
		JobID: jobID, AttemptID: attID, ClaimEpoch: 1, Worker: "w-1",
		RecoveryGeneration: 1, OperationDigest: digest,
		BackendID: own.BackendID, BackendGeneration: own.BackendGeneration,
	})

	store, err := bootstrap.NewDurableAttemptStore(jStore)
	if err != nil {
		t.Fatalf("NewDurableAttemptStore: %v", err)
	}

	// Non-zero sub-microsecond nanoseconds MUST round-trip identically for
	// Stage 1 cleanup receipt digest verification across controller restart.
	nanoDeadline := time.Date(2026, 11, 29, 3, 4, 5, 123456789, time.UTC)
	rec1 := containerexecutor.AttemptRecord{
		Version: 1, Ownership: own, State: containerexecutor.StateCreating,
		LastIntent: containerexecutor.IntentCreate, LastOperationID: "op-1",
		LastDispatch: containerexecutor.DispatchInFlight, DesiredPolicy: samplePolicy(),
		Deadline: nanoDeadline, UpdatedAt: nanoDeadline,
	}

	ok, err := store.CompareAndSwap(t.Context(), 0, rec1)
	if err != nil || !ok {
		t.Fatalf("initial CAS = (%v, %v), want (true, nil)", ok, err)
	}

	// Stale expectedVersion == 0 must return (false, nil).
	ok, err = store.CompareAndSwap(t.Context(), 0, rec1)
	if err != nil || ok {
		t.Fatalf("duplicate insert CAS = (%v, %v), want (false, nil)", ok, err)
	}

	// Cross-identity write must fail closed.
	badOwn := own
	badOwn.JobID = "00000000-0000-4000-8000-000000009999"
	badRec := rec1
	badRec.Version = 2
	badRec.Ownership = badOwn
	if ok, err := store.CompareAndSwap(t.Context(), 1, badRec); ok || err == nil {
		t.Fatalf("cross-job CAS = (%v, %v), want error", ok, err)
	}

	// Ambiguous commit response: DB committed version 2, returned error ->
	// caller fails closed until read-back confirms committed version 2 and
	// exact nanosecond deadline.
	rec2 := rec1
	rec2.Version = 2
	rec2.InstanceID = "ctr-201"
	rec2.State = containerexecutor.StateRunning
	rec2.LastDispatch = containerexecutor.DispatchSettled
	jStore.failAmbiguousAfter = true
	if ok, err := store.CompareAndSwap(t.Context(), 1, rec2); ok || err == nil {
		t.Fatalf("ambiguous CAS = (%v, %v), want (false, err)", ok, err)
	}
	got, found, err := store.Get(t.Context(), attID)
	if err != nil || !found || got.Version != 2 || got.InstanceID != "ctr-201" {
		t.Fatalf("Get after ambiguous CAS = (%+v, %v, %v), want version 2", got, found, err)
	}
	if !got.Deadline.Equal(nanoDeadline) || got.Deadline.UTC().Format(time.RFC3339Nano) != nanoDeadline.Format(time.RFC3339Nano) {
		t.Fatalf("deadline precision lost: got %s, want %s", got.Deadline.UTC().Format(time.RFC3339Nano), nanoDeadline.Format(time.RFC3339Nano))
	}

	// Version rollback must be refused.
	rollback := got
	rollback.Version = 1
	if ok, err := store.CompareAndSwap(t.Context(), 2, rollback); ok || err == nil {
		t.Fatalf("version rollback CAS = (%v, %v), want error", ok, err)
	}
}

type failedPublicationSync struct{ *evidencefile.Store }

func (failedPublicationSync) SyncPublication(context.Context) error {
	return errors.New("fixture directory sync failure")
}

type gatedEvidenceCommit struct {
	*fakeEvidenceMetaStore
	entered chan struct{}
	release chan struct{}
}

func (s gatedEvidenceCommit) RecordContainerEvidence(ctx context.Context, rec outbound.ContainerEvidenceRecord, scope outbound.ContainerEvidenceContext) error {
	close(s.entered)
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-s.release:
		return s.fakeEvidenceMetaStore.RecordContainerEvidence(ctx, rec, scope)
	}
}

func TestDurableEvidenceReplayExcludesConcurrentSweep(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "evidence")
	files, err := evidencefile.New(dir, 1024)
	if err != nil {
		t.Fatal(err)
	}
	defer files.Close()
	sweepFiles, err := evidencefile.New(dir, 1024)
	if err != nil {
		t.Fatal(err)
	}
	defer sweepFiles.Close()

	now := time.Now
	own, _ := sampleOwnership("00000000-0000-4000-8000-000000000301", "00000000-0000-4000-8000-000000000101")
	meta := newFakeEvidenceMetaStore()
	meta.ctxs[own.AttemptID] = outbound.ContainerEvidenceContext{
		ProgramID: "00000000-0000-4000-8000-000000000001", AssessmentID: "00000000-0000-4000-8000-000000000002",
		JobID: own.JobID, AttemptID: own.AttemptID,
	}
	ev := containerexecutor.BoundedEvidence{
		EvidenceID: "fixture-evidence", InstanceID: "fixture-container", Ownership: own,
		Payload: []byte("fixture"), OutputBytes: 7, Redacted: true, ContentDigest: "sha256:" + strings.Repeat("d", 64),
	}
	first, err := bootstrap.NewDurableEvidenceSink(files, meta, now)
	if err != nil {
		t.Fatal(err)
	}
	meta.failBeforeCommit = true
	if _, err := first.Retain(t.Context(), ev); err == nil {
		t.Fatal("expected initial metadata write failure")
	}
	entries, err := files.List(t.Context())
	if err != nil || len(entries) != 1 {
		t.Fatalf("files after failed commit: %v, %v", entries, err)
	}
	aged := now().Add(-2 * time.Hour)
	if err := os.Chtimes(filepath.Join(dir, entries[0].Name), aged, aged); err != nil {
		t.Fatal(err)
	}
	gate := gatedEvidenceCommit{fakeEvidenceMetaStore: meta, entered: make(chan struct{}), release: make(chan struct{})}
	replay, err := bootstrap.NewDurableEvidenceSink(files, gate, now)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	committed := make(chan error, 1)
	go func() {
		_, err := replay.Retain(ctx, ev)
		committed <- err
	}()
	select {
	case <-gate.entered:
	case err := <-committed:
		t.Fatalf("retention ended before commit: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}

	svc := appevidence.New(appevidence.Deps{
		Repo: meta, Store: sweepFiles, Tx: noopTx{}, Audit: noopAudit{},
		Now: now, NewID: func() string { return "00000000-0000-4000-8000-000000009001" },
		Logger: slog.New(slog.DiscardHandler),
	})
	policy := appevidence.SweepPolicy{OrphanAge: time.Hour, RecheckAfter: time.Hour, Batch: 10}
	sctx, stop := context.WithTimeout(ctx, 50*time.Millisecond)
	res, err := svc.Sweep(sctx, policy)
	stop()
	if !errors.Is(err, context.DeadlineExceeded) || res.OrphansRemoved != 0 {
		t.Errorf("Sweep during publication = %+v, %v, want bounded wait without deleting", res, err)
	}
	close(gate.release)
	if err := <-committed; err != nil {
		t.Fatal(err)
	}
	res, err = svc.Sweep(ctx, policy)
	if err != nil || res.OrphansRemoved != 0 {
		t.Fatalf("Sweep after publication = %+v, %v", res, err)
	}
}

func TestDurableEvidenceSinkDoesNotAdoptAnUnsyncedPublication(t *testing.T) {
	store, err := evidencefile.New(filepath.Join(t.TempDir(), "evidence"), 1024)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	own, _ := sampleOwnership("00000000-0000-4000-8000-000000000301", "00000000-0000-4000-8000-000000000101")
	meta := newFakeEvidenceMetaStore()
	meta.ctxs[own.AttemptID] = outbound.ContainerEvidenceContext{
		ProgramID: "00000000-0000-4000-8000-000000000001", AssessmentID: "00000000-0000-4000-8000-000000000002",
		JobID: own.JobID, AttemptID: own.AttemptID,
	}
	ev := containerexecutor.BoundedEvidence{
		EvidenceID: "fixture-evidence", InstanceID: "fixture-container", Ownership: own,
		Payload: []byte("fixture"), OutputBytes: 7, Redacted: true, ContentDigest: "sha256:" + strings.Repeat("d", 64),
	}
	expectedKey := "d16b4c28-c98d-50a3-8888-ba21b94e2c10"
	if _, err := store.Put(t.Context(), expectedKey, ev.Payload); err != nil {
		t.Fatal(err)
	}
	sink, err := bootstrap.NewDurableEvidenceSink(failedPublicationSync{store}, meta, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := sink.Retain(t.Context(), ev); err == nil || got.Durable {
		t.Fatalf("Retain = %+v, %v, want refusal when directory sync cannot be proven", got, err)
	}
	if len(meta.rows) != 0 {
		t.Fatal("recorded metadata for an unsynced publication")
	}
}

func TestDurableEvidenceSinkAtomicPublishReplayConflictAndM6Sweep(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "evidence")
	fStore, err := evidencefile.New(dir, 1<<20)
	if err != nil {
		t.Fatalf("evidencefile.New: %v", err)
	}
	defer fStore.Close()

	attID := "00000000-0000-4000-8000-000000000301"
	jobID := "00000000-0000-4000-8000-000000000101"
	own, _ := sampleOwnership(attID, jobID)
	meta := newFakeEvidenceMetaStore()
	meta.ctxs[attID] = outbound.ContainerEvidenceContext{
		ProgramID:    "00000000-0000-4000-8000-000000000001",
		AssessmentID: "00000000-0000-4000-8000-000000000002",
		JobID:        jobID,
		AttemptID:    attID,
		ToolKey:      "subfinder",
	}

	now := time.Date(2026, 11, 29, 3, 0, 0, 0, time.UTC)
	sink, err := bootstrap.NewDurableEvidenceSink(fStore, meta, func() time.Time { return now })
	if err != nil {
		t.Fatalf("NewDurableEvidenceSink: %v", err)
	}

	payload := []byte("redacted tool output [REDACTED]\n")
	ev := containerexecutor.BoundedEvidence{
		EvidenceID:    "ev:attempt-301:ctr-1",
		Ownership:     own,
		InstanceID:    "ctr-1",
		ExitCode:      0,
		OutputBytes:   int64(len(payload)),
		Truncated:     false,
		Redacted:      true,
		Payload:       payload,
		ContentDigest: "sha256:" + strings.Repeat("d", 64),
	}

	// 1. Ambiguous DB commit response: DB committed row, transport returned error.
	// File MUST NOT be deleted, and replay MUST succeed idempotently.
	meta.failAmbiguousAfter = true
	if _, err := sink.Retain(t.Context(), ev); err == nil {
		t.Fatal("Retain on ambiguous commit = nil, want error")
	}
	files, err := fStore.List(t.Context())
	if err != nil || len(files) != 1 {
		t.Fatalf("files after ambiguous commit = (%+v, %v), want 1 preserved file", files, err)
	}
	rcpt, err := sink.Retain(t.Context(), ev)
	if err != nil || !rcpt.Durable || !rcpt.Replayed || rcpt.ProofRef == "" {
		t.Fatalf("idempotent replay after ambiguous commit = (%+v, %v), want Durable+Replayed", rcpt, err)
	}

	// Verify file contents on disk match exact redacted payload.
	storedRec := meta.rows[ev.EvidenceID]
	obs, gotBytes, err := fStore.Read(t.Context(), storedRec.StorageKey, int64(len(payload)))
	if err != nil || !obs.Found || !obs.Safe || !bytes.Equal(gotBytes, payload) {
		t.Fatalf("disk file verify = (%+v, %q, %v), want exact payload", obs, string(gotBytes), err)
	}

	// 2. Conflicting payload for same EvidenceID must return ErrEvidenceConflict
	// and leave existing file untouched.
	conflict := ev
	conflict.Payload = []byte("tampered output\n")
	conflict.OutputBytes = int64(len(conflict.Payload))
	if _, err := sink.Retain(t.Context(), conflict); !errors.Is(err, containerexecutor.ErrEvidenceConflict) {
		t.Fatalf("conflicting Retain = %v, want ErrEvidenceConflict", err)
	}
	_, afterBytes, err := fStore.Read(t.Context(), storedRec.StorageKey, int64(len(payload)))
	if err != nil || !bytes.Equal(afterBytes, payload) {
		t.Fatalf("existing file mutated after conflict: %q, err=%v", string(afterBytes), err)
	}

	// 3. Crash after file publish before DB commit: retry recovers idempotently
	// reusing the published file.
	ev2 := ev
	ev2.EvidenceID = "ev:attempt-301:ctr-2"
	ev2.InstanceID = "ctr-2"
	meta.failBeforeCommit = true
	if _, err := sink.Retain(t.Context(), ev2); err == nil {
		t.Fatal("Retain before-commit failure = nil, want error")
	}
	rcpt2, err := sink.Retain(t.Context(), ev2)
	if err != nil || !rcpt2.Durable || rcpt2.Replayed {
		t.Fatalf("Retain recovery after pre-commit failure = (%+v, %v), want Durable fresh commit", rcpt2, err)
	}

	// 4. Interaction with M6 sweeper: committed files are protected and pass
	// integrity verification; an aged uncommitted orphan is removed.
	orphanKey := "00000000-0000-4000-8000-00000000ffff"
	if _, err := fStore.Put(t.Context(), orphanKey, []byte("orphan")); err != nil {
		t.Fatalf("Put orphan: %v", err)
	}
	oldTime := now.Add(-2 * time.Hour)
	if err := os.Chtimes(filepath.Join(dir, orphanKey), oldTime, oldTime); err != nil {
		t.Fatalf("Chtimes orphan: %v", err)
	}
	svc := appevidence.New(appevidence.Deps{
		Repo: meta, Store: fStore, Tx: noopTx{}, Audit: noopAudit{},
		Now:    func() time.Time { return now },
		NewID:  func() string { return "00000000-0000-4000-8000-000000009001" },
		Logger: slog.New(slog.DiscardHandler),
	})
	sweepRes, err := svc.Sweep(t.Context(), appevidence.SweepPolicy{
		OrphanAge: time.Hour, RecheckAfter: time.Minute, Batch: 10,
	})
	if err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	if sweepRes.OrphansRemoved != 1 || sweepRes.Checked != 2 || sweepRes.Failed != 0 {
		t.Fatalf("SweepResult = %+v, want OrphansRemoved=1 Checked=2 Failed=0", sweepRes)
	}
	// Both committed files still exist and are intact after sweep.
	for _, key := range []string{meta.rows[ev.EvidenceID].StorageKey, meta.rows[ev2.EvidenceID].StorageKey} {
		o, oerr := fStore.Observe(t.Context(), key, 1<<20)
		if oerr != nil || !o.Found || !o.Safe {
			t.Fatalf("committed file %s lost or unsafe after M6 sweep: %+v, %v", key, o, oerr)
		}
	}
}

type restartFakeExec struct {
	mu          sync.Mutex
	state       containerexecutor.AttemptState
	removed     bool
	stopCalls   int
	removeCalls int
	own         containerexecutor.OwnershipBinding
	pol         containerexecutor.ObservedPolicy
}

func (f *restartFakeExec) Create(_ context.Context, req containerexecutor.CreateRequest) (containerexecutor.CreateResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.state = containerexecutor.StateCreated
	f.own = req.Ownership
	f.pol = containerexecutor.ObservedPolicy{
		Enforced: true, OperationDigest: req.Ownership.OperationDigest, ImageDigest: req.Policy.ImageDigest,
		Platform: req.Policy.Platform, UID: req.Policy.UID, GID: req.Policy.GID, ReadOnlyRootFS: req.Policy.ReadOnlyRootFS,
		Mounts: append([]containerexecutor.MountSpec(nil), req.Policy.Mounts...), CapDropAll: req.Policy.CapDropAll,
		NoNewPrivileges: req.Policy.NoNewPrivileges, SeccompProfile: req.Policy.SeccompProfile,
		SeccompEnforcing: req.Policy.SeccompEnforcing, Namespaces: req.Policy.Namespaces,
		NetworkMode: req.Policy.NetworkMode, RestartPolicy: req.Policy.RestartPolicy, Limits: req.Policy.Limits,
	}
	return containerexecutor.CreateResult{InstanceID: "ctr-restart-1", Ownership: req.Ownership}, nil
}
func (f *restartFakeExec) Start(_ context.Context, req containerexecutor.StartRequest) (containerexecutor.StartResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.state = containerexecutor.StateRunning
	return containerexecutor.StartResult{InstanceID: req.InstanceID}, nil
}
func (f *restartFakeExec) Inspect(_ context.Context, req containerexecutor.InspectRequest) (containerexecutor.InspectResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.removed {
		return containerexecutor.InspectResult{
			Absence: &containerexecutor.AbsenceProof{
				Confirmed: true, OperationID: req.OperationID, InstanceID: req.InstanceID, Ownership: req.Ownership,
			},
		}, nil
	}
	return containerexecutor.InspectResult{
		Instances: []containerexecutor.ObservedInstance{{
			InstanceID: "ctr-restart-1", Ownership: f.own, OwnershipProved: true,
			State: f.state, ExitCode: 0, Policy: f.pol,
		}},
	}, nil
}
func (f *restartFakeExec) Stop(_ context.Context, req containerexecutor.StopRequest) (containerexecutor.StopResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stopCalls++
	f.state = containerexecutor.StateExited
	return containerexecutor.StopResult{InstanceID: req.InstanceID}, nil
}
func (f *restartFakeExec) Wait(_ context.Context, req containerexecutor.WaitRequest) (containerexecutor.WaitResult, error) {
	return containerexecutor.WaitResult{InstanceID: req.InstanceID, ExitCode: 0, Output: []byte("ok\n"), OutputBytes: 3}, nil
}
func (f *restartFakeExec) Remove(_ context.Context, req containerexecutor.RemoveRequest) (containerexecutor.RemoveResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.removeCalls++
	f.removed = true
	return containerexecutor.RemoveResult{InstanceID: req.InstanceID}, nil
}

type passthroughRedactor struct{}

func (passthroughRedactor) Redact(_ context.Context, raw []byte, _ bool) ([]byte, bool, error) {
	return raw, true, nil
}

func TestDurableCoordinatorRestartRecoveryPreservesTimeoutAndReceipt(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "evidence-restart")
	fStore, err := evidencefile.New(dir, 1<<20)
	if err != nil {
		t.Fatalf("evidencefile.New: %v", err)
	}
	defer fStore.Close()

	attID := "00000000-0000-4000-8000-000000000401"
	jobID := "00000000-0000-4000-8000-000000000101"
	own, digest := sampleOwnership(attID, jobID)

	jStore := newFakeJournalStore()
	jStore.seedAuthority(outbound.AttemptAuthorityRecord{
		JobID: jobID, AttemptID: attID, ClaimEpoch: 1, Worker: "w-1",
		RecoveryGeneration: 1, OperationDigest: digest,
		BackendID: own.BackendID, BackendGeneration: own.BackendGeneration,
	})
	meta := newFakeEvidenceMetaStore()
	meta.ctxs[attID] = outbound.ContainerEvidenceContext{
		ProgramID:    "00000000-0000-4000-8000-000000000001",
		AssessmentID: "00000000-0000-4000-8000-000000000002",
		JobID:        jobID,
		AttemptID:    attID,
		ToolKey:      "subfinder",
	}

	// Non-zero sub-microsecond nanoseconds to prove receipt digest survives
	// durable journal round-trip across a fresh Coordinator instance.
	startTime := time.Date(2026, 11, 29, 3, 10, 0, 987654321, time.UTC)
	wallDeadline := startTime.Add(30 * time.Second)
	curTime := startTime
	clock := func() time.Time { return curTime }

	attStore, err := bootstrap.NewDurableAttemptStore(jStore)
	if err != nil {
		t.Fatal(err)
	}
	evSink, err := bootstrap.NewDurableEvidenceSink(fStore, meta, clock)
	if err != nil {
		t.Fatal(err)
	}
	exec := &restartFakeExec{}

	// Process 1: Launch + verified wall-clock timeout StopAndCleanup.
	coord1, err := containerexecutor.NewCoordinator(containerexecutor.CoordinatorConfig{
		Executor: exec, Store: attStore, Evidence: evSink, Redactor: passthroughRedactor{},
		Now: clock, OpTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	lOut, err := coord1.Launch(t.Context(), containerexecutor.LaunchRequest{
		Ownership: own, Policy: samplePolicy(), Deadline: wallDeadline,
	})
	if err != nil || lOut.Kind != containerexecutor.OutcomeRunning {
		t.Fatalf("Launch = (%+v, %v)", lOut, err)
	}
	curTime = wallDeadline.Add(time.Second)
	sOut, err := coord1.StopAndCleanup(t.Context(), containerexecutor.StopRequest{
		OperationID: "op-stop-timeout", Ownership: own, InstanceID: lOut.Record.InstanceID,
		TimeoutDeadline: wallDeadline,
	})
	if err != nil || sOut.Kind != containerexecutor.OutcomeRemoved || !sOut.Record.TimedOut {
		t.Fatalf("StopAndCleanup = (%+v, %v), want OutcomeRemoved + TimedOut=true", sOut, err)
	}
	stopBefore, removeBefore := exec.stopCalls, exec.removeCalls

	// Process 2 (simulated restart): brand-new DurableAttemptStore,
	// DurableEvidenceSink, and Coordinator over the persisted stores.
	attStore2, err := bootstrap.NewDurableAttemptStore(jStore)
	if err != nil {
		t.Fatal(err)
	}
	evSink2, err := bootstrap.NewDurableEvidenceSink(fStore, meta, clock)
	if err != nil {
		t.Fatal(err)
	}
	coord2, err := containerexecutor.NewCoordinator(containerexecutor.CoordinatorConfig{
		Executor: exec, Store: attStore2, Evidence: evSink2, Redactor: passthroughRedactor{},
		Now: clock, OpTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	rOut, err := coord2.Reconcile(t.Context(), containerexecutor.ReconcileRequest{Ownership: own})
	if err != nil || rOut.Kind != containerexecutor.OutcomeRemoved || !rOut.Record.TimedOut || !rOut.Record.TerminalProof {
		t.Fatalf("Reconcile after restart = (%+v, %v), want OutcomeRemoved + TimedOut=true + TerminalProof", rOut, err)
	}
	if !rOut.Record.Deadline.Equal(wallDeadline) {
		t.Fatalf("reconciled deadline = %s, want %s", rOut.Record.Deadline.UTC().Format(time.RFC3339Nano), wallDeadline.Format(time.RFC3339Nano))
	}
	if exec.stopCalls != stopBefore || exec.removeCalls != removeBefore {
		t.Fatalf("restart reconcile repeated backend mutations: stop=%d->%d remove=%d->%d", stopBefore, exec.stopCalls, removeBefore, exec.removeCalls)
	}
}
