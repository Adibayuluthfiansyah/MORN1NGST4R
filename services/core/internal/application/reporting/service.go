package reporting

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/audit"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/finding"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/inbound"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

var uuid = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
var idemKey = regexp.MustCompile(`^[A-Za-z0-9_-]{16,64}$`)

type Service struct {
	Store outbound.ReportStore
	Files outbound.EvidenceStore
	Tx    outbound.Transactor
	Audit outbound.AuditSink
	NewID func() string
}

var _ inbound.ReportService = (*Service)(nil)

func human(p inbound.Principal) (audit.Actor, error) {
	if p == nil || p.SessionID() == "" || !p.Actor().IsHuman() || p.Actor().ID() != p.UserID() || !uuid.MatchString(p.UserID()) {
		return audit.Actor{}, inbound.ErrUnauthenticated
	}
	return audit.FromActor(p.Actor())
}

func publicError(err error) error {
	if errors.Is(err, outbound.ErrReportNotFound) {
		return inbound.ErrNotFound
	}
	if errors.Is(err, outbound.ErrStoreUnavailable) {
		return inbound.ErrDatabaseUnavailable
	}
	return err
}

func invalid(field string) error {
	return &inbound.ValidationError{Fields: []inbound.FieldError{{Field: field, Code: "invalid"}}}
}

func (s *Service) Create(ctx context.Context, p inbound.Principal, assessmentID, title, key, requestID string) (finding.Report, bool, error) {
	who, err := human(p)
	if err != nil {
		return finding.Report{}, false, publicError(err)
	}
	if !uuid.MatchString(assessmentID) {
		return finding.Report{}, false, inbound.ErrNotFound
	}
	if !idemKey.MatchString(key) {
		return finding.Report{}, false, invalid("Idempotency-Key")
	}
	if title == "" || strings.TrimSpace(title) == "" || utf8.RuneCountInString(title) > 200 || strings.ContainsRune(title, 0) {
		return finding.Report{}, false, invalid("title")
	}
	fingerprint := sha256.Sum256([]byte(key))
	body, err := json.Marshal(struct {
		Title string `json:"title"`
	}{Title: title})
	if err != nil {
		return finding.Report{}, false, err
	}
	bodyHash := sha256.Sum256(body)
	bodyDigest := hex.EncodeToString(bodyHash[:])
	var r finding.Report
	var replay bool
	err = s.Tx.InTx(ctx, func(ctx context.Context) error {
		id, originalBodyDigest, err := s.Store.LockCreate(ctx, p.UserID(), assessmentID, hex.EncodeToString(fingerprint[:]))
		if err != nil {
			return err
		}
		if id != "" {
			if originalBodyDigest != bodyDigest {
				return finding.ErrIdempotency
			}
			r, err = s.Store.Report(ctx, p.UserID(), id, false)
			if err != nil {
				return err
			}
			r.State, r.StorageKey, r.SHA256, r.Size, r.FinalizedAt = finding.Draft, "", nil, nil, nil
			replay = true
			return nil
		}
		if err := s.Audit.Gate(ctx); err != nil {
			return err
		}
		program, state, archived, err := s.Store.Assessment(ctx, p.UserID(), assessmentID, true)
		if err != nil {
			return err
		}
		if archived {
			return inbound.ErrProgramArchived
		}
		if state == "cancelled" {
			return finding.ErrConflict
		}
		r = finding.Report{ID: s.NewID(), ProgramID: program, AssessmentID: assessmentID, Title: title, State: finding.Draft, CreatedAt: time.Now().UTC().Truncate(time.Microsecond)}
		if err := s.Store.InsertReport(ctx, p.UserID(), r); err != nil {
			return err
		}
		selections, err := s.Store.DefaultReportSelections(ctx, assessmentID)
		if err != nil {
			return err
		}
		if len(selections) > 200 {
			return invalid("findings")
		}
		if err := s.Store.ReplaceReportMembers(ctx, p.UserID(), r, selections); err != nil {
			return err
		}
		return s.event(ctx, who, "report.created", requestID, r, map[string]any{"requestFingerprint": hex.EncodeToString(fingerprint[:]), "bodyDigest": bodyDigest})
	})
	if err != nil {
		s.denied(ctx, who, "report.created", requestID, r.ID)
		return finding.Report{}, false, publicError(err)
	}
	return r, replay, nil
}

func (s *Service) List(ctx context.Context, p inbound.Principal, assessmentID, state string, page inbound.PageInput) ([]finding.Report, inbound.PageInfo, error) {
	_, err := human(p)
	if err != nil {
		return nil, inbound.PageInfo{}, publicError(err)
	}
	if !uuid.MatchString(assessmentID) {
		return nil, inbound.PageInfo{}, inbound.ErrNotFound
	}
	if state != "" && state != finding.Draft && state != finding.Final {
		return nil, inbound.PageInfo{}, invalid("state")
	}
	if page.Cursor != "" && !uuid.MatchString(page.Cursor) {
		return nil, inbound.PageInfo{}, invalid("cursor")
	}
	limit := page.Limit
	if limit == 0 {
		limit = 50
	}
	if limit < 1 || limit > 200 {
		return nil, inbound.PageInfo{}, invalid("limit")
	}
	if _, _, _, err := s.Store.Assessment(ctx, p.UserID(), assessmentID, false); err != nil {
		return nil, inbound.PageInfo{}, publicError(err)
	}
	rows, err := s.Store.ListReports(ctx, p.UserID(), assessmentID, state, page.Cursor, page.Descending, limit+1)
	info := inbound.PageInfo{Limit: limit}
	if len(rows) > limit {
		rows = rows[:limit]
		info.HasMore = true
		info.NextCursor = rows[len(rows)-1].ID
	}
	return rows, info, publicError(err)
}

func (s *Service) Get(ctx context.Context, p inbound.Principal, id string) (finding.Report, error) {
	_, err := human(p)
	if err != nil {
		return finding.Report{}, publicError(err)
	}
	if !uuid.MatchString(id) {
		return finding.Report{}, inbound.ErrNotFound
	}
	r, err := s.Store.Report(ctx, p.UserID(), id, false)
	if err != nil {
		return finding.Report{}, publicError(err)
	}
	r.Members, err = s.Store.ReportMembers(ctx, r.ID)
	return r, publicError(err)
}

func (s *Service) SetFindings(ctx context.Context, p inbound.Principal, id, requestID string, selections []finding.Selection) (finding.Report, error) {
	if selections == nil || len(selections) > 200 {
		return finding.Report{}, invalid("findings")
	}
	seen := make(map[string]bool, len(selections))
	for _, selection := range selections {
		if !uuid.MatchString(selection.FindingID) || seen[selection.FindingID] || (selection.Section != finding.Confirmed && selection.Section != finding.Candidate) {
			return finding.Report{}, invalid("findings")
		}
		seen[selection.FindingID] = true
	}
	var oldKey string
	r, err := s.change(ctx, p, id, requestID, "report.findings_set", func(ctx context.Context, r finding.Report) error {
		members, err := s.Store.ReportMembers(ctx, r.ID)
		if err != nil {
			return err
		}
		same := len(members) == len(selections)
		requested := make(map[string]string, len(selections))
		for _, selection := range selections {
			requested[selection.FindingID] = selection.Section
		}
		for _, member := range members {
			if requested[member.FindingID] != member.Section {
				same = false
				break
			}
		}
		if same {
			if err := s.Store.ValidateReportMembers(ctx, r.ID); !errors.Is(err, finding.ErrNotVerified) {
				return err
			}
		}
		oldKey = r.StorageKey
		return s.Store.ReplaceReportMembers(ctx, p.UserID(), r, selections)
	})
	if err == nil && oldKey != "" {
		_ = s.Files.Remove(ctx, oldKey)
	}
	return r, publicError(err)
}

func (s *Service) Generate(ctx context.Context, p inbound.Principal, id, requestID string) (finding.Report, error) {
	var newKey string
	var written bool
	r, err := s.change(ctx, p, id, requestID, "report.generated", func(ctx context.Context, r finding.Report) error {
		if r.StorageKey != "" {
			return finding.ErrConflict
		}
		if err := s.Store.ValidateReportMembers(ctx, r.ID); err != nil {
			return err
		}
		rows, err := s.Store.ReportMembers(ctx, r.ID)
		if err != nil {
			return err
		}
		items := make([]renderFinding, 0, len(rows))
		for _, f := range rows {
			if len(f.Title)+len(f.Class)+len(f.Parameter)+len(f.Description)+len(f.EvidenceReferences) > 64<<10 {
				return outbound.ErrEvidenceTooLarge
			}
			items = append(items, renderFinding{Title: f.Title, Class: f.Class, Parameter: f.Parameter, Description: f.Description, EvidenceReferences: f.EvidenceReferences, Confirmed: f.Section == finding.Confirmed})
		}
		markdown, err := renderMarkdown(r.Title, items)
		if err != nil {
			return err
		}
		newKey = s.NewID()
		result, err := s.Files.Put(ctx, newKey, markdown)
		if err != nil {
			return err
		}
		written = true
		return s.Store.SetReportArtifact(ctx, r.ID, newKey, result.Digest[:], result.Size)
	})
	if err != nil && written {
		// An ambiguous commit may reference this file. Recheck metadata before cleanup.
		if live, getErr := s.Store.Report(context.WithoutCancel(ctx), p.UserID(), id, false); getErr == nil && live.StorageKey != newKey {
			_ = s.Files.Remove(context.WithoutCancel(ctx), newKey)
		}
	}
	return r, publicError(err)
}

func (s *Service) Finalize(ctx context.Context, p inbound.Principal, id, requestID string) (finding.Report, error) {
	return s.change(ctx, p, id, requestID, "report.finalized", func(ctx context.Context, r finding.Report) error {
		if err := s.Store.ValidateReportMembers(ctx, r.ID); err != nil {
			return err
		}
		if _, err := s.read(ctx, r); err != nil {
			return err
		}
		return s.Store.FinalizeReport(ctx, r.ID, p.UserID())
	})
}

func (s *Service) Export(ctx context.Context, p inbound.Principal, id, requestID string) ([]byte, error) {
	who, err := human(p)
	if err != nil {
		return nil, publicError(err)
	}
	if !uuid.MatchString(id) {
		return nil, inbound.ErrNotFound
	}
	if err := s.Audit.Gate(ctx); err != nil {
		return nil, publicError(err)
	}
	var data []byte
	err = s.Tx.InTx(ctx, func(ctx context.Context) error {
		r, err := s.Store.Report(ctx, p.UserID(), id, true)
		if err != nil {
			return err
		}
		if r.State == finding.Draft {
			if err := s.Store.ValidateReportMembers(ctx, r.ID); err != nil {
				return err
			}
		}
		data, err = s.read(ctx, r)
		if err != nil {
			return err
		}
		return s.event(ctx, who, "report.exported", requestID, r, map[string]any{"sha256": hex.EncodeToString(r.SHA256)})
	})
	if err != nil {
		s.denied(ctx, who, "report.exported", requestID, id)
		return nil, publicError(err)
	}
	return data, nil
}

func (s *Service) read(ctx context.Context, r finding.Report) ([]byte, error) {
	if r.StorageKey == "" || r.Size == nil {
		return nil, finding.ErrNotGenerated
	}
	obs, data, err := s.Files.Read(ctx, r.StorageKey, *r.Size)
	if err != nil {
		return nil, publicError(err)
	}
	if !obs.Found || !obs.Safe || obs.Size != *r.Size || !bytes.Equal(obs.Digest[:], r.SHA256) || int64(len(data)) != *r.Size {
		return nil, finding.ErrConflict
	}
	return data, nil
}

func (s *Service) change(ctx context.Context, p inbound.Principal, id, requestID, action string, fn func(context.Context, finding.Report) error) (finding.Report, error) {
	who, err := human(p)
	if err != nil {
		return finding.Report{}, publicError(err)
	}
	if !uuid.MatchString(id) {
		return finding.Report{}, inbound.ErrNotFound
	}
	if err := s.Audit.Gate(ctx); err != nil {
		return finding.Report{}, publicError(err)
	}
	var result finding.Report
	err = s.Tx.InTx(ctx, func(ctx context.Context) error {
		r, err := s.Store.Report(ctx, p.UserID(), id, true)
		if err != nil {
			return err
		}
		if r.State != finding.Draft {
			return finding.ErrConflict
		}
		_, _, archived, err := s.Store.Assessment(ctx, p.UserID(), r.AssessmentID, true)
		if err != nil {
			return err
		}
		if archived {
			return inbound.ErrProgramArchived
		}
		if err := fn(ctx, r); err != nil {
			return err
		}
		result, err = s.Get(ctx, p, id)
		if err != nil {
			return err
		}
		details := map[string]any{}
		if len(result.SHA256) > 0 {
			details["sha256"] = hex.EncodeToString(result.SHA256)
		}
		return s.event(ctx, who, action, requestID, r, details)
	})
	if err != nil {
		s.denied(ctx, who, action, requestID, id)
		return finding.Report{}, publicError(err)
	}
	return result, nil
}

func (s *Service) event(ctx context.Context, who audit.Actor, action, requestID string, r finding.Report, detail map[string]any) error {
	ev, err := audit.New(s.NewID(), audit.Input{Actor: who, Action: action, Outcome: audit.Success, RequestID: requestID,
		Subject: audit.Subject{ProgramID: r.ProgramID, AssessmentID: r.AssessmentID, EntityType: "report", EntityID: r.ID}, Detail: detail})
	if err != nil {
		return err
	}
	return s.Audit.Require(ctx, ev)
}

func (s *Service) denied(ctx context.Context, who audit.Actor, action, requestID, id string) {
	var subject audit.Subject
	if id != "" {
		subject = audit.Subject{EntityType: "report", EntityID: id}
	}
	event, err := audit.New(s.NewID(), audit.Input{Actor: who, Action: action, Outcome: audit.Denied, Reason: "request_refused", RequestID: requestID, Subject: subject})
	if err == nil {
		_ = s.Audit.Record(ctx, event)
	}
}
