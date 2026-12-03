-- +goose Up
-- M14 report metadata and finding snapshots. Bytes are in the report store.
CREATE TABLE morningstar.reports (
    id uuid PRIMARY KEY,
    program_id uuid NOT NULL REFERENCES morningstar.programs(id) ON DELETE RESTRICT,
    assessment_id uuid NOT NULL,
    title text NOT NULL CHECK (length(btrim(title)) BETWEEN 1 AND 200),
    state text NOT NULL DEFAULT 'draft' CHECK (state IN ('draft','final')),
    format text NOT NULL DEFAULT 'markdown' CHECK (format = 'markdown'),
    storage_key text CHECK (storage_key ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'),
    sha256 bytea,
    size_bytes bigint,
    created_by uuid NOT NULL REFERENCES morningstar.users(id) ON DELETE RESTRICT,
    finalized_by uuid REFERENCES morningstar.users(id) ON DELETE RESTRICT,
    finalized_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (program_id,id),
    FOREIGN KEY (program_id,assessment_id) REFERENCES morningstar.assessments(program_id,id) ON DELETE RESTRICT,
    CHECK ((storage_key IS NULL AND sha256 IS NULL AND size_bytes IS NULL)
        OR (storage_key IS NOT NULL AND COALESCE(length(sha256) = 32 AND size_bytes > 0,false))),
    CHECK ((state = 'draft' AND finalized_by IS NULL AND finalized_at IS NULL)
        OR (state = 'final' AND finalized_by IS NOT NULL AND finalized_at IS NOT NULL AND sha256 IS NOT NULL))
);

CREATE TABLE morningstar.report_findings (
    report_id uuid NOT NULL,
    finding_id uuid NOT NULL,
    program_id uuid NOT NULL REFERENCES morningstar.programs(id) ON DELETE RESTRICT,
    section text NOT NULL CHECK (section IN ('confirmed','unverified_candidates')),
    finding_status_at_inclusion text NOT NULL CHECK (finding_status_at_inclusion IN (
        'candidate','needs_review','inconclusive','false_positive','not_reproducible','awaiting_human_verification','verified')),
    verification_id uuid,
    included_by uuid NOT NULL REFERENCES morningstar.users(id) ON DELETE RESTRICT,
    included_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (report_id,finding_id),
    FOREIGN KEY (program_id,report_id) REFERENCES morningstar.reports(program_id,id) ON DELETE RESTRICT,
    FOREIGN KEY (program_id,finding_id) REFERENCES morningstar.findings(program_id,id) ON DELETE RESTRICT,
    FOREIGN KEY (finding_id,verification_id) REFERENCES morningstar.finding_verifications(finding_id,id) ON DELETE RESTRICT,
    CHECK ((section = 'confirmed' AND finding_status_at_inclusion = 'verified' AND verification_id IS NOT NULL)
        OR (section = 'unverified_candidates' AND finding_status_at_inclusion <> 'verified' AND verification_id IS NULL))
);

CREATE INDEX reports_assessment_idx ON morningstar.reports (assessment_id,created_at DESC,id DESC);
CREATE INDEX report_findings_finding_idx ON morningstar.report_findings (finding_id);

CREATE VIEW morningstar.finding_report_status AS
SELECT f.id AS finding_id, CASE
    WHEN bool_or(r.state = 'final') THEN 'in_final'
    WHEN bool_or(r.state = 'draft') THEN 'in_draft'
    ELSE 'not_reported'
END AS report_status
FROM morningstar.findings f
LEFT JOIN morningstar.report_findings rf ON rf.finding_id = f.id
LEFT JOIN morningstar.reports r ON r.id = rf.report_id
GROUP BY f.id;

-- +goose StatementBegin
CREATE FUNCTION morningstar.report_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND OLD.state = 'draft' THEN RETURN NEW; END IF;
    RAISE EXCEPTION 'report cannot be edited or removed' USING ERRCODE = '23001';
END;
$$;
-- +goose StatementEnd
CREATE TRIGGER report_guard BEFORE UPDATE OR DELETE ON morningstar.reports
    FOR EACH ROW EXECUTE FUNCTION morningstar.report_guard();

-- +goose StatementBegin
CREATE FUNCTION morningstar.report_membership_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
DECLARE
    parent morningstar.reports%ROWTYPE;
    item morningstar.findings%ROWTYPE;
BEGIN
    IF TG_OP = 'UPDATE' THEN
        RAISE EXCEPTION 'replace report membership instead of updating a row' USING ERRCODE = '23001';
    END IF;
    SELECT * INTO STRICT parent FROM morningstar.reports
        WHERE id = CASE WHEN TG_OP = 'DELETE' THEN OLD.report_id ELSE NEW.report_id END FOR UPDATE;
    IF parent.state <> 'draft' OR parent.storage_key IS NOT NULL THEN
        RAISE EXCEPTION 'membership requires a draft without a generated artifact' USING ERRCODE = '23001';
    END IF;
    IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended(NEW.finding_id::text,27422));
    SELECT * INTO STRICT item FROM morningstar.findings WHERE id = NEW.finding_id;
    IF (parent.program_id,parent.assessment_id) IS DISTINCT FROM (item.program_id,item.assessment_id)
       OR item.status <> NEW.finding_status_at_inclusion
       OR item.verification_id IS DISTINCT FROM NEW.verification_id THEN
        RAISE EXCEPTION 'report finding or current verification does not match' USING ERRCODE = '23001';
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd
CREATE TRIGGER report_membership_guard BEFORE INSERT OR UPDATE OR DELETE ON morningstar.report_findings
    FOR EACH ROW EXECUTE FUNCTION morningstar.report_membership_guard();
CREATE TRIGGER reports_truncate_guard BEFORE TRUNCATE ON morningstar.reports
    FOR EACH STATEMENT EXECUTE FUNCTION morningstar.audit_events_guard();
CREATE TRIGGER report_findings_truncate_guard BEFORE TRUNCATE ON morningstar.report_findings
    FOR EACH STATEMENT EXECUTE FUNCTION morningstar.audit_events_guard();
REVOKE EXECUTE ON FUNCTION morningstar.report_guard(),morningstar.report_membership_guard() FROM PUBLIC;
GRANT SELECT, INSERT ON morningstar.reports TO ms_api;
GRANT UPDATE (state,storage_key,sha256,size_bytes,finalized_by,finalized_at) ON morningstar.reports TO ms_api;
GRANT SELECT, INSERT ON morningstar.report_findings TO ms_api;

-- +goose StatementBegin
CREATE FUNCTION morningstar.clear_draft_report_findings(report_id uuid, owner_id uuid) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
    PERFORM 1 FROM morningstar.reports r JOIN morningstar.programs p ON p.id=r.program_id
        WHERE r.id=$1 AND p.owner_user_id=$2 AND p.status <> 'archived' AND r.state='draft' FOR UPDATE OF r;
    IF NOT FOUND THEN RETURN false; END IF;
    UPDATE morningstar.reports SET storage_key=NULL,sha256=NULL,size_bytes=NULL WHERE id=$1;
    DELETE FROM morningstar.report_findings m WHERE m.report_id=$1;
    RETURN true;
END;
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION morningstar.clear_draft_report_findings(uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION morningstar.clear_draft_report_findings(uuid,uuid) TO ms_api;
GRANT SELECT ON morningstar.finding_report_status TO ms_api;
