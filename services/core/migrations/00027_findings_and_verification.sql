-- +goose Up
-- M22. Finding state and evidence provenance. Report storage belongs to M14.
CREATE TABLE morningstar.findings (
    id uuid PRIMARY KEY,
    program_id uuid NOT NULL REFERENCES morningstar.programs (id) ON DELETE RESTRICT,
    assessment_id uuid NOT NULL,
    finding_key bytea NOT NULL CHECK (length(finding_key) = 32),
    title text NOT NULL,
    vulnerability_class text NOT NULL,
    asset_id uuid,
    endpoint_id uuid,
    parameter_name text,
    description text,
    origin text NOT NULL CHECK (origin IN ('ai', 'tool', 'human')),
    status text NOT NULL DEFAULT 'candidate' CHECK (status IN (
        'candidate', 'needs_review', 'inconclusive', 'false_positive', 'not_reproducible', 'awaiting_human_verification', 'verified')),
    verification_id uuid,
    created_by_kind text NOT NULL CHECK (created_by_kind IN ('user', 'ai', 'worker', 'tool')),
    created_by_user_id uuid REFERENCES morningstar.users (id) ON DELETE RESTRICT,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    version integer NOT NULL DEFAULT 1 CHECK (version >= 1),
    CHECK ((created_by_kind = 'user') = (created_by_user_id IS NOT NULL)),
    CHECK ((created_by_kind = 'user') = (origin = 'human')),
    CHECK ((status = 'verified') = (verification_id IS NOT NULL)),
    CHECK (asset_id IS NOT NULL OR endpoint_id IS NOT NULL),
    UNIQUE (assessment_id, finding_key),
    UNIQUE (program_id, id),
    FOREIGN KEY (program_id, assessment_id) REFERENCES morningstar.assessments (program_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (program_id, asset_id) REFERENCES morningstar.assets (program_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (program_id, endpoint_id) REFERENCES morningstar.endpoints (program_id, id) ON DELETE RESTRICT
);

CREATE TABLE morningstar.validation_records (
    id uuid PRIMARY KEY,
    finding_id uuid NOT NULL REFERENCES morningstar.findings (id) ON DELETE RESTRICT,
    kind text NOT NULL CHECK (kind IN ('manual_review', 'reproduction_replay', 'automated_recommendation')),
    result text NOT NULL CHECK (result IN ('reproduced', 'not_reproduced', 'inconclusive', 'false_positive_suspected')),
    is_recommendation boolean NOT NULL,
    origin text NOT NULL CHECK (origin IN ('human', 'ai', 'tool')),
    replay_job_id uuid REFERENCES morningstar.jobs (id) ON DELETE RESTRICT,
    notes text,
    recorded_by_user_id uuid REFERENCES morningstar.users (id) ON DELETE RESTRICT,
    created_at timestamptz NOT NULL DEFAULT now(),
    CHECK ((origin = 'human') = (recorded_by_user_id IS NOT NULL)),
    CHECK (origin = 'human' OR is_recommendation),
    CHECK (kind <> 'automated_recommendation' OR is_recommendation),
    UNIQUE (finding_id, id)
);

CREATE TABLE morningstar.finding_transitions (
    id uuid PRIMARY KEY,
    finding_id uuid NOT NULL REFERENCES morningstar.findings (id) ON DELETE RESTRICT,
    from_status text,
    to_status text NOT NULL,
    actor_kind text NOT NULL CHECK (actor_kind IN ('user', 'ai', 'worker', 'tool')),
    actor_user_id uuid REFERENCES morningstar.users (id) ON DELETE RESTRICT,
    reason text,
    validation_id uuid,
    request_id uuid,
    created_at timestamptz NOT NULL DEFAULT now(),
    CHECK ((actor_kind = 'user') = (actor_user_id IS NOT NULL)),
    CHECK (actor_kind = 'user' OR
        (from_status IS NULL AND to_status = 'candidate') OR
        (COALESCE(from_status = 'candidate', false) AND to_status = 'needs_review')),
    CHECK (to_status <> 'verified' OR
        (actor_kind = 'user' AND from_status IS NOT DISTINCT FROM 'awaiting_human_verification' AND validation_id IS NOT NULL)),
    CHECK (CASE WHEN from_status IS NULL THEN to_status = 'candidate' ELSE
        (from_status, to_status) IN (
            ('candidate', 'needs_review'), ('needs_review', 'inconclusive'), ('needs_review', 'false_positive'),
            ('needs_review', 'not_reproducible'), ('needs_review', 'awaiting_human_verification'),
            ('awaiting_human_verification', 'verified'), ('awaiting_human_verification', 'needs_review'),
            ('inconclusive', 'needs_review'), ('false_positive', 'needs_review'),
            ('not_reproducible', 'needs_review'), ('verified', 'needs_review'))
    END),
    CHECK (from_status IS NULL OR actor_kind <> 'user' OR COALESCE(length(btrim(reason)), 0) > 0),
    UNIQUE (finding_id, id),
    FOREIGN KEY (finding_id, validation_id) REFERENCES morningstar.validation_records (finding_id, id) ON DELETE RESTRICT
);

CREATE TABLE morningstar.finding_evidence (
    finding_id uuid NOT NULL,
    evidence_id uuid NOT NULL,
    program_id uuid NOT NULL,
    relation text NOT NULL DEFAULT 'supports' CHECK (relation IN ('supports', 'reproduction', 'context')),
    validation_id uuid,
    linked_by_kind text NOT NULL CHECK (linked_by_kind IN ('user', 'ai', 'worker', 'tool')),
    linked_by_user_id uuid REFERENCES morningstar.users (id) ON DELETE RESTRICT,
    linked_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (finding_id, evidence_id),
    CHECK ((linked_by_kind = 'user') = (linked_by_user_id IS NOT NULL)),
    FOREIGN KEY (program_id, finding_id) REFERENCES morningstar.findings (program_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (program_id, evidence_id) REFERENCES morningstar.evidence_items (program_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (finding_id, validation_id) REFERENCES morningstar.validation_records (finding_id, id) ON DELETE RESTRICT
);

CREATE TABLE morningstar.finding_verifications (
    id uuid PRIMARY KEY,
    finding_id uuid NOT NULL REFERENCES morningstar.findings (id) ON DELETE RESTRICT,
    verified_by uuid NOT NULL REFERENCES morningstar.users (id) ON DELETE RESTRICT,
    verified_at timestamptz NOT NULL DEFAULT now(),
    validation_id uuid NOT NULL,
    notes text NOT NULL CHECK (length(btrim(notes)) > 0),
    reauth_grant_id uuid REFERENCES morningstar.reauth_grants (id) ON DELETE RESTRICT,
    superseded_by_transition_id uuid,
    UNIQUE (finding_id, id),
    FOREIGN KEY (finding_id, validation_id) REFERENCES morningstar.validation_records (finding_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (finding_id, superseded_by_transition_id) REFERENCES morningstar.finding_transitions (finding_id, id) ON DELETE RESTRICT DEFERRABLE INITIALLY DEFERRED
);

ALTER TABLE morningstar.findings
    ADD FOREIGN KEY (id, verification_id) REFERENCES morningstar.finding_verifications (finding_id, id)
    ON DELETE RESTRICT DEFERRABLE INITIALLY DEFERRED;

CREATE TABLE morningstar.finding_verification_evidence (
    verification_id uuid NOT NULL REFERENCES morningstar.finding_verifications (id) ON DELETE RESTRICT,
    evidence_id uuid NOT NULL REFERENCES morningstar.evidence_items (id) ON DELETE RESTRICT,
    sha256_at_verification bytea NOT NULL CHECK (length(sha256_at_verification) = 32),
    integrity_check_id uuid NOT NULL REFERENCES morningstar.evidence_integrity_checks (id) ON DELETE RESTRICT,
    PRIMARY KEY (verification_id, evidence_id)
);

CREATE INDEX findings_assessment_idx ON morningstar.findings (assessment_id, status, created_at DESC);
CREATE INDEX findings_asset_idx ON morningstar.findings (asset_id) WHERE asset_id IS NOT NULL;
CREATE INDEX finding_transitions_idx ON morningstar.finding_transitions (finding_id, created_at);
CREATE UNIQUE INDEX finding_transitions_initial_idx ON morningstar.finding_transitions (finding_id) WHERE from_status IS NULL;
CREATE INDEX finding_evidence_evidence_idx ON morningstar.finding_evidence (evidence_id);
CREATE INDEX validation_records_finding_idx ON morningstar.validation_records (finding_id, created_at DESC);
CREATE INDEX finding_verifications_finding_idx ON morningstar.finding_verifications (finding_id, verified_at DESC);
CREATE UNIQUE INDEX finding_verifications_reauth_idx ON morningstar.finding_verifications (reauth_grant_id) WHERE reauth_grant_id IS NOT NULL;
CREATE UNIQUE INDEX finding_verifications_active_idx ON morningstar.finding_verifications (finding_id) WHERE superseded_by_transition_id IS NULL;

-- +goose StatementBegin
CREATE FUNCTION morningstar.finding_worker_actor_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
DECLARE
    actor_value text;
BEGIN
    IF current_user <> 'ms_worker' THEN RETURN NEW; END IF;
    actor_value := to_jsonb(NEW)->>TG_ARGV[0];
    IF actor_value IN ('user', 'human') THEN
        RAISE EXCEPTION 'worker cannot claim human finding authority' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd
CREATE TRIGGER findings_worker_guard BEFORE INSERT ON morningstar.findings FOR EACH ROW EXECUTE FUNCTION morningstar.finding_worker_actor_guard('created_by_kind');
CREATE TRIGGER finding_transitions_actor_guard BEFORE INSERT ON morningstar.finding_transitions FOR EACH ROW EXECUTE FUNCTION morningstar.finding_worker_actor_guard('actor_kind');
CREATE TRIGGER finding_evidence_worker_guard BEFORE INSERT ON morningstar.finding_evidence FOR EACH ROW EXECUTE FUNCTION morningstar.finding_worker_actor_guard('linked_by_kind');
CREATE TRIGGER validation_records_worker_guard BEFORE INSERT ON morningstar.validation_records FOR EACH ROW EXECUTE FUNCTION morningstar.finding_worker_actor_guard('origin');

-- Serialize all changes to the evidence set against verification on this finding.
-- +goose StatementBegin
CREATE FUNCTION morningstar.finding_evidence_scope_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended(NEW.finding_id::text, 27422));
    IF NOT EXISTS (
        SELECT 1 FROM morningstar.findings f JOIN morningstar.evidence_items e
            ON (e.program_id, e.assessment_id) = (f.program_id, f.assessment_id)
        WHERE f.id = NEW.finding_id AND e.id = NEW.evidence_id
    ) THEN
        RAISE EXCEPTION 'finding evidence assessment mismatch' USING ERRCODE = '23001';
    END IF;
    IF NEW.validation_id IS NOT NULL AND EXISTS (
        SELECT 1 FROM morningstar.finding_verifications v WHERE v.validation_id = NEW.validation_id
    ) THEN
        RAISE EXCEPTION 'verified evidence set is immutable' USING ERRCODE = '23001';
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd
CREATE TRIGGER finding_evidence_scope_guard BEFORE INSERT ON morningstar.finding_evidence
    FOR EACH ROW EXECUTE FUNCTION morningstar.finding_evidence_scope_guard();

-- Only the transition trigger may project state or supersede a verification.
-- +goose StatementBegin
CREATE FUNCTION morningstar.apply_finding_transition() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
    f morningstar.findings%ROWTYPE;
    latest timestamptz;
    proof_id uuid;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended(NEW.finding_id::text, 27422));
    SELECT * INTO STRICT f FROM morningstar.findings WHERE id = NEW.finding_id FOR UPDATE;
    SELECT max(created_at) INTO latest FROM morningstar.finding_transitions WHERE finding_id = NEW.finding_id;
    NEW.created_at := greatest(clock_timestamp(), latest + interval '1 microsecond', f.created_at);
    IF NEW.from_status IS NULL THEN
        IF latest IS NOT NULL OR f.status <> 'candidate' OR f.created_by_kind <> NEW.actor_kind
           OR f.created_by_user_id IS DISTINCT FROM NEW.actor_user_id THEN
            RAISE EXCEPTION 'invalid initial finding transition' USING ERRCODE = '23001';
        END IF;
        RETURN NEW;
    END IF;
    IF latest IS NULL OR f.status <> NEW.from_status THEN
        RAISE EXCEPTION 'finding transition source changed' USING ERRCODE = '23001';
    END IF;
    IF NEW.to_status = 'verified' THEN
        SELECT id INTO proof_id FROM morningstar.finding_verifications
        WHERE finding_id = f.id AND verified_by = NEW.actor_user_id AND validation_id = NEW.validation_id
          AND superseded_by_transition_id IS NULL;
        IF proof_id IS NULL THEN
            RAISE EXCEPTION 'finding verification is missing' USING ERRCODE = '23001';
        END IF;
    ELSIF f.verification_id IS NOT NULL THEN
        -- The deferred foreign key sees the reopen transition at commit.
        UPDATE morningstar.finding_verifications SET superseded_by_transition_id = NEW.id
        WHERE id = f.verification_id AND superseded_by_transition_id IS NULL;
    END IF;
    UPDATE morningstar.findings SET status = NEW.to_status, verification_id = proof_id,
        version = version + 1, updated_at = NEW.created_at
    WHERE id = f.id;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd
CREATE TRIGGER finding_transitions_apply BEFORE INSERT ON morningstar.finding_transitions
    FOR EACH ROW EXECUTE FUNCTION morningstar.apply_finding_transition();

-- +goose StatementBegin
CREATE FUNCTION morningstar.finding_state_parity() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
    current_status text;
    last_status text;
BEGIN
    SELECT status INTO STRICT current_status FROM morningstar.findings WHERE id = NEW.id;
    SELECT to_status INTO last_status FROM morningstar.finding_transitions
      WHERE finding_id = NEW.id ORDER BY created_at DESC LIMIT 1;
    IF current_status IS DISTINCT FROM last_status THEN
        RAISE EXCEPTION 'finding state must match transition history' USING ERRCODE = '23001';
    END IF;
    RETURN NULL;
END;
$$;
-- +goose StatementEnd
CREATE CONSTRAINT TRIGGER finding_state_parity AFTER INSERT OR UPDATE ON morningstar.findings
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION morningstar.finding_state_parity();

-- +goose StatementBegin
CREATE FUNCTION morningstar.finding_verification_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND OLD.superseded_by_transition_id IS NULL AND NEW.superseded_by_transition_id IS NOT NULL
       AND (to_jsonb(NEW) - 'superseded_by_transition_id') = (to_jsonb(OLD) - 'superseded_by_transition_id') THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'finding verification is immutable' USING ERRCODE = '23001';
END;
$$;
-- +goose StatementEnd
CREATE TRIGGER finding_verifications_guard BEFORE UPDATE OR DELETE ON morningstar.finding_verifications
    FOR EACH ROW EXECUTE FUNCTION morningstar.finding_verification_guard();

-- An active verification needs the exact linked set, committed checks from the
-- same human and evidence that is still active and intact at the commit.
-- +goose StatementBegin
CREATE FUNCTION morningstar.finding_verification_proof_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
    v morningstar.finding_verifications%ROWTYPE;
    evidence_count bigint;
    linked_count bigint;
    proof_count bigint;
    proof record;
    reauth_policy jsonb;
BEGIN
    SELECT * INTO STRICT v FROM morningstar.finding_verifications WHERE id = NEW.id;
    IF NOT EXISTS (
        SELECT 1 FROM morningstar.findings f WHERE f.id = v.finding_id AND f.verification_id = v.id AND f.status = 'verified'
    ) THEN
        RAISE EXCEPTION 'verification must be the active finding record' USING ERRCODE = '23001';
    END IF;
    SELECT value INTO reauth_policy FROM morningstar.policy_settings
      WHERE setting_key = 'verification_requires_reauth' AND superseded_at IS NULL
      ORDER BY version_no DESC LIMIT 1;
    IF reauth_policy IS NOT NULL AND jsonb_typeof(reauth_policy) <> 'boolean' THEN
        RAISE EXCEPTION 'invalid finding verification policy' USING ERRCODE = '23001';
    END IF;
    IF COALESCE(reauth_policy = 'true'::jsonb, false) AND v.reauth_grant_id IS NULL THEN
        RAISE EXCEPTION 'finding verification requires reauthentication' USING ERRCODE = '23001';
    END IF;
    IF v.reauth_grant_id IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM morningstar.reauth_grants g WHERE g.id = v.reauth_grant_id
           AND g.user_id = v.verified_by AND g.purpose = 'verification'
           AND g.consumed_at IS NOT NULL AND g.consumed_at < g.expires_at
    ) THEN
        RAISE EXCEPTION 'finding verification grant is invalid' USING ERRCODE = '23001';
    END IF;
    SELECT count(*) INTO linked_count FROM morningstar.finding_evidence
      WHERE finding_id = v.finding_id AND validation_id = v.validation_id;
    SELECT count(*) INTO proof_count FROM morningstar.finding_verification_evidence WHERE verification_id = v.id;
    evidence_count := 0;
    FOR proof IN
        SELECT e.id, c.evidence_id, c.result, c.trigger, c.actor_user_id, c.observed_sha256,
               e.sha256, p.sha256_at_verification, s.integrity_state, s.retention_state, s.last_check_id, p.integrity_check_id
        FROM morningstar.finding_verification_evidence p
        JOIN morningstar.finding_evidence l ON l.finding_id = v.finding_id AND l.validation_id = v.validation_id AND l.evidence_id = p.evidence_id
        JOIN morningstar.evidence_items e ON e.id = p.evidence_id
        JOIN morningstar.evidence_integrity_checks c ON c.id = p.integrity_check_id
        JOIN morningstar.evidence_status s ON s.evidence_id = e.id
        WHERE p.verification_id = v.id ORDER BY e.id FOR SHARE OF s
    LOOP
        IF proof.id IS DISTINCT FROM proof.evidence_id OR proof.result <> 'match' OR proof.trigger <> 'pre_verification'
           OR proof.actor_user_id IS DISTINCT FROM v.verified_by OR proof.sha256 IS DISTINCT FROM proof.observed_sha256
           OR proof.sha256 IS DISTINCT FROM proof.sha256_at_verification OR proof.integrity_state <> 'ok'
           OR proof.retention_state <> 'active' OR proof.last_check_id IS DISTINCT FROM proof.integrity_check_id THEN
            RAISE EXCEPTION 'finding evidence proof is invalid or stale' USING ERRCODE = '23001';
        END IF;
        evidence_count := evidence_count + 1;
    END LOOP;
    IF evidence_count = 0 OR evidence_count <> linked_count OR evidence_count <> proof_count THEN
        RAISE EXCEPTION 'finding verification does not cover all linked evidence' USING ERRCODE = '23001';
    END IF;
    RETURN NULL;
END;
$$;
-- +goose StatementEnd
CREATE CONSTRAINT TRIGGER finding_verification_proof AFTER INSERT ON morningstar.finding_verifications
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION morningstar.finding_verification_proof_guard();
-- +goose StatementBegin
CREATE FUNCTION morningstar.finding_verification_evidence_pending() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
DECLARE
    target_id uuid;
BEGIN
    SELECT finding_id INTO STRICT target_id FROM morningstar.finding_verifications WHERE finding_verifications.id = NEW.verification_id;
    PERFORM pg_advisory_xact_lock(hashtextextended(target_id::text, 27422));
    IF NOT EXISTS (
        SELECT 1 FROM morningstar.findings f JOIN morningstar.finding_verifications v ON v.finding_id = f.id
        WHERE f.id = target_id AND v.id = NEW.verification_id AND f.status = 'awaiting_human_verification'
           AND v.superseded_by_transition_id IS NULL
    ) THEN
        RAISE EXCEPTION 'verification evidence can only be added before verification' USING ERRCODE = '23001';
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd
CREATE TRIGGER finding_verification_evidence_pending BEFORE INSERT ON morningstar.finding_verification_evidence
    FOR EACH ROW EXECUTE FUNCTION morningstar.finding_verification_evidence_pending();

-- +goose StatementBegin
DO $$
DECLARE
    relation text;
BEGIN
    FOREACH relation IN ARRAY ARRAY['finding_transitions', 'finding_evidence', 'validation_records', 'finding_verification_evidence'] LOOP
        EXECUTE format('CREATE TRIGGER immutable_rows BEFORE UPDATE OR DELETE ON morningstar.%I FOR EACH ROW EXECUTE FUNCTION morningstar.audit_events_guard()', relation);
    END LOOP;
    FOREACH relation IN ARRAY ARRAY['findings', 'finding_transitions', 'finding_evidence', 'validation_records', 'finding_verifications', 'finding_verification_evidence'] LOOP
        EXECUTE format('CREATE TRIGGER immutable_truncate BEFORE TRUNCATE ON morningstar.%I FOR EACH STATEMENT EXECUTE FUNCTION morningstar.audit_events_guard()', relation);
    END LOOP;
END;
$$;
-- +goose StatementEnd

REVOKE EXECUTE ON FUNCTION morningstar.apply_finding_transition(), morningstar.finding_state_parity(),
    morningstar.finding_evidence_scope_guard(), morningstar.finding_verification_proof_guard(),
    morningstar.finding_verification_evidence_pending(), morningstar.finding_verification_guard(),
    morningstar.finding_worker_actor_guard() FROM PUBLIC;
GRANT SELECT, INSERT ON morningstar.findings, morningstar.finding_transitions, morningstar.finding_evidence,
    morningstar.validation_records TO ms_api, ms_worker;
GRANT SELECT, INSERT ON morningstar.finding_verifications, morningstar.finding_verification_evidence TO ms_api;
