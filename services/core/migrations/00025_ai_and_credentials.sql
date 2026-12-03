-- +goose Up
-- Forward-only implementation of the credential and AI portion of design slice 00011.

CREATE TABLE morningstar.credential_refs (
    id uuid PRIMARY KEY,
    owner_kind text NOT NULL CHECK (owner_kind IN ('ai_provider', 'tool')),
    label text NOT NULL,
    secret_service_key text NOT NULL UNIQUE CHECK (secret_service_key ~ '^ms/[a-z_]+/[0-9a-f-]{36}$'),
    created_by uuid NOT NULL REFERENCES morningstar.users(id) ON DELETE RESTRICT,
    created_at timestamptz NOT NULL DEFAULT now(),
    rotated_at timestamptz,
    deleted_at timestamptz
);

CREATE TABLE morningstar.ai_providers (
    id uuid PRIMARY KEY,
    name text NOT NULL,
    adapter_kind text NOT NULL CHECK (adapter_kind IN ('loopback', 'openai_compatible')),
    endpoint_url text NOT NULL CHECK (length(endpoint_url) <= 2048 AND endpoint_url !~ '@'),
    model_name text,
    declared_locality text NOT NULL CHECK (declared_locality IN ('loopback', 'remote')),
    effective_locality text NOT NULL DEFAULT 'remote' CHECK (effective_locality IN ('loopback', 'remote')),
    cloud_forwarding_check text NOT NULL DEFAULT 'unverified' CHECK (cloud_forwarding_check IN ('unverified', 'off', 'on')),
    credential_ref_id uuid UNIQUE REFERENCES morningstar.credential_refs(id) ON DELETE RESTRICT,
    enabled boolean NOT NULL DEFAULT false,
    created_by uuid NOT NULL REFERENCES morningstar.users(id) ON DELETE RESTRICT,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    version integer NOT NULL DEFAULT 1 CHECK (version >= 1),
    CHECK (adapter_kind <> 'loopback' OR declared_locality = 'loopback'),
    CHECK (effective_locality = 'remote' OR (declared_locality = 'loopback' AND cloud_forwarding_check = 'off'))
);

CREATE TABLE morningstar.program_provider_enablements (
    program_id uuid NOT NULL REFERENCES morningstar.programs(id) ON DELETE RESTRICT,
    provider_id uuid NOT NULL REFERENCES morningstar.ai_providers(id) ON DELETE RESTRICT,
    enabled_by uuid NOT NULL REFERENCES morningstar.users(id) ON DELETE RESTRICT,
    enabled_at timestamptz NOT NULL DEFAULT now(),
    disclosure_hash bytea NOT NULL CHECK (length(disclosure_hash) = 32),
    reauth_grant_id uuid NOT NULL REFERENCES morningstar.reauth_grants(id) ON DELETE RESTRICT,
    revoked_at timestamptz,
    PRIMARY KEY (program_id, provider_id)
);

CREATE TABLE morningstar.ai_transmissions (
    id uuid PRIMARY KEY,
    provider_id uuid NOT NULL REFERENCES morningstar.ai_providers(id) ON DELETE RESTRICT,
    program_id uuid NOT NULL REFERENCES morningstar.programs(id) ON DELETE RESTRICT,
    job_id uuid REFERENCES morningstar.jobs(id) ON DELETE RESTRICT,
    locality_at_connect text NOT NULL CHECK (locality_at_connect IN ('loopback', 'remote')),
    bytes_sent bigint NOT NULL CHECK (bytes_sent >= 0),
    content_digest bytea NOT NULL CHECK (length(content_digest) = 32),
    audit_event_id uuid NOT NULL UNIQUE REFERENCES morningstar.audit_events(id) ON DELETE RESTRICT,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE morningstar.ai_outputs (
    id uuid PRIMARY KEY,
    program_id uuid NOT NULL REFERENCES morningstar.programs(id) ON DELETE RESTRICT,
    assessment_id uuid NOT NULL REFERENCES morningstar.assessments(id) ON DELETE RESTRICT,
    job_id uuid NOT NULL REFERENCES morningstar.jobs(id) ON DELETE RESTRICT,
    kind text NOT NULL CHECK (kind IN ('analysis_note', 'report_draft')),
    body text NOT NULL CHECK (octet_length(body) <= 65536),
    origin text NOT NULL DEFAULT 'ai' CHECK (origin = 'ai'),
    subject_type text,
    subject_id uuid,
    created_at timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (program_id, assessment_id) REFERENCES morningstar.assessments(program_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (assessment_id, job_id) REFERENCES morningstar.jobs(assessment_id, id) ON DELETE RESTRICT
);

CREATE TABLE morningstar.integration_checks (
    id uuid PRIMARY KEY,
    subject_kind text NOT NULL CHECK (subject_kind IN ('sandbox', 'egress', 'secret_service', 'database', 'ai_provider', 'tool')),
    subject_id uuid,
    result text NOT NULL CHECK (result IN ('pass', 'fail', 'unavailable')),
    detail jsonb NOT NULL DEFAULT '{}'::jsonb,
    checked_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX ai_transmissions_program_idx ON morningstar.ai_transmissions (program_id, created_at DESC);
CREATE INDEX ai_transmissions_job_idx ON morningstar.ai_transmissions (job_id);
CREATE INDEX ai_outputs_assessment_idx ON morningstar.ai_outputs (assessment_id, created_at DESC);
CREATE INDEX integration_checks_idx ON morningstar.integration_checks (subject_kind, subject_id, checked_at DESC);
CREATE INDEX audit_events_ai_task_idx ON morningstar.audit_events (job_id) WHERE action = 'ai.task_requested';

CREATE TRIGGER ai_transmissions_append_only
    BEFORE UPDATE OR DELETE ON morningstar.ai_transmissions FOR EACH ROW EXECUTE FUNCTION morningstar.audit_events_guard();
CREATE TRIGGER ai_transmissions_no_truncate
    BEFORE TRUNCATE ON morningstar.ai_transmissions FOR EACH STATEMENT EXECUTE FUNCTION morningstar.audit_events_guard();
CREATE TRIGGER ai_outputs_append_only
    BEFORE UPDATE OR DELETE ON morningstar.ai_outputs FOR EACH ROW EXECUTE FUNCTION morningstar.audit_events_guard();
CREATE TRIGGER ai_outputs_no_truncate
    BEFORE TRUNCATE ON morningstar.ai_outputs FOR EACH STATEMENT EXECUTE FUNCTION morningstar.audit_events_guard();
CREATE TRIGGER integration_checks_append_only
    BEFORE UPDATE OR DELETE ON morningstar.integration_checks FOR EACH ROW EXECUTE FUNCTION morningstar.audit_events_guard();
CREATE TRIGGER integration_checks_no_truncate
    BEFORE TRUNCATE ON morningstar.integration_checks FOR EACH STATEMENT EXECUTE FUNCTION morningstar.audit_events_guard();

GRANT SELECT, INSERT ON morningstar.credential_refs, morningstar.ai_providers, morningstar.program_provider_enablements, morningstar.integration_checks TO ms_api;
GRANT UPDATE (rotated_at, deleted_at) ON morningstar.credential_refs TO ms_api;
GRANT UPDATE (enabled, updated_at, version) ON morningstar.ai_providers TO ms_api;
GRANT UPDATE (enabled_by, enabled_at, disclosure_hash, reauth_grant_id, revoked_at) ON morningstar.program_provider_enablements TO ms_api;
GRANT SELECT ON morningstar.ai_transmissions, morningstar.ai_outputs TO ms_api;
GRANT SELECT ON morningstar.credential_refs, morningstar.ai_providers, morningstar.program_provider_enablements, morningstar.integration_checks TO ms_worker;
GRANT SELECT, INSERT ON morningstar.ai_transmissions, morningstar.ai_outputs TO ms_worker;
