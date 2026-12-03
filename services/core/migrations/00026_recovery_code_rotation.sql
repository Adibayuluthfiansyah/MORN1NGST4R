-- +goose Up
-- Slice 00026 recovery_code_rotation (milestone M13, TD-M4-01).
-- Adds the 'recovery_code_rotate' re-authentication purpose for issuing a new
-- recovery code to a signed-in researcher.

ALTER TABLE morningstar.reauth_grants
    DROP CONSTRAINT reauth_grants_ck_c1,
    ADD CONSTRAINT reauth_grants_ck_c1 CHECK (purpose IN (
        'approval_intrusive', 'policy_widening', 'scope_widening',
        'lab_registration', 'exclusion_acknowledgement', 'raw_evidence_capture',
        'provider_enablement', 'tool_registration', 'passive_source_enablement',
        'verification', 'password_change', 'recovery_code_rotate'
    ));
