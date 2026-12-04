package auth_test

import "testing"

// TestM24WorkflowErrorMapping guards the pre-PR review fixes: malformed or
// duplicate input now returns a validation or conflict response instead of a
// 500, while the import scope denial stays a 403 and a successful import still
// records its audit event.
func TestM24WorkflowErrorMapping(t *testing.T) {
	_, a, b, _ := fresh(t)

	progBody := map[string]any{
		"name":         "Duplicate Scope Program",
		"description":  "regression",
		"referenceUrl": "https://example.test/policy",
		"rulesText":    "Authorized scope only.",
	}

	// A. Duplicate program name -> 409 conflict, not an internal error.
	first := b.post("/api/v1/programs", progBody)
	if first.status != 201 {
		t.Fatalf("create program = %d %s", first.status, first.body)
	}
	programID := first.str("id")
	rulesVersionID := first.str("rulesVersionId")
	dup := b.post("/api/v1/programs", progBody)
	if dup.status != 409 || dup.code() != "conflict_state" {
		t.Fatalf("duplicate program = %d %s", dup.status, dup.body)
	}

	// B. Invalid scope pattern (wildcard inclusion) -> 422 validation.
	badScope := b.post("/api/v1/programs/"+programID+"/scope-versions", map[string]any{
		"rulesVersionId": rulesVersionID,
		"rules": []any{
			map[string]any{"kind": "wildcard", "exclude": false, "value": "*.example.test", "ports": "443"},
		},
		"reason": "invalid wildcard inclusion",
	})
	if badScope.status != 422 || badScope.code() != "validation_failed" {
		t.Fatalf("invalid scope = %d %s", badScope.status, badScope.body)
	}

	// C. Record target validation before any scope version exists -> 409.
	target := b.post("/api/v1/programs/"+programID+"/targets", map[string]any{
		"kind": "hostname", "value": "app.example.test",
	})
	if target.status != 201 {
		t.Fatalf("create target = %d %s", target.status, target.body)
	}
	targetID := target.str("id")
	assessment := b.post("/api/v1/programs/"+programID+"/assessments", map[string]any{
		"name": "No Scope Assessment", "description": "regression", "targetIds": []string{targetID},
	})
	if assessment.status != 201 {
		t.Fatalf("create assessment = %d %s", assessment.status, assessment.body)
	}
	assessmentID := assessment.str("id")
	validation := b.post("/api/v1/assessments/"+assessmentID+"/target-validations", map[string]any{
		"attestationKind": "standard", "port": 443,
	})
	if validation.status != 409 || validation.code() != "conflict_state" {
		t.Fatalf("validation without scope = %d %s", validation.status, validation.body)
	}

	// D. Import hosts outside the registered root -> 403 denial, unchanged.
	importPath := "/api/v1/assessments/" + assessmentID + "/observations/import"
	outside := b.post(importPath, map[string]any{
		"rootDomain": "app.example.test", "hosts": []string{"evil.example.org"},
	})
	if outside.status != 403 || outside.code() != "forbidden" {
		t.Fatalf("outside import = %d %s", outside.status, outside.body)
	}

	// The in-root import still succeeds and records the asset.imported audit.
	inside := b.post(importPath, map[string]any{
		"rootDomain": "app.example.test", "hosts": []string{"api.app.example.test"},
	})
	if inside.status != 201 {
		t.Fatalf("inside import = %d %s", inside.status, inside.body)
	}
	if n := a.scalar("SELECT count(*) FROM morningstar.audit_events WHERE action = 'asset.imported' AND outcome = 'success'"); n != "1" {
		t.Fatalf("asset.imported success audit rows = %s, want 1", n)
	}
}