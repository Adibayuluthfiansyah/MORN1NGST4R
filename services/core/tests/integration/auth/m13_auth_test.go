package auth_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"testing"
)

// TestM13RotateRecoveryCodeRequiresFreshGrantAndReplacesOldCode verifies TD-M4-01
// and migration 00026_recovery_code_rotation.sql on disposable PostgreSQL.
func TestM13RotateRecoveryCodeRequiresFreshGrantAndReplacesOldCode(t *testing.T) {
	_, a, b, oldCode := fresh(t)

	// 1. Refused without a re-authentication grant.
	if r := b.do("POST", "/api/v1/account/recovery-code", map[string]any{}); r.status != 403 || r.code() != "reauth_required" {
		t.Fatalf("without grant = %d %s, want 403 reauth_required", r.status, r.body)
	}

	// 2. Refused with a grant issued for a different purpose (password_change).
	wrongGrant := b.do("POST", "/api/v1/session/reauthenticate", map[string]any{
		"password": goodPass, "purpose": "password_change", "subject": map[string]any{},
	})
	if wrongGrant.status != 200 || wrongGrant.str("grantId") == "" {
		t.Fatalf("reauth(password_change) = %d %s", wrongGrant.status, wrongGrant.body)
	}
	if r := b.do("POST", "/api/v1/account/recovery-code", map[string]any{
		"reauthGrantId": wrongGrant.str("grantId"),
	}); r.status != 403 || r.code() != "reauth_invalid" {
		t.Fatalf("wrong purpose grant = %d %s, want 403 reauth_invalid", r.status, r.body)
	}

	// 3. Succeeds with a fresh recovery_code_rotate grant; replaces old code in one tx.
	grant := b.do("POST", "/api/v1/session/reauthenticate", map[string]any{
		"password": goodPass, "purpose": "recovery_code_rotate", "subject": map[string]any{},
	})
	if grant.status != 200 || grant.str("grantId") == "" {
		t.Fatalf("reauth(recovery_code_rotate) = %d %s", grant.status, grant.body)
	}
	rot := b.do("POST", "/api/v1/account/recovery-code", map[string]any{
		"reauthGrantId": grant.str("grantId"),
	})
	if rot.status != 200 {
		t.Fatalf("rotate recovery code = %d %s, want 200", rot.status, rot.body)
	}
	newCode := rot.str("recoveryCode")
	if len(canonical(newCode)) != 32 || newCode == oldCode {
		t.Fatalf("unexpected rotated recovery code length/identity")
	}

	// 4. Reusing the consumed grant is refused.
	if r := b.do("POST", "/api/v1/account/recovery-code", map[string]any{
		"reauthGrantId": grant.str("grantId"),
	}); r.status != 403 || r.code() != "reauth_invalid" {
		t.Fatalf("reused grant = %d %s, want 403 reauth_invalid", r.status, r.body)
	}

	// 5. Old recovery code is refused; new recovery code works; audit recorded.
	if r := newBrowser(a).reset(oldCode, otherPass); r.status != 401 || r.code() != "recovery_invalid" {
		t.Fatalf("old recovery code after rotation = %d %s, want 401 recovery_invalid", r.status, r.body)
	}
	if r := newBrowser(a).reset(newCode, otherPass); r.status != 200 {
		t.Fatalf("new recovery code after rotation = %d %s, want 200", r.status, r.body)
	}
	if got := a.scalar(`SELECT count(*) FROM morningstar.audit_events WHERE action = 'auth.recovery_code_rotated' AND outcome = 'success'`); got != "1" {
		t.Fatalf("audit count for auth.recovery_code_rotated = %s, want 1", got)
	}
}

// TestM13PlantedSiblingPortCookiesDoNotShadowGenuineAuth verifies T-57:
// when a sibling localhost port plants a narrower-path ms_session or ms_anon
// cookie ahead of the genuine cookie, authenticated requests, GET /session,
// and public login CSRF checks still resolve the genuine cookie.
func TestM13PlantedSiblingPortCookiesDoNotShadowGenuineAuth(t *testing.T) {
	_, a, b, _ := fresh(t)
	realSession := b.cookies["ms_session"]
	if realSession == "" {
		t.Fatal("missing genuine ms_session cookie")
	}

	// 1. Planted ms_session ahead of genuine ms_session on GET /session and GET /sessions.
	for _, path := range []string{"/api/v1/session", "/api/v1/sessions"} {
		req, err := http.NewRequest("GET", a.url+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Cookie", "ms_session=planted-decoy-from-sibling; ms_session="+realSession)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusOK {
			t.Fatalf("GET %s with planted ms_session ahead = %d, want 200", path, res.StatusCode)
		}
	}

	// 2. Planted ms_anon ahead of genuine ms_anon on public POST /session/login.
	anonBrowser := newBrowser(a)
	anonState := anonBrowser.state()
	realAnon := anonBrowser.cookies["ms_anon"]
	if realAnon == "" || anonState.str("csrfToken") == "" {
		t.Fatal("missing genuine ms_anon or csrfToken")
	}
	body, _ := json.Marshal(map[string]string{"username": username, "password": goodPass})
	req, err := http.NewRequest("POST", a.url+"/api/v1/session/login", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", anonBrowser.origin)
	req.Header.Set("X-CSRF-Token", anonState.str("csrfToken"))
	req.Header.Set("Cookie", "ms_anon=planted-anon-decoy; ms_anon="+realAnon)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/v1/session/login with planted ms_anon ahead = %d, want 200", res.StatusCode)
	}
}
