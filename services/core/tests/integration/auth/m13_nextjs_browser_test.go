package auth_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/inbound/http/request"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/tests/integration/pgtest"
)

func firefoxBinary(t *testing.T) string {
	t.Helper()
	if p, err := exec.LookPath("firefox"); err == nil {
		return p
	}
	if os.Getenv("MORNINGSTAR_REQUIRE_BROWSER_TESTS") == "1" {
		t.Fatal("MORNINGSTAR_REQUIRE_BROWSER_TESTS=1 and no Firefox was found")
	}
	t.Skip("no Firefox on PATH: Firefox browser-level tests did not run")
	return ""
}

func findNode24BinDir() string {
	home, _ := os.UserHomeDir()
	if home != "" {
		matches, _ := filepath.Glob(filepath.Join(home, ".local/share/mise/installs/node/24.*/bin"))
		if len(matches) > 0 {
			return matches[len(matches)-1]
		}
	}
	if p, err := exec.LookPath("node"); err == nil {
		return filepath.Dir(p)
	}
	return ""
}

func repoWebDir(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	dir := wd
	for i := 0; i < 8; i++ {
		cand := filepath.Join(dir, "apps", "web", "package.json")
		if _, err := os.Stat(cand); err == nil {
			return filepath.Join(dir, "apps", "web")
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	t.Fatalf("could not locate apps/web from %s", wd)
	return ""
}

type apiObsEntry struct {
	Method      string
	Path        string
	Host        string
	Origin      string
	XFH         string
	HasCookie   bool
	CookieCount int
	Status      int
	AllowOrigin string
	Code        string
}

type apiObserver struct {
	srv  *httptest.Server
	mu   sync.Mutex
	logs []apiObsEntry
}

func (o *apiObserver) snapshot() []apiObsEntry {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]apiObsEntry(nil), o.logs...)
}

func killProcessGroup(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
}

// runFirefoxPage opens pageURL in a fresh headless Firefox profile and waits
// for the page (or proxy observer) to POST its JSON result to the collector.
func runFirefoxPage(t *testing.T, pageURL string, proxyAddr string, collectorCh <-chan map[string]any) map[string]any {
	t.Helper()
	bin := firefoxBinary(t)
	profile := t.TempDir()

	var prefs strings.Builder
	prefs.WriteString("user_pref(\"browser.shell.checkDefaultBrowser\", false);\n")
	prefs.WriteString("user_pref(\"datareporting.policy.dataSubmissionEnabled\", false);\n")
	prefs.WriteString("user_pref(\"toolkit.telemetry.enabled\", false);\n")
	prefs.WriteString("user_pref(\"dom.security.https_first\", false);\n")
	prefs.WriteString("user_pref(\"dom.security.https_first_pbm\", false);\n")
	if proxyAddr != "" {
		host, port, _ := net.SplitHostPort(proxyAddr)
		prefs.WriteString("user_pref(\"network.proxy.type\", 1);\n")
		prefs.WriteString(fmt.Sprintf("user_pref(\"network.proxy.http\", %q);\n", host))
		prefs.WriteString(fmt.Sprintf("user_pref(\"network.proxy.http_port\", %s);\n", port))
		prefs.WriteString("user_pref(\"network.proxy.no_proxies_on\", \"\");\n")
		prefs.WriteString("user_pref(\"network.proxy.allow_hijacking_localhost\", true);\n")
	}
	if err := os.WriteFile(filepath.Join(profile, "user.js"), []byte(prefs.String()), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	cmd := exec.Command(bin, "--headless", "--no-remote", "--profile", profile, pageURL)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	var stderr safeBuffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("firefox start failed: %v", err)
	}
	defer func() {
		killProcessGroup(cmd)
		_ = cmd.Wait()
	}()

	select {
	case res := <-collectorCh:
		return res
	case <-ctx.Done():
		t.Fatalf("firefox did not report result for %s: %s", pageURL, stderr.String())
		return nil
	}
}

func newReportCollector(t *testing.T) (string, <-chan map[string]any) {
	t.Helper()
	ch := make(chan map[string]any, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
		var data map[string]any
		if err := json.Unmarshal(body, &data); err == nil {
			select {
			case ch <- data:
			default:
			}
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)
	return srv.URL, ch
}

func TestM13NextJSBrowserSecurity(t *testing.T) {
	browserBinary(t)
	firefoxBinary(t)

	c := pgtest.Get(t)
	obsLn, obsPort := listenLoopback(t)
	_ = obsLn.Close()
	nextPortHolder, nextPort := listenLoopback(t)
	_ = nextPortHolder.Close()

	nextOrigin127 := "http://127.0.0.1:" + nextPort
	nextOriginLocalhost := "http://localhost:" + nextPort
	api := apiWithAccount(t, c, options{
		hosts:   []string{"127.0.0.1:" + obsPort, "localhost:" + obsPort},
		origins: []string{webOrigin, nextOrigin127, nextOriginLocalhost},
	})

	obsListener, err := net.Listen("tcp", "127.0.0.1:"+obsPort)
	if err != nil {
		t.Fatalf("listen observer on 127.0.0.1:%s: %v", obsPort, err)
	}
	target, err := url.Parse(api.url)
	if err != nil {
		t.Fatal(err)
	}
	obs := &apiObserver{}
	revProxy := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(target)
			r.Out.Host = r.In.Host
		},
		ModifyResponse: func(resp *http.Response) error {
			sessionCookies := 0
			for _, ck := range resp.Request.Cookies() {
				if ck.Name == request.CookieSession {
					sessionCookies++
				}
			}
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
			resp.Body = io.NopCloser(bytes.NewReader(body))
			var env struct {
				Error struct {
					Code string `json:"code"`
				} `json:"error"`
			}
			_ = json.Unmarshal(body, &env)
			obs.mu.Lock()
			obs.logs = append(obs.logs, apiObsEntry{
				Method:      resp.Request.Method,
				Path:        resp.Request.URL.Path,
				Host:        resp.Request.Host,
				Origin:      resp.Request.Header.Get("Origin"),
				XFH:         resp.Request.Header.Get("X-Forwarded-Host"),
				HasCookie:   sessionCookies > 0,
				CookieCount: sessionCookies,
				Status:      resp.StatusCode,
				AllowOrigin: resp.Header.Get("Access-Control-Allow-Origin"),
				Code:        env.Error.Code,
			})
			obs.mu.Unlock()
			return nil
		},
	}
	obs.srv = httptest.NewUnstartedServer(revProxy)
	obs.srv.Listener = obsListener
	obs.srv.Start()
	t.Cleanup(obs.srv.Close)

	nodeBinDir := findNode24BinDir()
	if nodeBinDir == "" {
		t.Fatal("Node 24 binary not found")
	}
	webDir := repoWebDir(t)
	env := append(os.Environ(),
		"PATH="+nodeBinDir+string(os.PathListSeparator)+os.Getenv("PATH"),
		"MORNINGSTAR_API_ORIGIN="+obs.srv.URL,
		"NEXT_TELEMETRY_DISABLED=1",
	)
	buildCmd := exec.Command("npm", "run", "build")
	buildCmd.Dir = webDir
	buildCmd.Env = env
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("next build failed: %v\n%s", err, out)
	}

	nextCmd := exec.Command("npx", "next", "start", "-H", "127.0.0.1", "-p", nextPort)
	nextCmd.Dir = webDir
	nextCmd.Env = env
	nextCmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	var nextLogs safeBuffer
	nextCmd.Stdout = &nextLogs
	nextCmd.Stderr = &nextLogs
	if err := nextCmd.Start(); err != nil {
		t.Fatalf("next start failed: %v", err)
	}
	t.Cleanup(func() {
		killProcessGroup(nextCmd)
		_ = nextCmd.Wait()
	})

	readyClient := &http.Client{Timeout: 2 * time.Second}
	readyDeadline := time.Now().Add(20 * time.Second)
	ready := false
	for time.Now().Before(readyDeadline) {
		resp, err := readyClient.Get(nextOrigin127 + "/login")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				ready = true
				break
			}
		}
		time.Sleep(150 * time.Millisecond)
	}
	if !ready {
		t.Fatalf("Next.js did not become ready on %s:\n%s", nextOrigin127, nextLogs.String())
	}

	t.Run("CSP per-request nonce, script nonce injection, and API-19 single policy", func(t *testing.T) {
		fetchPage := func() (http.Header, string) {
			resp, err := readyClient.Get(nextOrigin127 + "/login")
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("GET /login = %d", resp.StatusCode)
			}
			body, _ := io.ReadAll(resp.Body)
			return resp.Header, string(body)
		}

		h1, body1 := fetchPage()
		h2, _ := fetchPage()

		csp1 := h1.Get("Content-Security-Policy")
		csp2 := h2.Get("Content-Security-Policy")
		if len(h1.Values("Content-Security-Policy")) != 1 {
			t.Fatalf("expected 1 CSP header on /login, got %d: %v", len(h1.Values("Content-Security-Policy")), h1.Values("Content-Security-Policy"))
		}
		if csp1 == "" || csp1 == csp2 {
			t.Fatalf("expected distinct per-request CSP nonces, got %q and %q", csp1, csp2)
		}
		if strings.Contains(csp1, "unsafe-inline") || strings.Contains(csp1, "unsafe-eval") {
			t.Fatalf("production CSP must not allow unsafe-inline/unsafe-eval: %q", csp1)
		}
		if !strings.Contains(csp1, "frame-ancestors 'none'") {
			t.Fatalf("CSP missing frame-ancestors 'none': %q", csp1)
		}
		if h1.Get("X-Frame-Options") != "DENY" || h1.Get("X-Content-Type-Options") != "nosniff" || h1.Get("Referrer-Policy") != "no-referrer" {
			t.Fatalf("missing security headers on /login: %v", h1)
		}

		nonceRe := regexp.MustCompile(`'nonce-([^']+)'`)
		m := nonceRe.FindStringSubmatch(csp1)
		if m == nil {
			t.Fatalf("CSP missing nonce directive: %q", csp1)
		}
		nonce := m[1]
		scriptTagRe := regexp.MustCompile(`<script\b[^>]*>`)
		tags := scriptTagRe.FindAllString(body1, -1)
		if len(tags) == 0 {
			t.Fatal("expected Next.js script tags in /login HTML")
		}
		for _, tag := range tags {
			if !strings.Contains(tag, fmt.Sprintf(`nonce="%s"`, nonce)) {
				t.Fatalf("script tag missing matching per-request nonce: %s", tag)
			}
		}

		req, _ := http.NewRequest(http.MethodGet, nextOrigin127+"/api/v1/session", nil)
		req.Header.Set("Origin", nextOrigin127)
		apiResp, err := readyClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer apiResp.Body.Close()
		if apiResp.StatusCode != http.StatusOK {
			t.Fatalf("GET /api/v1/session via Next.js = %d", apiResp.StatusCode)
		}
		if len(apiResp.Header.Values("Content-Security-Policy")) > 1 {
			t.Fatalf("duplicate CSP headers on /api/v1/session: %v", apiResp.Header.Values("Content-Security-Policy"))
		}

		var sawSession bool
		for _, e := range obs.snapshot() {
			if e.Path == "/api/v1/session" && e.Origin == nextOrigin127 {
				if e.Host != "127.0.0.1:"+obsPort || e.Status != http.StatusOK {
					t.Fatalf("Go received Host=%q Origin=%q status=%d from the rewrite", e.Host, e.Origin, e.Status)
				}
				sawSession = true
				t.Logf("Next.js rewrite -> Go observed: Host=%q Origin=%q Status=%d", e.Host, e.Origin, e.Status)
			}
		}
		if !sawSession {
			t.Fatal("Go observer did not record /api/v1/session through Next.js rewrite")
		}
	})

	t.Run("Framing denial in Chromium and Firefox", func(t *testing.T) {
		collectorURL, collectorCh := newReportCollector(t)
		attackerLn, attackerPort := listenLoopback(t)
		framePage := fmt.Sprintf(`<!doctype html><meta charset="utf-8"><pre id="out">pending</pre>
<iframe id="victim" src="%s/login"></iframe>
<script>
const res = { framed: false, crossOriginBlocked: false };
const finish = () => {
  document.getElementById('out').textContent = JSON.stringify(res);
  navigator.sendBeacon(%q, JSON.stringify(res));
};
const f = document.getElementById('victim');
let done = false;
const check = () => {
  if (done) return;
  done = true;
  try {
    const text = f.contentDocument && f.contentDocument.body ? f.contentDocument.body.innerText : '';
    res.framed = text.includes('Sign In') || text.includes('MORN1NGST4R');
  } catch (e) {
    res.crossOriginBlocked = true;
  }
  finish();
};
f.addEventListener('load', check);
setTimeout(check, 1500);
</script>`, nextOrigin127, collectorURL)
		newFront(t, attackerLn, api.url, map[string]string{"/frame.html": framePage})
		attackerURL := "http://127.0.0.1:" + attackerPort + "/frame.html"

		cr := dumpDOM(t, attackerURL, "")
		if cr["framed"] == true {
			t.Fatalf("Chromium framed /login despite X-Frame-Options: DENY + frame-ancestors 'none': %v", cr)
		}
		select {
		case <-collectorCh:
		default:
		}
		ff := runFirefoxPage(t, attackerURL, "", collectorCh)
		if ff["framed"] == true {
			t.Fatalf("Firefox framed /login despite X-Frame-Options: DENY + frame-ancestors 'none': %v", ff)
		}
		t.Logf("Framing denial verified: Chromium=%v Firefox=%v", cr, ff)
	})

	t.Run("M4 regression 1: DNS rebinding refused by Next.js proxy before rewrite (Chromium + Firefox)", func(t *testing.T) {
		for _, path := range []string{"/login", "/api/v1/session"} {
			req, _ := http.NewRequest(http.MethodGet, nextOrigin127+path, nil)
			req.Host = "evil.example:" + nextPort
			resp, err := readyClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "host_denied") {
				t.Fatalf("rebound Host on %s = %d %s, want 403 host_denied", path, resp.StatusCode, body)
			}
		}

		reboundURL := "http://evil.example:" + nextPort + "/api/v1/session"

		// Chromium with --host-resolver-rules
		profile := t.TempDir()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		crOut, err := exec.CommandContext(ctx, browserBinary(t),
			"--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
			"--user-data-dir="+profile, "--virtual-time-budget=5000", "--dump-dom",
			"--host-resolver-rules=MAP evil.example 127.0.0.1",
			reboundURL,
		).Output()
		if err != nil {
			t.Fatalf("Chromium DNS rebinding check failed: %v", err)
		}
		if !strings.Contains(string(crOut), "host_denied") {
			t.Fatalf("Chromium did not receive host_denied for rebound Host:\n%s", crOut)
		}

		// Firefox with loopback rebinding HTTP proxy (fixes r.URL.Path vs absolute RequestURI).
		collectorURL, collectorCh := newReportCollector(t)
		ffProxyLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		ffProxySrv := &http.Server{
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				destHost := r.Host
				if strings.EqualFold(r.URL.Hostname(), "evil.example") {
					destHost = "127.0.0.1:" + nextPort
				}
				targetPath := r.URL.Path
				if targetPath == "" {
					targetPath = "/"
				}
				if r.URL.RawQuery != "" {
					targetPath += "?" + r.URL.RawQuery
				}
				outReq, err := http.NewRequestWithContext(r.Context(), r.Method, "http://"+destHost+targetPath, r.Body)
				if err != nil {
					http.Error(w, err.Error(), http.StatusBadGateway)
					return
				}
				outReq.Header = r.Header.Clone()
				outReq.Header.Del("Accept-Encoding")
				outReq.Host = r.Host
				resp, err := http.DefaultTransport.RoundTrip(outReq)
				if err != nil {
					http.Error(w, err.Error(), http.StatusBadGateway)
					return
				}
				defer resp.Body.Close()
				body, _ := io.ReadAll(resp.Body)
				if strings.EqualFold(r.URL.Hostname(), "evil.example") && r.URL.Path == "/api/v1/session" {
					report := fmt.Sprintf(`{"status":%d,"hostDenied":%t}`, resp.StatusCode, strings.Contains(string(body), "host_denied"))
					_, _ = http.Post(collectorURL, "application/json", strings.NewReader(report))
				}
				for k, vals := range resp.Header {
					for _, v := range vals {
						w.Header().Add(k, v)
					}
				}
				w.WriteHeader(resp.StatusCode)
				_, _ = w.Write(body)
			}),
		}
		go func() { _ = ffProxySrv.Serve(ffProxyLn) }()
		t.Cleanup(func() { _ = ffProxySrv.Close() })

		ffRes := runFirefoxPage(t, reboundURL, ffProxyLn.Addr().String(), collectorCh)
		if ffRes["status"] != float64(403) || ffRes["hostDenied"] != true {
			t.Fatalf("Firefox DNS rebinding result = %v", ffRes)
		}

		for _, e := range obs.snapshot() {
			if strings.Contains(strings.ToLower(e.Host), "evil.example") || strings.Contains(strings.ToLower(e.XFH), "evil.example") {
				t.Fatalf("rebound host leaked past Next.js proxy to Go: %+v", e)
			}
		}
		t.Log("DNS rebinding refused with 403 host_denied by Next.js proxy in both Chromium and Firefox; 0 requests reached Go")
	})

	t.Run("M4 regression 2 + T-57: cross-port cookie isolation and decoy cookie hardening through Next.js (Chromium + Firefox)", func(t *testing.T) {
		collectorURL, collectorCh := newReportCollector(t)
		harnessLn, harnessPort := listenLoopback(t)
		harnessOrigin := "http://localhost:" + harnessPort
		attackerLn, attackerPort := listenLoopback(t)
		attackerOrigin := "http://localhost:" + attackerPort

		attackPage := fmt.Sprintf(`<!doctype html><meta charset="utf-8"><script>
const out = {};
(async () => {
  try {
    const r = await fetch(%q + '/api/v1/session', {credentials: 'include'});
    out.read = {status: r.status};
  } catch (e) {
    out.read = {error: e.name};
  }
  try {
    await fetch(%q + '/api/v1/session/logout', {
      method: 'POST', mode: 'no-cors', credentials: 'include',
      headers: {'Content-Type': 'text/plain'}, body: '{}'
    });
    out.post = {sent: true};
  } catch (e) {
    out.post = {error: e.name};
  }
  document.cookie = 'ms_session=attacker-decoy-session; path=/api/v1';
  document.cookie = 'ms_anon=attacker-decoy-anon; path=/api/v1';
  out.documentCookieHasRealSession = document.cookie.includes('ms_session=') && !document.cookie.includes('attacker-decoy-session');
  parent.postMessage(out, %q);
})();
</script>`, nextOriginLocalhost, nextOriginLocalhost, harnessOrigin)
		newFront(t, attackerLn, api.url, map[string]string{"/attack.html": attackPage})

		nextTarget, _ := url.Parse(nextOriginLocalhost)
		harnessProxy := &httputil.ReverseProxy{
			Rewrite: func(r *httputil.ProxyRequest) {
				r.SetURL(nextTarget)
				r.Out.Host = "localhost:" + nextPort
				if r.In.Header.Get("Origin") == harnessOrigin {
					r.Out.Header.Set("Origin", nextOriginLocalhost)
				}
			},
		}

		harnessPage := fmt.Sprintf(`<!doctype html><meta charset="utf-8"><pre id="out">pending</pre><script>
const res = {};
const finish = () => {
  document.getElementById('out').textContent = JSON.stringify(res);
  navigator.sendBeacon(%q, JSON.stringify(res));
};
const call = async (method, path, body, csrf) => {
  const headers = {};
  if (body) headers['Content-Type'] = 'application/json';
  if (csrf) headers['X-CSRF-Token'] = csrf;
  const r = await fetch(path, {method, credentials: 'same-origin', headers, body: body ? JSON.stringify(body) : undefined});
  let b = null;
  try { b = await r.json(); } catch (e) {}
  return {status: r.status, body: b};
};
window.addEventListener('message', async (e) => {
  if (e.origin !== %q) return;
  res.attacker = e.data;
  try {
    const s = await call('GET', '/api/v1/session');
    res.afterAttack = s.body && s.body.state;
    const lo = await call('POST', '/api/v1/session/logout', {}, s.body && s.body.csrfToken);
    res.logout = lo.status;
    const s2 = await call('GET', '/api/v1/session');
    res.afterLogout = s2.body && s2.body.state;
  } catch (err) { res.error = err.name; }
  finish();
});
(async () => {
  try {
    const s = await call('GET', '/api/v1/session');
    const l = await call('POST', '/api/v1/session/login', {username: %q, password: %q}, s.body.csrfToken);
    res.login = l.status;
    res.documentCookieHasSession = document.cookie.includes('ms_session=');
    const f = document.createElement('iframe');
    f.src = %q + '/attack.html';
    document.body.appendChild(f);
  } catch (err) { res.error = err.name; finish(); }
})();
</script>`, collectorURL, attackerOrigin, username, goodPass, attackerOrigin)

		harnessMux := http.NewServeMux()
		harnessMux.Handle("/api/", harnessProxy)
		harnessMux.HandleFunc("/harness.html", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(harnessPage))
		})
		harnessSrv := httptest.NewUnstartedServer(harnessMux)
		harnessSrv.Listener = harnessLn
		harnessSrv.Start()
		t.Cleanup(harnessSrv.Close)

		verifyResult := func(browserName string, res map[string]any) {
			t.Helper()
			if res["error"] != nil {
				t.Fatalf("%s error: %v", browserName, res)
			}
			if res["login"] != float64(200) && res["login"] != float64(201) {
				t.Fatalf("%s login = %v", browserName, res["login"])
			}
			if res["documentCookieHasSession"] == true {
				t.Fatalf("%s exposed HttpOnly ms_session to document.cookie", browserName)
			}
			att, _ := res["attacker"].(map[string]any)
			if att == nil {
				t.Fatalf("%s attacker frame did not report: %v", browserName, res)
			}
			if read, _ := att["read"].(map[string]any); read["error"] != "TypeError" {
				t.Fatalf("%s cross-origin page read API response: %v", browserName, att["read"])
			}
			if res["afterAttack"] != "authenticated" {
				t.Fatalf("%s session broken after cross-port attack + T-57 decoy cookies: %v", browserName, res["afterAttack"])
			}
			if res["logout"] != float64(204) || res["afterLogout"] != "anonymous" {
				t.Fatalf("%s same-origin logout failed after T-57 decoy cookies: logout=%v afterLogout=%v", browserName, res["logout"], res["afterLogout"])
			}
		}

		crRes := dumpDOM(t, harnessOrigin+"/harness.html", "")
		verifyResult("Chromium", crRes)
		select {
		case <-collectorCh:
		default:
		}

		ffRes := runFirefoxPage(t, harnessOrigin+"/harness.html", "", collectorCh)
		verifyResult("Firefox", ffRes)

		var refusedCrossPort int
		for _, e := range obs.snapshot() {
			if e.Origin == attackerOrigin {
				if e.AllowOrigin != "" {
					t.Fatalf("unexpected CORS header sent to %s: %q", e.Origin, e.AllowOrigin)
				}
				if e.Method == http.MethodPost {
					if e.Status != http.StatusForbidden || e.Code != "origin_denied" {
						t.Fatalf("cross-port POST via Next.js got %d %s, want 403 origin_denied", e.Status, e.Code)
					}
					refusedCrossPort++
				}
			}
		}
		if refusedCrossPort < 2 {
			t.Fatalf("expected at least 2 refused cross-port POSTs (Chromium + Firefox), saw %d", refusedCrossPort)
		}
		t.Logf("Cross-port cookie isolation + T-57 decoy cookie hardening verified in both Chromium and Firefox (refused cross-port POSTs=%d)", refusedCrossPort)
	})
}
