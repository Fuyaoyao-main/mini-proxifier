package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"path/filepath"
	"strings"
	"testing"

	"mini-proxifier/internal/app"
	"mini-proxifier/internal/config"
	"mini-proxifier/internal/telemetry"
)

func startTestServer(t *testing.T) (*Server, *app.Manager, string) {
	t.Helper()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	store := telemetry.NewStore()
	t.Cleanup(store.Close)

	mgr, err := app.NewManager(cfgPath, "", store)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	srv := New(mgr, nil, nil)
	url, err := srv.Start("127.0.0.1:0")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		_ = srv.Shutdown(context.Background())
	})
	return srv, mgr, url
}

func TestServerRejectsNonLoopbackBind(t *testing.T) {
	dir := t.TempDir()
	store := telemetry.NewStore()
	defer store.Close()
	mgr, err := app.NewManager(filepath.Join(dir, "config.json"), "", store)
	if err != nil {
		t.Fatal(err)
	}
	srv := New(mgr, nil, nil)
	if _, err := srv.Start("0.0.0.0:0"); err == nil {
		t.Fatal("expected non-loopback 0.0.0.0 bind to be rejected")
	}
}

func TestServerAuthCORSAndPasswordRedaction(t *testing.T) {
	srv, mgr, baseURL := startTestServer(t)

	// Store a dummy password directly in manager config.
	c := mgr.RedactedConfig()
	p := c.Proxies["local_socks5"]
	p.Password = "fake-review-secret-123"
	p.PasswordAction = config.PasswordActionReplace
	c.Proxies["local_socks5"] = p
	if _, _, err := mgr.SaveAndApplyConfig(1, c); err != nil {
		t.Fatal(err)
	}

	rawClient := &http.Client{}

	// 1. Unauthenticated requests to /api/config, /api/stream, /api/emergency-cleanup MUST fail with 401.
	for _, ep := range []struct{ method, path string }{
		{http.MethodGet, "/api/config"},
		{http.MethodGet, "/api/status"},
		{http.MethodGet, "/api/stream"},
		{http.MethodPost, "/api/emergency-cleanup"},
	} {
		req, _ := http.NewRequest(ep.method, baseURL+ep.path, nil)
		resp, err := rawClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", ep.method, ep.path, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("unauthenticated %s %s returned %d, want 401", ep.method, ep.path, resp.StatusCode)
		}
	}

	// 2. Cross-origin request must be rejected and MUST NOT receive echoed Access-Control-Allow-Origin.
	corsReq, _ := http.NewRequest(http.MethodGet, baseURL+"/api/config", nil)
	corsReq.Header.Set("Origin", "https://evil.example")
	corsResp, err := rawClient.Do(corsReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = corsResp.Body.Close()
	if corsResp.StatusCode != http.StatusForbidden {
		t.Errorf("cross-origin GET returned %d, want 403", corsResp.StatusCode)
	}
	if acao := corsResp.Header.Get("Access-Control-Allow-Origin"); acao != "" {
		t.Errorf("unexpected Access-Control-Allow-Origin header: %q", acao)
	}

	// 3. DNS rebinding Host header must be rejected.
	rebindReq, _ := http.NewRequest(http.MethodGet, baseURL+"/api/config", nil)
	rebindReq.Host = "rebind.attacker.test:" + srv.boundPort
	rebindResp, err := rawClient.Do(rebindReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = rebindResp.Body.Close()
	if rebindResp.StatusCode != http.StatusForbidden {
		t.Errorf("invalid Host header returned %d, want 403", rebindResp.StatusCode)
	}

	// 4. Legitimate native bootstrap nonce exchange sets HttpOnly session cookie + CSRF token.
	jar, _ := cookiejar.New(nil)
	authedClient := &http.Client{Jar: jar}
	nonce := srv.IssueBootstrapNonce()

	authResp, err := authedClient.Post(baseURL+"/api/auth/session", "application/json", strings.NewReader(`{"nonce":"`+nonce+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer authResp.Body.Close()
	if authResp.StatusCode != http.StatusOK {
		t.Fatalf("auth session returned %d, want 200", authResp.StatusCode)
	}
	var authBody struct {
		OK        bool   `json:"ok"`
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.NewDecoder(authResp.Body).Decode(&authBody); err != nil || !authBody.OK || authBody.CSRFToken == "" {
		t.Fatalf("unexpected auth response: %+v err=%v", authBody, err)
	}

	// Reusing single-use nonce must fail.
	replayResp, err := rawClient.Post(baseURL+"/api/auth/session", "application/json", strings.NewReader(`{"nonce":"`+nonce+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = replayResp.Body.Close()
	if replayResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("replayed nonce returned %d, want 401", replayResp.StatusCode)
	}

	// 5. Authenticated GET /api/config returns redacted config (no plaintext password) + X-Config-Version.
	cfgResp, err := authedClient.Get(baseURL + "/api/config")
	if err != nil {
		t.Fatal(err)
	}
	cfgBytes, _ := io.ReadAll(cfgResp.Body)
	_ = cfgResp.Body.Close()
	if cfgResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/config returned %d", cfgResp.StatusCode)
	}
	if strings.Contains(string(cfgBytes), "fake-review-secret-123") {
		t.Fatalf("GET /api/config leaked password: %s", cfgBytes)
	}
	verHdr := cfgResp.Header.Get(versionHeaderName)
	if verHdr != "2" {
		t.Fatalf("X-Config-Version=%q, want 2", verHdr)
	}

	// 6. Mutating PUT without CSRF header must fail with 403.
	noCSRFReq, _ := http.NewRequest(http.MethodPut, baseURL+"/api/config", bytes.NewReader(cfgBytes))
	noCSRFResp, err := authedClient.Do(noCSRFReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = noCSRFResp.Body.Close()
	if noCSRFResp.StatusCode != http.StatusForbidden {
		t.Fatalf("PUT without CSRF returned %d, want 403", noCSRFResp.StatusCode)
	}

	// 7. Mutating PUT with valid CSRF and version succeeds without losing password; stale version returns 409.
	var edited config.Config
	if err := json.Unmarshal(cfgBytes, &edited); err != nil {
		t.Fatal(err)
	}
	edited.SniffTimeoutMs = 333
	editedBytes, _ := json.Marshal(edited)

	putReq, _ := http.NewRequest(http.MethodPut, baseURL+"/api/config", bytes.NewReader(editedBytes))
	putReq.Header.Set(csrfHeaderName, authBody.CSRFToken)
	putReq.Header.Set(versionHeaderName, "2")
	putResp, err := authedClient.Do(putReq)
	if err != nil {
		t.Fatal(err)
	}
	putBody, _ := io.ReadAll(putResp.Body)
	_ = putResp.Body.Close()
	if putResp.StatusCode != http.StatusOK {
		t.Fatalf("PUT /api/config returned %d: %s", putResp.StatusCode, putBody)
	}
	if strings.Contains(string(putBody), "fake-review-secret-123") {
		t.Fatalf("PUT /api/config leaked password: %s", putBody)
	}
	if mgr.Config().Proxies["local_socks5"].Password != "fake-review-secret-123" {
		t.Fatal("PUT /api/config dropped preserved password")
	}

	// Stale PUT with old version 2 must return 409 Conflict.
	staleReq, _ := http.NewRequest(http.MethodPut, baseURL+"/api/config", bytes.NewReader(editedBytes))
	staleReq.Header.Set(csrfHeaderName, authBody.CSRFToken)
	staleReq.Header.Set(versionHeaderName, "2")
	staleResp, err := authedClient.Do(staleReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = staleResp.Body.Close()
	if staleResp.StatusCode != http.StatusConflict {
		t.Fatalf("stale PUT returned %d, want 409", staleResp.StatusCode)
	}
}
