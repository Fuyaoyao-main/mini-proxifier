package server

import (
	"encoding/json"
	"io"
	"mini-proxifier/internal/config"
	"mini-proxifier/internal/upstream"
	"net/http"
	"net/http/cookiejar"
	"strings"
	"testing"
)

func TestHandleCheckProxyNodeAuthCSRFMethodAndResponse(t *testing.T) {
	srv, mgr, baseURL := startTestServer(t)
	// Save a dummy secret password to ensure it is never leaked in responses.
	c := mgr.RedactedConfig()
	p := c.Proxies["local_socks5"]
	p.Password = "nodecheck-secret-xyz"
	p.PasswordAction = config.PasswordActionReplace
	c.Proxies["local_socks5"] = p
	if _, _, err := mgr.SaveAndApplyConfig(1, c); err != nil {
		t.Fatal(err)
	}
	rawClient := &http.Client{}
	// 1. Unauthenticated POST must return 401.
	unauthReq, _ := http.NewRequest(http.MethodPost, baseURL+"/api/proxies/check-node", strings.NewReader(`{"proxy":{"type":"socks5","address":"invalid"}}`))
	unauthResp, err := rawClient.Do(unauthReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated POST returned %d, want 401", unauthResp.StatusCode)
	}
	// Authenticate session via bootstrap nonce.
	jar, _ := cookiejar.New(nil)
	authedClient := &http.Client{Jar: jar}
	nonce := srv.IssueBootstrapNonce()
	authResp, err := authedClient.Post(baseURL+"/api/auth/session", "application/json", strings.NewReader(`{"nonce":"`+nonce+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	var authBody struct {
		OK        bool   `json:"ok"`
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.NewDecoder(authResp.Body).Decode(&authBody); err != nil || !authBody.OK || authBody.CSRFToken == "" {
		_ = authResp.Body.Close()
		t.Fatalf("unexpected auth response: %+v err=%v", authBody, err)
	}
	_ = authResp.Body.Close()
	// 2. Authenticated POST without CSRF header must return 403.
	noCSRFReq, _ := http.NewRequest(http.MethodPost, baseURL+"/api/proxies/check-node", strings.NewReader(`{"proxy":{"type":"socks5","address":"invalid"}}`))
	noCSRFResp, err := authedClient.Do(noCSRFReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = noCSRFResp.Body.Close()
	if noCSRFResp.StatusCode != http.StatusForbidden {
		t.Fatalf("POST without CSRF returned %d, want 403", noCSRFResp.StatusCode)
	}
	// 3. Authenticated GET must return 405 Method Not Allowed.
	getResp, err := authedClient.Get(baseURL + "/api/proxies/check-node")
	if err != nil {
		t.Fatal(err)
	}
	_ = getResp.Body.Close()
	if getResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET returned %d, want 405", getResp.StatusCode)
	}
	// 4. Valid POST with CSRF returns 200 JSON NodeCheckResult and never leaks saved password.
	payload := `{"proxy_key":"local_socks5","proxy":{"type":"socks5","address":"invalid-address","password_action":"keep"}}`
	postReq, _ := http.NewRequest(http.MethodPost, baseURL+"/api/proxies/check-node", strings.NewReader(payload))
	postReq.Header.Set("Content-Type", "application/json")
	postReq.Header.Set(csrfHeaderName, authBody.CSRFToken)
	postResp, err := authedClient.Do(postReq)
	if err != nil {
		t.Fatal(err)
	}
	bodyBytes, err := io.ReadAll(postResp.Body)
	_ = postResp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if postResp.StatusCode != http.StatusOK {
		t.Fatalf("POST returned %d: %s", postResp.StatusCode, string(bodyBytes))
	}
	if strings.Contains(string(bodyBytes), "nodecheck-secret-xyz") {
		t.Fatalf("POST /api/proxies/check-node leaked proxy password: %s", string(bodyBytes))
	}
	var result upstream.NodeCheckResult
	if err := json.Unmarshal(bodyBytes, &result); err != nil {
		t.Fatalf("failed to decode NodeCheckResult: %v (body=%s)", err, string(bodyBytes))
	}
	if result.OK || result.NodeStatus != "error" || result.Error == "" {
		t.Fatalf("unexpected NodeCheckResult: %+v", result)
	}
}
