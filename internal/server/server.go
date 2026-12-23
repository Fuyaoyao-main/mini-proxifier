package server

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"mini-proxifier/internal/app"
	"mini-proxifier/internal/config"
	"mini-proxifier/internal/proc"
	"mini-proxifier/internal/telemetry"
	"mini-proxifier/internal/upstream"
)

const (
	sessionCookieName = "mp_session"
	csrfHeaderName    = "X-MP-CSRF"
	versionHeaderName = "X-Config-Version"

	bootstrapNonceTTL = 60 * time.Second
	sessionTTL        = 12 * time.Hour
)

type authSession struct {
	csrfToken string
	expiresAt time.Time
}

type Server struct {
	mgr       *app.Manager
	uiFS      fs.FS
	onQuit    func()
	httpSrv   *http.Server
	ln        net.Listener
	addr      string
	boundHost string
	boundPort string

	authMu          sync.Mutex
	nonces          map[string]time.Time
	sessions        map[string]authSession
	devBootstrapTok string

	sseMu     sync.Mutex
	sseNotify map[chan struct{}]struct{}
}

func New(mgr *app.Manager, uiFS fs.FS, onQuit func()) *Server {
	s := &Server{
		mgr:       mgr,
		uiFS:      uiFS,
		onQuit:    onQuit,
		nonces:    make(map[string]time.Time, 8),
		sessions:  make(map[string]authSession, 8),
		sseNotify: make(map[chan struct{}]struct{}),
	}
	mgr.SetOnStateChange(s.broadcastWake)
	return s
}

// SetDevBootstrapToken enables an explicit opt-in bootstrap token for headless testing / Vite dev mode.
// In normal desktop launches this remains empty so ONLY native WebView2 Bind nonces can open sessions.
func (s *Server) SetDevBootstrapToken(token string) {
	s.authMu.Lock()
	s.devBootstrapTok = strings.TrimSpace(token)
	s.authMu.Unlock()
}

// IssueBootstrapNonce mints a cryptographically random, single-use, short-lived nonce intended
// to be handed strictly to the trusted native WebView2 host over its private IPC bridge.
func (s *Server) IssueBootstrapNonce() string {
	nonce := randomHex(32)
	now := time.Now()
	s.authMu.Lock()
	for k, exp := range s.nonces {
		if now.After(exp) {
			delete(s.nonces, k)
		}
	}
	s.nonces[nonce] = now.Add(bootstrapNonceTTL)
	s.authMu.Unlock()
	return nonce
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		panic(fmt.Sprintf("crypto/rand failed: %v", err))
	}
	return hex.EncodeToString(b)
}

func validateLoopbackListenAddr(listenAddr string) error {
	host, _, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return fmt.Errorf("invalid listen address %q: %w", listenAddr, err)
	}
	h := strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	if h == "localhost" {
		return nil
	}
	ip, err := netip.ParseAddr(h)
	if err != nil || !ip.IsLoopback() {
		return fmt.Errorf("refusing non-loopback listen address %q (management API is restricted to localhost)", listenAddr)
	}
	return nil
}

func (s *Server) Start(listenAddr string) (string, error) {
	if listenAddr == "" {
		listenAddr = "127.0.0.1:0"
	}
	if err := validateLoopbackListenAddr(listenAddr); err != nil {
		return "", err
	}
	ln, err := net.Listen("tcp4", listenAddr)
	if err != nil {
		return "", fmt.Errorf("listen ui server %s: %w", listenAddr, err)
	}
	s.ln = ln
	s.addr = fmt.Sprintf("http://%s", ln.Addr().String())
	if h, p, err := net.SplitHostPort(ln.Addr().String()); err == nil {
		s.boundHost = h
		s.boundPort = p
	}

	apiMux := http.NewServeMux()
	apiMux.HandleFunc("/api/auth/session", s.handleAuthSession)
	apiMux.HandleFunc("/api/status", s.requireAuth(s.handleStatus))
	apiMux.HandleFunc("/api/config", s.requireAuth(s.handleConfig))
	apiMux.HandleFunc("/api/engine/start", s.requireAuth(s.handleEngineStart))
	apiMux.HandleFunc("/api/engine/stop", s.requireAuth(s.handleEngineStop))
	apiMux.HandleFunc("/api/proxies/test", s.requireAuth(s.handleTestProxy))
	apiMux.HandleFunc("/api/proxies/check-node", s.requireAuth(s.handleCheckProxyNode))
	apiMux.HandleFunc("/api/processes", s.requireAuth(s.handleProcesses))
	apiMux.HandleFunc("/api/connections", s.requireAuth(s.handleConnections))
	apiMux.HandleFunc("/api/connections/clear", s.requireAuth(s.handleConnectionsClear))
	apiMux.HandleFunc("/api/logs", s.requireAuth(s.handleLogs))
	apiMux.HandleFunc("/api/logs/clear", s.requireAuth(s.handleLogsClear))
	apiMux.HandleFunc("/api/logs/clear-disk", s.requireAuth(s.handleLogsClearDisk))
	apiMux.HandleFunc("/api/relaunch-admin", s.requireAuth(s.handleRelaunchAdmin))
	apiMux.HandleFunc("/api/emergency-cleanup", s.requireAuth(s.handleEmergencyCleanup))
	apiMux.HandleFunc("/api/stream", s.requireAuth(s.handleStream))

	rootMux := http.NewServeMux()
	// Apply Go 1.25 CrossOriginProtection + strict Host validation on all API routes.
	cop := http.NewCrossOriginProtection()
	rootMux.Handle("/api/", cop.Handler(s.withSecurityHeaders(apiMux)))

	if s.uiFS != nil {
		fileServer := http.FileServer(http.FS(s.uiFS))
		rootMux.Handle("/", s.withSecurityHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p := r.URL.Path
			if p == "/" {
				fileServer.ServeHTTP(w, r)
				return
			}
			clean := p[1:]
			if f, err := s.uiFS.Open(clean); err == nil {
				_ = f.Close()
				fileServer.ServeHTTP(w, r)
				return
			}
			r2 := r.Clone(r.Context())
			r2.URL.Path = "/"
			fileServer.ServeHTTP(w, r2)
		})))
	}

	s.httpSrv = &http.Server{
		Handler:           rootMux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	go func() {
		_ = s.httpSrv.Serve(ln)
	}()
	return s.addr, nil
}

func (s *Server) URL() string {
	return s.addr
}

func (s *Server) Shutdown(ctx context.Context) error {
	if s.httpSrv != nil {
		return s.httpSrv.Shutdown(ctx)
	}
	return nil
}

func (s *Server) NotifyChange() {
	s.broadcastWake()
}

func (s *Server) broadcastWake() {
	s.sseMu.Lock()
	for ch := range s.sseNotify {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	s.sseMu.Unlock()
}

func (s *Server) isAllowedHost(hostHeader string) bool {
	if hostHeader == "" {
		return false
	}
	h, p, err := net.SplitHostPort(hostHeader)
	if err != nil {
		return false
	}
	if p != s.boundPort {
		return false
	}
	hl := strings.ToLower(strings.Trim(h, "[]"))
	return hl == s.boundHost || hl == "127.0.0.1" || hl == "localhost" || hl == "::1"
}

func (s *Server) isAllowedOrigin(origin string) bool {
	if origin == "" {
		return true
	}
	expected1 := fmt.Sprintf("http://%s:%s", s.boundHost, s.boundPort)
	expected2 := fmt.Sprintf("http://127.0.0.1:%s", s.boundPort)
	expected3 := fmt.Sprintf("http://localhost:%s", s.boundPort)
	o := strings.ToLower(strings.TrimSpace(origin))
	return o == strings.ToLower(expected1) || o == strings.ToLower(expected2) || o == strings.ToLower(expected3)
}

func (s *Server) withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Reject DNS rebinding and unexpected Host headers.
		if !s.isAllowedHost(r.Host) {
			writeError(w, http.StatusForbidden, "forbidden host header")
			return
		}
		// Reject cross-origin requests strictly; never echo arbitrary Origin into CORS headers.
		if origin := r.Header.Get("Origin"); origin != "" && !s.isAllowedOrigin(origin) {
			writeError(w, http.StatusForbidden, "cross-origin request rejected")
			return
		}

		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if strings.HasPrefix(r.URL.Path, "/api") {
			w.Header().Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleAuthSession(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		Nonce string `json:"nonce"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid auth payload")
		return
	}
	req.Nonce = strings.TrimSpace(req.Nonce)
	if req.Nonce == "" {
		writeError(w, http.StatusUnauthorized, "missing bootstrap nonce")
		return
	}

	now := time.Now()
	valid := false

	s.authMu.Lock()
	if exp, ok := s.nonces[req.Nonce]; ok {
		delete(s.nonces, req.Nonce) // single-use
		if now.Before(exp) {
			valid = true
		}
	} else if s.devBootstrapTok != "" && subtle.ConstantTimeCompare([]byte(req.Nonce), []byte(s.devBootstrapTok)) == 1 {
		valid = true
	}

	var sid, csrf string
	if valid {
		for k, sess := range s.sessions {
			if now.After(sess.expiresAt) {
				delete(s.sessions, k)
			}
		}
		sid = randomHex(32)
		csrf = randomHex(32)
		s.sessions[sid] = authSession{
			csrfToken: csrf,
			expiresAt: now.Add(sessionTTL),
		}
	}
	s.authMu.Unlock()

	if !valid {
		writeError(w, http.StatusUnauthorized, "invalid or expired bootstrap credential")
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    sid,
		Path:     "/api",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(sessionTTL / time.Second),
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"csrf_token": csrf,
	})
}

func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ck, err := r.Cookie(sessionCookieName)
		if err != nil || ck.Value == "" {
			writeError(w, http.StatusUnauthorized, "unauthorized: missing session")
			return
		}
		now := time.Now()
		s.authMu.Lock()
		sess, ok := s.sessions[ck.Value]
		if ok && now.After(sess.expiresAt) {
			delete(s.sessions, ck.Value)
			ok = false
		}
		if ok {
			// Sliding expiration while UI is active.
			sess.expiresAt = now.Add(sessionTTL)
			s.sessions[ck.Value] = sess
		}
		s.authMu.Unlock()

		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized: invalid or expired session")
			return
		}

		// Require CSRF token header on all mutating requests.
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			gotCSRF := r.Header.Get(csrfHeaderName)
			if subtle.ConstantTimeCompare([]byte(gotCSRF), []byte(sess.csrfToken)) != 1 {
				writeError(w, http.StatusForbidden, "forbidden: missing or invalid CSRF token")
				return
			}
		}

		next(w, r)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	writeJSON(w, http.StatusOK, s.mgr.Status())
}

func (s *Server) handleConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		ver := s.mgr.SavedConfigVersion()
		w.Header().Set(versionHeaderName, strconv.FormatUint(ver, 10))
		writeJSON(w, http.StatusOK, s.mgr.RedactedConfig())
	case http.MethodPut, http.MethodPost:
		var expectedVer uint64
		if rawVer := strings.TrimSpace(r.Header.Get(versionHeaderName)); rawVer != "" {
			v, err := strconv.ParseUint(rawVer, 10, 64)
			if err != nil {
				writeError(w, http.StatusBadRequest, "无效的配置版本号头 X-Config-Version")
				return
			}
			expectedVer = v
		}
		var cfg config.Config
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20)).Decode(&cfg); err != nil {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("配置 JSON 解析失败: %v", err))
			return
		}
		saved, newVer, err := s.mgr.SaveAndApplyConfig(expectedVer, &cfg)
		if err != nil {
			if conflict, ok := app.IsVersionConflict(err); ok {
				w.Header().Set(versionHeaderName, strconv.FormatUint(conflict.Current, 10))
				writeJSON(w, http.StatusConflict, map[string]any{
					"error":           conflict.Error(),
					"current_version": conflict.Current,
					"config":          s.mgr.RedactedConfig(),
				})
				return
			}
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		w.Header().Set(versionHeaderName, strconv.FormatUint(newVer, 10))
		writeJSON(w, http.StatusOK, saved)
	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleEngineStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if err := s.mgr.StartEngine(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.mgr.Status())
}

func (s *Server) handleEngineStop(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if err := s.mgr.StopEngine(); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.mgr.Status())
}

func (s *Server) handleTestProxy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		ProxyKey   string             `json:"proxy_key,omitempty"`
		Proxy      config.ProxyConfig `json:"proxy"`
		TargetHost string             `json:"target_host"`
		TargetPort uint16             `json:"target_port"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32*1024)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("参数无效: %v", err))
		return
	}
	resolved := s.mgr.ResolveProxyForTest(req.ProxyKey, req.Proxy)
	res := upstream.TestProxy(resolved, req.TargetHost, req.TargetPort, 6*time.Second)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleProcesses(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	list, err := proc.ListRunningProcesses()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleConnections(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	writeJSON(w, http.StatusOK, s.mgr.Store().Connections())
}

func (s *Server) handleConnectionsClear(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	s.mgr.Store().ClearClosedConnections()
	s.broadcastWake()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var afterID uint64
	if raw := r.URL.Query().Get("after_id"); raw != "" {
		afterID, _ = strconv.ParseUint(raw, 10, 64)
	}
	writeJSON(w, http.StatusOK, s.mgr.Store().Logs(afterID))
}

func (s *Server) handleLogsClear(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	s.mgr.ClearMemoryLogs()
	s.broadcastWake()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleLogsClearDisk(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if err := s.mgr.ClearDiskLog(); err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("清理磁盘日志失败: %v", err))
		return
	}
	s.broadcastWake()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": s.mgr.Status()})
}

func (s *Server) handleRelaunchAdmin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	exe, err := os.Executable()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	// Create a named handoff event so the elevated instance confirms it loaded the exact same
	// config file and started successfully before we terminate this instance.
	eventName := "Local\\MiniProxifier-Handoff-" + randomHex(12)
	evtHandle, evtErr := proc.CreateHandoffEvent(eventName)

	args := []string{
		"--config", s.mgr.ConfigPath(),
		"--autostart",
	}
	if lp := s.mgr.LogPath(); lp != "" {
		args = append(args, "--log", lp)
	}
	if evtErr == nil {
		args = append(args, "--handoff-event", eventName)
	}

	if err := proc.RelaunchAsAdmin(exe, args, filepath.Dir(exe)); err != nil {
		if evtErr == nil {
			_ = syscall.CloseHandle(evtHandle)
		}
		writeError(w, http.StatusBadRequest, fmt.Sprintf("提权启动已取消或失败: %v", err))
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"config_path": s.mgr.ConfigPath(),
	})

	if s.onQuit != nil {
		go func() {
			if evtErr == nil {
				defer syscall.CloseHandle(evtHandle)
				signaled, waitErr := proc.WaitForHandoffEvent(evtHandle, 12*time.Second)
				if waitErr != nil || !signaled {
					log.Printf("[WARN]  Elevated instance did not confirm handoff within timeout (signaled=%v, err=%v); keeping current instance open.", signaled, waitErr)
					return
				}
			} else {
				time.Sleep(1500 * time.Millisecond)
			}
			s.onQuit()
		}()
	}
}

func (s *Server) handleEmergencyCleanup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	res := s.mgr.EmergencyCleanup()
	code := http.StatusOK
	if !res.OK {
		code = http.StatusInternalServerError
	}
	writeJSON(w, code, map[string]any{
		"ok": res.OK,
		"error": func() string {
			if !res.OK {
				return res.Message
			}
			return ""
		}(),
		"output":  res.Message,
		"cleanup": res,
		"status":  s.mgr.Status(),
	})
}

type streamFrame struct {
	Status      app.Status             `json:"status"`
	Connections []telemetry.ConnRecord `json:"connections"`
	Logs        []telemetry.LogEntry   `json:"logs"`
}

func (s *Server) handleStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	wakeCh := make(chan struct{}, 1)
	s.sseMu.Lock()
	s.sseNotify[wakeCh] = struct{}{}
	s.sseMu.Unlock()
	defer func() {
		s.sseMu.Lock()
		delete(s.sseNotify, wakeCh)
		s.sseMu.Unlock()
	}()

	var lastLogID uint64
	send := func() bool {
		logs := s.mgr.Store().Logs(lastLogID)
		if len(logs) > 0 {
			lastLogID = logs[len(logs)-1].ID
		}
		frame := streamFrame{
			Status:      s.mgr.Status(),
			Connections: s.mgr.Store().Connections(),
			Logs:        logs,
		}
		b, err := json.Marshal(frame)
		if err != nil {
			return false
		}
		if _, err := fmt.Fprintf(w, "data: %s\n\n", b); err != nil {
			return false
		}
		flusher.Flush()
		return true
	}

	if !send() {
		return
	}

	ticker := time.NewTicker(800 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-wakeCh:
			if !send() {
				return
			}
		case <-ticker.C:
			if !send() {
				return
			}
		}
	}
}
