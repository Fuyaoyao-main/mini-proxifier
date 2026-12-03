package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"mini-proxifier/internal/app"
	"mini-proxifier/internal/config"
	"mini-proxifier/internal/proc"
	"mini-proxifier/internal/telemetry"
	"mini-proxifier/internal/upstream"
)

type Server struct {
	mgr       *app.Manager
	uiFS      fs.FS
	onQuit    func()
	httpSrv   *http.Server
	ln        net.Listener
	addr      string
	sseMu     sync.Mutex
	sseNotify map[chan struct{}]struct{}
}

func New(mgr *app.Manager, uiFS fs.FS, onQuit func()) *Server {
	s := &Server{
		mgr:       mgr,
		uiFS:      uiFS,
		onQuit:    onQuit,
		sseNotify: make(map[chan struct{}]struct{}),
	}
	mgr.SetOnStateChange(s.broadcastWake)
	return s
}

func (s *Server) Start(listenAddr string) (string, error) {
	if listenAddr == "" {
		listenAddr = "127.0.0.1:0"
	}
	ln, err := net.Listen("tcp4", listenAddr)
	if err != nil {
		return "", fmt.Errorf("listen ui server %s: %w", listenAddr, err)
	}
	s.ln = ln
	s.addr = fmt.Sprintf("http://%s", ln.Addr().String())

	mux := http.NewServeMux()
	mux.HandleFunc("/api/status", s.handleStatus)
	mux.HandleFunc("/api/config", s.handleConfig)
	mux.HandleFunc("/api/engine/start", s.handleEngineStart)
	mux.HandleFunc("/api/engine/stop", s.handleEngineStop)
	mux.HandleFunc("/api/proxies/test", s.handleTestProxy)
	mux.HandleFunc("/api/processes", s.handleProcesses)
	mux.HandleFunc("/api/connections", s.handleConnections)
	mux.HandleFunc("/api/connections/clear", s.handleConnectionsClear)
	mux.HandleFunc("/api/logs", s.handleLogs)
	mux.HandleFunc("/api/logs/clear", s.handleLogsClear)
	mux.HandleFunc("/api/relaunch-admin", s.handleRelaunchAdmin)
	mux.HandleFunc("/api/emergency-cleanup", s.handleEmergencyCleanup)
	mux.HandleFunc("/api/stream", s.handleStream)

	if s.uiFS != nil {
		fileServer := http.FileServer(http.FS(s.uiFS))
		mux.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Serve static asset if present, otherwise fallback to index.html for SPA routes.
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
		}))
	}

	s.httpSrv = &http.Server{
		Handler:           withHeaders(mux),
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

func withHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.URL.Path) >= 4 && r.URL.Path[:4] == "/api" {
			w.Header().Set("Cache-Control", "no-store")
		}
		// Allow local Vite dev server during development.
		origin := r.Header.Get("Origin")
		if origin != "" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
			if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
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
		writeJSON(w, http.StatusOK, s.mgr.Config())
	case http.MethodPut, http.MethodPost:
		var cfg config.Config
		if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("配置 JSON 解析失败: %v", err))
			return
		}
		if err := s.mgr.SaveAndApplyConfig(&cfg); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, s.mgr.Config())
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
		Proxy      config.ProxyConfig `json:"proxy"`
		TargetHost string             `json:"target_host"`
		TargetPort uint16             `json:"target_port"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("参数无效: %v", err))
		return
	}
	res := upstream.TestProxy(req.Proxy, req.TargetHost, req.TargetPort, 6*time.Second)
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
	s.mgr.Store().ClearLogs()
	s.broadcastWake()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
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
	if err := proc.RelaunchAsAdmin(exe, "--autostart", filepath.Dir(exe)); err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("提权启动已取消或失败: %v", err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	if s.onQuit != nil {
		go func() {
			time.Sleep(250 * time.Millisecond)
			s.onQuit()
		}()
	}
}

func (s *Server) handleEmergencyCleanup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	out := s.mgr.EmergencyCleanup()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"output": out,
		"status": s.mgr.Status(),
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
