package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"mini-proxifier/internal/config"
	"mini-proxifier/internal/upstream"
)

func (s *Server) handleCheckProxyNode(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		ProxyKey string             `json:"proxy_key,omitempty"`
		Proxy    config.ProxyConfig `json:"proxy"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32*1024)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("参数无效: %v", err))
		return
	}
	resolved := s.mgr.ResolveProxyForTest(req.ProxyKey, req.Proxy)
	res := upstream.CheckProxyNode(r.Context(), resolved, 12*time.Second)
	writeJSON(w, http.StatusOK, res)
}
