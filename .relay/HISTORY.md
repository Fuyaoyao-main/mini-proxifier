# Gemini Relay History

| ID | 标题 | 轮次 | 改动文件 | 摘要 | 时间 |
|---|---|---|---|---|---|
| `T1217-1637-add-proxy-node-ip-and-go` | Add proxy node IP and Google HK redirect check | 1 | `internal/upstream/nodecheck.go`, `internal/upstream/nodecheck_test.go`, `internal/server/nodecheck_handler.go`, `internal/server/nodecheck_handler_test.go`, `internal/server/server.go`, `frontend/src/types.ts`, `frontend/src/api.ts`, `frontend/src/main.tsx`, `frontend/src/styles-nodecheck.css`, `frontend/src/components/ProxyNodeInspector.tsx`, `frontend/src/components/ProxiesView.tsx` | feat(proxies): add proxy node IP lookup and Google .com.hk redirect detection | 2026-12-17T16:50:42+08:00 |
| `v061-b1-sysproxy-console` | v0.6.1 Fix sysproxy rollback/session isolation and async logger privacy/clear | 1 | `internal/sysproxy/sysproxy.go`, `internal/sysproxy/sysproxy_test.go`, `internal/console/console.go`, `internal/console/console_test.go` | fix(sysproxy,console): guard startup rollback conflict, cross-session isolation, and async logger watermarks | 2026-12-23T07:36:11-06:00 |
