package telemetry

import (
	"errors"
	"testing"
)

func TestStoreLifecycleAndLogs(t *testing.T) {
	s := NewStore()
	defer s.Close()

	id := s.StartProxied(ConnRecord{
		PID:        1234,
		ProcName:   "Antigravity.exe",
		TargetHost: "generativelanguage.googleapis.com",
		TargetIP:   "142.250.0.1",
		TargetPort: 443,
		Protocol:   "TLS-SNI",
		RuleName:   "Antigravity",
		ProxyKey:   "nano",
		ProxyAddr:  "127.0.0.1:65532",
	})
	s.AddBytes(id, 512, 2048)

	conns := s.Connections()
	if len(conns) != 1 {
		t.Fatalf("expected 1 conn, got %d", len(conns))
	}
	if conns[0].BytesSent != 512 || conns[0].BytesRecv != 2048 || conns[0].Status != "active" {
		t.Fatalf("unexpected active conn snapshot: %+v", conns[0])
	}

	s.EndProxied(id, errors.New("upstream timeout"))
	sum := s.Summary()
	if sum.ActiveConns != 0 || sum.TotalProxied != 1 || sum.TotalErrors != 1 {
		t.Fatalf("unexpected summary after error end: %+v", sum)
	}

	s.RecordEvent(ConnRecord{ProcName: "app.exe", Action: "block"})
	if s.Summary().TotalBlocked != 1 {
		t.Fatalf("expected 1 blocked")
	}

	s.ClearClosedConnections()
	if len(s.Connections()) != 0 {
		t.Fatalf("expected 0 conns after clearing closed")
	}

	_, _ = s.Write([]byte("2026/12/01 14:00:00 [PROXY] test line\n"))
	logs := s.Logs(0)
	if len(logs) != 1 || logs[0].Level != "PROXY" {
		t.Fatalf("unexpected logs: %+v", logs)
	}
	if len(s.Logs(logs[0].ID)) != 0 {
		t.Fatalf("expected empty delta logs")
	}
}
