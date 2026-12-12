package telemetry

import (
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	MaxConnections   = 350
	MaxLogs          = 500
	MaxTrafficPoints = 60
)

type ConnRecord struct {
	ID         uint64 `json:"id"`
	PID        uint32 `json:"pid"`
	ProcName   string `json:"proc_name"`
	ProcPath   string `json:"proc_path,omitempty"`
	TargetHost string `json:"target_host"`
	TargetIP   string `json:"target_ip"`
	TargetPort uint16 `json:"target_port"`
	Protocol   string `json:"protocol"` // TLS-SNI, HTTP, IP
	RuleName   string `json:"rule_name"`
	Action     string `json:"action"` // proxy, direct, block
	ProxyKey   string `json:"proxy_key,omitempty"`
	ProxyAddr  string `json:"proxy_addr,omitempty"`
	Status     string `json:"status"` // active, closed, error, blocked
	Error      string `json:"error,omitempty"`
	BytesSent  int64  `json:"bytes_sent"`
	BytesRecv  int64  `json:"bytes_recv"`
	StartedAt  int64  `json:"started_at"`
	EndedAt    int64  `json:"ended_at,omitempty"`
	DurationMs int64  `json:"duration_ms"`
}

type LogEntry struct {
	ID      uint64 `json:"id"`
	Time    string `json:"time"`
	Level   string `json:"level"` // READY, PROXY, DIRECT, BLOCK, WARN, ERROR, INFO, STOP
	Message string `json:"message"`
}

type TrafficPoint struct {
	Timestamp int64 `json:"ts"`
	TxRate    int64 `json:"tx_rate"` // bytes/sec
	RxRate    int64 `json:"rx_rate"` // bytes/sec
	Active    int64 `json:"active"`
}

type Summary struct {
	ActiveConns  int64          `json:"active_conns"`
	TotalProxied int64          `json:"total_proxied"`
	TotalDirect  int64          `json:"total_direct"`
	TotalBlocked int64          `json:"total_blocked"`
	TotalErrors  int64          `json:"total_errors"`
	TotalTxBytes int64          `json:"total_tx_bytes"`
	TotalRxBytes int64          `json:"total_rx_bytes"`
	CurrentTxBps int64          `json:"current_tx_bps"`
	CurrentRxBps int64          `json:"current_rx_bps"`
	History      []TrafficPoint `json:"history"`
}

type liveConn struct {
	rec  ConnRecord
	sent atomic.Int64
	recv atomic.Int64
}

// Store holds real-time telemetry for the desktop UI with minimal lock contention.
type Store struct {
	nextConnID atomic.Uint64
	nextLogID  atomic.Uint64

	activeConns  atomic.Int64
	totalProxied atomic.Int64
	totalDirect  atomic.Int64
	totalBlocked atomic.Int64
	totalErrors  atomic.Int64
	totalTxBytes atomic.Int64
	totalRxBytes atomic.Int64

	connMu   sync.RWMutex
	conns    []*liveConn
	connByID map[uint64]*liveConn

	logMu sync.RWMutex
	logs  []LogEntry

	histMu      sync.RWMutex
	history     []TrafficPoint
	lastSampleT time.Time
	lastTxSnap  int64
	lastRxSnap  int64
	currTxBps   atomic.Int64
	currRxBps   atomic.Int64

	stopCh chan struct{}
	once   sync.Once
}

func NewStore() *Store {
	now := time.Now()
	hist := make([]TrafficPoint, MaxTrafficPoints)
	for i := range hist {
		hist[i] = TrafficPoint{
			Timestamp: now.Add(-time.Duration(MaxTrafficPoints-1-i) * time.Second).UnixMilli(),
		}
	}
	s := &Store{
		conns:       make([]*liveConn, 0, MaxConnections),
		connByID:    make(map[uint64]*liveConn, MaxConnections),
		logs:        make([]LogEntry, 0, MaxLogs),
		history:     hist,
		lastSampleT: now,
		stopCh:      make(chan struct{}),
	}
	go s.samplerLoop()
	return s
}

func (s *Store) Close() {
	s.once.Do(func() {
		close(s.stopCh)
	})
}

func (s *Store) samplerLoop() {
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-s.stopCh:
			return
		case now := <-ticker.C:
			tx := s.totalTxBytes.Load()
			rx := s.totalRxBytes.Load()
			s.histMu.Lock()
			dt := now.Sub(s.lastSampleT).Seconds()
			if dt <= 0 {
				dt = 1
			}
			txRate := int64(float64(tx-s.lastTxSnap) / dt)
			rxRate := int64(float64(rx-s.lastRxSnap) / dt)
			if txRate < 0 {
				txRate = 0
			}
			if rxRate < 0 {
				rxRate = 0
			}
			s.lastTxSnap = tx
			s.lastRxSnap = rx
			s.lastSampleT = now
			s.currTxBps.Store(txRate)
			s.currRxBps.Store(rxRate)

			pt := TrafficPoint{
				Timestamp: now.UnixMilli(),
				TxRate:    txRate,
				RxRate:    rxRate,
				Active:    s.activeConns.Load(),
			}
			if len(s.history) >= MaxTrafficPoints {
				copy(s.history, s.history[1:])
				s.history[len(s.history)-1] = pt
			} else {
				s.history = append(s.history, pt)
			}
			s.histMu.Unlock()
		}
	}
}

// StartProxied registers a new active proxied connection and returns its handle ID.
func (s *Store) StartProxied(rec ConnRecord) uint64 {
	id := s.nextConnID.Add(1)
	rec.ID = id
	rec.Action = "proxy"
	rec.Status = "active"
	rec.StartedAt = time.Now().UnixMilli()

	lc := &liveConn{rec: rec}
	s.activeConns.Add(1)
	s.totalProxied.Add(1)
	s.appendConn(lc)
	return id
}

// RecordEvent records a non-proxied (direct or blocked) connection event.
func (s *Store) RecordEvent(rec ConnRecord) {
	id := s.nextConnID.Add(1)
	now := time.Now().UnixMilli()
	rec.ID = id
	rec.StartedAt = now
	rec.EndedAt = now
	if rec.Action == "block" {
		rec.Status = "blocked"
		s.totalBlocked.Add(1)
	} else {
		rec.Action = "direct"
		rec.Status = "closed"
		s.totalDirect.Add(1)
	}
	s.appendConn(&liveConn{rec: rec})
}

func (s *Store) appendConn(lc *liveConn) {
	s.connMu.Lock()
	defer s.connMu.Unlock()

	if len(s.conns) >= MaxConnections {
		// Evict oldest non-active entry if possible, otherwise oldest overall.
		evictIdx := 0
		for i, c := range s.conns {
			if c.rec.Status != "active" {
				evictIdx = i
				break
			}
		}
		evicted := s.conns[evictIdx]
		delete(s.connByID, evicted.rec.ID)
		s.conns = append(s.conns[:evictIdx], s.conns[evictIdx+1:]...)
	}
	s.conns = append(s.conns, lc)
	s.connByID[lc.rec.ID] = lc
}

// AddBytes updates live byte counters for connection id and global throughput.
func (s *Store) AddBytes(id uint64, sentDelta, recvDelta int64) {
	if sentDelta > 0 {
		s.totalTxBytes.Add(sentDelta)
	}
	if recvDelta > 0 {
		s.totalRxBytes.Add(recvDelta)
	}
	s.connMu.RLock()
	lc := s.connByID[id]
	s.connMu.RUnlock()
	if lc != nil {
		if sentDelta > 0 {
			lc.sent.Add(sentDelta)
		}
		if recvDelta > 0 {
			lc.recv.Add(recvDelta)
		}
	}
}

// EndProxied marks a proxied connection as closed or errored.
func (s *Store) EndProxied(id uint64, err error) {
	s.activeConns.Add(-1)
	if s.activeConns.Load() < 0 {
		s.activeConns.Store(0)
	}
	if err != nil {
		s.totalErrors.Add(1)
	}
	now := time.Now().UnixMilli()
	s.connMu.Lock()
	if lc, ok := s.connByID[id]; ok {
		lc.rec.EndedAt = now
		lc.rec.DurationMs = now - lc.rec.StartedAt
		if err != nil {
			lc.rec.Status = "error"
			lc.rec.Error = err.Error()
		} else {
			lc.rec.Status = "closed"
		}
	}
	s.connMu.Unlock()
}

// Connections returns a newest-first snapshot of tracked connections.
func (s *Store) Connections() []ConnRecord {
	now := time.Now().UnixMilli()
	s.connMu.RLock()
	out := make([]ConnRecord, 0, len(s.conns))
	for i := len(s.conns) - 1; i >= 0; i-- {
		lc := s.conns[i]
		r := lc.rec
		r.BytesSent = lc.sent.Load()
		r.BytesRecv = lc.recv.Load()
		if r.Status == "active" {
			r.DurationMs = now - r.StartedAt
		}
		out = append(out, r)
	}
	s.connMu.RUnlock()
	return out
}

// ClearClosedConnections removes all non-active connections from the table.
func (s *Store) ClearClosedConnections() {
	s.connMu.Lock()
	kept := s.conns[:0]
	for _, lc := range s.conns {
		if lc.rec.Status == "active" {
			kept = append(kept, lc)
		} else {
			delete(s.connByID, lc.rec.ID)
		}
	}
	s.conns = kept
	s.connMu.Unlock()
}

// Summary returns aggregate metrics and the 60-second traffic history.
func (s *Store) Summary() Summary {
	s.histMu.RLock()
	histCopy := make([]TrafficPoint, len(s.history))
	copy(histCopy, s.history)
	s.histMu.RUnlock()

	return Summary{
		ActiveConns:  s.activeConns.Load(),
		TotalProxied: s.totalProxied.Load(),
		TotalDirect:  s.totalDirect.Load(),
		TotalBlocked: s.totalBlocked.Load(),
		TotalErrors:  s.totalErrors.Load(),
		TotalTxBytes: s.totalTxBytes.Load(),
		TotalRxBytes: s.totalRxBytes.Load(),
		CurrentTxBps: s.currTxBps.Load(),
		CurrentRxBps: s.currRxBps.Load(),
		History:      histCopy,
	}
}

// LogSink implements io.Writer so Go's standard log package feeds the UI log stream automatically.
func (s *Store) Write(p []byte) (int, error) {
	line := strings.TrimSpace(string(p))
	if line == "" {
		return len(p), nil
	}
	level := detectLogLevel(line)
	s.AddLog(level, line)
	return len(p), nil
}

func (s *Store) AddLog(level, msg string) {
	entry := LogEntry{
		ID:      s.nextLogID.Add(1),
		Time:    time.Now().Format("15:04:05.000"),
		Level:   level,
		Message: msg,
	}
	s.logMu.Lock()
	if len(s.logs) >= MaxLogs {
		copy(s.logs, s.logs[1:])
		s.logs[len(s.logs)-1] = entry
	} else {
		s.logs = append(s.logs, entry)
	}
	s.logMu.Unlock()
}

func (s *Store) Logs(afterID uint64) []LogEntry {
	s.logMu.RLock()
	defer s.logMu.RUnlock()
	if afterID == 0 {
		out := make([]LogEntry, len(s.logs))
		copy(out, s.logs)
		return out
	}
	out := make([]LogEntry, 0, 32)
	for _, l := range s.logs {
		if l.ID > afterID {
			out = append(out, l)
		}
	}
	return out
}

func (s *Store) ClearLogs() {
	s.logMu.Lock()
	s.logs = s.logs[:0]
	s.logMu.Unlock()
}

func detectLogLevel(line string) string {
	for _, tag := range []string{"PROXY", "DNS", "ERROR", "FATAL", "WARN", "BLOCK", "DIRECT", "READY", "STOP", "RULE", "INIT"} {
		if strings.Contains(line, fmt.Sprintf("[%s]", tag)) {
			if tag == "FATAL" {
				return "ERROR"
			}
			if tag == "DNS" {
				return "PROXY"
			}
			return tag
		}
	}
	return "INFO"
}
