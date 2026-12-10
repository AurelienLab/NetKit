package ping

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	goruntime "runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	probing "github.com/prometheus-community/pro-bing"

	"NetKit/internal/core"
)

// Events emitted by a ping monitor.
const (
	EventPacket = "ping:packet"
	EventStats  = "ping:stats"
)

// TCPTimeout bounds each TCP connect.
const TCPTimeout = 3 * time.Second

// DownThreshold is the number of consecutive losses that triggers a notification.
const DownThreshold = 5

// PacketEvent is the payload of EventPacket.
type PacketEvent struct {
	MonitorID string `json:"monitorId"`
	Packet    Packet `json:"packet"`
}

// StatsEvent is the payload of EventStats.
type StatsEvent struct {
	MonitorID string `json:"monitorId"`
	Stats     Stats  `json:"stats"`
}

// Deps connects a monitor to the outside world without knowing Wails.
type Deps struct {
	Emit    core.Emitter
	Changed func()
	Notify  func(title, body string)
}

type pending struct {
	seq int
	at  time.Time
}

// Monitor pings one target until stopped.
type Monitor struct {
	target    string
	proto     string
	port      int
	interval  time.Duration
	lossAfter time.Duration
	deps      Deps

	mu      sync.Mutex
	info    core.MonitorInfo
	calc    Calc
	pending map[int]pending // keyed by wire sequence
	nextSeq int
	down    bool
	dirty   bool
	stopped bool
	cancel  context.CancelFunc
	done    chan struct{}
	now     func() time.Time
}

// LossDelay is how long a probe may wait for a reply before being declared lost.
func LossDelay(interval time.Duration) time.Duration {
	return max(2*interval, 2*time.Second)
}

func newMonitor(id, target, proto string, port int, interval time.Duration, deps Deps) *Monitor {
	now := time.Now()
	label := target + " · ICMP"
	if proto == "tcp" {
		label = net.JoinHostPort(target, strconv.Itoa(port)) + " · TCP"
	}
	return &Monitor{
		target: target, proto: proto, port: port,
		interval: interval, lossAfter: LossDelay(interval), deps: deps,
		pending: map[int]pending{},
		calc:    Calc{Target: target, Proto: proto},
		done:    make(chan struct{}),
		now:     time.Now,
		info: core.MonitorInfo{
			ID: id, Kind: "ping", Label: label, Status: "running",
			Detail: "En attente de réponse…", StartedAt: now, UpdatedAt: now,
		},
	}
}

// Start validates the parameters, opens the probe and runs it in the background.
// ICMP socket failures caused by missing rights return an error prefixed with "privilèges : ".
func Start(id, target string, interval time.Duration, proto string, port int, deps Deps) (*Monitor, error) {
	target = strings.TrimSpace(target)
	proto = strings.ToLower(strings.TrimSpace(proto))
	if target == "" {
		return nil, errors.New("cible vide")
	}
	if proto == "" {
		proto = "icmp"
	}
	if proto != "icmp" && proto != "tcp" {
		return nil, fmt.Errorf("protocole inconnu : %s", proto)
	}
	if proto == "tcp" && (port < 1 || port > 65535) {
		return nil, fmt.Errorf("port invalide : %d", port)
	}
	if interval < 100*time.Millisecond {
		interval = 100 * time.Millisecond
	}
	m := newMonitor(id, target, proto, port, interval, deps)
	ctx, cancel := context.WithCancel(context.Background())
	m.cancel = cancel

	var err error
	if proto == "icmp" {
		err = m.startICMP(ctx)
	} else {
		err = m.startTCP(ctx)
	}
	if err != nil {
		cancel()
		return nil, err
	}
	go m.housekeeping(ctx)
	return m, nil
}

func (m *Monitor) startICMP(ctx context.Context) error {
	p, err := probing.NewPinger(m.target)
	if err != nil {
		return fmt.Errorf("résolution de %s impossible : %w", m.target, err)
	}
	p.SetPrivileged(goruntime.GOOS == "windows")
	p.Interval = m.interval
	p.RecordRtts = false
	p.RecordTTLs = false
	m.calc.IP = p.IPAddr().String()

	setup := make(chan struct{})
	errCh := make(chan error, 1)
	p.OnSetup = func() { close(setup) }
	p.OnSend = func(pkt *probing.Packet) { m.onSent(pkt.Seq) }
	p.OnRecv = func(pkt *probing.Packet) { m.onRecv(pkt.Seq, durMs(pkt.Rtt), pkt.TTL) }
	go func() { errCh <- p.RunWithContext(ctx) }()

	select {
	case <-setup:
	case err := <-errCh:
		return icmpStartError(err)
	case <-time.After(3 * time.Second):
		p.Stop()
		return errors.New("ICMP : démarrage trop long")
	}
	go func() {
		err := <-errCh
		if err != nil && ctx.Err() == nil {
			m.fail(err)
		}
	}()
	return nil
}

// icmpStartError tags permission problems so the UI can offer TCP mode.
func icmpStartError(err error) error {
	if err == nil {
		return errors.New("ICMP : arrêt inattendu")
	}
	msg := strings.ToLower(err.Error())
	if errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) ||
		strings.Contains(msg, "permission") || strings.Contains(msg, "not permitted") ||
		strings.Contains(msg, "access") || strings.Contains(msg, "forbidden") || strings.Contains(msg, "privilege") {
		return fmt.Errorf("privilèges : ICMP indisponible sans droits suffisants (%v)", err)
	}
	return fmt.Errorf("ICMP : %w", err)
}

func (m *Monitor) startTCP(ctx context.Context) error {
	lctx, cancel := context.WithTimeout(ctx, TCPTimeout)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIPAddr(lctx, m.target)
	if err != nil || len(ips) == 0 {
		return fmt.Errorf("résolution de %s impossible : %v", m.target, err)
	}
	m.calc.IP = ips[0].IP.String()
	addr := net.JoinHostPort(m.target, strconv.Itoa(m.port))
	go func() {
		t := time.NewTicker(m.interval)
		defer t.Stop()
		seq := 0
		probe := func() {
			s := seq
			seq++
			m.onSent(s)
			go func() {
				start := time.Now()
				conn, err := net.DialTimeout("tcp", addr, TCPTimeout)
				if err != nil {
					return // settled as lost by housekeeping
				}
				rtt := time.Since(start)
				conn.Close()
				if ctx.Err() == nil {
					m.onRecv(s, durMs(rtt), 0)
				}
			}()
		}
		probe()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				probe()
			}
		}
	}()
	return nil
}

func (m *Monitor) onSent(wireSeq int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stopped {
		return
	}
	m.pending[wireSeq] = pending{seq: m.nextSeq, at: m.now()}
	m.nextSeq++
	m.calc.Sent()
	m.dirty = true
}

func (m *Monitor) onRecv(wireSeq int, rttMs float64, ttl int) {
	m.mu.Lock()
	p, ok := m.pending[wireSeq]
	if !ok || m.stopped {
		m.mu.Unlock() // duplicate, late (already lost) or stopped
		return
	}
	delete(m.pending, wireSeq)
	m.calc.Recv(rttMs)
	m.dirty = true
	recovered := m.down
	m.down = false
	id := m.info.ID
	m.mu.Unlock()

	m.emit(EventPacket, PacketEvent{MonitorID: id, Packet: Packet{Seq: p.seq, RTTMs: rttMs, TTL: ttl, At: m.now()}})
	if recovered {
		m.notify(m.target + " répond de nouveau")
	}
}

// sweep declares lost every probe older than the loss delay.
func (m *Monitor) sweep() {
	now := m.now()
	var lost []Packet
	wentDown := false
	m.mu.Lock()
	if m.stopped {
		m.mu.Unlock()
		return
	}
	for k, p := range m.pending {
		if now.Sub(p.at) >= m.lossAfter {
			delete(m.pending, k)
			lost = append(lost, Packet{Seq: p.seq, At: now, Lost: true})
		}
	}
	// Emit in sequence order.
	for i := 1; i < len(lost); i++ {
		for j := i; j > 0 && lost[j].Seq < lost[j-1].Seq; j-- {
			lost[j], lost[j-1] = lost[j-1], lost[j]
		}
	}
	for range lost {
		m.calc.Lost()
		if m.calc.ConsecutiveLost() == DownThreshold && !m.down {
			m.down = true
			wentDown = true
		}
	}
	if len(lost) > 0 {
		m.dirty = true
	}
	id := m.info.ID
	m.mu.Unlock()

	for _, p := range lost {
		m.emit(EventPacket, PacketEvent{MonitorID: id, Packet: p})
	}
	if wentDown {
		m.notify(m.target + " ne répond plus")
	}
}

// publishStats emits stats and refreshes the card detail if anything changed.
func (m *Monitor) publishStats() {
	m.mu.Lock()
	if !m.dirty || m.stopped {
		m.mu.Unlock()
		return
	}
	m.dirty = false
	st := m.calc.Stats()
	detail := FormatDetail(st)
	changed := detail != m.info.Detail
	if changed {
		m.info.Detail = detail
		m.info.UpdatedAt = m.now()
	}
	id := m.info.ID
	m.mu.Unlock()

	m.emit(EventStats, StatsEvent{MonitorID: id, Stats: st})
	if changed && m.deps.Changed != nil {
		m.deps.Changed()
	}
}

func (m *Monitor) housekeeping(ctx context.Context) {
	defer close(m.done)
	sweepT := time.NewTicker(100 * time.Millisecond)
	statsT := time.NewTicker(time.Second)
	defer sweepT.Stop()
	defer statsT.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-sweepT.C:
			m.sweep()
		case <-statsT.C:
			m.publishStats()
		}
	}
}

// FormatDetail renders the card line, e.g. "12,4 ms moy. · 0 % de perte".
func FormatDetail(s Stats) string {
	if s.Recv == 0 && s.LossPct == 0 {
		return "En attente de réponse…"
	}
	avg := strings.Replace(strconv.FormatFloat(s.AvgMs, 'f', 1, 64), ".", ",", 1)
	loss := strings.Replace(strconv.FormatFloat(round1(s.LossPct), 'f', -1, 64), ".", ",", 1)
	return avg + " ms moy. · " + loss + " % de perte"
}

func round1(v float64) float64 { return float64(int64(v*10+0.5)) / 10 }

func (m *Monitor) fail(err error) {
	m.mu.Lock()
	if m.stopped {
		m.mu.Unlock()
		return
	}
	m.stopped = true
	m.info.Status = "error"
	m.info.Detail = err.Error()
	m.info.UpdatedAt = m.now()
	cancel := m.cancel
	m.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if m.deps.Changed != nil {
		m.deps.Changed()
	}
}

func (m *Monitor) emit(event string, data any) {
	if m.deps.Emit != nil {
		m.deps.Emit.Emit(event, data)
	}
}

func (m *Monitor) notify(body string) {
	if m.deps.Notify != nil {
		m.deps.Notify("Ping", body)
	}
}

// Info implements core.Monitor.
func (m *Monitor) Info() core.MonitorInfo {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.info
}

// Stop implements core.Monitor.
func (m *Monitor) Stop() {
	m.mu.Lock()
	cancel := m.cancel
	changed := false
	if !m.stopped {
		m.stopped = true
		m.info.Status = "stopped"
		m.info.UpdatedAt = m.now()
		changed = true
	}
	m.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if changed && m.deps.Changed != nil {
		m.deps.Changed()
	}
}

// Stats returns the current statistics.
func (m *Monitor) Stats() Stats {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.calc.Stats()
}
