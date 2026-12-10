package ping

import (
	"errors"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestCalcSequence(t *testing.T) {
	c := Calc{Target: "example.com", Proto: "icmp"}
	// Simulated sequence: 10, 20, lost, 15, lost, lost, 25.
	seq := []float64{10, 20, -1, 15, -1, -1, 25}
	for _, v := range seq {
		c.Sent()
		if v < 0 {
			c.Lost()
		} else {
			c.Recv(v)
		}
	}
	s := c.Stats()
	if s.Sent != 7 || s.Recv != 4 {
		t.Fatalf("sent=%d recv=%d", s.Sent, s.Recv)
	}
	if s.LossPct != 42.86 {
		t.Errorf("loss = %v, want 42.86", s.LossPct)
	}
	if s.MinMs != 10 || s.MaxMs != 25 || s.LastMs != 25 || s.AvgMs != 17.5 {
		t.Errorf("min=%v max=%v last=%v avg=%v", s.MinMs, s.MaxMs, s.LastMs, s.AvgMs)
	}
	// Jitter over consecutive replies: |20-10|, |15-20|, |25-15| -> 25/3.
	if s.JitterMs != 8.33 {
		t.Errorf("jitter = %v, want 8.33", s.JitterMs)
	}
	if s.ConsecutiveLost != 0 {
		t.Errorf("consecutiveLost = %d", s.ConsecutiveLost)
	}
}

func TestCalcInFlightNotLost(t *testing.T) {
	c := Calc{}
	c.Sent()
	c.Sent()
	c.Recv(5)
	s := c.Stats()
	if s.LossPct != 0 || s.JitterMs != 0 {
		t.Errorf("in-flight probe counted as loss: %+v", s)
	}
	c.Lost()
	c.Lost()
	if c.Stats().ConsecutiveLost != 2 {
		t.Error("consecutive lost not counted")
	}
}

func TestFormatDetail(t *testing.T) {
	got := FormatDetail(Stats{Recv: 3, AvgMs: 12.44, LossPct: 0})
	if got != "12,4 ms moy. · 0 % de perte" {
		t.Errorf("got %q", got)
	}
	got = FormatDetail(Stats{Recv: 3, AvgMs: 8, LossPct: 33.33})
	if got != "8,0 ms moy. · 33,3 % de perte" {
		t.Errorf("got %q", got)
	}
}

func TestLossDelay(t *testing.T) {
	if LossDelay(time.Second) != 2*time.Second || LossDelay(5*time.Second) != 10*time.Second {
		t.Error("loss delay must be max(2×interval, 2 s)")
	}
}

type rec struct {
	mu      sync.Mutex
	packets []Packet
	notes   []string
}

func (r *rec) Emit(event string, data any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if e, ok := data.(PacketEvent); ok && event == EventPacket {
		r.packets = append(r.packets, e.Packet)
	}
}

// TestMonitorLossAndRecovery drives a monitor with a fake clock, no network.
func TestMonitorLossAndRecovery(t *testing.T) {
	r := &rec{}
	m := newMonitor("id", "host", "icmp", 0, time.Second, Deps{
		Emit:   r,
		Notify: func(title, body string) { r.notes = append(r.notes, body) },
	})
	clock := time.Unix(0, 0)
	m.now = func() time.Time { return clock }

	m.onSent(0)
	clock = clock.Add(10 * time.Millisecond)
	m.onRecv(0, 10, 64)
	for i := 1; i <= 6; i++ {
		m.onSent(i)
		clock = clock.Add(time.Second)
	}
	clock = clock.Add(3 * time.Second)
	m.sweep()           // all six are now older than 2 s
	m.onRecv(3, 50, 64) // late reply after loss: ignored
	if got := m.Stats(); got.Recv != 1 || got.ConsecutiveLost != 6 {
		t.Fatalf("stats: %+v", got)
	}
	if len(r.notes) != 1 || r.notes[0] != "host ne répond plus" {
		t.Fatalf("notes: %v", r.notes)
	}
	m.onSent(7)
	m.onRecv(7, 12, 64)
	m.onSent(8)
	m.onRecv(8, 12, 64)
	if len(r.notes) != 2 || r.notes[1] != "host répond de nouveau" {
		t.Fatalf("notes: %v", r.notes)
	}
	if len(r.packets) != 9 {
		t.Fatalf("packets: %d", len(r.packets))
	}
	for i, p := range r.packets[1:7] {
		if !p.Lost || p.Seq != i+1 {
			t.Errorf("packet %d: %+v", i+1, p)
		}
	}
	m.Stop()
	if m.Info().Status != "stopped" {
		t.Error("not stopped")
	}
}

func TestICMPStartError(t *testing.T) {
	err := icmpStartError(&wrapErr{syscall.EPERM})
	if !strings.HasPrefix(err.Error(), "privilèges : ") {
		t.Errorf("got %q", err)
	}
	err = icmpStartError(errors.New("listen ip4:icmp : socket: operation not permitted"))
	if !strings.HasPrefix(err.Error(), "privilèges : ") {
		t.Errorf("got %q", err)
	}
	err = icmpStartError(errors.New("no route"))
	if strings.HasPrefix(err.Error(), "privilèges") {
		t.Errorf("got %q", err)
	}
}

type wrapErr struct{ err error }

func (w *wrapErr) Error() string { return "socket: " + w.err.Error() }
func (w *wrapErr) Unwrap() error { return w.err }

func TestStartValidation(t *testing.T) {
	if _, err := Start("x", "", time.Second, "icmp", 0, Deps{}); err == nil {
		t.Error("empty target accepted")
	}
	if _, err := Start("x", "h", time.Second, "udp", 0, Deps{}); err == nil {
		t.Error("unknown proto accepted")
	}
	if _, err := Start("x", "h", time.Second, "tcp", 0, Deps{}); err == nil {
		t.Error("tcp without port accepted")
	}
}
