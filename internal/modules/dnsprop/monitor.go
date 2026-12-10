package dnsprop

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"NetKit/internal/core"
)

// EventRun is emitted after each pass of a monitor.
const EventRun = "dnsprop:run"

// RunEvent is the payload of EventRun.
type RunEvent struct {
	MonitorID string `json:"monitorId"`
	Run       Run    `json:"run"`
}

// Deps connects a monitor to the outside world without knowing Wails.
type Deps struct {
	Emit    core.Emitter                  // events to the UI
	Changed func()                        // monitor list changed (status or detail)
	Notify  func(title, body string)      // native notification
	Query   func(ctx context.Context) Run // optional override, used by tests
}

// Monitor queries the resolvers at a fixed interval until convergence.
type Monitor struct {
	domain, qtype, expected string
	interval                time.Duration
	resolvers               []Resolver
	deps                    Deps

	mu      sync.Mutex
	info    core.MonitorInfo
	last    *Run
	cancel  context.CancelFunc
	stopped bool
	done    chan struct{}
}

// NewMonitor validates the parameters and prepares a monitor; call Start to run it.
func NewMonitor(id, domain, qtype, expected string, interval time.Duration, resolvers []Resolver, deps Deps) (*Monitor, error) {
	qt, name, err := ParseType(qtype)
	if err != nil {
		return nil, err
	}
	if _, err := NormalizeDomain(domain, qt); err != nil {
		return nil, err
	}
	if interval < time.Second {
		interval = time.Second
	}
	now := time.Now()
	domain = strings.TrimSpace(domain)
	m := &Monitor{
		domain: domain, qtype: name, expected: strings.TrimSpace(expected),
		interval: interval, resolvers: resolvers, deps: deps,
		done: make(chan struct{}),
		info: core.MonitorInfo{
			ID: id, Kind: "dnsprop", Label: domain + " · " + name,
			Status: "running", Detail: "Première passe en cours…",
			StartedAt: now, UpdatedAt: now,
		},
	}
	return m, nil
}

// Start launches the loop: one pass now, then one per interval.
func (m *Monitor) Start() {
	ctx, cancel := context.WithCancel(context.Background())
	m.mu.Lock()
	m.cancel = cancel
	m.mu.Unlock()
	go m.loop(ctx)
}

func (m *Monitor) loop(ctx context.Context) {
	defer close(m.done)
	if m.pass(ctx) {
		return
	}
	t := time.NewTicker(m.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if m.pass(ctx) {
				return
			}
		}
	}
}

// pass runs one query round; it returns true when the loop must end.
func (m *Monitor) pass(ctx context.Context) bool {
	var run Run
	if m.deps.Query != nil {
		run = m.deps.Query(ctx)
	} else {
		run = Query(ctx, m.domain, m.qtype, m.expected, m.resolvers)
	}
	if ctx.Err() != nil {
		return true // stopped during the pass: drop the partial result
	}

	m.mu.Lock()
	m.last = &run
	m.info.Detail = fmt.Sprintf("%d / %d résolveurs à jour", run.UpToDate, run.Total)
	m.info.UpdatedAt = time.Now()
	if run.Converged {
		m.info.Status = "converged"
		m.stopped = true
	}
	id := m.info.ID
	m.mu.Unlock()

	if m.deps.Emit != nil {
		m.deps.Emit.Emit(EventRun, RunEvent{MonitorID: id, Run: run})
	}
	if run.Converged && m.deps.Notify != nil {
		m.deps.Notify("Propagation terminée", fmt.Sprintf("Propagation terminée : %s %s", m.domain, m.qtype))
	}
	if m.deps.Changed != nil {
		m.deps.Changed()
	}
	return run.Converged
}

// Info implements core.Monitor.
func (m *Monitor) Info() core.MonitorInfo {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.info
}

// Stop implements core.Monitor. A converged monitor keeps its status.
func (m *Monitor) Stop() {
	m.mu.Lock()
	if m.cancel != nil {
		m.cancel()
	}
	changed := false
	if !m.stopped {
		m.stopped = true
		m.info.Status = "stopped"
		m.info.UpdatedAt = time.Now()
		changed = true
	}
	m.mu.Unlock()
	if changed && m.deps.Changed != nil {
		m.deps.Changed()
	}
}

// LastRun returns the most recent pass, if any.
func (m *Monitor) LastRun() (Run, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.last == nil {
		return Run{}, false
	}
	return *m.last, true
}

// Done is closed when the loop has exited.
func (m *Monitor) Done() <-chan struct{} { return m.done }
