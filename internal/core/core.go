// Package core holds what every NetKit tool shares: the monitor registry,
// the event bridge to the UI and native notifications.
package core

import (
	"sort"
	"sync"
	"time"
)

// Emitter pushes an event to the UI. The app wires it to Wails' EventsEmit.
type Emitter interface {
	Emit(event string, data any)
}

// EmitterFunc adapts a function to Emitter.
type EmitterFunc func(event string, data any)

func (f EmitterFunc) Emit(event string, data any) { f(event, data) }

// MonitorInfo is the UI-facing description of a running (or finished) monitor.
type MonitorInfo struct {
	ID        string    `json:"id"`
	Kind      string    `json:"kind"`   // "dnsprop", "ping"
	Label     string    `json:"label"`  // e.g. "example.fr · A"
	Status    string    `json:"status"` // running, converged, stopped, error
	Detail    string    `json:"detail"` // one line for cards
	StartedAt time.Time `json:"startedAt"`
	UpdatedAt time.Time `json:"updatedAt"`
}

// Monitor is anything that runs over time and can be stopped.
type Monitor interface {
	Info() MonitorInfo
	Stop()
}

// Manager keeps the live monitors and tells the UI when the list changes.
type Manager struct {
	mu     sync.RWMutex
	items  map[string]Monitor
	emit   Emitter
	Notify *Notifier
}

func NewManager(emit Emitter, notify *Notifier) *Manager {
	return &Manager{items: map[string]Monitor{}, emit: emit, Notify: notify}
}

func (m *Manager) Add(mon Monitor) {
	m.mu.Lock()
	m.items[mon.Info().ID] = mon
	m.mu.Unlock()
	m.Changed()
}

// Remove stops a monitor and forgets it.
func (m *Manager) Remove(id string) {
	m.mu.Lock()
	mon, ok := m.items[id]
	delete(m.items, id)
	m.mu.Unlock()
	if ok {
		mon.Stop()
	}
	m.Changed()
}

func (m *Manager) Get(id string) (Monitor, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	mon, ok := m.items[id]
	return mon, ok
}

// List returns monitors, newest first.
func (m *Manager) List() []MonitorInfo {
	m.mu.RLock()
	out := make([]MonitorInfo, 0, len(m.items))
	for _, mon := range m.items {
		out = append(out, mon.Info())
	}
	m.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].StartedAt.After(out[j].StartedAt) })
	return out
}

// ActiveCount counts monitors still doing work.
func (m *Manager) ActiveCount() int {
	n := 0
	for _, info := range m.List() {
		if info.Status == "running" {
			n++
		}
	}
	return n
}

// StopAll is called when the app quits.
func (m *Manager) StopAll() {
	m.mu.Lock()
	items := m.items
	m.items = map[string]Monitor{}
	m.mu.Unlock()
	for _, mon := range items {
		mon.Stop()
	}
}

// Changed pushes the fresh list to the UI.
func (m *Manager) Changed() {
	if m.emit != nil {
		m.emit.Emit("monitors:changed", m.List())
	}
}

// Emit forwards an event from a module to the UI.
func (m *Manager) Emit(event string, data any) {
	if m.emit != nil {
		m.emit.Emit(event, data)
	}
}
