package core

import (
	"log"
	"sync"

	"github.com/gen2brain/beeep"
)

// Notifier sends native desktop notifications (Notification Center on macOS,
// toasts on Windows, D-Bus on Linux). Notifications only exist while the app
// runs: NetKit has no background agent by design.
type Notifier struct {
	mu      sync.Mutex
	enabled bool
	appName string
	mirror  func(title, body string)
}

func NewNotifier(appName string) *Notifier {
	beeep.AppName = appName
	return &Notifier{enabled: true, appName: appName}
}

func (n *Notifier) SetEnabled(v bool) {
	n.mu.Lock()
	n.enabled = v
	n.mu.Unlock()
}

// SetMirror registers a callback invoked with every notification actually
// sent, so the UI can show it as a toast too.
func (n *Notifier) SetMirror(f func(title, body string)) {
	n.mu.Lock()
	n.mirror = f
	n.mu.Unlock()
}

// Send shows a notification; failures are logged, never fatal.
// Nothing happens when notifications are disabled. Safe on a nil Notifier.
func (n *Notifier) Send(title, body string) error {
	if n == nil {
		return nil
	}
	n.mu.Lock()
	enabled := n.enabled
	n.mu.Unlock()
	if !enabled {
		return nil
	}
	return n.SendAlways(title, body)
}

// SendAlways shows a notification even when they are disabled (test button).
func (n *Notifier) SendAlways(title, body string) error {
	if n == nil {
		return nil
	}
	n.mu.Lock()
	mirror := n.mirror
	n.mu.Unlock()
	if mirror != nil {
		mirror(title, body)
	}
	if err := beeep.Notify(title, body, ""); err != nil {
		log.Printf("notification: %v", err)
		return err
	}
	return nil
}
