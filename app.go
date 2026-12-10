package main

import (
	"context"
	"errors"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/wailsapp/wails/v2/pkg/runtime"

	"NetKit/internal/config"
	"NetKit/internal/core"
	"NetKit/internal/modules/dnsinspect"
	"NetKit/internal/modules/dnsprop"
	"NetKit/internal/modules/httpcheck"
	"NetKit/internal/modules/osint"
	"NetKit/internal/modules/ping"
	"NetKit/internal/modules/ports"
	"NetKit/internal/modules/tlscert"
	"NetKit/internal/modules/whois"
	"NetKit/internal/update"
)

const appName = "NetKit"

// NotificationEvent mirrors a native notification for an in-app toast.
type NotificationEvent struct {
	Title string `json:"title"`
	Body  string `json:"body"`
}

// App is the facade exposed to the frontend. Its exported methods form the
// contract described in docs/ARCHITECTURE.md.
type App struct {
	version string

	ctxMu sync.RWMutex
	ctx   context.Context

	store    *config.Store
	fallback config.Config // used when the config file cannot be opened
	notifier *core.Notifier
	manager  *core.Manager
	updater  *update.Updater
	whois    *whois.Client
	scanner  *ports.Scanner
	mapper   *osint.Mapper
}

// NewApp wires the core services. The UI context arrives later in startup.
func NewApp(version string) *App {
	a := &App{version: version, fallback: config.Default()}
	store, err := config.Open(appName)
	if err != nil {
		log.Printf("config: %v (valeurs par défaut en mémoire)", err)
	} else {
		a.store = store
	}
	a.notifier = core.NewNotifier(appName)
	a.notifier.SetEnabled(a.config().Notifications)
	a.notifier.SetMirror(func(title, body string) {
		a.emit("notification", NotificationEvent{Title: title, Body: body})
	})
	a.manager = core.NewManager(core.EmitterFunc(a.emit), a.notifier)
	a.updater = update.New(version, func() update.Settings {
		c := a.config()
		return update.Settings{Repo: c.GitHubRepo, Token: c.GitHubToken}
	})
	a.whois = whois.NewClient(appName + "/" + version)
	a.scanner = ports.NewScanner(core.EmitterFunc(a.emit))
	a.mapper = osint.NewMapper(core.EmitterFunc(a.emit), appName+"/"+version, func() string {
		return a.config().OTXAPIKey
	})
	return a
}

// emit forwards an event to the UI once the Wails context exists.
func (a *App) emit(event string, data any) {
	a.ctxMu.RLock()
	ctx := a.ctx
	a.ctxMu.RUnlock()
	if ctx != nil {
		runtime.EventsEmit(ctx, event, data)
	}
}

func (a *App) context() context.Context {
	a.ctxMu.RLock()
	defer a.ctxMu.RUnlock()
	if a.ctx == nil {
		return context.Background()
	}
	return a.ctx
}

func (a *App) config() config.Config {
	if a.store == nil {
		return a.fallback
	}
	return a.store.Get()
}

func (a *App) startup(ctx context.Context) {
	a.ctxMu.Lock()
	a.ctx = ctx
	a.ctxMu.Unlock()
	if a.config().CheckUpdatesOnStartup {
		go func() {
			info := a.updater.Check(ctx)
			if info.Error != "" {
				log.Printf("update: %s", info.Error)
			}
			if info.Available {
				a.emit("update:available", info)
			}
		}()
	}
}

// beforeClose asks for confirmation while monitors are running.
// Returning true keeps the window open.
func (a *App) beforeClose(ctx context.Context) bool {
	if a.manager.ActiveCount() == 0 {
		return false
	}
	res, err := runtime.MessageDialog(ctx, runtime.MessageDialogOptions{
		Type:          runtime.QuestionDialog,
		Title:         appName,
		Message:       "Des surveillances sont en cours. Quitter quand même ?",
		Buttons:       []string{"Quitter", "Annuler"},
		DefaultButton: "Annuler",
		CancelButton:  "Annuler",
	})
	if err != nil {
		return false
	}
	switch strings.ToLower(res) {
	case "quitter", "yes", "oui", "ok":
		return false
	}
	return true
}

func (a *App) shutdown(ctx context.Context) {
	a.mapper.CancelAll()
	a.scanner.CancelAll()
	a.manager.StopAll()
}

func (a *App) notify(title, body string) {
	_ = a.notifier.Send(title, body)
}

// ---- General

func (a *App) GetVersion() string { return a.version }

func (a *App) GetConfig() config.Config { return a.config() }

func (a *App) SaveConfig(cfg config.Config) error {
	cfg.GitHubRepo = strings.TrimSpace(cfg.GitHubRepo)
	cfg.GitHubToken = strings.TrimSpace(cfg.GitHubToken)
	cfg.OTXAPIKey = strings.TrimSpace(cfg.OTXAPIKey)
	if a.store == nil {
		return errors.New("fichier de configuration indisponible")
	}
	if err := a.store.Set(cfg); err != nil {
		return err
	}
	a.notifier.SetEnabled(cfg.Notifications)
	return nil
}

func (a *App) TestNotification() error {
	return a.notifier.SendAlways(appName, "Les notifications fonctionnent.")
}

// ---- Monitors

func (a *App) ListMonitors() []core.MonitorInfo { return a.manager.List() }

func (a *App) StopMonitor(id string) {
	if mon, ok := a.manager.Get(id); ok {
		mon.Stop()
		a.manager.Changed()
	}
}

func (a *App) RemoveMonitor(id string) { a.manager.Remove(id) }

// ---- DNS propagation

func (a *App) DNSResolvers() []dnsprop.Resolver { return dnsprop.DefaultResolvers() }

func (a *App) DNSQuery(domain, qtype, expected string) (dnsprop.Run, error) {
	qt, _, err := dnsprop.ParseType(qtype)
	if err != nil {
		return dnsprop.Run{}, err
	}
	if _, err := dnsprop.NormalizeDomain(domain, qt); err != nil {
		return dnsprop.Run{}, err
	}
	return dnsprop.Query(a.context(), domain, qtype, expected, dnsprop.DefaultResolvers()), nil
}

func (a *App) DNSStartMonitor(domain, qtype, expected string, intervalSec int) (core.MonitorInfo, error) {
	if intervalSec <= 0 {
		intervalSec = a.config().DNSIntervalSec
	}
	if intervalSec < 5 {
		intervalSec = 5
	}
	m, err := dnsprop.NewMonitor(uuid.NewString(), domain, qtype, expected,
		time.Duration(intervalSec)*time.Second, dnsprop.DefaultResolvers(), dnsprop.Deps{
			Emit:    core.EmitterFunc(a.emit),
			Changed: a.manager.Changed,
			Notify:  a.notify,
		})
	if err != nil {
		return core.MonitorInfo{}, err
	}
	a.manager.Add(m)
	m.Start()
	return m.Info(), nil
}

func (a *App) DNSLastRun(monitorID string) (dnsprop.Run, error) {
	mon, ok := a.manager.Get(monitorID)
	if !ok {
		return dnsprop.Run{}, errors.New("surveillance introuvable")
	}
	dm, ok := mon.(*dnsprop.Monitor)
	if !ok {
		return dnsprop.Run{}, errors.New("cette surveillance n'est pas une propagation DNS")
	}
	run, ok := dm.LastRun()
	if !ok {
		return dnsprop.Run{}, errors.New("aucune passe terminée pour l'instant")
	}
	return run, nil
}

// ---- Ping

func (a *App) PingStart(target string, intervalMs int, proto string, port int) (core.MonitorInfo, error) {
	if intervalMs <= 0 {
		intervalMs = a.config().PingIntervalMs
	}
	m, err := ping.Start(uuid.NewString(), target, time.Duration(intervalMs)*time.Millisecond, proto, port, ping.Deps{
		Emit:    core.EmitterFunc(a.emit),
		Changed: a.manager.Changed,
		Notify:  a.notify,
	})
	if err != nil {
		return core.MonitorInfo{}, err
	}
	a.manager.Add(m)
	return m.Info(), nil
}

func (a *App) PingStats(monitorID string) (ping.Stats, error) {
	mon, ok := a.manager.Get(monitorID)
	if !ok {
		return ping.Stats{}, errors.New("surveillance introuvable")
	}
	pm, ok := mon.(*ping.Monitor)
	if !ok {
		return ping.Stats{}, errors.New("cette surveillance n'est pas un ping")
	}
	return pm.Stats(), nil
}

// ---- One-shot tools (v0.2.0): one request, one report, no monitor.

// toolTimeout bounds every one-shot tool, as the contract requires.
const toolTimeout = 15 * time.Second

func (a *App) toolContext() (context.Context, context.CancelFunc) {
	return context.WithTimeout(a.context(), toolTimeout)
}

func (a *App) DNSInspect(domain, resolverAddr string) (dnsinspect.Report, error) {
	ctx, cancel := a.toolContext()
	defer cancel()
	return dnsinspect.Inspect(ctx, domain, resolverAddr)
}

func (a *App) WhoisLookup(query string) (whois.Report, error) {
	ctx, cancel := a.toolContext()
	defer cancel()
	return a.whois.Lookup(ctx, query)
}

func (a *App) TLSInspect(host string, port int, serverName string) (tlscert.Report, error) {
	ctx, cancel := a.toolContext()
	defer cancel()
	return tlscert.Inspect(ctx, host, port, serverName)
}

// ---- Active tools (v0.3.0): they open connections to the target on explicit user action.

func (a *App) HTTPInspect(rawURL string, opts httpcheck.Options) (httpcheck.Report, error) {
	ctx, cancel := context.WithTimeout(a.context(), 30*time.Second)
	defer cancel()
	return httpcheck.Inspect(ctx, rawURL, opts, appName+"/"+a.version)
}

func (a *App) CIDRInfo(input string) (ports.Info, error) { return ports.CIDRInfo(input) }

func (a *App) CIDRSplit(cidr string, newPrefix int) ([]string, error) {
	return ports.CIDRSplit(cidr, newPrefix)
}

func (a *App) PortScan(scanID, host, portSpec string, timeoutMs int) (ports.ScanReport, error) {
	return a.scanner.Scan(a.context(), scanID, host, portSpec, timeoutMs)
}

func (a *App) PortScanCancel(scanID string) { a.scanner.Cancel(scanID) }

// ---- OSINT map (v0.4.0): passive sources only, never the discovered hosts.

func (a *App) OSINTMap(runID, target string, opts osint.Options) (osint.Graph, error) {
	return a.mapper.Map(a.context(), runID, target, opts)
}

func (a *App) OSINTCancel(runID string) { a.mapper.Cancel(runID) }

// ---- Update

func (a *App) CheckUpdate() update.Info { return a.updater.Check(a.context()) }

func (a *App) ApplyUpdate() error {
	ctx, cancel := context.WithTimeout(a.context(), 5*time.Minute)
	defer cancel()
	return a.updater.Apply(ctx)
}
