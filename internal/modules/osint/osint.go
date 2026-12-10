// Package osint maps a domain from passive public sources: certificate
// transparency logs, passive DNS databases, DNS resolution through a public
// resolver and IP registries. No connection is ever made to discovered hosts.
package osint

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"NetKit/internal/core"
	"NetKit/internal/modules/whois"
)

// EventProgress is emitted at each stage and batch of a collection.
const EventProgress = "osint:progress"

// Source names.
const (
	SourceCrtsh        = "crtsh"
	SourceOTX          = "otx"
	SourceHackerTarget = "hackertarget"
	SourceInternetDB   = "internetdb"
	SourceDNS          = "dns" // node attribution only, not a selectable source
)

// AllSources lists the selectable sources in display order.
var AllSources = []string{SourceCrtsh, SourceOTX, SourceHackerTarget, SourceInternetDB}

// Source statuses.
const (
	StatusOK      = "ok"
	StatusError   = "error"
	StatusSkipped = "skipped"
)

// Node kinds.
const (
	KindDomain    = "domain"
	KindSubdomain = "subdomain"
	KindIP        = "ip"
	KindASN       = "asn"
	KindNS        = "ns"
	KindMX        = "mx"
)

// Edge kinds.
const (
	EdgeSub   = "sub"
	EdgeA     = "a"
	EdgeAAAA  = "aaaa"
	EdgeCNAME = "cname"
	EdgeNS    = "ns"
	EdgeMX    = "mx"
	EdgeASN   = "asn"
	EdgeHosts = "hosts"
)

// Stages reported through EventProgress.
const (
	StageSources = "sources"
	StageResolve = "resolve"
	StageEnrich  = "enrich"
	StagePivot   = "pivot"
	StageDone    = "done"
)

// Limits.
const (
	OverallTimeout     = 120 * time.Second
	SourceTimeout      = 20 * time.Second
	DNSTimeout         = 3 * time.Second
	DefaultMaxHosts    = 200
	MinMaxHosts        = 50
	MaxMaxHosts        = 500
	ResolveConcurrency = 16
	EnrichConcurrency  = 8
	MaxEnrichedIPs     = 100
	MaxOTXIPs          = 20
	MaxPivotIPs        = 10
	MaxPivotPerIP      = 50
	defaultResolver    = "1.1.1.1:53"
	maxBodyBytes       = 32 << 20
)

// Options tune a collection.
type Options struct {
	Sources  []string `json:"sources"`  // subset of AllSources; nil/empty → all
	Depth    int      `json:"depth"`    // 1 or 2 (0 → 1)
	Resolve  bool     `json:"resolve"`  // resolve hosts through DNS
	MaxHosts int      `json:"maxHosts"` // 50..500, 0 → 200
}

// Node is a vertex of the graph. Data keys: firstSeen, pulses, cname, ips,
// ptr, asn, asnName, prefix, ports, hostnames, vulns, tags, name, country,
// rir, pivot.
type Node struct {
	ID      string            `json:"id"`
	Kind    string            `json:"kind"`
	Label   string            `json:"label"`
	Flagged bool              `json:"flagged"`
	Sources []string          `json:"sources"`
	Data    map[string]string `json:"data"`
}

// Edge links two nodes.
type Edge struct {
	From string `json:"from"`
	To   string `json:"to"`
	Kind string `json:"kind"`
}

// Source reports how one source behaved.
type Source struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Count  int    `json:"count"`
	Ms     int64  `json:"ms"`
	Error  string `json:"error"`
}

// Graph is the result of Map.
type Graph struct {
	RunID      string    `json:"runId"`
	At         time.Time `json:"at"`
	Domain     string    `json:"domain"`
	Nodes      []Node    `json:"nodes"`
	Edges      []Edge    `json:"edges"`
	Sources    []Source  `json:"sources"`
	DurationMs int64     `json:"durationMs"`
	Cancelled  bool      `json:"cancelled"`
	Truncated  bool      `json:"truncated"`
}

// ProgressEvent is the payload of EventProgress.
type ProgressEvent struct {
	RunID   string `json:"runId"`
	Stage   string `json:"stage"`
	Done    int    `json:"done"`
	Total   int    `json:"total"`
	Message string `json:"message"`
}

// originFunc returns the origin ASN of an IP (see whois.OriginASN).
type originFunc func(ctx context.Context, ip netip.Addr) (asn int, name, prefix, country, rir string, err error)

// Mapper runs collections and keeps the running ones cancellable.
type Mapper struct {
	emit      core.Emitter
	userAgent string
	client    *http.Client

	// Endpoints, overridable by tests.
	crtshBase  string
	otxBase    string
	htBase     string
	idbBase    string
	resolver   string
	originASN  originFunc
	srcTimeout time.Duration
	dnsTimeout time.Duration
	overall    time.Duration

	mu     sync.Mutex
	active map[string]context.CancelFunc
}

// NewMapper returns a mapper emitting progress through emit (may be nil)
// and identifying itself with userAgent on HTTP requests.
func NewMapper(emit core.Emitter, userAgent string) *Mapper {
	if userAgent == "" {
		userAgent = "NetKit"
	}
	return &Mapper{
		emit:       emit,
		userAgent:  userAgent,
		client:     &http.Client{},
		crtshBase:  "https://crt.sh",
		otxBase:    "https://otx.alienvault.com",
		htBase:     "https://api.hackertarget.com",
		idbBase:    "https://internetdb.shodan.io",
		resolver:   defaultResolver,
		originASN:  whois.OriginASN,
		srcTimeout: SourceTimeout,
		dnsTimeout: DNSTimeout,
		overall:    OverallTimeout,
		active:     map[string]context.CancelFunc{},
	}
}

// Cancel stops a running collection; unknown ids are ignored.
func (m *Mapper) Cancel(runID string) {
	m.mu.Lock()
	cancel := m.active[runID]
	m.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// CancelAll stops every running collection (window shutdown).
func (m *Mapper) CancelAll() {
	m.mu.Lock()
	cancels := make([]context.CancelFunc, 0, len(m.active))
	for _, c := range m.active {
		cancels = append(cancels, c)
	}
	m.mu.Unlock()
	for _, c := range cancels {
		c()
	}
}

var labelRe = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$`)

// normalizeHost lowercases a name, drops a trailing dot and a leading "*."
// and checks its syntax.
func normalizeHost(s string) (string, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimSuffix(s, ".")
	s = strings.TrimPrefix(s, "*.")
	if s == "" || len(s) > 253 {
		return "", false
	}
	for _, l := range strings.Split(s, ".") {
		if !labelRe.MatchString(l) {
			return "", false
		}
	}
	return s, true
}

// normalizeDomain validates the queried domain.
func normalizeDomain(input string) (string, error) {
	s := strings.TrimSpace(input)
	if s == "" {
		return "", errors.New("domaine vide")
	}
	d, ok := normalizeHost(s)
	if !ok || strings.HasPrefix(s, "*") || !strings.Contains(d, ".") {
		return "", fmt.Errorf("domaine invalide : %s", s)
	}
	if _, err := netip.ParseAddr(d); err == nil {
		return "", fmt.Errorf("domaine invalide : %s (adresse IP)", s)
	}
	if tld := d[strings.LastIndexByte(d, '.')+1:]; strings.Trim(tld, "0123456789") == "" {
		return "", fmt.Errorf("domaine invalide : %s", s)
	}
	return d, nil
}

func normalizeOptions(o Options) Options {
	var srcs []string
	for _, s := range o.Sources {
		s = strings.ToLower(strings.TrimSpace(s))
		if slices.Contains(AllSources, s) && !slices.Contains(srcs, s) {
			srcs = append(srcs, s)
		}
	}
	if len(o.Sources) == 0 {
		srcs = slices.Clone(AllSources)
	}
	if srcs == nil {
		srcs = []string{}
	}
	o.Sources = srcs
	if o.Depth != 2 {
		o.Depth = 1
	}
	switch {
	case o.MaxHosts <= 0:
		o.MaxHosts = DefaultMaxHosts
	case o.MaxHosts < MinMaxHosts:
		o.MaxHosts = MinMaxHosts
	case o.MaxHosts > MaxMaxHosts:
		o.MaxHosts = MaxMaxHosts
	}
	return o
}

// run is the state of one collection.
type run struct {
	m       *Mapper
	id      string
	domain  string
	opts    Options
	g       *graph
	sources map[string]*Source
}

func (r *run) enabled(name string) bool { return slices.Contains(r.opts.Sources, name) }

func (r *run) progress(stage string, done, total int, msg string) {
	if r.m.emit != nil {
		r.m.emit.Emit(EventProgress, ProgressEvent{RunID: r.id, Stage: stage, Done: done, Total: total, Message: msg})
	}
}

// Map collects what public sources know about domain and its subdomains.
// It blocks until done, cancelled through Cancel, or OverallTimeout. A
// cancelled run returns the partial graph with Cancelled set.
func (m *Mapper) Map(ctx context.Context, runID, domain string, opts Options) (Graph, error) {
	if strings.TrimSpace(runID) == "" {
		return Graph{}, errors.New("identifiant de collecte vide")
	}
	d, err := normalizeDomain(domain)
	if err != nil {
		return Graph{}, err
	}
	opts = normalizeOptions(opts)

	ctx, cancel := context.WithTimeout(ctx, m.overall)
	defer cancel()
	m.mu.Lock()
	if _, busy := m.active[runID]; busy {
		m.mu.Unlock()
		return Graph{}, errors.New("une collecte porte déjà cet identifiant")
	}
	m.active[runID] = cancel
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		delete(m.active, runID)
		m.mu.Unlock()
	}()

	start := time.Now()
	r := &run{m: m, id: runID, domain: d, opts: opts, g: newGraph(d), sources: map[string]*Source{}}
	for _, name := range AllSources {
		r.sources[name] = &Source{Name: name, Status: StatusSkipped}
	}

	r.collectSources(ctx)
	if ctx.Err() == nil && opts.Resolve {
		r.resolve(ctx)
	}
	if ctx.Err() == nil {
		r.enrich(ctx)
	} else if r.enabled(SourceInternetDB) {
		r.sources[SourceInternetDB].Status, r.sources[SourceInternetDB].Error = StatusError, "collecte annulée"
	}
	if ctx.Err() == nil && opts.Depth == 2 && r.enabled(SourceHackerTarget) {
		r.pivot(ctx)
	}
	cancelled := ctx.Err() != nil

	out := Graph{
		RunID: runID, At: start, Domain: d, Sources: make([]Source, 0, len(AllSources)),
		Cancelled: cancelled,
	}
	out.Nodes, out.Edges, out.Truncated = r.g.snapshot()
	for _, name := range AllSources {
		out.Sources = append(out.Sources, *r.sources[name])
	}
	out.DurationMs = time.Since(start).Milliseconds()
	msg := fmt.Sprintf("Collecte terminée : %d nœuds, %d relations", len(out.Nodes), len(out.Edges))
	if cancelled {
		msg = fmt.Sprintf("Collecte annulée : %d nœuds, %d relations", len(out.Nodes), len(out.Edges))
	}
	r.progress(StageDone, 1, 1, msg)
	return out, nil
}
