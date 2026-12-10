package ports

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"NetKit/internal/core"
)

// EventProgress is emitted once per tested port.
const EventProgress = "ports:progress"

// Concurrency is the number of simultaneous connection attempts of one scan.
const Concurrency = 64

// Timeout bounds, in milliseconds.
const (
	DefaultTimeoutMs = 1500
	MinTimeoutMs     = 200
	MaxTimeoutMs     = 5000
)

// Port states.
const (
	StateOpen     = "open"
	StateClosed   = "closed"
	StateFiltered = "filtered"
)

// PortResult is the outcome of one TCP connect.
type PortResult struct {
	Port    int     `json:"port"`
	State   string  `json:"state"`
	Service string  `json:"service"`
	RTTMs   float64 `json:"rttMs"`
}

// ScanReport is the final result of Scan.
type ScanReport struct {
	ScanID     string       `json:"scanId"`
	At         time.Time    `json:"at"`
	Host       string       `json:"host"`
	IP         string       `json:"ip"`
	Spec       string       `json:"spec"`
	Total      int          `json:"total"`
	Done       int          `json:"done"`
	Open       int          `json:"open"`
	Closed     int          `json:"closed"`
	Filtered   int          `json:"filtered"`
	Results    []PortResult `json:"results"`
	DurationMs int64        `json:"durationMs"`
	Cancelled  bool         `json:"cancelled"`
}

// ProgressEvent is the payload of EventProgress.
type ProgressEvent struct {
	ScanID string     `json:"scanId"`
	Done   int        `json:"done"`
	Total  int        `json:"total"`
	Result PortResult `json:"result"`
}

// Scanner runs TCP connect scans and keeps the running ones cancellable.
type Scanner struct {
	emit   core.Emitter
	mu     sync.Mutex
	active map[string]context.CancelFunc
}

// NewScanner returns a scanner emitting progress through emit (may be nil).
func NewScanner(emit core.Emitter) *Scanner {
	return &Scanner{emit: emit, active: map[string]context.CancelFunc{}}
}

// Cancel stops a running scan; unknown ids are ignored.
func (s *Scanner) Cancel(scanID string) {
	s.mu.Lock()
	cancel := s.active[scanID]
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// CancelAll stops every running scan (window shutdown).
func (s *Scanner) CancelAll() {
	s.mu.Lock()
	cancels := make([]context.CancelFunc, 0, len(s.active))
	for _, c := range s.active {
		cancels = append(cancels, c)
	}
	s.mu.Unlock()
	for _, c := range cancels {
		c()
	}
}

func clampTimeout(ms int) time.Duration {
	switch {
	case ms <= 0:
		ms = DefaultTimeoutMs
	case ms < MinTimeoutMs:
		ms = MinTimeoutMs
	case ms > MaxTimeoutMs:
		ms = MaxTimeoutMs
	}
	return time.Duration(ms) * time.Millisecond
}

// Scan tests each port of spec on host with a TCP connect and blocks until
// every port is tested or the scan is cancelled. No data is ever sent.
func (s *Scanner) Scan(ctx context.Context, scanID, host, spec string, timeoutMs int) (ScanReport, error) {
	if strings.TrimSpace(scanID) == "" {
		return ScanReport{}, errors.New("identifiant de scan vide")
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return ScanReport{}, errors.New("hôte vide")
	}
	ports, err := ParsePortSpec(spec)
	if err != nil {
		return ScanReport{}, err
	}
	timeout := clampTimeout(timeoutMs)

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	s.mu.Lock()
	if _, busy := s.active[scanID]; busy {
		s.mu.Unlock()
		return ScanReport{}, errors.New("un scan porte déjà cet identifiant")
	}
	s.active[scanID] = cancel
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.active, scanID)
		s.mu.Unlock()
	}()

	start := time.Now()
	ip, err := resolve(ctx, host)
	if err != nil {
		return ScanReport{}, err
	}

	report := ScanReport{
		ScanID: scanID, At: start, Host: host, IP: ip.String(), Spec: strings.TrimSpace(spec),
		Total: len(ports), Results: make([]PortResult, 0, len(ports)),
	}
	var (
		mu  sync.Mutex
		wg  sync.WaitGroup
		sem = make(chan struct{}, Concurrency)
	)
	dialer := net.Dialer{Timeout: timeout}

loop:
	for _, port := range ports {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			break loop
		}
		wg.Add(1)
		go func(port int) {
			defer wg.Done()
			defer func() { <-sem }()
			res, ok := probe(ctx, &dialer, ip, port)
			if !ok {
				return // interrupted by cancellation: not tested
			}
			mu.Lock()
			defer mu.Unlock()
			report.Results = append(report.Results, res)
			report.Done++
			switch res.State {
			case StateOpen:
				report.Open++
			case StateClosed:
				report.Closed++
			default:
				report.Filtered++
			}
			if s.emit != nil {
				s.emit.Emit(EventProgress, ProgressEvent{ScanID: scanID, Done: report.Done, Total: report.Total, Result: res})
			}
		}(port)
	}
	wg.Wait()

	slices.SortFunc(report.Results, func(a, b PortResult) int { return a.Port - b.Port })
	report.Cancelled = ctx.Err() != nil && report.Done < report.Total
	report.DurationMs = time.Since(start).Milliseconds()
	return report, nil
}

// probe connects once; ok is false when the attempt was cut by cancellation.
func probe(ctx context.Context, d *net.Dialer, ip netip.Addr, port int) (PortResult, bool) {
	res := PortResult{Port: port, Service: ServiceName(port)}
	t0 := time.Now()
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(port)))
	rtt := time.Since(t0)
	res.RTTMs = math.Round(float64(rtt.Microseconds())/100) / 10
	switch {
	case err == nil:
		_ = conn.Close()
		res.State = StateOpen
	case isRefused(err):
		res.State = StateClosed
	case ctx.Err() != nil:
		return res, false
	default:
		res.State = StateFiltered
	}
	return res, true
}

func isRefused(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED) || strings.Contains(strings.ToLower(err.Error()), "refused")
}

// resolve returns the first address of host, IPv4 preferred.
func resolve(ctx context.Context, host string) (netip.Addr, error) {
	h := strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if a, err := netip.ParseAddr(h); err == nil {
		return a.Unmap(), nil
	}
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("résolution impossible : %s", host)
	}
	if len(addrs) == 0 {
		return netip.Addr{}, fmt.Errorf("aucune adresse pour %s", host)
	}
	for _, a := range addrs {
		if a.Unmap().Is4() {
			return a.Unmap(), nil
		}
	}
	return addrs[0], nil
}
