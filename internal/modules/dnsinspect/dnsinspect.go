// Package dnsinspect lists every common record of a domain in one pass,
// asking a single resolver (passive: no traffic to the target itself).
package dnsinspect

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"NetKit/internal/modules/dnsprop"
)

// DefaultResolver is used when no resolver address is given.
const DefaultResolver = "1.1.1.1"

// OverallTimeout caps a whole inspection.
const OverallTimeout = 15 * time.Second

// queryTimeout bounds each exchange. A variable so tests can shorten it.
var queryTimeout = dnsprop.QueryTimeout

// Result statuses.
const (
	StatusOK       = "ok"
	StatusNoData   = "nodata"
	StatusNXDomain = "nxdomain"
	StatusError    = "error"
)

// TypeDMARC is the display type of the TXT record at _dmarc.<domain>.
const TypeDMARC = "DMARC"

// Record is one resource record as dig would show it.
type Record struct {
	Type     string `json:"type"`
	Name     string `json:"name"`
	TTL      uint32 `json:"ttl"`
	Value    string `json:"value"`
	Priority int    `json:"priority"` // MX only, 0 otherwise
}

// TypeResult is the answer for one queried type.
type TypeResult struct {
	Type    string   `json:"type"`
	Name    string   `json:"name"`
	Records []Record `json:"records"`
	RTTMs   float64  `json:"rttMs"`
	Error   string   `json:"error"`
	Status  string   `json:"status"`
}

// Report is the outcome of one inspection.
type Report struct {
	At           time.Time         `json:"at"`
	Domain       string            `json:"domain"`
	ResolverAddr string            `json:"resolverAddr"`
	Results      []TypeResult      `json:"results"`
	PTR          map[string]string `json:"ptr"`
	DNSSEC       bool              `json:"dnssec"`
	TotalMs      float64           `json:"totalMs"`
}

// queriedTypes is the display order of the results.
var queriedTypes = []string{"A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA", TypeDMARC}

// Inspect queries every supported type of domain against resolverAddr
// ("" = 1.1.1.1, port 53 implied when absent). It fails only on an invalid
// input or when no query reached the resolver at all.
func Inspect(ctx context.Context, domain, resolverAddr string) (Report, error) {
	start := time.Now()
	fqdn, err := dnsprop.NormalizeDomain(domain, dns.TypeA)
	if err != nil {
		return Report{}, err
	}
	server, err := resolverHostPort(resolverAddr)
	if err != nil {
		return Report{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, OverallTimeout)
	defer cancel()

	name := strings.TrimSuffix(fqdn, ".")
	rep := Report{
		At:           start,
		Domain:       name,
		ResolverAddr: server,
		Results:      make([]TypeResult, len(queriedTypes)),
		PTR:          map[string]string{},
	}

	// Main types plus DNSKEY, all in parallel.
	var wg sync.WaitGroup
	var dnskey TypeResult
	reached := make([]bool, len(queriedTypes)+1)
	for i, t := range queriedTypes {
		wg.Add(1)
		go func(i int, t string) {
			defer wg.Done()
			qname, qt := fqdn, dns.StringToType[t]
			if t == TypeDMARC {
				qname, qt = "_dmarc."+fqdn, dns.TypeTXT
			}
			r, ok := queryType(ctx, server, qname, qt)
			r.Type = t
			rep.Results[i] = r
			reached[i] = ok
		}(i, t)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		dnskey, reached[len(queriedTypes)] = queryType(ctx, server, fqdn, dns.TypeDNSKEY)
	}()
	wg.Wait()

	rep.DNSSEC = len(dnskey.Records) > 0
	anyReached := false
	for _, ok := range reached {
		anyReached = anyReached || ok
	}
	if !anyReached {
		return Report{}, fmt.Errorf("aucune réponse du résolveur %s : %s", server, rep.Results[0].Error)
	}

	rep.PTR = lookupPTRs(ctx, server, rep.Results)
	rep.TotalMs = roundMs(time.Since(start))
	return rep, nil
}

// resolverHostPort turns "", "ip" or "ip:port" into "ip:port".
func resolverHostPort(addr string) (string, error) {
	a := strings.TrimSpace(addr)
	if a == "" {
		a = DefaultResolver
	}
	if ip := net.ParseIP(strings.Trim(a, "[]")); ip != nil {
		return net.JoinHostPort(ip.String(), "53"), nil
	}
	host, port, err := net.SplitHostPort(a)
	if err == nil && net.ParseIP(host) != nil {
		if p, perr := strconv.Atoi(port); perr == nil && p > 0 && p < 65536 {
			return net.JoinHostPort(host, port), nil
		}
	}
	return "", fmt.Errorf("adresse de résolveur invalide : %s", addr)
}

// exchange sends over UDP and retries over TCP when the answer is truncated.
func exchange(ctx context.Context, msg *dns.Msg, server string) (*dns.Msg, time.Duration, error) {
	udp := &dns.Client{Net: "udp", Timeout: queryTimeout}
	resp, rtt, err := udp.ExchangeContext(ctx, msg, server)
	if err == nil && resp != nil && resp.Truncated {
		tcp := &dns.Client{Net: "tcp", Timeout: queryTimeout}
		resp, rtt, err = tcp.ExchangeContext(ctx, msg, server)
	}
	return resp, rtt, err
}

// queryType asks one question and classifies the answer. Type is left to
// the caller; Name is the queried name without the trailing dot. The bool
// tells whether the resolver answered at all.
func queryType(ctx context.Context, server, qname string, qt uint16) (TypeResult, bool) {
	res := TypeResult{Name: strings.TrimSuffix(qname, "."), Records: []Record{}}
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	msg := new(dns.Msg)
	msg.SetQuestion(qname, qt)
	msg.RecursionDesired = true
	msg.SetEdns0(1232, false)
	start := time.Now()
	resp, rtt, err := exchange(ctx, msg, server)
	if rtt == 0 {
		rtt = time.Since(start)
	}
	res.RTTMs = roundMs(rtt)
	switch {
	case err != nil:
		res.Status, res.Error = StatusError, friendlyError(err)
		return res, false
	case resp == nil:
		res.Status, res.Error = StatusError, "réponse vide"
		return res, false
	}
	res.Records = filterRecords(resp.Answer, qt)
	switch resp.Rcode {
	case dns.RcodeSuccess:
		if len(res.Records) > 0 {
			res.Status = StatusOK
		} else {
			res.Status = StatusNoData
		}
	case dns.RcodeNameError:
		res.Status = StatusNXDomain
	default:
		res.Status = StatusError
		res.Error = "erreur du résolveur : " + dns.RcodeToString[resp.Rcode]
	}
	return res, true
}

// filterRecords keeps the records of the asked type; for A and AAAA, the
// CNAME chain leading to them is kept too.
func filterRecords(rrs []dns.RR, qt uint16) []Record {
	out := []Record{}
	for _, rr := range rrs {
		t := rr.Header().Rrtype
		keep := t == qt || (t == dns.TypeCNAME && (qt == dns.TypeA || qt == dns.TypeAAAA))
		if !keep {
			continue
		}
		rec := Record{
			Type:  dns.TypeToString[t],
			Name:  strings.TrimSuffix(rr.Header().Name, "."),
			TTL:   rr.Header().Ttl,
			Value: FormatRdata(rr),
		}
		if mx, ok := rr.(*dns.MX); ok {
			rec.Priority = int(mx.Preference)
		}
		out = append(out, rec)
	}
	return out
}

// FormatRdata renders the rdata of rr as dig prints it, except MX whose
// value is the host only (the preference goes to Record.Priority) and TXT
// whose strings are concatenated into a single quoted string.
func FormatRdata(rr dns.RR) string {
	switch v := rr.(type) {
	case *dns.A:
		return v.A.String()
	case *dns.AAAA:
		return v.AAAA.String()
	case *dns.CNAME:
		return v.Target
	case *dns.NS:
		return v.Ns
	case *dns.PTR:
		return v.Ptr
	case *dns.MX:
		return v.Mx
	case *dns.TXT:
		return `"` + strings.Join(v.Txt, "") + `"`
	case *dns.SOA:
		return fmt.Sprintf("%s %s %d %d %d %d %d", v.Ns, v.Mbox, v.Serial, v.Refresh, v.Retry, v.Expire, v.Minttl)
	case *dns.CAA:
		return fmt.Sprintf("%d %s %q", v.Flag, v.Tag, v.Value)
	default:
		full := rr.String()
		return strings.TrimSpace(strings.TrimPrefix(full, rr.Header().String()))
	}
}

// lookupPTRs resolves the reverse name of every A/AAAA address found.
func lookupPTRs(ctx context.Context, server string, results []TypeResult) map[string]string {
	seen := map[string]bool{}
	var addrs []string
	for _, r := range results {
		for _, rec := range r.Records {
			if (rec.Type == "A" || rec.Type == "AAAA") && !seen[rec.Value] {
				seen[rec.Value] = true
				addrs = append(addrs, rec.Value)
			}
		}
	}
	out := map[string]string{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, a := range addrs {
		rev, err := dns.ReverseAddr(a)
		if err != nil {
			continue
		}
		wg.Add(1)
		go func(addr, rev string) {
			defer wg.Done()
			r, _ := queryType(ctx, server, rev, dns.TypePTR)
			var names []string
			for _, rec := range r.Records {
				names = append(names, rec.Value)
			}
			if len(names) == 0 {
				return
			}
			sort.Strings(names)
			mu.Lock()
			out[addr] = strings.Join(names, ", ")
			mu.Unlock()
		}(a, rev)
	}
	wg.Wait()
	return out
}

func friendlyError(err error) string {
	var ne net.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()):
		return fmt.Sprintf("délai dépassé (%s)", formatSeconds(queryTimeout))
	case errors.Is(err, context.Canceled):
		return "requête annulée"
	default:
		return "erreur réseau : " + err.Error()
	}
}

func formatSeconds(d time.Duration) string {
	return strconv.FormatFloat(d.Seconds(), 'f', -1, 64) + " s"
}

func roundMs(d time.Duration) float64 {
	return float64(d.Microseconds()/100) / 10
}
