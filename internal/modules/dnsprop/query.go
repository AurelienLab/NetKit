package dnsprop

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
)

// QueryTimeout bounds each resolver exchange.
const QueryTimeout = 3 * time.Second

// Result states.
const (
	StateMatch    = "match"
	StateMismatch = "mismatch"
	StateNoData   = "nodata"
	StateError    = "error"
)

// Result is one resolver's answer.
type Result struct {
	Resolver Resolver `json:"resolver"`
	Answers  []string `json:"answers"`
	TTL      uint32   `json:"ttl"`
	RTTMs    float64  `json:"rttMs"`
	Error    string   `json:"error"`
	State    string   `json:"state"`
}

// Run is one pass over all resolvers.
type Run struct {
	At        time.Time `json:"at"`
	Domain    string    `json:"domain"`
	Type      string    `json:"type"`
	Expected  string    `json:"expected"`
	Results   []Result  `json:"results"`
	UpToDate  int       `json:"upToDate"`
	Total     int       `json:"total"`
	Converged bool      `json:"converged"`
}

// SupportedTypes lists the record types the tool formats.
var SupportedTypes = []string{"A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "PTR"}

// ParseType validates a record type name.
func ParseType(qtype string) (uint16, string, error) {
	name := strings.ToUpper(strings.TrimSpace(qtype))
	if name == "" {
		name = "A"
	}
	for _, t := range SupportedTypes {
		if t == name {
			return dns.StringToType[name], name, nil
		}
	}
	return 0, "", fmt.Errorf("type d'enregistrement non pris en charge : %s", qtype)
}

// NormalizeDomain validates the name and returns its FQDN for the query.
// For PTR, an IP address is turned into its reverse name.
func NormalizeDomain(domain string, qt uint16) (string, error) {
	d := strings.TrimSpace(domain)
	if d == "" {
		return "", errors.New("domaine vide")
	}
	if qt == dns.TypePTR && net.ParseIP(d) != nil {
		rev, err := dns.ReverseAddr(d)
		if err != nil {
			return "", err
		}
		return rev, nil
	}
	fqdn := dns.Fqdn(strings.ToLower(d))
	if _, ok := dns.IsDomainName(fqdn); !ok {
		return "", fmt.Errorf("nom de domaine invalide : %s", domain)
	}
	return fqdn, nil
}

// exchangeFunc performs one query against one resolver. Swappable in tests.
type exchangeFunc func(ctx context.Context, msg *dns.Msg, addr string) (*dns.Msg, time.Duration, error)

// exchange sends over UDP and retries over TCP when the answer is truncated.
func exchange(ctx context.Context, msg *dns.Msg, addr string) (*dns.Msg, time.Duration, error) {
	server := net.JoinHostPort(addr, "53")
	udp := &dns.Client{Net: "udp", Timeout: QueryTimeout}
	resp, rtt, err := udp.ExchangeContext(ctx, msg, server)
	if err == nil && resp != nil && resp.Truncated {
		tcp := &dns.Client{Net: "tcp", Timeout: QueryTimeout}
		resp, rtt, err = tcp.ExchangeContext(ctx, msg, server)
	}
	return resp, rtt, err
}

// Query runs one pass of domain/qtype against all resolvers in parallel.
func Query(ctx context.Context, domain, qtype, expected string, resolvers []Resolver) Run {
	return query(ctx, exchange, domain, qtype, expected, resolvers)
}

func query(ctx context.Context, ex exchangeFunc, domain, qtype, expected string, resolvers []Resolver) Run {
	run := Run{At: time.Now(), Domain: strings.TrimSpace(domain), Expected: strings.TrimSpace(expected)}
	qt, name, err := ParseType(qtype)
	run.Type = strings.ToUpper(strings.TrimSpace(qtype))
	if err == nil {
		run.Type = name
	}
	var fqdn string
	if err == nil {
		fqdn, err = NormalizeDomain(domain, qt)
	}
	results := make([]Result, len(resolvers))
	if err != nil {
		for i, r := range resolvers {
			results[i] = Result{Resolver: r, Answers: []string{}, Error: err.Error(), State: StateError}
		}
		run.Results = results
		return finalize(run, qt)
	}

	var wg sync.WaitGroup
	for i, r := range resolvers {
		wg.Add(1)
		go func(i int, r Resolver) {
			defer wg.Done()
			results[i] = queryOne(ctx, ex, fqdn, qt, r)
		}(i, r)
	}
	wg.Wait()
	run.Results = results
	return finalize(run, qt)
}

func queryOne(ctx context.Context, ex exchangeFunc, fqdn string, qt uint16, r Resolver) Result {
	res := Result{Resolver: r, Answers: []string{}}
	ctx, cancel := context.WithTimeout(ctx, QueryTimeout)
	defer cancel()
	msg := new(dns.Msg)
	msg.SetQuestion(fqdn, qt)
	msg.RecursionDesired = true
	msg.SetEdns0(1232, false)
	start := time.Now()
	resp, rtt, err := ex(ctx, msg, r.Addr)
	if rtt == 0 {
		rtt = time.Since(start)
	}
	res.RTTMs = roundMs(rtt)
	if err != nil {
		res.Error = friendlyError(err)
		return res
	}
	if resp == nil {
		res.Error = "réponse vide"
		return res
	}
	if resp.Rcode != dns.RcodeSuccess && resp.Rcode != dns.RcodeNameError {
		res.Error = dns.RcodeToString[resp.Rcode]
		return res
	}
	res.Answers, res.TTL = FormatAnswers(resp.Answer, qt)
	return res
}

func friendlyError(err error) string {
	var ne net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) {
		return "délai dépassé"
	}
	return err.Error()
}

func roundMs(d time.Duration) float64 {
	return float64(d.Microseconds()/100) / 10
}

// FormatAnswers renders the records of the asked type in a readable form.
// When none match the type (e.g. a bare CNAME), every record is shown.
// The TTL returned is the smallest among the kept records.
func FormatAnswers(rrs []dns.RR, qt uint16) ([]string, uint32) {
	var kept []dns.RR
	for _, rr := range rrs {
		if rr.Header().Rrtype == qt {
			kept = append(kept, rr)
		}
	}
	if len(kept) == 0 {
		kept = rrs
	}
	out := []string{}
	var ttl uint32
	for i, rr := range kept {
		s := formatRR(rr)
		if s == "" {
			continue
		}
		out = append(out, s)
		if i == 0 || rr.Header().Ttl < ttl {
			ttl = rr.Header().Ttl
		}
	}
	sort.Strings(out)
	return out, ttl
}

func trimDot(s string) string { return strings.TrimSuffix(s, ".") }

func formatRR(rr dns.RR) string {
	switch v := rr.(type) {
	case *dns.A:
		return v.A.String()
	case *dns.AAAA:
		return v.AAAA.String()
	case *dns.CNAME:
		return trimDot(v.Target)
	case *dns.MX:
		return strconv.Itoa(int(v.Preference)) + " " + trimDot(v.Mx)
	case *dns.NS:
		return trimDot(v.Ns)
	case *dns.TXT:
		return strings.Join(v.Txt, "")
	case *dns.SOA:
		return fmt.Sprintf("%s %s %d %d %d %d %d", trimDot(v.Ns), trimDot(v.Mbox),
			v.Serial, v.Refresh, v.Retry, v.Expire, v.Minttl)
	case *dns.PTR:
		return trimDot(v.Ptr)
	default:
		// Strip the header: keep only the rdata part.
		full := rr.String()
		hdr := rr.Header().String()
		return strings.TrimSpace(strings.TrimPrefix(full, hdr))
	}
}

// normalize applies the comparison rules: case-insensitive, trailing dot
// ignored, surrounding quotes and spaces ignored.
func normalize(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && strings.HasPrefix(s, `"`) && strings.HasSuffix(s, `"`) {
		s = s[1 : len(s)-1]
	}
	s = strings.TrimSuffix(s, ".")
	return strings.ToLower(strings.Join(strings.Fields(s), " "))
}

// answerMatches tells whether one formatted answer equals the expected value.
// For MX, the host alone (without priority) is accepted too.
func answerMatches(answer, expected string, qt uint16) bool {
	a, e := normalize(answer), normalize(expected)
	if a == e {
		return true
	}
	if qt == dns.TypeMX {
		if i := strings.IndexByte(a, ' '); i >= 0 && a[i+1:] == e {
			return true
		}
	}
	return false
}

// answerKey identifies an answer set regardless of order and case.
func answerKey(answers []string) string {
	n := make([]string, len(answers))
	for i, a := range answers {
		n[i] = normalize(a)
	}
	sort.Strings(n)
	return strings.Join(n, "\n")
}

// majorityKey returns the most frequent non-empty answer set among
// successful results. Ties go to the lexicographically smallest key.
func majorityKey(results []Result) string {
	counts := map[string]int{}
	for _, r := range results {
		if r.Error == "" && len(r.Answers) > 0 {
			counts[answerKey(r.Answers)]++
		}
	}
	best, bestN := "", 0
	for k, n := range counts {
		if n > bestN || (n == bestN && k < best) {
			best, bestN = k, n
		}
	}
	return best
}

// finalize sets each state, the counters and convergence.
func finalize(run Run, qt uint16) Run {
	majority := ""
	if run.Expected == "" {
		majority = majorityKey(run.Results)
	}
	run.UpToDate = 0
	run.Total = len(run.Results)
	nonError := 0
	for i := range run.Results {
		r := &run.Results[i]
		r.State = classify(*r, run.Expected, majority, qt)
		if r.State != StateError {
			nonError++
		}
		if r.State == StateMatch {
			run.UpToDate++
		}
	}
	run.Converged = nonError > 0 && run.UpToDate == nonError
	return run
}

func classify(r Result, expected, majority string, qt uint16) string {
	switch {
	case r.Error != "":
		return StateError
	case len(r.Answers) == 0:
		return StateNoData
	case expected != "":
		for _, a := range r.Answers {
			if answerMatches(a, expected, qt) {
				return StateMatch
			}
		}
		return StateMismatch
	case answerKey(r.Answers) == majority:
		return StateMatch
	default:
		return StateMismatch
	}
}
