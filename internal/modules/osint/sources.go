package osint

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// displayName is the user-facing name of a source.
var displayName = map[string]string{
	SourceCrtsh:        "crt.sh",
	SourceOTX:          "AlienVault OTX",
	SourceHackerTarget: "HackerTarget",
	SourceInternetDB:   "InternetDB",
	SourceRIPEstat:     "RIPEstat",
}

// errNotFound marks an HTTP 404.
var errNotFound = errors.New("introuvable")

// httpStatusError is a non-200, non-404, non-429 HTTP answer.
type httpStatusError struct{ code int }

func (e *httpStatusError) Error() string { return fmt.Sprintf("HTTP %d", e.code) }

// get fetches url with the user agent and a per-request timeout. Any status
// other than 200 is an error; 404 is errNotFound.
func (m *Mapper) get(ctx context.Context, rawURL string) ([]byte, error) {
	return m.getWith(ctx, rawURL, nil)
}

// otxAPIKey returns the configured OTX key, trimmed, or "".
func (m *Mapper) otxAPIKey() string {
	if m.otxKey == nil {
		return ""
	}
	return strings.TrimSpace(m.otxKey())
}

// getOTX fetches an OTX URL, sending the API key when one is configured.
// HTTP errors are prefixed with "OTX : "; a 403 without key asks for one.
func (m *Mapper) getOTX(ctx context.Context, rawURL string) ([]byte, error) {
	key := m.otxAPIKey()
	var hdr map[string]string
	if key != "" {
		hdr = map[string]string{"X-OTX-API-KEY": key}
	}
	body, err := m.getWith(ctx, rawURL, hdr)
	var se *httpStatusError
	if errors.As(err, &se) {
		if se.code == http.StatusForbidden && key == "" {
			return nil, errors.New("OTX : clé API requise (Réglages)")
		}
		return nil, fmt.Errorf("OTX : HTTP %d", se.code)
	}
	return body, err
}

func (m *Mapper) getWith(ctx context.Context, rawURL string, hdr map[string]string) ([]byte, error) {
	return m.getTimed(ctx, rawURL, hdr, m.srcTimeout)
}

// getTimed is getWith with an explicit per-request timeout.
func (m *Mapper) getTimed(ctx context.Context, rawURL string, hdr map[string]string, timeout time.Duration) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", m.userAgent)
	req.Header.Set("Accept", "application/json, text/plain, */*")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := m.client.Do(req)
	if err != nil {
		return nil, m.friendly(ctx, err, timeout)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, errNotFound
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
		if resp.StatusCode == http.StatusTooManyRequests {
			return nil, errors.New("trop de requêtes (HTTP 429)")
		}
		return nil, &httpStatusError{code: resp.StatusCode}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes))
	if err != nil {
		return nil, m.friendly(ctx, err, timeout)
	}
	return body, nil
}

// friendly turns a transport error into a short French message.
func (m *Mapper) friendly(ctx context.Context, err error, timeout time.Duration) error {
	var ne net.Error
	switch {
	case errors.Is(err, context.Canceled):
		return errors.New("collecte annulée")
	case errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil || (errors.As(err, &ne) && ne.Timeout()):
		return fmt.Errorf("délai dépassé (%s)", formatSeconds(timeout))
	default:
		return errors.New("source injoignable")
	}
}

func formatSeconds(d time.Duration) string {
	return strings.Replace(strconv.FormatFloat(d.Seconds(), 'f', -1, 64), ".", ",", 1) + " s"
}

var errUnreadable = errors.New("réponse illisible")

// hostHit is one name reported by a source.
type hostHit struct {
	host      string
	ip        netip.Addr // optional
	cname     string     // optional, normalized target
	firstSeen string     // optional, YYYY-MM-DD...
}

// sourceResult is what a discovery source returns.
type sourceResult struct {
	hits   []hostHit
	pulses int // OTX only, -1 when unknown
}

// inScope reports whether host is domain or one of its subdomains.
func inScope(domain, host string) bool {
	return host == domain || strings.HasSuffix(host, "."+domain)
}

// parseCrtsh reads crt.sh JSON output: name_value holds one name per line.
func parseCrtsh(body []byte, domain string) ([]hostHit, error) {
	body = bytes.TrimSpace(body)
	if len(body) == 0 {
		return []hostHit{}, nil
	}
	var rows []struct {
		NameValue string `json:"name_value"`
		NotBefore string `json:"not_before"`
	}
	if err := json.Unmarshal(body, &rows); err != nil {
		return nil, errUnreadable
	}
	out := []hostHit{}
	for _, r := range rows {
		for _, line := range strings.Split(r.NameValue, "\n") {
			h, ok := normalizeHost(line)
			if !ok || !inScope(domain, h) {
				continue
			}
			out = append(out, hostHit{host: h, firstSeen: r.NotBefore})
		}
	}
	return out, nil
}

// parseOTXPassive reads OTX passive_dns output.
func parseOTXPassive(body []byte, domain string) ([]hostHit, error) {
	var doc struct {
		PassiveDNS []struct {
			Hostname   string `json:"hostname"`
			Address    string `json:"address"`
			RecordType string `json:"record_type"`
			First      string `json:"first"`
		} `json:"passive_dns"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, errUnreadable
	}
	out := []hostHit{}
	for _, p := range doc.PassiveDNS {
		h, ok := normalizeHost(p.Hostname)
		if !ok || !inScope(domain, h) {
			continue
		}
		hit := hostHit{host: h, firstSeen: p.First}
		switch strings.ToUpper(p.RecordType) {
		case "A", "AAAA":
			if ip, err := netip.ParseAddr(strings.TrimSpace(p.Address)); err == nil {
				hit.ip = ip.Unmap()
			}
		case "CNAME":
			if t, ok := normalizeHost(p.Address); ok {
				hit.cname = t
			}
		}
		out = append(out, hit)
	}
	return out, nil
}

// parseOTXHostnames returns the distinct domain names of an OTX passive_dns
// document, whatever their scope (IP target).
func parseOTXHostnames(body []byte) ([]string, error) {
	var doc struct {
		PassiveDNS []struct {
			Hostname string `json:"hostname"`
		} `json:"passive_dns"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, errUnreadable
	}
	names := make([]string, 0, len(doc.PassiveDNS))
	for _, p := range doc.PassiveDNS {
		names = append(names, p.Hostname)
	}
	return domainNames(names), nil
}

// domainNames normalizes names into a sorted, deduplicated list of domain
// names, dropping invalid ones, single labels and IP addresses.
func domainNames(names []string) []string {
	out := []string{}
	for _, s := range names {
		h, ok := normalizeHost(s)
		if !ok || !strings.Contains(h, ".") || slices.Contains(out, h) {
			continue
		}
		if _, err := netip.ParseAddr(h); err == nil {
			continue
		}
		out = append(out, h)
	}
	slices.Sort(out)
	return out
}

// ripePrefix is one prefix announced by an AS.
type ripePrefix struct {
	prefix    netip.Prefix
	firstSeen string
}

// parseAnnouncedPrefixes reads RIPEstat announced-prefixes output.
func parseAnnouncedPrefixes(body []byte) ([]ripePrefix, error) {
	var doc struct {
		Data *struct {
			Prefixes []struct {
				Prefix    string `json:"prefix"`
				Timelines []struct {
					StartTime string `json:"starttime"`
				} `json:"timelines"`
			} `json:"prefixes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &doc); err != nil || doc.Data == nil {
		return nil, errUnreadable
	}
	out := []ripePrefix{}
	seen := map[netip.Prefix]bool{}
	for _, p := range doc.Data.Prefixes {
		pfx, err := netip.ParsePrefix(strings.TrimSpace(p.Prefix))
		if err != nil {
			continue
		}
		pfx = pfx.Masked()
		if seen[pfx] {
			continue
		}
		seen[pfx] = true
		rp := ripePrefix{prefix: pfx}
		for _, t := range p.Timelines {
			if t.StartTime != "" && (rp.firstSeen == "" || t.StartTime < rp.firstSeen) {
				rp.firstSeen = t.StartTime
			}
		}
		out = append(out, rp)
	}
	// IPv4 first, then shorter prefixes, then by address.
	slices.SortFunc(out, func(a, b ripePrefix) int {
		if a.prefix.Addr().Is4() != b.prefix.Addr().Is4() {
			if a.prefix.Addr().Is4() {
				return -1
			}
			return 1
		}
		return cmp.Or(cmp.Compare(a.prefix.Bits(), b.prefix.Bits()), a.prefix.Addr().Compare(b.prefix.Addr()))
	})
	return out, nil
}

// parseNetworkInfo reads RIPEstat network-info output: first origin ASN
// (0 when none) and covering prefix.
func parseNetworkInfo(body []byte) (int, string, error) {
	var doc struct {
		Data *struct {
			ASNs   []json.RawMessage `json:"asns"`
			Prefix string            `json:"prefix"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &doc); err != nil || doc.Data == nil {
		return 0, "", errUnreadable
	}
	asn := 0
	for _, raw := range doc.Data.ASNs {
		v := strings.Trim(strings.TrimSpace(string(raw)), `"`)
		v = strings.TrimPrefix(strings.ToUpper(v), "AS")
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			asn = n
			break
		}
	}
	prefix := ""
	if p, err := netip.ParsePrefix(strings.TrimSpace(doc.Data.Prefix)); err == nil {
		prefix = p.String()
	}
	return asn, prefix, nil
}

func (m *Mapper) fetchNetworkInfo(ctx context.Context, ip netip.Addr) (int, string, error) {
	body, err := m.get(ctx, m.ripeBase+"/data/network-info/data.json?resource="+url.QueryEscape(ip.String()))
	if err != nil {
		return 0, "", err
	}
	return parseNetworkInfo(body)
}

func (m *Mapper) fetchAnnouncedPrefixes(ctx context.Context, asn string) ([]ripePrefix, error) {
	body, err := m.get(ctx, m.ripeBase+"/data/announced-prefixes/data.json?resource="+url.QueryEscape(asn))
	if err != nil {
		return nil, err
	}
	return parseAnnouncedPrefixes(body)
}

// parseOTXGeneral returns pulse_info.count of an OTX general document.
func parseOTXGeneral(body []byte) (int, error) {
	var doc struct {
		PulseInfo *struct {
			Count int `json:"count"`
		} `json:"pulse_info"`
	}
	if err := json.Unmarshal(body, &doc); err != nil || doc.PulseInfo == nil {
		return 0, errUnreadable
	}
	return doc.PulseInfo.Count, nil
}

// hackerTargetError detects the plain-text error bodies of HackerTarget.
func hackerTargetError(body []byte) error {
	first := strings.TrimSpace(string(body))
	if i := strings.IndexByte(first, '\n'); i >= 0 {
		first = strings.TrimSpace(first[:i])
	}
	low := strings.ToLower(first)
	if strings.HasPrefix(low, "error") || strings.HasPrefix(low, "api count exceeded") {
		return errors.New(first)
	}
	return nil
}

// parseHackerTarget reads hostsearch output: "host,ip" lines.
func parseHackerTarget(body []byte, domain string) ([]hostHit, error) {
	if err := hackerTargetError(body); err != nil {
		return nil, err
	}
	out := []hostHit{}
	sc := bufio.NewScanner(bytes.NewReader(body))
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		name, addr, found := strings.Cut(strings.TrimSpace(sc.Text()), ",")
		if !found {
			continue // e.g. "No records found"
		}
		h, ok := normalizeHost(name)
		if !ok || !inScope(domain, h) {
			continue
		}
		hit := hostHit{host: h}
		if ip, err := netip.ParseAddr(strings.TrimSpace(addr)); err == nil {
			hit.ip = ip.Unmap()
		}
		out = append(out, hit)
	}
	return out, nil
}

// parseReverseIP reads reverseiplookup output: one domain per line.
func parseReverseIP(body []byte) ([]string, error) {
	if err := hackerTargetError(body); err != nil {
		return nil, err
	}
	out := []string{}
	seen := map[string]bool{}
	for _, line := range strings.Split(string(body), "\n") {
		h, ok := normalizeHost(line)
		if !ok || !strings.Contains(h, ".") || seen[h] {
			continue
		}
		seen[h] = true
		out = append(out, h)
	}
	return out, nil
}

// idbInfo is the InternetDB document of an IP.
type idbInfo struct {
	Ports     []int    `json:"ports"`
	Hostnames []string `json:"hostnames"`
	Vulns     []string `json:"vulns"`
	Tags      []string `json:"tags"`
}

func parseInternetDB(body []byte) (idbInfo, error) {
	var d idbInfo
	if err := json.Unmarshal(body, &d); err != nil {
		return idbInfo{}, errUnreadable
	}
	return d, nil
}

// apply writes InternetDB facts into an IP node's data.
func (d idbInfo) apply(n *Node) {
	if len(d.Ports) > 0 {
		ps := make([]string, len(d.Ports))
		for i, p := range d.Ports {
			ps[i] = strconv.Itoa(p)
		}
		n.Data["ports"] = strings.Join(ps, ", ")
	}
	if len(d.Hostnames) > 0 {
		n.Data["hostnames"] = strings.Join(d.Hostnames, ", ")
	}
	if len(d.Vulns) > 0 {
		n.Data["vulns"] = strconv.Itoa(len(d.Vulns))
	}
	if len(d.Tags) > 0 {
		n.Data["tags"] = strings.Join(d.Tags, ", ")
	}
}

// fetchCrtsh queries crt.sh with the long timeout, retrying once after a
// short pause on a server error (crt.sh answers 502/503 under load).
func (m *Mapper) fetchCrtsh(ctx context.Context, domain string) (sourceResult, error) {
	return m.fetchCrtshTimed(ctx, domain, m.crtshTimeout)
}

// fetchCrtshTimed is fetchCrtsh with an explicit timeout; the depth-2 pivot
// uses the short source timeout so ten lookups cannot eat the whole run.
func (m *Mapper) fetchCrtshTimed(ctx context.Context, domain string, timeout time.Duration) (sourceResult, error) {
	u := m.crtshBase + "/?q=%25." + url.QueryEscape(domain) + "&output=json"
	body, err := m.getTimed(ctx, u, nil, timeout)
	var se *httpStatusError
	if errors.As(err, &se) && se.code >= 500 && ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return sourceResult{}, m.friendly(ctx, ctx.Err(), timeout)
		case <-time.After(m.retryPause):
		}
		body, err = m.getTimed(ctx, u, nil, timeout)
	}
	if err != nil {
		return sourceResult{}, err
	}
	hits, err := parseCrtsh(body, domain)
	return sourceResult{hits: hits, pulses: -1}, err
}

func (m *Mapper) fetchOTX(ctx context.Context, domain string) (sourceResult, error) {
	base := m.otxBase + "/api/v1/indicators/domain/" + url.PathEscape(domain)
	var (
		wg     sync.WaitGroup
		pulses = -1
	)
	wg.Add(1)
	go func() {
		defer wg.Done()
		if body, err := m.getOTX(ctx, base+"/general"); err == nil {
			if n, err := parseOTXGeneral(body); err == nil {
				pulses = n
			}
		}
	}()
	body, err := m.getOTX(ctx, base+"/passive_dns")
	wg.Wait()
	if err != nil {
		return sourceResult{}, err
	}
	hits, err := parseOTXPassive(body, domain)
	return sourceResult{hits: hits, pulses: pulses}, err
}

func (m *Mapper) fetchHackerTarget(ctx context.Context, domain string) (sourceResult, error) {
	body, err := m.get(ctx, m.htBase+"/hostsearch/?q="+url.QueryEscape(domain))
	if err != nil {
		return sourceResult{}, err
	}
	hits, err := parseHackerTarget(body, domain)
	return sourceResult{hits: hits, pulses: -1}, err
}

// collectSources runs the discovery sources in parallel and merges them.
func (r *run) collectSources(ctx context.Context) {
	fetchers := map[string]func(context.Context, string) (sourceResult, error){
		SourceCrtsh:        r.m.fetchCrtsh,
		SourceOTX:          r.m.fetchOTX,
		SourceHackerTarget: r.m.fetchHackerTarget,
	}
	var names []string
	for _, name := range AllSources {
		if fetchers[name] != nil && r.enabled(name) {
			names = append(names, name)
		}
	}
	total := len(names)
	msg := fmt.Sprintf("Interrogation de %d sources", total)
	if r.enabled(SourceCrtsh) {
		msg += fmt.Sprintf(" (crt.sh peut prendre jusqu'à %s)", formatSeconds(r.m.crtshTimeout))
	}
	r.progress(StageSources, 0, total, msg)
	if total == 0 {
		return
	}

	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		done int
	)
	for _, name := range names {
		wg.Add(1)
		go func(name string) {
			defer wg.Done()
			t0 := time.Now()
			res, err := fetchers[name](ctx, r.domain)
			ms := time.Since(t0).Milliseconds()
			count := 0
			if err == nil {
				count = r.merge(name, res)
			}
			mu.Lock()
			defer mu.Unlock()
			src := r.sources[name]
			src.Ms = ms
			var msg string
			if err != nil {
				src.Status, src.Error = StatusError, err.Error()
				msg = fmt.Sprintf("%s : erreur (%s)", displayName[name], err.Error())
			} else {
				src.Status, src.Count = StatusOK, count
				msg = fmt.Sprintf("%s : %d noms", displayName[name], count)
			}
			done++
			r.progress(StageSources, done, total, msg)
		}(name)
	}
	wg.Wait()
}

// merge adds a source's hits to the graph and returns the number of
// distinct names it cited.
func (r *run) merge(source string, res sourceResult) int {
	g := r.g
	g.mu.Lock()
	defer g.mu.Unlock()
	seen := map[string]bool{}
	for _, h := range res.hits {
		n := g.addHost(h.host, source)
		seen[h.host] = true
		setFirstSeen(n, h.firstSeen)
		if h.ip.IsValid() {
			g.addIP(h.host, h.ip, source)
		}
		if h.cname != "" {
			if _, ok := n.Data["cname"]; !ok {
				n.Data["cname"] = h.cname
			}
			if g.inScope(h.cname) {
				g.addHost(h.cname, source)
				g.edge(h.host, h.cname, EdgeCNAME)
			}
		}
	}
	if res.pulses > 0 || (res.pulses == 0 && source == SourceOTX) {
		apex := g.nodes[g.domain]
		apex.Data["pulses"] = strconv.Itoa(res.pulses)
		if res.pulses > 0 {
			apex.Flagged = true
			addSource(apex, source)
		}
	}
	return len(seen)
}
