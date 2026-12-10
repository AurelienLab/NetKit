package osint

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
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
}

// errNotFound marks an HTTP 404.
var errNotFound = errors.New("introuvable")

// get fetches url with the user agent and a per-request timeout. Any status
// other than 200 is an error; 404 is errNotFound.
func (m *Mapper) get(ctx context.Context, rawURL string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, m.srcTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", m.userAgent)
	req.Header.Set("Accept", "application/json, text/plain, */*")
	resp, err := m.client.Do(req)
	if err != nil {
		return nil, m.friendly(ctx, err)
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
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes))
	if err != nil {
		return nil, m.friendly(ctx, err)
	}
	return body, nil
}

// friendly turns a transport error into a short French message.
func (m *Mapper) friendly(ctx context.Context, err error) error {
	var ne net.Error
	switch {
	case errors.Is(err, context.Canceled):
		return errors.New("collecte annulée")
	case errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil || (errors.As(err, &ne) && ne.Timeout()):
		return fmt.Errorf("délai dépassé (%s)", formatSeconds(m.srcTimeout))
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

func (m *Mapper) fetchCrtsh(ctx context.Context, domain string) (sourceResult, error) {
	body, err := m.get(ctx, m.crtshBase+"/?q=%25."+url.QueryEscape(domain)+"&output=json")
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
		if body, err := m.get(ctx, base+"/general"); err == nil {
			if n, err := parseOTXGeneral(body); err == nil {
				pulses = n
			}
		}
	}()
	body, err := m.get(ctx, base+"/passive_dns")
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
	r.progress(StageSources, 0, total, fmt.Sprintf("Interrogation de %d sources", total))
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
