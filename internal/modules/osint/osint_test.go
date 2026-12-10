package osint

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"NetKit/internal/core"
)

const testDomain = "netkit.test"

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func hostsOf(hits []hostHit) []string {
	var out []string
	for _, h := range hits {
		if !slices.Contains(out, h.host) {
			out = append(out, h.host)
		}
	}
	slices.Sort(out)
	return out
}

func TestParseCrtsh(t *testing.T) {
	hits, err := parseCrtsh(fixture(t, "crtsh.json"), testDomain)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"api.netkit.test", "mail.netkit.test", "netkit.test", "www.netkit.test"}
	if got := hostsOf(hits); !slices.Equal(got, want) {
		t.Errorf("hosts = %v, want %v", got, want)
	}
	if hits, err := parseCrtsh([]byte("[]"), testDomain); err != nil || len(hits) != 0 {
		t.Errorf("empty = %v, %v", hits, err)
	}
	if _, err := parseCrtsh([]byte("<html>502 Bad Gateway</html>"), testDomain); err == nil {
		t.Error("expected parse error on HTML body")
	}
}

func TestParseOTX(t *testing.T) {
	hits, err := parseOTXPassive(fixture(t, "otx_passive.json"), testDomain)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"api.netkit.test", "dev.netkit.test", "old.netkit.test", "static.netkit.test", "www.netkit.test"}
	if got := hostsOf(hits); !slices.Equal(got, want) {
		t.Errorf("hosts = %v, want %v", got, want)
	}
	for _, h := range hits {
		switch h.host {
		case "www.netkit.test":
			if h.ip != netip.MustParseAddr("192.0.2.10") {
				t.Errorf("www ip = %v", h.ip)
			}
		case "api.netkit.test":
			if h.cname != "www.netkit.test" || h.ip.IsValid() {
				t.Errorf("api = %+v", h)
			}
		case "old.netkit.test":
			if h.ip.IsValid() {
				t.Errorf("NXDOMAIN address parsed as IP: %v", h.ip)
			}
		}
	}
	n, err := parseOTXGeneral(fixture(t, "otx_general.json"))
	if err != nil || n != 2 {
		t.Errorf("general = %d, %v", n, err)
	}
	if _, err := parseOTXGeneral([]byte(`{"detail":"endpoint not found"}`)); err == nil {
		t.Error("expected error without pulse_info")
	}
	if _, err := parseOTXPassive([]byte("not json"), testDomain); err == nil {
		t.Error("expected parse error")
	}
}

func TestParseHackerTarget(t *testing.T) {
	hits, err := parseHackerTarget(fixture(t, "hackertarget.txt"), testDomain)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"netkit.test", "vpn.netkit.test", "www.netkit.test"}
	if got := hostsOf(hits); !slices.Equal(got, want) {
		t.Errorf("hosts = %v, want %v", got, want)
	}
	_, err = parseHackerTarget(fixture(t, "hackertarget_error.txt"), testDomain)
	if err == nil || !strings.HasPrefix(err.Error(), "API count exceeded") {
		t.Errorf("error body = %v", err)
	}
	if _, err := parseHackerTarget([]byte("error check your search parameter"), testDomain); err == nil {
		t.Error("expected error for 'error…' body")
	}
	domains, err := parseReverseIP(fixture(t, "reverseip.txt"))
	if err != nil || !slices.Equal(domains, []string{"netkit.test", "shared-a.example", "shared-b.example"}) {
		t.Errorf("reverse = %v, %v", domains, err)
	}
	if d, err := parseReverseIP([]byte("No DNS A records found for 192.0.2.99")); err != nil || len(d) != 0 {
		t.Errorf("no records = %v, %v", d, err)
	}
}

func TestParseInternetDB(t *testing.T) {
	d, err := parseInternetDB(fixture(t, "internetdb.json"))
	if err != nil {
		t.Fatal(err)
	}
	n := &Node{Data: map[string]string{}}
	d.apply(n)
	want := map[string]string{"ports": "80, 443", "hostnames": "www.netkit.test, web.provider.example", "vulns": "2", "tags": "cdn"}
	for k, v := range want {
		if n.Data[k] != v {
			t.Errorf("data[%s] = %q, want %q", k, n.Data[k], v)
		}
	}
	if _, err := parseInternetDB([]byte("oops")); err == nil {
		t.Error("expected parse error")
	}
}

func TestNormalize(t *testing.T) {
	for in, want := range map[string]string{"NetKit.Test.": "netkit.test", " www.example.com ": "www.example.com", "xn--bcher-kva.example": "xn--bcher-kva.example"} {
		got, err := normalizeDomain(in)
		if err != nil || got != want {
			t.Errorf("normalizeDomain(%q) = %q, %v", in, got, err)
		}
	}
	for _, in := range []string{"", "localhost", "1.2.3.4", "*.example.com", "exa mple.com", "-bad.example", "a..b", "https://example.com/"} {
		if _, err := normalizeDomain(in); err == nil {
			t.Errorf("normalizeDomain(%q) accepted", in)
		}
	}
	o := normalizeOptions(Options{})
	if !slices.Equal(o.Sources, AllSources) || o.Depth != 1 || o.MaxHosts != DefaultMaxHosts {
		t.Errorf("defaults = %+v", o)
	}
	o = normalizeOptions(Options{Sources: []string{"OTX", "bogus", "otx"}, Depth: 5, MaxHosts: 9999})
	if !slices.Equal(o.Sources, []string{"otx"}) || o.Depth != 1 || o.MaxHosts != MaxMaxHosts {
		t.Errorf("clamped = %+v", o)
	}
}

// --- end-to-end fixtures ---

type zone map[string][]dns.RR // key: lowercase fqdn + "/" + type

func rr(t *testing.T, s string) dns.RR {
	t.Helper()
	r, err := dns.NewRR(s)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func testZone(t *testing.T) zone {
	z := zone{}
	for _, s := range []string{
		"netkit.test. 300 IN A 192.0.2.10",
		"netkit.test. 300 IN NS ns1.netkit.test.",
		"netkit.test. 300 IN NS ns.provider.example.",
		"netkit.test. 300 IN MX 10 mail.netkit.test.",
		"www.netkit.test. 300 IN A 192.0.2.10",
		"www.netkit.test. 300 IN AAAA 2001:db8::10",
		"api.netkit.test. 300 IN CNAME www.netkit.test.",
		"mail.netkit.test. 300 IN A 192.0.2.25",
		"ns1.netkit.test. 300 IN A 192.0.2.53",
		"ns.provider.example. 300 IN A 198.51.100.53",
		"10.2.0.192.in-addr.arpa. 300 IN PTR web.provider.example.",
		"shared-a.example. 300 IN A 198.51.100.7", // IP-target tests
	} {
		r := rr(t, s)
		k := strings.ToLower(r.Header().Name) + "/" + dns.TypeToString[r.Header().Rrtype]
		z[k] = append(z[k], r)
	}
	return z
}

func (z zone) handle(w dns.ResponseWriter, req *dns.Msg) {
	m := new(dns.Msg)
	m.SetReply(req)
	q := req.Question[0]
	name := strings.ToLower(q.Name)
	qt := dns.TypeToString[q.Qtype]
	ans := z[name+"/"+qt]
	if len(ans) == 0 && (q.Qtype == dns.TypeA || q.Qtype == dns.TypeAAAA) {
		if c := z[name+"/CNAME"]; len(c) > 0 {
			ans = append(slices.Clone(c), z[strings.ToLower(c[0].(*dns.CNAME).Target)+"/"+qt]...)
		}
	}
	m.Answer = ans
	exists := false
	for k := range z {
		if strings.HasPrefix(k, name+"/") {
			exists = true
		}
	}
	if !exists {
		m.Rcode = dns.RcodeNameError
	}
	_ = w.WriteMsg(m)
}

func startDNS(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(testZone(t).handle), NotifyStartedFunc: func() { close(started) }}
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String()
}

type recorder struct {
	mu     sync.Mutex
	events []ProgressEvent
}

func (r *recorder) Emit(event string, data any) {
	if event != EventProgress {
		return
	}
	r.mu.Lock()
	r.events = append(r.events, data.(ProgressEvent))
	r.mu.Unlock()
}

func (r *recorder) all() []ProgressEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.events)
}

type servers struct {
	crt, otx, ht, idb *httptest.Server
	mu                sync.Mutex
	paths             []string
	badUA             bool
}

func (s *servers) hit(r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.paths = append(s.paths, r.URL.Path+"?"+r.URL.RawQuery)
	if r.Header.Get("User-Agent") != "NetKit/test" {
		s.badUA = true
	}
}

func newServers(t *testing.T, htBody []byte, crt http.Handler) *servers {
	t.Helper()
	s := &servers{}
	if crt == nil {
		crt = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			s.hit(r)
			if r.URL.Query().Get("q") != "%."+testDomain || r.URL.Query().Get("output") != "json" {
				http.Error(w, "bad query", http.StatusBadRequest)
				return
			}
			_, _ = w.Write(fixture(t, "crtsh.json"))
		})
	}
	s.crt = httptest.NewServer(crt)
	s.otx = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.hit(r)
		switch r.URL.Path {
		case "/api/v1/indicators/domain/netkit.test/passive_dns":
			_, _ = w.Write(fixture(t, "otx_passive.json"))
		case "/api/v1/indicators/domain/netkit.test/general":
			_, _ = w.Write(fixture(t, "otx_general.json"))
		case "/api/v1/indicators/IPv4/192.0.2.10/general":
			_, _ = w.Write(fixture(t, "otx_ip_general.json"))
		default:
			if strings.HasPrefix(r.URL.Path, "/api/v1/indicators/IPv4/") {
				_, _ = w.Write([]byte(`{"pulse_info":{"count":0,"pulses":[]}}`))
				return
			}
			http.NotFound(w, r)
		}
	}))
	s.ht = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.hit(r)
		switch r.URL.Path {
		case "/hostsearch/":
			_, _ = w.Write(htBody)
		case "/reverseiplookup/":
			if r.URL.Query().Get("q") == "192.0.2.10" {
				_, _ = w.Write(fixture(t, "reverseip.txt"))
				return
			}
			_, _ = fmt.Fprintf(w, "No DNS A records found for %s", r.URL.Query().Get("q"))
		default:
			http.NotFound(w, r)
		}
	}))
	s.idb = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.hit(r)
		if r.URL.Path == "/192.0.2.10" {
			_, _ = w.Write(fixture(t, "internetdb.json"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"detail":"No information available"}`))
	}))
	t.Cleanup(func() { s.crt.Close(); s.otx.Close(); s.ht.Close(); s.idb.Close() })
	return s
}

func testMapper(t *testing.T, s *servers, emit *recorder) *Mapper {
	var em core.Emitter
	if emit != nil {
		em = emit
	}
	m := NewMapper(em, "NetKit/test", nil)
	m.crtshBase, m.otxBase, m.htBase, m.idbBase = s.crt.URL, s.otx.URL, s.ht.URL, s.idb.URL
	m.resolver = startDNS(t)
	m.dnsTimeout = 500 * time.Millisecond
	m.srcTimeout = 5 * time.Second
	m.originASN = func(_ context.Context, ip netip.Addr) (int, string, string, string, string, error) {
		if netip.MustParsePrefix("192.0.2.0/24").Contains(ip) {
			return 64500, "TESTNET-ONE", "192.0.2.0/24", "FR", "ripencc", nil
		}
		return 0, "", "", "", "", errors.New("unknown")
	}
	return m
}

func nodeMap(g Graph) map[string]Node {
	out := map[string]Node{}
	for _, n := range g.Nodes {
		out[n.ID] = n
	}
	return out
}

func hasEdge(g Graph, from, to, kind string) bool {
	return slices.Contains(g.Edges, Edge{From: from, To: to, Kind: kind})
}

func TestMapEndToEnd(t *testing.T) {
	s := newServers(t, fixture(t, "hackertarget.txt"), nil)
	rec := &recorder{}
	m := testMapper(t, s, rec)
	g, err := m.Map(context.Background(), "run-1", "NetKit.test", Options{Depth: 2, Resolve: true})
	if err != nil {
		t.Fatal(err)
	}
	if g.Cancelled || g.Truncated || g.RunID != "run-1" || g.Domain != testDomain || g.Target != testDomain || g.Kind != KindDomain || g.Limits == nil {
		t.Errorf("graph header = %+v", g)
	}
	if s.badUA {
		t.Error("a request lacked the user agent")
	}

	// Sources.
	wantCounts := map[string]int{SourceCrtsh: 4, SourceOTX: 5, SourceHackerTarget: 3, SourceInternetDB: 1}
	if len(g.Sources) != len(AllSources) {
		t.Fatalf("sources = %+v", g.Sources)
	}
	for i, src := range g.Sources {
		if src.Name == SourceRIPEstat {
			if src.Status != StatusSkipped {
				t.Errorf("ripestat on a domain = %+v", src)
			}
			continue
		}
		if src.Name != AllSources[i] || src.Status != StatusOK || src.Count != wantCounts[src.Name] || src.Error != "" {
			t.Errorf("source %+v, want ok/%d", src, wantCounts[src.Name])
		}
	}

	nodes := nodeMap(g)
	if g.Nodes[0].ID != testDomain || g.Nodes[0].Kind != KindDomain {
		t.Errorf("first node = %+v", g.Nodes[0])
	}
	apex := nodes[testDomain]
	if !apex.Flagged || apex.Data["pulses"] != "2" || !slices.Equal(apex.Sources, []string{"crtsh", "dns", "hackertarget", "otx"}) {
		t.Errorf("apex = %+v", apex)
	}
	www := nodes["www.netkit.test"]
	if www.Kind != KindSubdomain || www.Data["ips"] != "192.0.2.10, 2001:db8::10" || www.Data["firstSeen"] != "2020-05-04" ||
		!slices.Equal(www.Sources, []string{"crtsh", "dns", "hackertarget", "otx"}) {
		t.Errorf("www = %+v", www)
	}
	if api := nodes["api.netkit.test"]; api.Data["cname"] != "www.netkit.test" || api.Data["firstSeen"] != "2021-02-03" || api.Data["ips"] != "192.0.2.10, 2001:db8::10" {
		t.Errorf("api = %+v", api)
	}
	if dev := nodes["dev.netkit.test"]; dev.Data["firstSeen"] != "2019-01-02" || slices.Contains(dev.Sources, "dns") {
		t.Errorf("dev = %+v", dev)
	}
	if st := nodes["static.netkit.test"]; st.Data["cname"] != "edge.cdn.example" {
		t.Errorf("static = %+v", st)
	}
	if n := nodes["mail.netkit.test"]; n.Kind != KindMX || n.Data["ips"] != "192.0.2.25" {
		t.Errorf("mail = %+v", n)
	}
	if n := nodes["ns1.netkit.test"]; n.Kind != KindNS {
		t.Errorf("ns1 = %+v", n)
	}
	if n := nodes["ns.provider.example"]; n.Kind != KindNS || n.Data["ips"] != "198.51.100.53" {
		t.Errorf("external ns = %+v", n)
	}
	ip := nodes["192.0.2.10"]
	wantIP := map[string]string{"ptr": "web.provider.example", "asn": "AS64500", "asnName": "TESTNET-ONE", "prefix": "192.0.2.0/24",
		"ports": "80, 443", "vulns": "2", "tags": "cdn", "pulses": "1"}
	for k, v := range wantIP {
		if ip.Data[k] != v {
			t.Errorf("ip data[%s] = %q, want %q", k, ip.Data[k], v)
		}
	}
	if !ip.Flagged || ip.Kind != KindIP {
		t.Errorf("ip = %+v", ip)
	}
	if n := nodes["192.0.2.30"]; n.Data["pulses"] != "0" || n.Flagged || n.Data["ports"] != "" {
		t.Errorf("vpn ip = %+v", n)
	}
	as := nodes["AS64500"]
	if as.Kind != KindASN || as.Label != "AS64500" || as.Data["name"] != "TESTNET-ONE" || as.Data["country"] != "FR" || as.Data["rir"] != "ripencc" {
		t.Errorf("asn = %+v", as)
	}
	if _, ok := nodes["AS0"]; ok {
		t.Error("ASN 0 must not become a node")
	}
	pa := nodes["shared-a.example"]
	if pa.Kind != KindDomain || pa.Data["pivot"] != "reverse-ip" || !slices.Equal(pa.Sources, []string{"hackertarget"}) {
		t.Errorf("pivot = %+v", pa)
	}
	for _, absent := range []string{"other.test", "foo.other.test", "other.example", "netkit.test.other.example", "admin@netkit.test", "edge.cdn.example", "*.netkit.test", "203.0.113.9"} {
		if _, ok := nodes[absent]; ok {
			t.Errorf("unexpected node %s", absent)
		}
	}

	for _, e := range []Edge{
		{testDomain, "www.netkit.test", EdgeSub},
		{"www.netkit.test", "192.0.2.10", EdgeA},
		{"www.netkit.test", "2001:db8::10", EdgeAAAA},
		{"api.netkit.test", "www.netkit.test", EdgeCNAME},
		{testDomain, "mail.netkit.test", EdgeMX},
		{testDomain, "ns1.netkit.test", EdgeNS},
		{testDomain, "ns.provider.example", EdgeNS},
		{"ns.provider.example", "198.51.100.53", EdgeA},
		{"192.0.2.10", "AS64500", EdgeASN},
		{"192.0.2.10", "shared-a.example", EdgeHosts},
		{"dev.netkit.test", "192.0.2.20", EdgeA},
	} {
		if !hasEdge(g, e.From, e.To, e.Kind) {
			t.Errorf("missing edge %+v", e)
		}
	}
	if hasEdge(g, "192.0.2.10", testDomain, EdgeHosts) {
		t.Error("pivot must skip in-scope domains")
	}
	seen := map[Edge]bool{}
	for _, e := range g.Edges {
		if seen[e] {
			t.Errorf("duplicate edge %+v", e)
		}
		seen[e] = true
	}

	// Progress: stages in order, last is done.
	evs := rec.all()
	var stages []string
	for _, e := range evs {
		if e.RunID != "run-1" || e.Message == "" || e.Done > e.Total {
			t.Errorf("bad event %+v", e)
		}
		if len(stages) == 0 || stages[len(stages)-1] != e.Stage {
			stages = append(stages, e.Stage)
		}
	}
	if !slices.Equal(stages, []string{StageSources, StageResolve, StageEnrich, StagePivot, StageDone}) {
		t.Errorf("stages = %v", stages)
	}
	if !slices.ContainsFunc(evs, func(e ProgressEvent) bool { return e.Message == "crt.sh : 4 noms" }) {
		t.Error("missing crt.sh progress message")
	}

	// JSON shape: no null slices or maps.
	b, _ := json.Marshal(g)
	if strings.Contains(string(b), "null") {
		t.Errorf("JSON contains null: %s", b)
	}
	for _, k := range []string{`"runId"`, `"durationMs"`, `"maxHosts"`} {
		if k == `"maxHosts"` {
			ob, _ := json.Marshal(Options{})
			if !strings.Contains(string(ob), k) {
				t.Errorf("options JSON lacks %s", k)
			}
			continue
		}
		if !strings.Contains(string(b), k) {
			t.Errorf("graph JSON lacks %s", k)
		}
	}
}

func TestMapSourceErrors(t *testing.T) {
	s := newServers(t, fixture(t, "hackertarget_error.txt"), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "busy", http.StatusServiceUnavailable)
	}))
	m := testMapper(t, s, nil)
	g, err := m.Map(context.Background(), "run-err", testDomain, Options{Sources: []string{"crtsh", "hackertarget"}, Resolve: false, Depth: 2})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][2]string{
		SourceCrtsh:        {StatusError, "HTTP 503"},
		SourceOTX:          {StatusSkipped, ""},
		SourceHackerTarget: {StatusError, "API count exceeded - Increase Quota with Membership"},
		SourceInternetDB:   {StatusSkipped, ""},
		SourceRIPEstat:     {StatusSkipped, ""},
	}
	for _, src := range g.Sources {
		if w := want[src.Name]; src.Status != w[0] || src.Error != w[1] {
			t.Errorf("source %+v, want %v", src, w)
		}
	}
	if len(g.Nodes) != 1 || g.Nodes[0].ID != testDomain || len(g.Edges) != 0 || g.Cancelled {
		t.Errorf("graph = %+v", g)
	}
}

func TestMapTruncated(t *testing.T) {
	var body strings.Builder
	for i := range 60 {
		fmt.Fprintf(&body, "h%02d.netkit.test,192.0.2.%d\n", i, 100+i)
	}
	s := newServers(t, []byte(body.String()), nil)
	rec := &recorder{}
	m := testMapper(t, s, rec)
	g, err := m.Map(context.Background(), "run-trunc", testDomain, Options{Sources: []string{"hackertarget"}, Resolve: true, MaxHosts: 10})
	if err != nil {
		t.Fatal(err)
	}
	if !g.Truncated || !slices.Contains(g.Limits, "Résolution limitée à 50 hôtes sur 63") {
		t.Errorf("expected truncated, limits = %q", g.Limits)
	}
	// MaxHosts is clamped to 50: apex + h00..h48, plus mail, ns1 and the external NS.
	var resolveTotal int
	for _, e := range rec.all() {
		if e.Stage == StageResolve {
			resolveTotal = e.Total
		}
	}
	if resolveTotal != MinMaxHosts+3 {
		t.Errorf("resolve total = %d, want %d", resolveTotal, MinMaxHosts+3)
	}
	nodes := nodeMap(g)
	if _, ok := nodes["h59.netkit.test"]; !ok {
		t.Error("hosts beyond the cap must stay as nodes")
	}
}

func TestMapCancelled(t *testing.T) {
	s := newServers(t, fixture(t, "hackertarget.txt"), nil)
	rec := &recorder{}
	m := testMapper(t, s, rec)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	g, err := m.Map(ctx, "run-c", testDomain, Options{Resolve: true, Depth: 2})
	if err != nil {
		t.Fatal(err)
	}
	if !g.Cancelled {
		t.Error("expected cancelled")
	}
	for _, src := range g.Sources {
		if src.Name == SourceRIPEstat {
			continue
		}
		if src.Status != StatusError || src.Error != "collecte annulée" {
			t.Errorf("source %+v", src)
		}
	}
	evs := rec.all()
	if len(evs) == 0 || evs[len(evs)-1].Stage != StageDone || !strings.HasPrefix(evs[len(evs)-1].Message, "Collecte annulée") {
		t.Errorf("events = %+v", evs)
	}
	if len(g.Nodes) != 1 || g.Nodes == nil || g.Edges == nil {
		t.Errorf("graph = %+v", g)
	}
}

func TestMapCancelByIDAndDuplicate(t *testing.T) {
	entered := make(chan struct{})
	var once sync.Once
	s := newServers(t, fixture(t, "hackertarget.txt"), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		once.Do(func() { close(entered) })
		<-r.Context().Done()
	}))
	m := testMapper(t, s, nil)
	type result struct {
		g   Graph
		err error
	}
	done := make(chan result, 1)
	go func() {
		g, err := m.Map(context.Background(), "run-x", testDomain, Options{Resolve: true})
		done <- result{g, err}
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("crt.sh never called")
	}
	if _, err := m.Map(context.Background(), "run-x", testDomain, Options{}); err == nil || err.Error() != "une collecte porte déjà cet identifiant" {
		t.Errorf("duplicate run = %v", err)
	}
	m.Cancel("run-x")
	select {
	case r := <-done:
		if r.err != nil || !r.g.Cancelled {
			t.Errorf("cancelled run = %+v, %v", r.g, r.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Cancel did not stop the run")
	}
	m.CancelAll() // no active run: must not panic
}

func TestMapInvalidDomain(t *testing.T) {
	m := NewMapper(nil, "", nil)
	if _, err := m.Map(context.Background(), "r", "not a domain", Options{}); err == nil {
		t.Error("expected error")
	}
	if _, err := m.Map(context.Background(), "", "example.com", Options{}); err == nil {
		t.Error("expected error on empty run id")
	}
}

// crt.sh answers 502/503 under load: one retry after a short pause must
// turn a transient server error into a normal result, while a second
// failure is reported.
func TestCrtshRetry(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_, _ = w.Write([]byte(`[{"name_value":"a.example.test\nb.example.test","not_before":"2024-01-02T00:00:00"}]`))
	}))
	defer srv.Close()
	m := NewMapper(core.EmitterFunc(func(string, any) {}), "NetKit/test", nil)
	m.crtshBase = srv.URL
	m.retryPause = 10 * time.Millisecond
	res, err := m.fetchCrtsh(context.Background(), "example.test")
	if err != nil {
		t.Fatalf("fetchCrtsh: %v", err)
	}
	if calls.Load() != 2 || len(res.hits) != 2 {
		t.Fatalf("calls=%d hits=%d, want 2 and 2", calls.Load(), len(res.hits))
	}

	// Two server errors in a row: the error surfaces.
	calls.Store(0)
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer down.Close()
	m.crtshBase = down.URL
	if _, err := m.fetchCrtsh(context.Background(), "example.test"); err == nil || calls.Load() != 2 {
		t.Fatalf("err=%v calls=%d, want an error after 2 calls", err, calls.Load())
	}
}

// Every call to crt.sh must use the long crt.sh timeout, not the common
// source timeout: a server slower than srcTimeout still answers.
func TestCrtshLongTimeout(t *testing.T) {
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(300 * time.Millisecond):
		case <-r.Context().Done():
			return
		}
		_, _ = w.Write([]byte(`[{"name_value":"a.example.test","not_before":"2024-01-02T00:00:00"}]`))
	}))
	defer slow.Close()
	m := NewMapper(core.EmitterFunc(func(string, any) {}), "NetKit/test", nil)
	m.crtshBase = slow.URL
	m.srcTimeout = 100 * time.Millisecond
	m.crtshTimeout = 2 * time.Second
	if _, err := m.fetchCrtsh(context.Background(), "example.test"); err != nil {
		t.Fatalf("discovery call should wait up to crtshTimeout, got %v", err)
	}
	_, err := m.fetchCrtshTimed(context.Background(), "example.test", m.srcTimeout)
	if err == nil || !strings.Contains(err.Error(), "délai dépassé") {
		t.Fatalf("a call bounded by srcTimeout should time out, got %v", err)
	}
}
