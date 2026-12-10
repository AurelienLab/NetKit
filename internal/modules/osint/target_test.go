package osint

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const testIP = "192.0.2.10"

func TestParseTarget(t *testing.T) {
	for in, want := range map[string][2]string{
		"192.0.2.10":         {KindIP, "192.0.2.10"},
		" 2001:DB8::10 ":     {KindIP, "2001:db8::10"},
		"[2001:db8::1]":      {KindIP, "2001:db8::1"},
		"AS123":              {KindASN, "AS123"},
		"as64500":            {KindASN, "AS64500"},
		"123":                {KindASN, "AS123"},
		"NetKit.test.":       {KindDomain, "netkit.test"},
		"_dmarc.example.com": {KindDomain, "_dmarc.example.com"},
	} {
		kind, target, err := parseTarget(in)
		if err != nil || kind != want[0] || target != want[1] {
			t.Errorf("parseTarget(%q) = %q %q %v, want %v", in, kind, target, err, want)
		}
	}
	for _, in := range []string{"", "  ", "not a domain", "localhost", "AS0", "*.example.com", "https://example.com/"} {
		_, _, err := parseTarget(in)
		if err == nil {
			t.Errorf("parseTarget(%q) accepted", in)
			continue
		}
		if msg := err.Error(); !strings.HasPrefix(msg, "cible") && !strings.HasPrefix(msg, "ASN invalide") {
			t.Errorf("parseTarget(%q) error not in French: %q", in, msg)
		}
	}
}

func TestParseRIPEstat(t *testing.T) {
	ps, err := parseAnnouncedPrefixes(fixture(t, "ripe_announced.json"))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, p := range ps {
		got = append(got, p.prefix.String())
	}
	want := []string{"192.0.2.0/23", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32", "2001:db8:100::/40"}
	if !slices.Equal(got, want) {
		t.Errorf("prefixes = %v, want %v", got, want)
	}
	if ps[1].firstSeen != "2018-02-01T00:00:00" || ps[4].firstSeen != "" {
		t.Errorf("firstSeen = %q, %q", ps[1].firstSeen, ps[4].firstSeen)
	}
	if _, err := parseAnnouncedPrefixes([]byte(`{"status":"error"}`)); err == nil {
		t.Error("expected error without data")
	}
	asn, prefix, err := parseNetworkInfo(fixture(t, "ripe_network_info.json"))
	if err != nil || asn != 64511 || prefix != "203.0.113.0/24" {
		t.Errorf("network-info = %d %q %v", asn, prefix, err)
	}
	if asn, prefix, err := parseNetworkInfo([]byte(`{"data":{"asns":[],"prefix":""}}`)); err != nil || asn != 0 || prefix != "" {
		t.Errorf("empty network-info = %d %q %v", asn, prefix, err)
	}
	names, err := parseOTXHostnames(fixture(t, "otx_ip_passive.json"))
	if err != nil || !slices.Equal(names, []string{"api.netkit.test", "old.example", "shared-a.example"}) {
		t.Errorf("otx hostnames = %v, %v", names, err)
	}
}

// ipServers serves the IP-target endpoints and records OTX key headers.
type ipServers struct {
	*servers
	ripe       *httptest.Server
	otxKeys    []string // X-OTX-API-KEY of every OTX request
	ripePaths  []string
	requireKey bool // OTX answers 403 without the header
	reverseIP  []byte
	prefixes   []byte
}

func newIPServers(t *testing.T) *ipServers {
	t.Helper()
	s := &ipServers{servers: &servers{}, reverseIP: fixture(t, "reverseip.txt"), prefixes: fixture(t, "ripe_announced.json")}
	s.crt = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.hit(r)
		if r.URL.Query().Get("q") == "%."+testDomain {
			_, _ = w.Write(fixture(t, "crtsh.json"))
			return
		}
		_, _ = w.Write([]byte("[]"))
	}))
	s.otx = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.hit(r)
		key := r.Header.Get("X-OTX-API-KEY")
		s.mu.Lock()
		s.otxKeys = append(s.otxKeys, key)
		s.mu.Unlock()
		if s.requireKey && key == "" || key == "bad-key" {
			http.Error(w, `{"detail":"Authentication required"}`, http.StatusForbidden)
			return
		}
		switch r.URL.Path {
		case "/api/v1/indicators/IPv4/" + testIP + "/general":
			_, _ = w.Write(fixture(t, "otx_ip_general.json"))
		case "/api/v1/indicators/IPv4/" + testIP + "/passive_dns":
			_, _ = w.Write(fixture(t, "otx_ip_passive.json"))
		default:
			if strings.HasPrefix(r.URL.Path, "/api/v1/indicators/IPv4/") && strings.HasSuffix(r.URL.Path, "/general") {
				_, _ = w.Write([]byte(`{"pulse_info":{"count":0,"pulses":[]}}`))
				return
			}
			http.NotFound(w, r)
		}
	}))
	s.ht = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.hit(r)
		if r.URL.Path == "/reverseiplookup/" && r.URL.Query().Get("q") == testIP {
			_, _ = w.Write(s.reverseIP)
			return
		}
		_, _ = w.Write([]byte("error invalid input"))
	}))
	s.idb = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.hit(r)
		switch r.URL.Path {
		case "/" + testIP:
			_, _ = w.Write(fixture(t, "internetdb.json"))
		case "/198.51.100.7":
			_, _ = w.Write([]byte(`{"hostnames":[],"ports":[22],"tags":[],"vulns":[]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	s.ripe = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.hit(r)
		s.mu.Lock()
		s.ripePaths = append(s.ripePaths, r.URL.Path+"?"+r.URL.RawQuery)
		s.mu.Unlock()
		res := r.URL.Query().Get("resource")
		switch {
		case r.URL.Path == "/data/announced-prefixes/data.json" && res == "AS64500":
			_, _ = w.Write(s.prefixes)
		case r.URL.Path == "/data/network-info/data.json" && res == "203.0.113.5":
			_, _ = w.Write(fixture(t, "ripe_network_info.json"))
		default:
			http.Error(w, "bad resource", http.StatusBadRequest)
		}
	}))
	t.Cleanup(func() { s.crt.Close(); s.otx.Close(); s.ht.Close(); s.idb.Close(); s.ripe.Close() })
	return s
}

func ipMapper(t *testing.T, s *ipServers, emit *recorder, key func() string) *Mapper {
	m := testMapper(t, s.servers, emit)
	m.otxKey = key
	m.ripeBase = s.ripe.URL
	m.asInfo = func(_ context.Context, asn int) (string, string, string, error) {
		switch asn {
		case 64500:
			return "TESTNET-ONE", "FR", "ripencc", nil
		case 64511:
			return "TESTNET-RIPE", "NL", "ripencc", nil
		}
		return "", "", "", errors.New("unknown")
	}
	return m
}

func stagesOf(evs []ProgressEvent) []string {
	var stages []string
	for _, e := range evs {
		if len(stages) == 0 || stages[len(stages)-1] != e.Stage {
			stages = append(stages, e.Stage)
		}
	}
	return stages
}

func sourceMap(g Graph) map[string]Source {
	out := map[string]Source{}
	for _, s := range g.Sources {
		out[s.Name] = s
	}
	return out
}

func TestMapIPEndToEnd(t *testing.T) {
	s := newIPServers(t)
	rec := &recorder{}
	m := ipMapper(t, s, rec, func() string { return " k-123 " })
	g, err := m.Map(context.Background(), "run-ip", testIP, Options{Depth: 2, Resolve: true})
	if err != nil {
		t.Fatal(err)
	}
	if g.Kind != KindIP || g.Target != testIP || g.Domain != "" || g.Truncated || g.Cancelled || g.Limits == nil || len(g.Limits) != 0 {
		t.Errorf("graph header = %+v", g)
	}
	if s.badUA {
		t.Error("a request lacked the user agent")
	}
	// OTX key sent on every OTX request (general, passive_dns, other IPs).
	if len(s.otxKeys) < 2 {
		t.Errorf("otx requests = %d", len(s.otxKeys))
	}
	for _, k := range s.otxKeys {
		if k != "k-123" {
			t.Errorf("OTX key header = %q", k)
		}
	}
	if len(s.ripePaths) != 0 {
		t.Errorf("RIPEstat queried although Cymru answered: %v", s.ripePaths)
	}

	nodes := nodeMap(g)
	root := g.Nodes[0]
	if root.ID != testIP || root.Kind != KindIP {
		t.Fatalf("root = %+v", root)
	}
	for k, v := range map[string]string{"ptr": "web.provider.example", "asn": "AS64500", "asnName": "TESTNET-ONE",
		"prefix": "192.0.2.0/24", "ports": "80, 443", "pulses": "1"} {
		if root.Data[k] != v {
			t.Errorf("root data[%s] = %q, want %q", k, root.Data[k], v)
		}
	}
	if !root.Flagged || !hasEdge(g, testIP, "AS64500", EdgeASN) {
		t.Errorf("root = %+v", root)
	}

	// Domains with per-source attribution.
	wantDomains := map[string][]string{
		"netkit.test":          {"dns", "hackertarget"},
		"shared-a.example":     {"dns", "hackertarget", "otx"},
		"shared-b.example":     {"hackertarget"},
		"www.netkit.test":      {"crtsh", "dns", "internetdb"},
		"web.provider.example": {"internetdb"},
		"api.netkit.test":      {"crtsh", "dns", "otx"},
		"old.example":          {"otx"},
	}
	for d, srcs := range wantDomains {
		n, ok := nodes[d]
		if !ok || n.Kind != KindDomain || !slices.Equal(n.Sources, srcs) {
			t.Errorf("domain %s = %+v, want sources %v", d, n, srcs)
		}
		if !hasEdge(g, testIP, d, EdgeHosts) {
			t.Errorf("missing hosts edge to %s", d)
		}
	}
	for _, absent := range []string{"localhost", "shared-a.example.", "mail.netkit.test."} {
		if _, ok := nodes[absent]; ok {
			t.Errorf("unexpected node %s", absent)
		}
	}
	src := sourceMap(g)
	for name, want := range map[string]Source{
		SourceHackerTarget: {Status: StatusOK, Count: 3},
		SourceInternetDB:   {Status: StatusOK, Count: 2},
		SourceOTX:          {Status: StatusOK, Count: 3},
		SourceCrtsh:        {Status: StatusOK, Count: 3},
		SourceRIPEstat:     {Status: StatusOK, Count: 0},
	} {
		if got := src[name]; got.Status != want.Status || got.Count != want.Count || got.Error != "" {
			t.Errorf("source %s = %+v, want %s/%d", name, got, want.Status, want.Count)
		}
	}

	// Resolution (A/AAAA only) and other IPs enriched (≤ 20: InternetDB and OTX too).
	for _, e := range []Edge{
		{"netkit.test", testIP, EdgeA},
		{"www.netkit.test", testIP, EdgeA},
		{"www.netkit.test", "2001:db8::10", EdgeAAAA},
		{"api.netkit.test", testIP, EdgeA},
		{"shared-a.example", "198.51.100.7", EdgeA},
	} {
		if !hasEdge(g, e.From, e.To, e.Kind) {
			t.Errorf("missing edge %+v", e)
		}
	}
	if hasEdge(g, "api.netkit.test", "www.netkit.test", EdgeCNAME) {
		t.Error("CNAME must not be queried for an IP target")
	}
	other := nodes["198.51.100.7"]
	if other.Kind != KindIP || other.Data["ports"] != "22" || other.Data["pulses"] != "0" || other.Data["ptr"] != "" {
		t.Errorf("other ip = %+v", other)
	}

	// Depth 2: crt.sh subdomains of the found domains, not resolved.
	mail := nodes["mail.netkit.test"]
	if mail.Kind != KindSubdomain || !slices.Equal(mail.Sources, []string{"crtsh"}) || mail.Data["ips"] != "" {
		t.Errorf("mail = %+v", mail)
	}
	if !hasEdge(g, "netkit.test", "mail.netkit.test", EdgeSub) || !hasEdge(g, "netkit.test", "www.netkit.test", EdgeSub) {
		t.Error("missing sub edges")
	}
	if nodes["www.netkit.test"].Kind != KindDomain {
		t.Error("a found domain must keep its kind")
	}

	if st := stagesOf(rec.all()); !slices.Equal(st, []string{StageEnrich, StageSources, StageResolve, StagePivot, StageDone}) {
		t.Errorf("stages = %v", st)
	}
	if !slices.ContainsFunc(rec.all(), func(e ProgressEvent) bool { return e.Message == "HackerTarget : 3 domaines" }) {
		t.Error("missing HackerTarget progress message")
	}
	b, _ := json.Marshal(g)
	for _, k := range []string{`"target":"192.0.2.10"`, `"kind":"ip"`, `"limits":[]`, `"domain":""`} {
		if !strings.Contains(string(b), k) {
			t.Errorf("graph JSON lacks %s", k)
		}
	}
	if strings.Contains(string(b), "null") {
		t.Errorf("JSON contains null: %s", b)
	}
}

func TestMapIPMaxHosts(t *testing.T) {
	s := newIPServers(t)
	s.reverseIP = fixture(t, "reverseip_60.txt")
	m := ipMapper(t, s, nil, nil)
	g, err := m.Map(context.Background(), "run-cap", testIP, Options{Sources: []string{"hackertarget"}, MaxHosts: 50})
	if err != nil {
		t.Fatal(err)
	}
	var domains int
	for _, n := range g.Nodes {
		if n.Kind == KindDomain {
			domains++
		}
	}
	if domains != 50 {
		t.Errorf("domains = %d, want 50", domains)
	}
	nodes := nodeMap(g)
	if _, ok := nodes["d49.example"]; !ok {
		t.Error("d49 must be kept (alphabetical order)")
	}
	if _, ok := nodes["d50.example"]; ok {
		t.Error("d50 must be dropped")
	}
	want := "50 domaines retenus sur 60 trouvés sur cette IP, liste tronquée (HackerTarget)"
	if !g.Truncated || !slices.Equal(g.Limits, []string{want}) {
		t.Errorf("limits = %q", g.Limits)
	}
	if src := sourceMap(g)[SourceHackerTarget]; src.Status != StatusOK || src.Count != 60 {
		t.Errorf("hackertarget = %+v", src)
	}
	if src := sourceMap(g)[SourceOTX]; src.Status != StatusSkipped {
		t.Errorf("otx = %+v", src)
	}
}

func TestMapIPOTXKeyRequired(t *testing.T) {
	s := newIPServers(t)
	s.requireKey = true
	m := ipMapper(t, s, nil, nil)
	g, err := m.Map(context.Background(), "run-403", testIP, Options{Sources: []string{"otx"}})
	if err != nil {
		t.Fatal(err)
	}
	if src := sourceMap(g)[SourceOTX]; src.Status != StatusError || src.Error != "OTX : clé API requise (Réglages)" {
		t.Errorf("otx = %+v", src)
	}
	for _, k := range s.otxKeys {
		if k != "" {
			t.Errorf("unexpected key header %q", k)
		}
	}
	// With a key the server still refuses: plain HTTP error.
	m.otxKey = func() string { return "bad-key" }
	g, err = m.Map(context.Background(), "run-403b", testIP, Options{Sources: []string{"otx"}})
	if err != nil {
		t.Fatal(err)
	}
	if src := sourceMap(g)[SourceOTX]; src.Status != StatusError || src.Error != "OTX : HTTP 403" {
		t.Errorf("otx with key = %+v", src)
	}
	// Domain flow goes through the same path.
	m.otxKey = nil
	g, err = m.Map(context.Background(), "run-403c", testDomain, Options{Sources: []string{"otx"}})
	if err != nil {
		t.Fatal(err)
	}
	if src := sourceMap(g)[SourceOTX]; src.Status != StatusError || src.Error != "OTX : clé API requise (Réglages)" {
		t.Errorf("otx domain = %+v", src)
	}
}

func TestMapIPRIPEstatFallback(t *testing.T) {
	s := newIPServers(t)
	m := ipMapper(t, s, nil, nil)
	g, err := m.Map(context.Background(), "run-ripe", "203.0.113.5", Options{Sources: []string{"ripestat"}})
	if err != nil {
		t.Fatal(err)
	}
	nodes := nodeMap(g)
	ip := nodes["203.0.113.5"]
	if ip.Data["asn"] != "AS64511" || ip.Data["prefix"] != "203.0.113.0/24" || ip.Data["asnName"] != "TESTNET-RIPE" ||
		!slices.Contains(ip.Sources, SourceRIPEstat) {
		t.Errorf("ip = %+v", ip)
	}
	as := nodes["AS64511"]
	if as.Kind != KindASN || as.Data["country"] != "NL" || !slices.Equal(as.Sources, []string{SourceRIPEstat}) || !hasEdge(g, "203.0.113.5", "AS64511", EdgeASN) {
		t.Errorf("asn = %+v", as)
	}
	if src := sourceMap(g)[SourceRIPEstat]; src.Status != StatusOK || src.Count != 1 {
		t.Errorf("ripestat = %+v", src)
	}
	if !slices.Equal(s.ripePaths, []string{"/data/network-info/data.json?resource=203.0.113.5"}) {
		t.Errorf("ripe paths = %v", s.ripePaths)
	}
}

func TestMapASN(t *testing.T) {
	s := newIPServers(t)
	rec := &recorder{}
	m := ipMapper(t, s, rec, nil)
	g, err := m.Map(context.Background(), "run-asn", "as64500", Options{Depth: 2, Resolve: true})
	if err != nil {
		t.Fatal(err)
	}
	if g.Kind != KindASN || g.Target != "AS64500" || g.Domain != "" || !g.Truncated ||
		!slices.Equal(g.Limits, []string{"profondeur 2 sans effet pour un ASN"}) {
		t.Errorf("graph header = %+v", g)
	}
	root := g.Nodes[0]
	if root.ID != "AS64500" || root.Kind != KindASN || root.Data["name"] != "TESTNET-ONE" || root.Data["country"] != "FR" ||
		root.Data["prefixes"] != "5" {
		t.Errorf("root = %+v", root)
	}
	var prefixes []string
	for _, n := range g.Nodes {
		if n.Kind == KindPrefix {
			prefixes = append(prefixes, n.ID)
			if !hasEdge(g, "AS64500", n.ID, EdgeAnnounces) {
				t.Errorf("missing announces edge to %s", n.ID)
			}
		}
	}
	if len(prefixes) != 5 {
		t.Errorf("prefixes = %v", prefixes)
	}
	nodes := nodeMap(g)
	if p := nodes["198.51.100.0/24"]; p.Data["family"] != "IPv4" || p.Data["firstSeen"] != "2018-02-01" {
		t.Errorf("v4 prefix = %+v", p)
	}
	if p := nodes["2001:db8::/32"]; p.Data["family"] != "IPv6" || p.Data["firstSeen"] != "2019-03-01" {
		t.Errorf("v6 prefix = %+v", p)
	}
	for name, src := range sourceMap(g) {
		want := StatusSkipped
		if name == SourceRIPEstat {
			want = StatusOK
		}
		if src.Status != want || (name == SourceRIPEstat && src.Count != 5) {
			t.Errorf("source %+v", src)
		}
	}
	if st := stagesOf(rec.all()); !slices.Equal(st, []string{StageEnrich, StageSources, StageDone}) {
		t.Errorf("stages = %v", st)
	}
	// Only RIPEstat is contacted for an ASN.
	if len(s.paths) != 1 {
		t.Errorf("requests = %v", s.paths)
	}
}

func TestMapASNCap(t *testing.T) {
	s := newIPServers(t)
	var b strings.Builder
	b.WriteString(`{"data":{"prefixes":[`)
	for i := range 250 {
		if i > 0 {
			b.WriteByte(',')
		}
		p := fmt.Sprintf("2001:db8:%x::/48", i)
		if i%5 != 0 { // 200 IPv4, 50 IPv6, interleaved
			p = fmt.Sprintf("10.%d.%d.0/24", i/256, i%256)
		}
		fmt.Fprintf(&b, `{"prefix":%q,"timelines":[{"starttime":"2020-01-01T00:00:00"}]}`, p)
	}
	b.WriteString(`]}}`)
	s.prefixes = []byte(b.String())
	m := ipMapper(t, s, nil, nil)
	g, err := m.Map(context.Background(), "run-asn-cap", "64500", Options{})
	if err != nil {
		t.Fatal(err)
	}
	var v4, v6 int
	for _, n := range g.Nodes {
		if n.Kind != KindPrefix {
			continue
		}
		if netip.MustParsePrefix(n.ID).Addr().Is4() {
			v4++
		} else {
			v6++
		}
	}
	if v4 != 200 || v6 != 0 {
		t.Errorf("shown v4 = %d, v6 = %d", v4, v6)
	}
	if g.Nodes[0].Data["prefixes"] != "250" || !slices.Equal(g.Limits, []string{"200 préfixes affichés sur 250 annoncés"}) || !g.Truncated {
		t.Errorf("root = %+v, limits = %q", g.Nodes[0], g.Limits)
	}
}

func TestMapASNRIPEstatError(t *testing.T) {
	s := newIPServers(t)
	m := ipMapper(t, s, nil, nil)
	g, err := m.Map(context.Background(), "run-asn-err", "AS64999", Options{Sources: []string{"ripestat"}})
	if err != nil {
		t.Fatal(err)
	}
	if src := sourceMap(g)[SourceRIPEstat]; src.Status != StatusError || src.Error != "HTTP 400" {
		t.Errorf("ripestat = %+v", src)
	}
	if len(g.Nodes) != 1 || g.Nodes[0].ID != "AS64999" || len(g.Limits) != 0 {
		t.Errorf("graph = %+v", g)
	}
}

func TestMapIPCancelled(t *testing.T) {
	entered := make(chan struct{})
	var once sync.Once
	s := newIPServers(t)
	s.ht.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		once.Do(func() { close(entered) })
		<-r.Context().Done()
	})
	m := ipMapper(t, s, nil, nil)
	done := make(chan Graph, 1)
	go func() {
		g, _ := m.Map(context.Background(), "run-ipc", testIP, Options{Sources: []string{"hackertarget", "crtsh"}, Depth: 2})
		done <- g
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("reverse IP never called")
	}
	m.Cancel("run-ipc")
	select {
	case g := <-done:
		src := sourceMap(g)
		if !g.Cancelled || src[SourceHackerTarget].Error != "collecte annulée" || src[SourceCrtsh].Error != "collecte annulée" {
			t.Errorf("cancelled = %+v", g)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Cancel did not stop the run")
	}
}
