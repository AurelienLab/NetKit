package whois

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseQuery(t *testing.T) {
	cases := []struct {
		in, kind, domain string
		asn              uint32
		ip               string
	}{
		{"8.8.8.8", KindIP, "", 0, "8.8.8.8"},
		{" 2606:4700:4700::1111 ", KindIP, "", 0, "2606:4700:4700::1111"},
		{"AS13335", KindASN, "", 13335, ""},
		{"as15169", KindASN, "", 15169, ""},
		{"64512", KindASN, "", 64512, ""},
		{"Example.COM.", KindDomain, "example.com", 0, ""},
		{"bücher.de", KindDomain, "xn--bcher-kva.de", 0, ""},
		{"例え.jp", KindDomain, "xn--r8jz45g.jp", 0, ""},
		{"bbc.co.uk", KindDomain, "bbc.co.uk", 0, ""},
	}
	for _, c := range cases {
		pq, err := parseQuery(c.in)
		if err != nil {
			t.Errorf("parseQuery(%q): %v", c.in, err)
			continue
		}
		if pq.kind != c.kind || pq.domain != c.domain || pq.asn != c.asn {
			t.Errorf("parseQuery(%q) = %+v", c.in, pq)
		}
		if c.ip != "" && pq.ip.String() != c.ip {
			t.Errorf("parseQuery(%q) ip = %s", c.in, pq.ip)
		}
	}
	for _, bad := range []string{"", "   ", "localhost", "a b.com", "AS"} {
		if _, err := parseQuery(bad); err == nil {
			t.Errorf("parseQuery(%q): expected error", bad)
		}
	}
}

func TestBootstrapMatching(t *testing.T) {
	var dnsB bootstrap
	_ = json.Unmarshal([]byte(`{"services":[
		[["uk"],["https://rdap.nominet.uk/uk/"]],
		[["co.uk","org.uk"],["http://rdap.example/couk","https://rdap.example/couk/"]],
		[["com","net"],["https://rdap.verisign.com/com/v1/"]]]}`), &dnsB)
	cases := map[string]string{
		"bbc.co.uk":     "https://rdap.example/couk/",
		"www.bbc.co.uk": "https://rdap.example/couk/",
		"nominet.uk":    "https://rdap.nominet.uk/uk/",
		"example.com":   "https://rdap.verisign.com/com/v1/",
		"example.zz":    "",
	}
	for name, want := range cases {
		if got := dnsB.matchDomain(name); got != want {
			t.Errorf("matchDomain(%q) = %q, want %q", name, got, want)
		}
	}

	var ipB bootstrap
	_ = json.Unmarshal([]byte(`{"services":[
		[["8.0.0.0/8"],["https://rdap.arin.net/registry"]],
		[["8.8.0.0/16"],["https://rdap.specific.example/"]],
		[["1.0.0.0/8"],["https://rdap.apnic.net/"]],
		[["2400::/12"],["https://rdap.apnic.net/"]]]}`), &ipB)
	ipCases := map[string]string{
		"8.8.8.8":      "https://rdap.specific.example/",
		"8.1.2.3":      "https://rdap.arin.net/registry/",
		"1.1.1.1":      "https://rdap.apnic.net/",
		"2400:cb00::1": "https://rdap.apnic.net/",
		"9.9.9.9":      "",
	}
	for s, want := range ipCases {
		if got := ipB.matchIP(netip.MustParseAddr(s)); got != want {
			t.Errorf("matchIP(%s) = %q, want %q", s, got, want)
		}
	}

	var asB bootstrap
	_ = json.Unmarshal([]byte(`{"services":[
		[["1-1876","1902-2042"],["https://rdap.arin.net/registry/"]],
		[["13312-18431"],["https://rdap.arin.net/registry/"]],
		[["24576-24576"],["https://rdap.apnic.net/"]]]}`), &asB)
	for n, want := range map[uint32]string{13335: "https://rdap.arin.net/registry/", 24576: "https://rdap.apnic.net/", 1900: ""} {
		if got := asB.matchASN(n); got != want {
			t.Errorf("matchASN(%d) = %q, want %q", n, got, want)
		}
	}
}

func TestParseDomainThick(t *testing.T) {
	d, _, err := parseDomain(fixture(t, "domain_thick.json"))
	if err != nil {
		t.Fatal(err)
	}
	want := &Domain{
		Name:         "example.com",
		Handle:       "2336799_DOMAIN_COM-VRSN",
		Status:       []string{"client delete prohibited", "client transfer prohibited", "client update prohibited"},
		Registrar:    "RESERVED-Internet Assigned Numbers Authority",
		RegistrarURL: "https://www.iana.org",
		Created:      "1995-08-14T04:00:00Z",
		Updated:      "2026-01-16T18:26:50Z",
		Expires:      "2026-08-13T04:00:00Z",
		Nameservers:  []string{"a.iana-servers.net", "b.iana-servers.net"},
		DNSSEC:       true,
	}
	if !reflect.DeepEqual(d, want) {
		t.Errorf("got  %+v\nwant %+v", d, want)
	}
}

// rdapServer serves the bootstrap files and RDAP objects of the tests.
func rdapServer(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var bootHits atomic.Int32
	mux := http.NewServeMux()
	var srv *httptest.Server
	sub := func(b []byte) []byte {
		s := strings.ReplaceAll(string(b), "REGISTRY", srv.URL+"/registry")
		return []byte(strings.ReplaceAll(s, "REGISTRAR", srv.URL+"/registrar"))
	}
	mux.HandleFunc("/boot/", func(w http.ResponseWriter, r *http.Request) {
		bootHits.Add(1)
		base := srv.URL + "/registry/"
		switch strings.TrimPrefix(r.URL.Path, "/boot/") {
		case "dns.json":
			fmt.Fprintf(w, `{"services":[[["com","test"],[%q]]]}`, base)
		case "ipv4.json":
			fmt.Fprintf(w, `{"services":[[["8.0.0.0/8"],[%q]]]}`, srv.URL+"/arin/")
		case "ipv6.json":
			fmt.Fprint(w, `{"services":[]}`)
		case "asn.json":
			fmt.Fprintf(w, `{"services":[[["13312-18431"],[%q]]]}`, srv.URL+"/arin/")
		}
	})
	check := func(r *http.Request) {
		if r.Header.Get("User-Agent") != "NetKit-test" || !strings.Contains(r.Header.Get("Accept"), "application/rdap+json") {
			t.Errorf("bad headers on %s: %v", r.URL, r.Header)
		}
	}
	mux.HandleFunc("/registry/domain/example.com", func(w http.ResponseWriter, r *http.Request) {
		check(r)
		w.Write(fixture(t, "domain_thick.json"))
	})
	mux.HandleFunc("/registry/domain/thin.test", func(w http.ResponseWriter, r *http.Request) {
		check(r)
		w.Write(sub(fixture(t, "domain_thin.json")))
	})
	mux.HandleFunc("/registrar/domain/thin.test", func(w http.ResponseWriter, r *http.Request) {
		check(r)
		w.Write(fixture(t, "domain_registrar.json"))
	})
	mux.HandleFunc("/arin/ip/8.8.8.8", func(w http.ResponseWriter, r *http.Request) {
		check(r)
		w.Write(fixture(t, "ip_arin.json"))
	})
	mux.HandleFunc("/arin/autnum/13335", func(w http.ResponseWriter, r *http.Request) {
		check(r)
		w.Write(fixture(t, "asn.json"))
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &bootHits
}

func testClient(srv *httptest.Server) *Client {
	c := NewClient("NetKit-test")
	c.http = srv.Client()
	c.bootstrapBase = srv.URL + "/boot/"
	c.dial = func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("no network") }
	c.txt = func(_ context.Context, name string) ([]string, error) {
		switch name {
		case "8.8.8.8.origin.asn.cymru.com":
			return []string{"15169 | 8.8.8.0/24 | US | arin | 2023-12-28"}, nil
		case "AS15169.asn.cymru.com":
			return []string{"15169 | US | arin | 2000-03-30 | GOOGLE, US"}, nil
		}
		return nil, errors.New("nxdomain")
	}
	return c
}

func TestLookupDomainThick(t *testing.T) {
	srv, hits := rdapServer(t)
	c := testClient(srv)
	rep, err := c.Lookup(context.Background(), "EXAMPLE.com")
	if err != nil {
		t.Fatal(err)
	}
	if rep.Kind != KindDomain || rep.Source != SourceRDAP || rep.Domain == nil || rep.IP != nil || rep.ASN != nil {
		t.Fatalf("bad report %+v", rep)
	}
	if rep.Query != "EXAMPLE.com" || rep.Server != "127.0.0.1" || !strings.Contains(rep.Raw, "\n  \"ldhName\"") || rep.Warning != "" {
		t.Errorf("bad report meta: query=%q server=%q warning=%q", rep.Query, rep.Server, rep.Warning)
	}
	if _, err := c.Lookup(context.Background(), "example.com"); err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 1 {
		t.Errorf("bootstrap fetched %d times, want 1", hits.Load())
	}
}

func TestLookupDomainThinFollowsRelated(t *testing.T) {
	srv, _ := rdapServer(t)
	rep, err := testClient(srv).Lookup(context.Background(), "thin.test")
	if err != nil {
		t.Fatal(err)
	}
	d := rep.Domain
	if d.Registrar != "Example Registrar, Inc." || d.RegistrarURL != "https://registrar.example" || d.Registrant != "Jane Doe" {
		t.Errorf("registrar fields not merged: %+v", d)
	}
	if d.Created != "2010-03-01T10:00:00Z" || d.Expires != "2027-03-01T10:00:00Z" || d.Updated != "2026-02-01T10:00:00Z" {
		t.Errorf("dates: %+v", d)
	}
	if !reflect.DeepEqual(d.Status, []string{"active"}) || !reflect.DeepEqual(d.Nameservers, []string{"ns1.thin.test"}) {
		t.Errorf("registry fields should win: %+v", d)
	}
	if !strings.Contains(rep.Raw, "Example Registrar") || rep.Warning != "" {
		t.Errorf("raw should include registrar answer; warning=%q", rep.Warning)
	}
}

func TestLookupIP(t *testing.T) {
	srv, _ := rdapServer(t)
	rep, err := testClient(srv).Lookup(context.Background(), "8.8.8.8")
	if err != nil {
		t.Fatal(err)
	}
	want := &IP{Start: "8.8.8.0", End: "8.8.8.255", CIDR: "8.8.8.0/24", Name: "GOGL", Handle: "NET-8-8-8-0-2",
		Country: "US", Org: "Google LLC", RIR: "", Abuse: "network-abuse@google.com", ASN: 15169, ASNName: "GOOGLE"}
	if !reflect.DeepEqual(rep.IP, want) {
		t.Errorf("got  %+v\nwant %+v", rep.IP, want)
	}
	if rep.Kind != KindIP || rep.Domain != nil {
		t.Errorf("bad report %+v", rep)
	}
}

func TestParseIPAndRIR(t *testing.T) {
	ip, err := parseIP(fixture(t, "ip_arin.json"))
	if err != nil {
		t.Fatal(err)
	}
	if ip.Org != "Google LLC" || ip.Abuse != "network-abuse@google.com" || ip.CIDR != "8.8.8.0/24" {
		t.Errorf("parseIP: %+v", ip)
	}
	for host, want := range map[string]string{"rdap.arin.net": "arin", "rdap.db.ripe.net": "ripe", "rdap.apnic.net": "apnic",
		"rdap.lacnic.net": "lacnic", "rdap.afrinic.net": "afrinic", "rdap.example": ""} {
		if got := rirOf(host); got != want {
			t.Errorf("rirOf(%s) = %q", host, got)
		}
	}
}

func TestLookupASN(t *testing.T) {
	srv, _ := rdapServer(t)
	rep, err := testClient(srv).Lookup(context.Background(), "as13335")
	if err != nil {
		t.Fatal(err)
	}
	want := &ASN{Number: 13335, Name: "CLOUDFLARENET", Org: "Cloudflare, Inc."}
	if !reflect.DeepEqual(rep.ASN, want) {
		t.Errorf("got %+v", rep.ASN)
	}
}

func TestReportJSONNonNilSlices(t *testing.T) {
	d, _, _ := parseDomain([]byte(`{"objectClassName":"domain","ldhName":"x.com"}`))
	b, _ := json.Marshal(Report{Kind: KindDomain, Domain: d})
	s := string(b)
	for _, frag := range []string{`"status":[]`, `"nameservers":[]`, `"registrarUrl":""`, `"ip":null`, `"asn":null`} {
		if !strings.Contains(s, frag) {
			t.Errorf("JSON missing %s: %s", frag, s)
		}
	}
}

func TestParseWhoisText(t *testing.T) {
	d := parseWhoisText(string(fixture(t, "verisign.txt")), string(fixture(t, "registrar.txt")))
	want := &Domain{
		Name:         "example.com",
		Handle:       "2336799_DOMAIN_COM-VRSN",
		Status:       []string{"clientDeleteProhibited", "clientTransferProhibited"},
		Registrar:    "Example Registrar, LLC",
		RegistrarURL: "http://www.registrar.test",
		Created:      "1995-08-14T04:00:00Z",
		Updated:      "2026-01-16T18:26:50Z",
		Expires:      "2026-08-13T04:00:00Z",
		Nameservers:  []string{"a.iana-servers.net", "b.iana-servers.net", "c.iana-servers.net"},
		DNSSEC:       true,
		Registrant:   "REDACTED FOR PRIVACY",
	}
	if !reflect.DeepEqual(d, want) {
		t.Errorf("got  %+v\nwant %+v", d, want)
	}
	if got := registrarServer(string(fixture(t, "verisign.txt"))); got != "whois.registrar.test" {
		t.Errorf("registrarServer = %q", got)
	}

	ru := parseWhoisText(string(fixture(t, "ccTLD.txt")))
	if ru.Created != "2003-04-23T00:00:00Z" || ru.Expires != "2027-04-24T00:00:00Z" || ru.Registrar != "RU-CENTER-RU" ||
		!reflect.DeepEqual(ru.Nameservers, []string{"ns1.example.ru", "ns2.example.ru"}) ||
		!reflect.DeepEqual(ru.Status, []string{"REGISTERED"}) || ru.DNSSEC {
		t.Errorf("ccTLD parse: %+v", ru)
	}
}

func TestIANAReferral(t *testing.T) {
	text := "% IANA WHOIS server\nrefer:        whois.tcinet.ru\n\ndomain:       RU\n\nwhois:        whois.tcinet.ru\n"
	if got := ianaReferral(text); got != "whois.tcinet.ru" {
		t.Errorf("ianaReferral = %q", got)
	}
	if got := ianaReferral("domain: ZZ\nstatus: ACTIVE\n"); got != "" {
		t.Errorf("ianaReferral = %q", got)
	}
}

// fakeDialer answers port 43 queries from a map keyed by "host:port".
func fakeDialer(t *testing.T, answers map[string]string) dialFunc {
	return func(_ context.Context, _, addr string) (net.Conn, error) {
		ans, ok := answers[addr]
		if !ok {
			return nil, fmt.Errorf("connection refused: %s", addr)
		}
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			if _, err := bufio.NewReader(server).ReadString('\n'); err != nil {
				return
			}
			server.Write([]byte(strings.ReplaceAll(ans, "\n", "\r\n")))
		}()
		return client, nil
	}
}

func TestWhoisFallback(t *testing.T) {
	srv, _ := rdapServer(t)
	c := testClient(srv)
	c.dial = fakeDialer(t, map[string]string{
		"whois.iana.org:43":       "refer: whois.verisign.test\nwhois: whois.verisign.test\n",
		"whois.verisign.test:43":  string(fixture(t, "verisign.txt")),
		"whois.registrar.test:43": string(fixture(t, "registrar.txt")),
	})
	rep, err := c.Lookup(context.Background(), "example.net") // "net" absent from the test bootstrap
	if err != nil {
		t.Fatal(err)
	}
	if rep.Source != SourceWHOIS || rep.Server != "whois.verisign.test" || rep.Domain.Registrar != "Example Registrar, LLC" {
		t.Errorf("bad report: %+v", rep)
	}
	if !strings.Contains(rep.Raw, "% --- whois.verisign.test ---") || !strings.Contains(rep.Raw, "% --- whois.registrar.test ---") {
		t.Errorf("raw missing separators: %s", rep.Raw)
	}
	if rep.Warning != "" {
		t.Errorf("unexpected warning %q", rep.Warning)
	}

	c.dial = fakeDialer(t, map[string]string{"whois.iana.org:43": "domain: ZZ\n"})
	if _, err := c.Lookup(context.Background(), "example.zz"); err == nil {
		t.Error("expected error when no RDAP nor WHOIS server")
	}

	c.dial = fakeDialer(t, map[string]string{
		"whois.iana.org:43": "whois: whois.nic.xx\n",
		"whois.nic.xx:43":   "Some free text without fields\n",
	})
	rep, err = c.Lookup(context.Background(), "example.xx")
	if err != nil || !strings.Contains(rep.Warning, "champs non reconnus") {
		t.Errorf("expected warning, got %q, %v", rep.Warning, err)
	}
}

func TestCymruParsing(t *testing.T) {
	o, err := parseCymruOrigin(`"13335 | 1.1.1.0/24 | AU | apnic | 2011-08-11"`)
	if err != nil || o.asn != 13335 || o.prefix != "1.1.1.0/24" || o.country != "AU" || o.rir != "apnic" {
		t.Errorf("parseCymruOrigin = %+v, %v", o, err)
	}
	o, err = parseCymruOrigin("15169 36040 | 8.8.8.0/24 | US | arin |")
	if err != nil || o.asn != 15169 {
		t.Errorf("multi-ASN origin = %+v, %v", o, err)
	}
	if _, err := parseCymruOrigin("garbage"); err == nil {
		t.Error("expected error")
	}
	name, err := parseCymruASName("13335 | US | arin | 2010-07-14 | CLOUDFLARENET, US")
	if err != nil || name != "CLOUDFLARENET" {
		t.Errorf("parseCymruASName = %q, %v", name, err)
	}
	if got := cymruOriginName(netip.MustParseAddr("1.2.3.4")); got != "4.3.2.1.origin.asn.cymru.com" {
		t.Errorf("v4 name = %s", got)
	}
	got := cymruOriginName(netip.MustParseAddr("2001:db8::1"))
	if !strings.HasPrefix(got, "1.0.0.0.") || !strings.HasSuffix(got, "8.b.d.0.1.0.0.2.origin6.asn.cymru.com") {
		t.Errorf("v6 name = %s", got)
	}
}

func TestOriginASN(t *testing.T) {
	old := originTXT
	t.Cleanup(func() { originTXT = old })
	originTXT = func(_ context.Context, name string) ([]string, error) {
		switch name {
		case "1.1.1.1.origin.asn.cymru.com":
			return []string{"13335 | 1.1.0.0/16 | AU | apnic | 2011-08-11", "13335 | 1.1.1.0/24 | AU | apnic | 2011-08-11"}, nil
		case "AS13335.asn.cymru.com":
			return []string{"13335 | US | arin | 2010-07-14 | CLOUDFLARENET, US"}, nil
		case "9.9.9.9.origin.asn.cymru.com":
			return []string{"19281 | 9.9.9.0/24 | US | arin | 2017-09-13"}, nil
		}
		return nil, errors.New("nxdomain")
	}
	asn, name, prefix, cc, rir, err := OriginASN(context.Background(), netip.MustParseAddr("1.1.1.1"))
	if err != nil || asn != 13335 || name != "CLOUDFLARENET" || prefix != "1.1.1.0/24" || cc != "AU" || rir != "apnic" {
		t.Errorf("OriginASN = %d %q %q %q %q %v", asn, name, prefix, cc, rir, err)
	}
	// AS name lookup failing is not an error.
	asn, name, _, _, _, err = OriginASN(context.Background(), netip.MustParseAddr("9.9.9.9"))
	if err != nil || asn != 19281 || name != "" {
		t.Errorf("OriginASN without name = %d %q %v", asn, name, err)
	}
	if asn, _, _, _, _, err := OriginASN(context.Background(), netip.MustParseAddr("192.0.2.1")); err == nil || asn != 0 {
		t.Errorf("unknown IP = %d, %v", asn, err)
	}
}

func TestDetectKindAndASInfo(t *testing.T) {
	for in, want := range map[string][2]string{
		"8.8.8.8": {KindIP, "8.8.8.8"}, "[2001:DB8::1]": {KindIP, "2001:db8::1"}, "as13335": {KindASN, "AS13335"},
		"64512": {KindASN, "AS64512"}, "Example.COM.": {KindDomain, "example.com"},
	} {
		k, n, err := DetectKind(in)
		if err != nil || k != want[0] || n != want[1] {
			t.Errorf("DetectKind(%q) = %q %q %v", in, k, n, err)
		}
	}
	if _, _, err := DetectKind("localhost"); err == nil {
		t.Error("expected error")
	}
	old := originTXT
	t.Cleanup(func() { originTXT = old })
	originTXT = func(_ context.Context, name string) ([]string, error) {
		if name == "AS13335.asn.cymru.com" {
			return []string{"13335 | US | arin | 2010-07-14 | CLOUDFLARENET, US"}, nil
		}
		return nil, errors.New("nxdomain")
	}
	name, cc, rir, err := ASInfo(context.Background(), 13335)
	if err != nil || name != "CLOUDFLARENET" || cc != "US" || rir != "arin" {
		t.Errorf("ASInfo = %q %q %q %v", name, cc, rir, err)
	}
	if _, _, _, err := ASInfo(context.Background(), 1); err == nil {
		t.Error("expected error")
	}
}
