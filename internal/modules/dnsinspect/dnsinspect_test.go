package dnsinspect

import (
	"context"
	"encoding/json"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// fixture is the test zone, one RR per line in master-file syntax.
var fixture = []string{
	`example.test. 300 IN A 192.0.2.1`,
	`example.test. 300 IN AAAA 2001:db8::1`,
	`example.test. 300 IN MX 10 mail.example.test.`,
	`example.test. 300 IN NS ns1.example.test.`,
	`example.test. 300 IN TXT "v=spf1 " "include:_spf.example.test -all"`,
	`example.test. 300 IN SOA ns1.example.test. hostmaster.example.test. 2026121001 7200 3600 1209600 300`,
	`example.test. 300 IN CAA 0 issue "letsencrypt.org"`,
	`example.test. 300 IN DNSKEY 257 3 13 mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ==`,
	`_dmarc.example.test. 300 IN TXT "v=DMARC1; p=none"`,
	`www.example.test. 60 IN CNAME example.test.`,
	`1.2.0.192.in-addr.arpa. 300 IN PTR host.example.test.`,
	`bare.test. 300 IN A 198.51.100.7`,
	`flaky.test. 300 IN A 198.51.100.8`,
}

type zone map[string][]dns.RR // key: lowercased owner name

func loadZone(t *testing.T) zone {
	t.Helper()
	z := zone{}
	for _, s := range fixture {
		rr, err := dns.NewRR(s)
		if err != nil {
			t.Fatalf("fixture %q: %v", s, err)
		}
		n := strings.ToLower(rr.Header().Name)
		z[n] = append(z[n], rr)
	}
	return z
}

func (z zone) handle(w dns.ResponseWriter, req *dns.Msg) {
	q := req.Question[0]
	name := strings.ToLower(q.Name)
	// flaky.test: CAA answers SERVFAIL, TXT never answers (timeout).
	if name == "flaky.test." {
		switch q.Qtype {
		case dns.TypeTXT:
			return
		case dns.TypeCAA:
			m := new(dns.Msg)
			m.SetRcode(req, dns.RcodeServerFailure)
			_ = w.WriteMsg(m)
			return
		}
	}
	m := new(dns.Msg)
	m.SetReply(req)
	exists := false
	for hops := 0; hops < 8; hops++ {
		rrs, ok := z[name]
		if !ok {
			break
		}
		exists = true
		var next string
		for _, rr := range rrs {
			if rr.Header().Rrtype == q.Qtype {
				m.Answer = append(m.Answer, rr)
			} else if c, isC := rr.(*dns.CNAME); isC {
				m.Answer = append(m.Answer, rr)
				next = strings.ToLower(c.Target)
			}
		}
		if next == "" || q.Qtype == dns.TypeCNAME {
			break
		}
		name = next
	}
	if !exists && !strings.HasSuffix(name, ".arpa.") {
		m.Rcode = dns.RcodeNameError
	}
	_ = w.WriteMsg(m)
}

func startServer(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(loadZone(t).handle), NotifyStartedFunc: func() { close(started) }}
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String()
}

func shortTimeout(t *testing.T) {
	old := queryTimeout
	queryTimeout = 300 * time.Millisecond
	t.Cleanup(func() { queryTimeout = old })
}

func byType(t *testing.T, rep Report, typ string) TypeResult {
	t.Helper()
	for _, r := range rep.Results {
		if r.Type == typ {
			return r
		}
	}
	t.Fatalf("no result for %s", typ)
	return TypeResult{}
}

func TestInspectFullZone(t *testing.T) {
	addr := startServer(t)
	rep, err := Inspect(context.Background(), "Example.TEST.", addr)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Domain != "example.test" || rep.ResolverAddr != addr {
		t.Errorf("domain=%q resolver=%q", rep.Domain, rep.ResolverAddr)
	}
	var order []string
	for _, r := range rep.Results {
		order = append(order, r.Type)
	}
	if got := strings.Join(order, ","); got != "A,AAAA,CNAME,MX,NS,TXT,SOA,CAA,DMARC" {
		t.Errorf("order = %s", got)
	}
	want := map[string]Record{
		"A":     {Type: "A", Name: "example.test", TTL: 300, Value: "192.0.2.1"},
		"AAAA":  {Type: "AAAA", Name: "example.test", TTL: 300, Value: "2001:db8::1"},
		"MX":    {Type: "MX", Name: "example.test", TTL: 300, Value: "mail.example.test.", Priority: 10},
		"NS":    {Type: "NS", Name: "example.test", TTL: 300, Value: "ns1.example.test."},
		"TXT":   {Type: "TXT", Name: "example.test", TTL: 300, Value: `"v=spf1 include:_spf.example.test -all"`},
		"SOA":   {Type: "SOA", Name: "example.test", TTL: 300, Value: "ns1.example.test. hostmaster.example.test. 2026121001 7200 3600 1209600 300"},
		"CAA":   {Type: "CAA", Name: "example.test", TTL: 300, Value: `0 issue "letsencrypt.org"`},
		"DMARC": {Type: "TXT", Name: "_dmarc.example.test", TTL: 300, Value: `"v=DMARC1; p=none"`},
	}
	for typ, w := range want {
		r := byType(t, rep, typ)
		if r.Status != StatusOK || len(r.Records) != 1 || r.Records[0] != w {
			t.Errorf("%s: status=%s records=%+v, want %+v", typ, r.Status, r.Records, w)
		}
	}
	if r := byType(t, rep, "DMARC"); r.Name != "_dmarc.example.test" {
		t.Errorf("DMARC name = %q", r.Name)
	}
	if r := byType(t, rep, "CNAME"); r.Status != StatusNoData || r.Records == nil || r.Error != "" {
		t.Errorf("CNAME: %+v", r)
	}
	if !rep.DNSSEC {
		t.Error("dnssec should be true")
	}
	if len(rep.PTR) != 1 || rep.PTR["192.0.2.1"] != "host.example.test." {
		t.Errorf("ptr = %v", rep.PTR)
	}
}

func TestInspectAliasAndNoDNSSEC(t *testing.T) {
	addr := startServer(t)
	rep, err := Inspect(context.Background(), "www.example.test", addr)
	if err != nil {
		t.Fatal(err)
	}
	a := byType(t, rep, "A")
	if a.Status != StatusOK || len(a.Records) != 2 ||
		a.Records[0] != (Record{Type: "CNAME", Name: "www.example.test", TTL: 60, Value: "example.test."}) ||
		a.Records[1] != (Record{Type: "A", Name: "example.test", TTL: 300, Value: "192.0.2.1"}) {
		t.Errorf("A via alias: %+v", a.Records)
	}
	c := byType(t, rep, "CNAME")
	if c.Status != StatusOK || len(c.Records) != 1 || c.Records[0].Value != "example.test." {
		t.Errorf("CNAME: %+v", c)
	}
	// MX follows the alias in the test server but only the MX is kept.
	if mx := byType(t, rep, "MX"); len(mx.Records) != 1 || mx.Records[0].Type != "MX" {
		t.Errorf("MX: %+v", mx.Records)
	}

	rep, err = Inspect(context.Background(), "bare.test", addr)
	if err != nil {
		t.Fatal(err)
	}
	if rep.DNSSEC {
		t.Error("dnssec should be false")
	}
	if len(rep.PTR) != 0 || rep.PTR == nil {
		t.Errorf("ptr = %#v, want empty non-nil map", rep.PTR)
	}
	if r := byType(t, rep, "MX"); r.Status != StatusNoData {
		t.Errorf("MX status = %s", r.Status)
	}
	if r := byType(t, rep, "DMARC"); r.Status != StatusNXDomain {
		t.Errorf("DMARC status = %s", r.Status)
	}
}

func TestInspectNXDomain(t *testing.T) {
	addr := startServer(t)
	rep, err := Inspect(context.Background(), "missing.example.test", addr)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rep.Results {
		if r.Status != StatusNXDomain || r.Records == nil {
			t.Errorf("%s: status=%s records=%v", r.Type, r.Status, r.Records)
		}
	}
	b, _ := json.Marshal(rep)
	s := string(b)
	if strings.Contains(s, "null") || !strings.Contains(s, `"records":[]`) || !strings.Contains(s, `"ptr":{}`) {
		t.Errorf("json: %s", s)
	}
}

func TestInspectPerTypeErrors(t *testing.T) {
	shortTimeout(t)
	addr := startServer(t)
	rep, err := Inspect(context.Background(), "flaky.test", addr)
	if err != nil {
		t.Fatal(err)
	}
	if r := byType(t, rep, "A"); r.Status != StatusOK {
		t.Errorf("A status = %s", r.Status)
	}
	if r := byType(t, rep, "CAA"); r.Status != StatusError || !strings.Contains(r.Error, "SERVFAIL") {
		t.Errorf("CAA: %+v", r)
	}
	if r := byType(t, rep, "TXT"); r.Status != StatusError || r.Error != "délai dépassé (0.3 s)" || r.Records == nil {
		t.Errorf("TXT: %+v", r)
	}
}

func TestInspectUnreachable(t *testing.T) {
	shortTimeout(t)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := pc.LocalAddr().String()
	_ = pc.Close()
	if _, err := Inspect(context.Background(), "example.test", addr); err == nil {
		t.Error("expected a total failure error")
	}
}

func TestInspectInvalidInput(t *testing.T) {
	if _, err := Inspect(context.Background(), "  ", ""); err == nil {
		t.Error("empty domain should fail")
	}
	if _, err := Inspect(context.Background(), "bad..name", ""); err == nil {
		t.Error("invalid domain should fail")
	}
	if _, err := Inspect(context.Background(), "example.test", "not-an-ip"); err == nil {
		t.Error("invalid resolver should fail")
	}
}

func TestResolverHostPort(t *testing.T) {
	cases := map[string]string{
		"":                 "1.1.1.1:53",
		"8.8.8.8":          "8.8.8.8:53",
		" 9.9.9.9:53 ":     "9.9.9.9:53",
		"127.0.0.1:5353":   "127.0.0.1:5353",
		"2606:4700::1111":  "[2606:4700::1111]:53",
		"[2001:db8::1]:53": "[2001:db8::1]:53",
	}
	for in, want := range cases {
		got, err := resolverHostPort(in)
		if err != nil || got != want {
			t.Errorf("resolverHostPort(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
}

func TestFormatRdata(t *testing.T) {
	cases := map[string]string{
		`x. IN TXT "a" "b c"`:              `"ab c"`,
		`x. IN MX 5 mx.x.`:                 `mx.x.`,
		`x. IN CAA 128 iodef "mailto:a@x"`: `128 iodef "mailto:a@x"`,
		`x. IN PTR host.x.`:                `host.x.`,
		`x. IN SOA a. b. 1 2 3 4 5`:        `a. b. 1 2 3 4 5`,
		`x. IN CNAME y.`:                   `y.`,
		`x. IN AAAA 2001:0db8:0:0:0:0:0:1`: `2001:db8::1`,
	}
	for in, want := range cases {
		rr, err := dns.NewRR(in)
		if err != nil {
			t.Fatal(err)
		}
		if got := FormatRdata(rr); got != want {
			t.Errorf("FormatRdata(%q) = %q, want %q", in, got, want)
		}
	}
}
