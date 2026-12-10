package ports

import (
	"context"
	"net"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"NetKit/internal/core"
)

func TestParsePortSpec(t *testing.T) {
	got, err := ParsePortSpec("courants")
	if err != nil || !slices.Equal(got, CommonPorts) {
		t.Fatalf("courants: %v %v", got, err)
	}
	got, err = ParsePortSpec(" 443, 22,80-82 ,22,81, COURANTS")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.IsSorted(got) || len(slices.Compact(slices.Clone(got))) != len(got) {
		t.Fatalf("not sorted unique: %v", got)
	}
	for _, p := range []int{22, 80, 81, 82, 443, 27017} {
		if !slices.Contains(got, p) {
			t.Fatalf("missing %d in %v", p, got)
		}
	}
	if got, err := ParsePortSpec("1,65535"); err != nil || !slices.Equal(got, []int{1, 65535}) {
		t.Fatalf("bounds: %v %v", got, err)
	}
	if got, err := ParsePortSpec("1-1024"); err != nil || len(got) != 1024 {
		t.Fatalf("1-1024: %d %v", len(got), err)
	}
	for _, bad := range []string{"", " , ", "0", "65536", "abc", "10-5", "1-", "-3", "1-1025", "1-1024,2000", "1-600,1000-1500"} {
		if _, err := ParsePortSpec(bad); err == nil {
			t.Errorf("%q: expected error", bad)
		}
	}
}

func TestServiceName(t *testing.T) {
	for p, want := range map[int]string{22: "ssh", 443: "https", 3306: "mysql", 5432: "postgresql", 1: ""} {
		if got := ServiceName(p); got != want {
			t.Errorf("%d: %q want %q", p, got, want)
		}
	}
	if len(services) < 90 {
		t.Errorf("only %d services", len(services))
	}
}

func TestCIDRInfo(t *testing.T) {
	cases := []struct {
		in   string
		want Info
	}{
		{"10.0.0.0/8", Info{CIDR: "10.0.0.0/8", Version: 4, Prefix: 8, Address: "10.0.0.0", Network: "10.0.0.0",
			Broadcast: "10.255.255.255", FirstHost: "10.0.0.1", LastHost: "10.255.255.254", Hosts: "16777214",
			Netmask: "255.0.0.0", Wildcard: "0.255.255.255", NetmaskBinary: "11111111.00000000.00000000.00000000",
			Class: "A", Scope: "privé"}},
		{"192.168.1.10/24", Info{CIDR: "192.168.1.0/24", Version: 4, Prefix: 24, Address: "192.168.1.10",
			Network: "192.168.1.0", Broadcast: "192.168.1.255", FirstHost: "192.168.1.1", LastHost: "192.168.1.254",
			Hosts: "254", Netmask: "255.255.255.0", Wildcard: "0.0.0.255",
			NetmaskBinary: "11111111.11111111.11111111.00000000", Class: "C", Scope: "privé"}},
		{"192.168.1.10 255.255.255.0", Info{CIDR: "192.168.1.0/24", Version: 4, Prefix: 24, Address: "192.168.1.10",
			Network: "192.168.1.0", Broadcast: "192.168.1.255", FirstHost: "192.168.1.1", LastHost: "192.168.1.254",
			Hosts: "254", Netmask: "255.255.255.0", Wildcard: "0.0.0.255",
			NetmaskBinary: "11111111.11111111.11111111.00000000", Class: "C", Scope: "privé"}},
		{"203.0.113.5", Info{CIDR: "203.0.113.5/32", Version: 4, Prefix: 32, Address: "203.0.113.5",
			Network: "203.0.113.5", Broadcast: "203.0.113.5", FirstHost: "203.0.113.5", LastHost: "203.0.113.5",
			Hosts: "1", Netmask: "255.255.255.255", Wildcard: "0.0.0.0",
			NetmaskBinary: "11111111.11111111.11111111.11111111", Class: "C", Scope: "documentation"}},
		{"10.0.0.0/31", Info{CIDR: "10.0.0.0/31", Version: 4, Prefix: 31, Address: "10.0.0.0", Network: "10.0.0.0",
			Broadcast: "10.0.0.1", FirstHost: "10.0.0.0", LastHost: "10.0.0.1", Hosts: "2", Netmask: "255.255.255.254",
			Wildcard: "0.0.0.1", NetmaskBinary: "11111111.11111111.11111111.11111110", Class: "A", Scope: "privé"}},
		{"2001:db8::/32", Info{CIDR: "2001:db8::/32", Version: 6, Prefix: 32, Address: "2001:db8::",
			Network: "2001:db8::", FirstHost: "2001:db8::", LastHost: "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff",
			Hosts: "79228162514264337593543950336", Netmask: "ffff:ffff:0000:0000:0000:0000:0000:0000",
			Scope: "documentation"}},
	}
	for _, c := range cases {
		got, err := CIDRInfo(c.in)
		if err != nil {
			t.Fatalf("%s: %v", c.in, err)
		}
		c.want.Input = c.in
		if got != c.want {
			t.Errorf("%s:\n got  %+v\n want %+v", c.in, got, c.want)
		}
	}

	scopes := []struct{ in, scope, class string }{
		{"127.0.0.1/8", "bouclage", "A"},
		{"169.254.1.1/16", "lien local", "B"},
		{"100.64.0.1/10", "partagé", "A"},
		{"224.0.0.1", "multicast", "D"},
		{"240.0.0.1", "réservé", "E"},
		{"8.8.8.8", "public", "A"},
		{"172.20.0.1/12", "privé", "B"},
		{"fe80::1", "lien local", ""},
		{"fd00::1/8", "privé", ""},
		{"::1", "bouclage", ""},
		{"ff02::1", "multicast", ""},
		{"2606:4700::1111", "public", ""},
	}
	for _, c := range scopes {
		got, err := CIDRInfo(c.in)
		if err != nil {
			t.Fatalf("%s: %v", c.in, err)
		}
		if got.Scope != c.scope || got.Class != c.class {
			t.Errorf("%s: scope %q class %q, want %q %q", c.in, got.Scope, got.Class, c.scope, c.class)
		}
	}

	v6, _ := CIDRInfo("fe80::1")
	if v6.Prefix != 128 || v6.Hosts != "1" || v6.Broadcast != "" || v6.Wildcard != "" || v6.NetmaskBinary != "" ||
		v6.FirstHost != "fe80::1" || v6.LastHost != "fe80::1" {
		t.Errorf("fe80::1 /128: %+v", v6)
	}

	for _, bad := range []string{"", "300.1.1.1", "10.0.0.0/33", "10.0.0.0/", "10.0.0.1 255.0.255.0", "::1/129", "a b c", "2001:db8:: 255.255.0.0"} {
		if _, err := CIDRInfo(bad); err == nil {
			t.Errorf("%q: expected error", bad)
		}
	}
}

func TestCIDRSplit(t *testing.T) {
	got, err := CIDRSplit("10.0.0.0/24", 26)
	want := []string{"10.0.0.0/26", "10.0.0.64/26", "10.0.0.128/26", "10.0.0.192/26"}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("got %v %v", got, err)
	}
	got, err = CIDRSplit("2001:db8::/32", 34)
	if err != nil || !slices.Equal(got, []string{"2001:db8::/34", "2001:db8:4000::/34", "2001:db8:8000::/34", "2001:db8:c000::/34"}) {
		t.Fatalf("v6: %v %v", got, err)
	}
	if got, err := CIDRSplit("10.0.0.0/8", 18); err != nil || len(got) != 1024 || got[1023] != "10.255.192.0/18" {
		t.Fatalf("1024: %d %v", len(got), err)
	}
	if _, err := CIDRSplit("10.0.0.0/8", 19); err == nil || err.Error() != "trop de sous-réseaux (max 1024)" {
		t.Fatalf("too many: %v", err)
	}
	for _, p := range []int{24, 20, 33} {
		if _, err := CIDRSplit("10.0.0.0/24", p); err == nil {
			t.Errorf("/%d: expected error", p)
		}
	}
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

func TestScanLocal(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	openPort := ln.Addr().(*net.TCPAddr).Port

	tmp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := tmp.Addr().(*net.TCPAddr).Port
	tmp.Close()

	rec := &recorder{}
	s := NewScanner(rec)
	spec := strconv.Itoa(closedPort) + "," + strconv.Itoa(openPort)
	rep, err := s.Scan(context.Background(), "a", "127.0.0.1", spec, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if rep.IP != "127.0.0.1" || rep.Total != 2 || rep.Done != 2 || rep.Open != 1 || rep.Closed != 1 || rep.Cancelled {
		t.Fatalf("report: %+v", rep)
	}
	if !slices.IsSortedFunc(rep.Results, func(a, b PortResult) int { return a.Port - b.Port }) {
		t.Fatalf("unsorted: %+v", rep.Results)
	}
	for _, r := range rep.Results {
		want := StateClosed
		if r.Port == openPort {
			want = StateOpen
		}
		if r.State != want {
			t.Errorf("port %d: %s want %s", r.Port, r.State, want)
		}
	}
	if len(rec.events) != 2 || rec.events[1].Done != 2 || rec.events[0].ScanID != "a" || rec.events[0].Total != 2 {
		t.Fatalf("events: %+v", rec.events)
	}

	if _, err := s.Scan(context.Background(), "b", "127.0.0.1", "0", 0); err == nil {
		t.Fatal("invalid spec accepted")
	}
	if len(s.active) != 0 {
		t.Fatal("scan left registered")
	}
}

func TestScanCancelAndDuplicate(t *testing.T) {
	// Loopback answers fast, so the scan may finish before Cancel lands: the
	// assertions only require a consistent report and a prompt return.
	s := NewScanner(core.EmitterFunc(func(string, any) {}))
	started := make(chan struct{})
	var (
		rep  ScanReport
		err  error
		done = make(chan struct{})
	)
	go func() {
		defer close(done)
		close(started)
		rep, err = s.Scan(context.Background(), "x", "127.0.0.1", "1-1024", 5000)
	}()
	<-started
	// Wait until registered, then check the duplicate id and cancel.
	deadline := time.Now().Add(2 * time.Second)
	for {
		s.mu.Lock()
		_, ok := s.active["x"]
		s.mu.Unlock()
		if ok || time.Now().After(deadline) {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if _, dupErr := s.Scan(context.Background(), "x", "127.0.0.1", "80", 0); dupErr == nil || dupErr.Error() != "un scan porte déjà cet identifiant" {
		// The first scan may already have finished on a very fast loopback.
		s.mu.Lock()
		still := s.active["x"] != nil
		s.mu.Unlock()
		if still {
			t.Fatalf("duplicate id: %v", dupErr)
		}
	}
	s.Cancel("x")
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("scan did not return after cancel")
	}
	if err != nil {
		t.Fatal(err)
	}
	if rep.Done > rep.Total || len(rep.Results) != rep.Done || rep.Results == nil {
		t.Fatalf("report: done %d total %d results %d", rep.Done, rep.Total, len(rep.Results))
	}
	if rep.Cancelled != (rep.Done < rep.Total) {
		t.Fatalf("cancelled %v with done %d/%d", rep.Cancelled, rep.Done, rep.Total)
	}
}

func TestScanCancelledContext(t *testing.T) {
	s := NewScanner(nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rep, err := s.Scan(ctx, "c", "127.0.0.1", "1-300", 200)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Cancelled || rep.Done >= rep.Total || rep.Results == nil {
		t.Fatalf("report: %+v", rep)
	}
}
