package dnsprop

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"NetKit/internal/core"
)

func res(answers []string, err string) Result {
	if answers == nil {
		answers = []string{}
	}
	return Result{Answers: answers, Error: err}
}

func TestAnswerMatches(t *testing.T) {
	cases := []struct {
		answer, expected string
		qt               uint16
		want             bool
	}{
		{"1.2.3.4", "1.2.3.4", dns.TypeA, true},
		{"1.2.3.4", " 1.2.3.4 ", dns.TypeA, true},
		{"1.2.3.4", "1.2.3.5", dns.TypeA, false},
		{"Target.Example.com", "target.example.com.", dns.TypeCNAME, true},
		{"10 mail.example.com", "10 MAIL.example.com.", dns.TypeMX, true},
		{"10 mail.example.com", "mail.example.com", dns.TypeMX, true},
		{"10 mail.example.com", "other.example.com", dns.TypeMX, false},
		{"v=spf1 -all", `"v=spf1 -all"`, dns.TypeTXT, true},
	}
	for _, c := range cases {
		if got := answerMatches(c.answer, c.expected, c.qt); got != c.want {
			t.Errorf("answerMatches(%q, %q) = %v, want %v", c.answer, c.expected, got, c.want)
		}
	}
}

func TestFinalizeWithExpected(t *testing.T) {
	run := Run{Expected: "1.2.3.4", Results: []Result{
		res([]string{"1.2.3.4"}, ""),
		res([]string{"9.9.9.9", "1.2.3.4"}, ""),
		res([]string{"5.6.7.8"}, ""),
		res(nil, ""),
		res(nil, "délai dépassé"),
	}}
	run = finalize(run, dns.TypeA)
	want := []string{StateMatch, StateMatch, StateMismatch, StateNoData, StateError}
	for i, w := range want {
		if run.Results[i].State != w {
			t.Errorf("result %d: state %q, want %q", i, run.Results[i].State, w)
		}
	}
	if run.UpToDate != 2 || run.Total != 5 || run.Converged {
		t.Errorf("upToDate=%d total=%d converged=%v", run.UpToDate, run.Total, run.Converged)
	}
}

func TestConvergence(t *testing.T) {
	// Errors are ignored: every other resolver matches.
	run := finalize(Run{Expected: "1.2.3.4", Results: []Result{
		res([]string{"1.2.3.4"}, ""),
		res([]string{"1.2.3.4"}, ""),
		res(nil, "délai dépassé"),
	}}, dns.TypeA)
	if !run.Converged {
		t.Error("expected convergence when all non-error results match")
	}
	// A nodata blocks convergence.
	run = finalize(Run{Expected: "1.2.3.4", Results: []Result{
		res([]string{"1.2.3.4"}, ""),
		res(nil, ""),
	}}, dns.TypeA)
	if run.Converged {
		t.Error("nodata must block convergence")
	}
	// Only errors: no convergence.
	run = finalize(Run{Expected: "1.2.3.4", Results: []Result{res(nil, "x"), res(nil, "y")}}, dns.TypeA)
	if run.Converged {
		t.Error("all errors must not converge")
	}
	// No result at all: no convergence.
	if finalize(Run{Expected: "x"}, dns.TypeA).Converged {
		t.Error("empty run must not converge")
	}
}

func TestFinalizeMajority(t *testing.T) {
	run := finalize(Run{Results: []Result{
		res([]string{"1.1.1.1", "2.2.2.2"}, ""),
		res([]string{"2.2.2.2", "1.1.1.1"}, ""), // same set, other order
		res([]string{"3.3.3.3"}, ""),
		res(nil, ""),
		res(nil, "erreur"),
	}}, dns.TypeA)
	want := []string{StateMatch, StateMatch, StateMismatch, StateNoData, StateError}
	for i, w := range want {
		if run.Results[i].State != w {
			t.Errorf("result %d: state %q, want %q", i, run.Results[i].State, w)
		}
	}
	if run.UpToDate != 2 || run.Converged {
		t.Errorf("upToDate=%d converged=%v", run.UpToDate, run.Converged)
	}

	run = finalize(Run{Results: []Result{
		res([]string{"1.1.1.1"}, ""),
		res([]string{"1.1.1.1"}, ""),
		res(nil, "erreur"),
	}}, dns.TypeA)
	if !run.Converged || run.UpToDate != 2 {
		t.Errorf("identical answers must converge: %+v", run)
	}
}

func TestFormatAnswers(t *testing.T) {
	mk := func(s string) dns.RR {
		rr, err := dns.NewRR(s)
		if err != nil {
			t.Fatal(err)
		}
		return rr
	}
	rrs := []dns.RR{
		mk("www.example.com. 300 IN CNAME example.com."),
		mk("example.com. 120 IN A 5.6.7.8"),
		mk("example.com. 60 IN A 1.2.3.4"),
	}
	got, ttl := FormatAnswers(rrs, dns.TypeA)
	if len(got) != 2 || got[0] != "1.2.3.4" || got[1] != "5.6.7.8" || ttl != 60 {
		t.Errorf("A: %v ttl=%d", got, ttl)
	}
	got, _ = FormatAnswers([]dns.RR{mk("example.com. 300 IN MX 10 mail.example.com.")}, dns.TypeMX)
	if got[0] != "10 mail.example.com" {
		t.Errorf("MX: %v", got)
	}
	got, _ = FormatAnswers([]dns.RR{mk(`example.com. 300 IN TXT "v=spf1 " "-all"`)}, dns.TypeTXT)
	if got[0] != "v=spf1 -all" {
		t.Errorf("TXT: %v", got)
	}
	got, _ = FormatAnswers([]dns.RR{mk("example.com. 300 IN SOA ns1.example.com. admin.example.com. 2024010101 7200 3600 1209600 300")}, dns.TypeSOA)
	if got[0] != "ns1.example.com admin.example.com 2024010101 7200 3600 1209600 300" {
		t.Errorf("SOA: %v", got)
	}
}

// fakeExchange answers from a table, without any network access.
func fakeExchange(answers map[string]string) exchangeFunc {
	return func(ctx context.Context, msg *dns.Msg, addr string) (*dns.Msg, time.Duration, error) {
		ip, ok := answers[addr]
		if !ok {
			return nil, 0, errors.New("timeout")
		}
		resp := new(dns.Msg)
		resp.SetReply(msg)
		if ip != "" {
			resp.Answer = append(resp.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: msg.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
				A:   net.ParseIP(ip),
			})
		}
		return resp, time.Millisecond, nil
	}
}

func TestQueryWithFakeExchange(t *testing.T) {
	resolvers := []Resolver{{"a", "10.0.0.1", ""}, {"b", "10.0.0.2", ""}, {"c", "10.0.0.3", ""}, {"d", "10.0.0.4", ""}}
	ex := fakeExchange(map[string]string{"10.0.0.1": "1.2.3.4", "10.0.0.2": "1.2.3.4", "10.0.0.3": ""})
	run := query(context.Background(), ex, "Example.com", "a", "1.2.3.4", resolvers)
	want := []string{StateMatch, StateMatch, StateNoData, StateError}
	for i, w := range want {
		if run.Results[i].State != w {
			t.Errorf("result %d: %q want %q", i, run.Results[i].State, w)
		}
	}
	if run.Type != "A" || run.UpToDate != 2 || run.Total != 4 {
		t.Errorf("run: %+v", run)
	}
	bad := query(context.Background(), ex, "example.com", "SRV", "", resolvers)
	if bad.Results[0].State != StateError || bad.Converged {
		t.Errorf("unsupported type should error: %+v", bad.Results[0])
	}
}

type recorder struct {
	mu     sync.Mutex
	events []string
	notes  []string
}

func (r *recorder) Emit(event string, data any) {
	r.mu.Lock()
	r.events = append(r.events, event)
	r.mu.Unlock()
}

func TestMonitorStopsOnConvergence(t *testing.T) {
	rec := &recorder{}
	passes := 0
	var mu sync.Mutex
	deps := Deps{
		Emit:    rec,
		Changed: func() {},
		Notify: func(title, body string) {
			rec.mu.Lock()
			rec.notes = append(rec.notes, body)
			rec.mu.Unlock()
		},
		Query: func(ctx context.Context) Run {
			mu.Lock()
			passes++
			n := passes
			mu.Unlock()
			r := Run{Expected: "1.2.3.4", Results: []Result{res([]string{"1.2.3.4"}, ""), res([]string{"0.0.0.0"}, "")}}
			if n >= 2 {
				r.Results[1] = res([]string{"1.2.3.4"}, "")
			}
			return finalize(r, dns.TypeA)
		},
	}
	m, err := NewMonitor("id1", "example.com", "A", "1.2.3.4", time.Second, nil, deps)
	if err != nil {
		t.Fatal(err)
	}
	m.interval = 10 * time.Millisecond // speed up the test
	m.Start()
	select {
	case <-m.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("monitor did not stop after convergence")
	}
	info := m.Info()
	if info.Status != "converged" || info.Detail != "2 / 2 résolveurs à jour" {
		t.Errorf("info: %+v", info)
	}
	if passes != 2 {
		t.Errorf("passes = %d, want 2", passes)
	}
	if len(rec.events) != 2 || rec.events[0] != EventRun {
		t.Errorf("events: %v", rec.events)
	}
	if len(rec.notes) != 1 || rec.notes[0] != "Propagation terminée : example.com A" {
		t.Errorf("notifications: %v", rec.notes)
	}
	// Stopping a converged monitor keeps its status.
	m.Stop()
	if m.Info().Status != "converged" {
		t.Error("stop must not override converged")
	}
	if _, ok := m.LastRun(); !ok {
		t.Error("last run missing")
	}
	var _ core.Monitor = m
}

func TestMonitorStop(t *testing.T) {
	deps := Deps{Query: func(ctx context.Context) Run {
		return finalize(Run{Expected: "x", Results: []Result{res([]string{"y"}, "")}}, dns.TypeA)
	}}
	m, err := NewMonitor("id2", "example.com", "A", "x", time.Hour, nil, deps)
	if err != nil {
		t.Fatal(err)
	}
	m.Start()
	m.Stop()
	select {
	case <-m.Done():
	case <-time.After(time.Second):
		t.Fatal("loop still running after Stop")
	}
	if m.Info().Status != "stopped" {
		t.Errorf("status %q", m.Info().Status)
	}
}

func TestNewMonitorValidation(t *testing.T) {
	if _, err := NewMonitor("x", "", "A", "", time.Second, nil, Deps{}); err == nil {
		t.Error("empty domain accepted")
	}
	if _, err := NewMonitor("x", "example.com", "SRV", "", time.Second, nil, Deps{}); err == nil {
		t.Error("unsupported type accepted")
	}
}
