package httpcheck

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const testUA = "NetKit/test"

func TestRedirectChain(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/1", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/2", http.StatusFound) })
	mux.HandleFunc("/2", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/3", http.StatusMovedPermanently)
	})
	mux.HandleFunc("/3", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/final", http.StatusTemporaryRedirect)
	})
	mux.HandleFunc("/final", func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("User-Agent"); got != testUA {
			t.Errorf("User-Agent = %q", got)
		}
		h := w.Header()
		h.Set("Content-Type", "text/html; charset=utf-8")
		h.Set("Strict-Transport-Security", "max-age=63072000")
		h.Set("Content-Security-Policy-Report-Only", "default-src 'self'")
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Content-Type-Options", "nosniff")
		_, _ = w.Write([]byte("<html><head><TITLE>\n  Hello   &amp; welcome &lt;3\n</TITLE></head></html>"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	rep, err := Inspect(context.Background(), srv.URL+"/1", Options{FollowRedirects: true}, testUA)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Error != "" {
		t.Fatalf("error: %s", rep.Error)
	}
	if len(rep.Hops) != 4 {
		t.Fatalf("hops = %d, want 4", len(rep.Hops))
	}
	wantStatus := []int{302, 301, 307, 200}
	for i, h := range rep.Hops {
		if h.Status != wantStatus[i] {
			t.Errorf("hop %d status = %d, want %d", i, h.Status, wantStatus[i])
		}
		if h.IP != "127.0.0.1" {
			t.Errorf("hop %d ip = %q", i, h.IP)
		}
		if h.Protocol != "HTTP/1.1" || h.TLS {
			t.Errorf("hop %d protocol = %q tls = %v", i, h.Protocol, h.TLS)
		}
		if (i < 3) != h.Redirect {
			t.Errorf("hop %d redirect = %v", i, h.Redirect)
		}
	}
	if rep.Hops[0].Location != srv.URL+"/2" {
		t.Errorf("location = %q", rep.Hops[0].Location)
	}
	if rep.FinalURL != srv.URL+"/final" {
		t.Errorf("finalUrl = %q", rep.FinalURL)
	}
	final := rep.Hops[3]
	if final.Title != "Hello & welcome <3" {
		t.Errorf("title = %q", final.Title)
	}
	if final.StatusText != "OK" {
		t.Errorf("statusText = %q", final.StatusText)
	}
	if rep.Security.Score != 4 {
		t.Errorf("score = %d, want 4", rep.Security.Score)
	}
	if rep.Security.CSP != "default-src 'self' (report-only)" {
		t.Errorf("csp = %q", rep.Security.CSP)
	}
	if rep.RedirectLoop || rep.TooManyRedirects {
		t.Error("unexpected loop / too many flags")
	}
}

func TestNoFollow(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/next", http.StatusMovedPermanently)
	}))
	defer srv.Close()
	rep, err := Inspect(context.Background(), srv.URL+"/start", Options{}, testUA)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Hops) != 1 || !rep.Hops[0].Redirect || rep.Hops[0].Location != srv.URL+"/next" {
		t.Fatalf("hops = %+v", rep.Hops)
	}
	if rep.FinalURL != srv.URL+"/start" {
		t.Errorf("finalUrl = %q", rep.FinalURL)
	}
}

func TestRedirectLoop(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/a", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/b", http.StatusFound) })
	mux.HandleFunc("/b", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/a", http.StatusFound) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	rep, err := Inspect(context.Background(), srv.URL+"/a", Options{FollowRedirects: true}, testUA)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.RedirectLoop || rep.TooManyRedirects || len(rep.Hops) != 2 {
		t.Fatalf("loop=%v tooMany=%v hops=%d", rep.RedirectLoop, rep.TooManyRedirects, len(rep.Hops))
	}
}

func TestTooManyRedirects(t *testing.T) {
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n++
		http.Redirect(w, r, "/r"+strings.Repeat("x", n), http.StatusFound)
	}))
	defer srv.Close()
	rep, err := Inspect(context.Background(), srv.URL+"/r", Options{FollowRedirects: true, MaxRedirects: 2}, testUA)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.TooManyRedirects || rep.RedirectLoop || len(rep.Hops) != 3 {
		t.Fatalf("tooMany=%v loop=%v hops=%d", rep.TooManyRedirects, rep.RedirectLoop, len(rep.Hops))
	}
}

func TestHead405(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodHead {
			t.Errorf("method = %s", r.Method)
		}
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusMethodNotAllowed)
	}))
	defer srv.Close()
	rep, err := Inspect(context.Background(), srv.URL, Options{Method: "head"}, testUA)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Hops) != 1 || rep.Hops[0].Status != 405 || rep.Hops[0].Title != "" || rep.Error != "" {
		t.Fatalf("report = %+v", rep)
	}
}

func TestConnectionRefused(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	rep, err := Inspect(context.Background(), "http://"+addr+"/", Options{}, testUA)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Hops == nil || len(rep.Hops) != 0 {
		t.Fatalf("hops = %#v", rep.Hops)
	}
	if !strings.HasPrefix(rep.Error, "saut 1 : connexion impossible") {
		t.Fatalf("error = %q", rep.Error)
	}
	if rep.Security.Score != 0 || rep.FinalURL != "" {
		t.Errorf("unexpected report %+v", rep)
	}
}

func TestInvalidURL(t *testing.T) {
	for _, in := range []string{"", "   ", "ftp://example.com", "http://", "https://exa mple.com", "http://host:99999/"} {
		if _, err := Inspect(context.Background(), in, Options{}, testUA); err == nil {
			t.Errorf("%q: expected error", in)
		}
	}
	if _, err := Inspect(context.Background(), "example.com", Options{Method: "POST"}, testUA); err == nil {
		t.Error("POST: expected error")
	}
}

func TestMissingSchemeHTTPS(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "https://")
	rep, err := Inspect(context.Background(), host+"/p", Options{InsecureTLS: true}, testUA)
	if err != nil {
		t.Fatal(err)
	}
	if rep.URL != "https://"+host+"/p" {
		t.Errorf("url = %q", rep.URL)
	}
	if rep.Error != "" || len(rep.Hops) != 1 {
		t.Fatalf("report = %+v", rep)
	}
	h := rep.Hops[0]
	if !h.TLS || h.Protocol != "HTTP/2.0" || h.Status != 204 || h.IP != "127.0.0.1" {
		t.Errorf("hop = %+v", h)
	}

	// Without InsecureTLS the self-signed certificate must fail.
	rep, err = Inspect(context.Background(), host, Options{}, testUA)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Hops) != 0 || rep.Error == "" {
		t.Errorf("expected TLS failure, got %+v", rep)
	}
}

func TestHeadersLowercasedAndJoined(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("X-Multi", "one")
		w.Header().Add("X-Multi", "two")
		w.Header().Set("Server", "test-server")
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("<title>ignored</title>"))
	}))
	defer srv.Close()
	rep, err := Inspect(context.Background(), srv.URL, Options{}, testUA)
	if err != nil {
		t.Fatal(err)
	}
	h := rep.Hops[0]
	if h.Headers["x-multi"] != "one, two" {
		t.Errorf("x-multi = %q", h.Headers["x-multi"])
	}
	for k := range h.Headers {
		if k != strings.ToLower(k) {
			t.Errorf("header key not lowercased: %q", k)
		}
	}
	if h.Server != "test-server" || h.ContentType != "text/plain" || h.ContentLength != 22 || h.Title != "" {
		t.Errorf("hop = %+v", h)
	}
}

func TestBrowserUA(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ua := r.Header.Get("User-Agent"); !strings.Contains(ua, "Chrome/") || !strings.Contains(ua, "Windows") {
			t.Errorf("User-Agent = %q", ua)
		}
		if got := r.Header.Get("Accept"); got != browserAccept {
			t.Errorf("Accept = %q", got)
		}
		if got := r.Header.Get("Accept-Language"); got != browserAcceptLng {
			t.Errorf("Accept-Language = %q", got)
		}
	}))
	defer srv.Close()
	if _, err := Inspect(context.Background(), srv.URL, Options{BrowserUA: true}, testUA); err != nil {
		t.Fatal(err)
	}
}

func TestExtractTitleTruncates(t *testing.T) {
	long := strings.Repeat("é", 300)
	if got := extractTitle([]byte("<title>" + long + "</title>")); len([]rune(got)) != 200 {
		t.Errorf("title runes = %d", len([]rune(got)))
	}
}
