// Package httpcheck follows an HTTP redirect chain hop by hop and reports each
// response (status, remote IP, protocol, timing, headers, HTML title) plus the
// security headers of the final response.
package httpcheck

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	hopTimeout     = 10 * time.Second
	totalTimeout   = 30 * time.Second
	maxBodyBytes   = 64 << 10
	maxTitleRunes  = 200
	defaultMaxRedi = 10
	maxMaxRedi     = 20

	browserUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	browserAccept    = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
	browserAcceptLng = "fr-FR,fr;q=0.9,en;q=0.8"
)

// Options controls how Inspect fetches the URL.
type Options struct {
	Method          string `json:"method"`          // "GET" | "HEAD"; empty means GET
	FollowRedirects bool   `json:"followRedirects"` // follow 3xx Location headers
	MaxRedirects    int    `json:"maxRedirects"`    // 1..20, 0 means 10
	BrowserUA       bool   `json:"browserUA"`       // present as a generic browser
	InsecureTLS     bool   `json:"insecureTLS"`     // skip certificate verification
}

// Hop is one request/response in the chain.
type Hop struct {
	URL           string            `json:"url"`
	IP            string            `json:"ip"`
	Status        int               `json:"status"`
	StatusText    string            `json:"statusText"`
	Protocol      string            `json:"protocol"`
	TLS           bool              `json:"tls"`
	Location      string            `json:"location"`
	Redirect      bool              `json:"redirect"`
	RttMs         float64           `json:"rttMs"`
	Headers       map[string]string `json:"headers"`
	Server        string            `json:"server"`
	ContentType   string            `json:"contentType"`
	ContentLength int64             `json:"contentLength"`
	Title         string            `json:"title"`
}

// SecurityHeaders holds the raw values of common security headers of the
// final response; Score counts the non-empty ones (0 to 6).
type SecurityHeaders struct {
	HSTS                string `json:"hsts"`
	CSP                 string `json:"csp"`
	XFrameOptions       string `json:"xFrameOptions"`
	XContentTypeOptions string `json:"xContentTypeOptions"`
	ReferrerPolicy      string `json:"referrerPolicy"`
	PermissionsPolicy   string `json:"permissionsPolicy"`
	Score               int    `json:"score"`
}

// Report is the result of Inspect.
type Report struct {
	At               time.Time       `json:"at"`
	URL              string          `json:"url"`
	FinalURL         string          `json:"finalUrl"`
	Hops             []Hop           `json:"hops"`
	TotalMs          float64         `json:"totalMs"`
	RedirectLoop     bool            `json:"redirectLoop"`
	TooManyRedirects bool            `json:"tooManyRedirects"`
	Security         SecurityHeaders `json:"security"`
	Error            string          `json:"error"`
}

// Inspect fetches rawURL (https:// is added when no scheme is given) and,
// when asked, follows its redirects manually. A Go error is returned only for
// invalid input; network failures end up in Report.Error with the successful
// hops kept.
func Inspect(ctx context.Context, rawURL string, opts Options, userAgent string) (Report, error) {
	start := time.Now()
	u, err := normalizeURL(rawURL)
	if err != nil {
		return Report{}, err
	}
	method := strings.ToUpper(strings.TrimSpace(opts.Method))
	if method == "" {
		method = http.MethodGet
	}
	if method != http.MethodGet && method != http.MethodHead {
		return Report{}, fmt.Errorf("méthode non prise en charge : %s", opts.Method)
	}
	maxRedirects := opts.MaxRedirects
	if maxRedirects <= 0 {
		maxRedirects = defaultMaxRedi
	}
	if maxRedirects > maxMaxRedi {
		maxRedirects = maxMaxRedi
	}

	ctx, cancel := context.WithTimeout(ctx, totalTimeout)
	defer cancel()

	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: hopTimeout, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     true,
		DisableCompression:    false,
		TLSHandshakeTimeout:   hopTimeout,
		ResponseHeaderTimeout: hopTimeout,
		MaxIdleConns:          10,
		IdleConnTimeout:       30 * time.Second,
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: opts.InsecureTLS}, //nolint:gosec // explicit user option
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	rep := Report{
		At:   start,
		URL:  u.String(),
		Hops: []Hop{},
	}
	visited := map[string]bool{}
	current := u
	followed := 0
	for {
		visited[current.String()] = true
		hop, next, err := fetchHop(ctx, client, current, method, opts.BrowserUA, userAgent)
		if err != nil {
			rep.Error = fmt.Sprintf("saut %d : %s", len(rep.Hops)+1, describeError(ctx, err))
			break
		}
		rep.Hops = append(rep.Hops, hop)
		if !hop.Redirect || !opts.FollowRedirects {
			break
		}
		if next == nil {
			rep.Error = fmt.Sprintf("saut %d : redirection invalide : %s", len(rep.Hops), hop.Location)
			break
		}
		if visited[next.String()] {
			rep.RedirectLoop = true
			break
		}
		if followed >= maxRedirects {
			rep.TooManyRedirects = true
			break
		}
		followed++
		current = next
	}

	if n := len(rep.Hops); n > 0 {
		last := rep.Hops[n-1]
		rep.FinalURL = last.URL
		rep.Security = securityHeaders(last.Headers)
	}
	rep.TotalMs = roundMs(time.Since(start))
	return rep, nil
}

// normalizeURL adds https:// when no scheme is present and validates the result.
func normalizeURL(raw string) (*url.URL, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, errors.New("URL vide")
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return nil, fmt.Errorf("URL invalide : %s", raw)
	}
	u.Scheme = strings.ToLower(u.Scheme)
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("URL invalide : schéma non pris en charge : %s", u.Scheme)
	}
	if u.Hostname() == "" {
		return nil, fmt.Errorf("URL invalide : hôte manquant : %s", raw)
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("URL invalide : port invalide : %s", p)
		}
	}
	u.Fragment = ""
	if u.Path == "" {
		u.Path = "/"
	}
	return u, nil
}

// fetchHop performs one request and returns the hop and, for a redirect, the
// resolved next URL (nil when Location cannot be parsed).
func fetchHop(ctx context.Context, client *http.Client, u *url.URL, method string, browserUA bool, userAgent string) (Hop, *url.URL, error) {
	hopCtx, cancel := context.WithTimeout(ctx, hopTimeout)
	defer cancel()

	var ip string
	trace := &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			if info.Conn == nil {
				return
			}
			addr := info.Conn.RemoteAddr().String()
			if h, _, err := net.SplitHostPort(addr); err == nil {
				ip = h
			} else {
				ip = addr
			}
		},
	}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(hopCtx, trace), method, u.String(), nil)
	if err != nil {
		return Hop{}, nil, err
	}
	if browserUA {
		req.Header.Set("User-Agent", browserUserAgent)
		req.Header.Set("Accept", browserAccept)
		req.Header.Set("Accept-Language", browserAcceptLng)
	} else {
		req.Header.Set("User-Agent", userAgent)
	}

	started := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return Hop{}, nil, err
	}
	rtt := time.Since(started)
	defer resp.Body.Close()

	var body []byte
	if method != http.MethodHead {
		body, _ = io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes))
	}

	headers := make(map[string]string, len(resp.Header))
	for k, v := range resp.Header {
		headers[strings.ToLower(k)] = strings.Join(v, ", ")
	}
	length := resp.ContentLength
	if length < 0 {
		length = 0
	}
	hop := Hop{
		URL:           u.String(),
		IP:            ip,
		Status:        resp.StatusCode,
		StatusText:    statusText(resp),
		Protocol:      resp.Proto,
		TLS:           u.Scheme == "https",
		RttMs:         roundMs(rtt),
		Headers:       headers,
		Server:        resp.Header.Get("Server"),
		ContentType:   resp.Header.Get("Content-Type"),
		ContentLength: length,
	}
	if isHTML(hop.ContentType) && len(body) > 0 {
		hop.Title = extractTitle(body)
	}

	var next *url.URL
	if loc := resp.Header.Get("Location"); loc != "" && resp.StatusCode >= 300 && resp.StatusCode < 400 {
		hop.Redirect = true
		hop.Location = loc
		if ref, err := url.Parse(loc); err == nil {
			next = u.ResolveReference(ref)
			next.Fragment = ""
			hop.Location = next.String()
			if next.Scheme != "http" && next.Scheme != "https" {
				next = nil
			}
		}
	}
	return hop, next, nil
}

func statusText(resp *http.Response) string {
	code := strconv.Itoa(resp.StatusCode)
	if t := strings.TrimSpace(strings.TrimPrefix(resp.Status, code)); t != "" {
		return t
	}
	return http.StatusText(resp.StatusCode)
}

// describeError maps a request failure to a French message.
func describeError(ctx context.Context, err error) string {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return "résolution DNS impossible : " + dnsErr.Name
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return "délai dépassé"
	}
	if errors.Is(err, context.Canceled) {
		return "requête annulée"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "délai dépassé"
	}
	msg := err.Error()
	var uerr *url.Error
	if errors.As(err, &uerr) {
		msg = uerr.Err.Error()
	}
	return "connexion impossible : " + msg
}

func securityHeaders(h map[string]string) SecurityHeaders {
	s := SecurityHeaders{
		HSTS:                h["strict-transport-security"],
		CSP:                 h["content-security-policy"],
		XFrameOptions:       h["x-frame-options"],
		XContentTypeOptions: h["x-content-type-options"],
		ReferrerPolicy:      h["referrer-policy"],
		PermissionsPolicy:   h["permissions-policy"],
	}
	if s.CSP == "" {
		if ro := h["content-security-policy-report-only"]; ro != "" {
			s.CSP = ro + " (report-only)"
		}
	}
	for _, v := range []string{s.HSTS, s.CSP, s.XFrameOptions, s.XContentTypeOptions, s.ReferrerPolicy, s.PermissionsPolicy} {
		if v != "" {
			s.Score++
		}
	}
	return s
}

func isHTML(contentType string) bool {
	ct := strings.ToLower(contentType)
	return strings.Contains(ct, "text/html") || strings.Contains(ct, "application/xhtml")
}

var (
	titleRe        = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title\s*>`)
	entityReplacer = strings.NewReplacer("&amp;", "&", "&lt;", "<", "&gt;", ">", "&quot;", `"`, "&#39;", "'")
)

// extractTitle returns the collapsed, entity-decoded <title> of an HTML body.
func extractTitle(body []byte) string {
	m := titleRe.FindSubmatch(body)
	if m == nil {
		return ""
	}
	t := strings.Join(strings.Fields(string(m[1])), " ")
	t = entityReplacer.Replace(t)
	if r := []rune(t); len(r) > maxTitleRunes {
		t = string(r[:maxTitleRunes])
	}
	return t
}

func roundMs(d time.Duration) float64 {
	return math.Round(float64(d)/float64(time.Millisecond)*10) / 10
}
