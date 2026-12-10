package whois

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// bootstrap is a parsed IANA RDAP bootstrap file (RFC 9224).
type bootstrap struct {
	Services [][][]string `json:"services"`
}

// loadBootstrap fetches file (dns.json, ipv4.json...) once per client.
func (c *Client) loadBootstrap(ctx context.Context, file string) (*bootstrap, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if b, ok := c.boot[file]; ok {
		return b, nil
	}
	body, err := c.get(ctx, c.bootstrapBase+file, "application/json")
	if err != nil {
		return nil, fmt.Errorf("bootstrap IANA %s : %v", file, err)
	}
	var b bootstrap
	if err := json.Unmarshal(body, &b); err != nil {
		return nil, fmt.Errorf("bootstrap IANA %s illisible : %v", file, err)
	}
	c.boot[file] = &b
	return &b, nil
}

// pickURL prefers an https base URL and guarantees a trailing slash.
func pickURL(urls []string) string {
	best := ""
	for _, u := range urls {
		if strings.HasPrefix(u, "https://") {
			best = u
			break
		}
		if best == "" {
			best = u
		}
	}
	if best != "" && !strings.HasSuffix(best, "/") {
		best += "/"
	}
	return best
}

// matchDomain returns the base URL of the longest TLD entry matching name.
func (b *bootstrap) matchDomain(name string) string {
	labels := strings.Split(strings.ToLower(name), ".")
	for i := 0; i < len(labels); i++ {
		suffix := strings.Join(labels[i:], ".")
		for _, s := range b.Services {
			if len(s) < 2 {
				continue
			}
			for _, tld := range s[0] {
				if strings.EqualFold(tld, suffix) {
					return pickURL(s[1])
				}
			}
		}
	}
	return ""
}

// matchIP returns the base URL of the most specific prefix containing ip.
func (b *bootstrap) matchIP(ip netip.Addr) string {
	best, bestBits := "", -1
	for _, s := range b.Services {
		if len(s) < 2 {
			continue
		}
		for _, p := range s[0] {
			pfx, err := netip.ParsePrefix(p)
			if err != nil || !pfx.Contains(ip) || pfx.Bits() <= bestBits {
				continue
			}
			best, bestBits = pickURL(s[1]), pfx.Bits()
		}
	}
	return best
}

// matchASN returns the base URL of the range containing n.
func (b *bootstrap) matchASN(n uint32) string {
	for _, s := range b.Services {
		if len(s) < 2 {
			continue
		}
		for _, r := range s[0] {
			lo, hi, ok := strings.Cut(r, "-")
			if !ok {
				hi = lo
			}
			l, err1 := strconv.ParseUint(lo, 10, 32)
			h, err2 := strconv.ParseUint(hi, 10, 32)
			if err1 == nil && err2 == nil && uint64(n) >= l && uint64(n) <= h {
				return pickURL(s[1])
			}
		}
	}
	return ""
}

func (c *Client) domainBase(ctx context.Context, name string) (string, error) {
	b, err := c.loadBootstrap(ctx, "dns.json")
	if err != nil {
		return "", err
	}
	return b.matchDomain(name), nil
}

func (c *Client) ipBase(ctx context.Context, ip netip.Addr) (string, error) {
	file := "ipv4.json"
	if ip.Is6() {
		file = "ipv6.json"
	}
	b, err := c.loadBootstrap(ctx, file)
	if err != nil {
		return "", err
	}
	return b.matchIP(ip), nil
}

func (c *Client) asnBase(ctx context.Context, n uint32) (string, error) {
	b, err := c.loadBootstrap(ctx, "asn.json")
	if err != nil {
		return "", err
	}
	return b.matchASN(n), nil
}

type notFoundError struct{ url string }

func (e notFoundError) Error() string { return "introuvable (404) : " + e.url }

func (c *Client) get(ctx context.Context, u, accept string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, httpTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", c.userAgent)
	req.Header.Set("Accept", accept)
	resp, err := c.http.Do(req)
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, errors.New("délai dépassé")
		}
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusNotFound {
		return nil, notFoundError{u}
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return body, nil
}

func (c *Client) getRDAP(ctx context.Context, base, path string) ([]byte, error) {
	return c.get(ctx, base+path, "application/rdap+json, application/json")
}

// --- RDAP objects ---

type rdapLink struct {
	Value string `json:"value"`
	Rel   string `json:"rel"`
	Href  string `json:"href"`
	Type  string `json:"type"`
}

type rdapEvent struct {
	Action string `json:"eventAction"`
	Date   string `json:"eventDate"`
}

type rdapEntity struct {
	Handle    string            `json:"handle"`
	Roles     []string          `json:"roles"`
	VCard     []json.RawMessage `json:"vcardArray"`
	Links     []rdapLink        `json:"links"`
	PublicIDs []struct {
		Type       string `json:"type"`
		Identifier string `json:"identifier"`
	} `json:"publicIds"`
	Entities []rdapEntity `json:"entities"`
}

type rdapObject struct {
	ObjectClass string       `json:"objectClassName"`
	Handle      string       `json:"handle"`
	LDHName     string       `json:"ldhName"`
	UnicodeName string       `json:"unicodeName"`
	Status      []string     `json:"status"`
	Events      []rdapEvent  `json:"events"`
	Entities    []rdapEntity `json:"entities"`
	Links       []rdapLink   `json:"links"`
	Nameservers []struct {
		LDHName string `json:"ldhName"`
	} `json:"nameservers"`
	SecureDNS *struct {
		DelegationSigned bool `json:"delegationSigned"`
	} `json:"secureDNS"`

	// ip network
	StartAddress string `json:"startAddress"`
	EndAddress   string `json:"endAddress"`
	Name         string `json:"name"`
	Country      string `json:"country"`
	CIDRs        []struct {
		V4Prefix string `json:"v4prefix"`
		V6Prefix string `json:"v6prefix"`
		Length   int    `json:"length"`
	} `json:"cidr0_cidrs"`

	// autnum
	StartAutnum uint32 `json:"startAutnum"`
}

// vcardProp returns the first text value of property prop in a jCard.
func (e *rdapEntity) vcardProp(prop string) string {
	if len(e.VCard) < 2 {
		return ""
	}
	var props [][]json.RawMessage
	if json.Unmarshal(e.VCard[1], &props) != nil {
		return ""
	}
	for _, p := range props {
		if len(p) < 4 {
			continue
		}
		var name string
		if json.Unmarshal(p[0], &name) != nil || !strings.EqualFold(name, prop) {
			continue
		}
		var s string
		if json.Unmarshal(p[3], &s) == nil {
			return strings.TrimSpace(s)
		}
		var arr []string
		if json.Unmarshal(p[3], &arr) == nil {
			return strings.TrimSpace(strings.Join(arr, " "))
		}
	}
	return ""
}

func (e *rdapEntity) hasRole(role string) bool {
	for _, r := range e.Roles {
		if strings.EqualFold(r, role) {
			return true
		}
	}
	return false
}

// findEntity searches entities (depth first) for the first one with role.
func findEntity(list []rdapEntity, role string) *rdapEntity {
	for i := range list {
		if list[i].hasRole(role) {
			return &list[i]
		}
	}
	for i := range list {
		if e := findEntity(list[i].Entities, role); e != nil {
			return e
		}
	}
	return nil
}

func entityFn(list []rdapEntity, role string) string {
	if e := findEntity(list, role); e != nil {
		return e.vcardProp("fn")
	}
	return ""
}

// registrarURL takes the registrar's web link, else its vCard url.
func registrarURL(e *rdapEntity) string {
	if e == nil {
		return ""
	}
	for _, l := range e.Links {
		if strings.HasPrefix(l.Href, "http") && !strings.Contains(l.Type, "rdap") && l.Rel != "self" {
			return l.Href
		}
	}
	if u := e.vcardProp("url"); u != "" {
		return u
	}
	return ""
}

func eventDate(evs []rdapEvent, action string) string {
	for _, e := range evs {
		if strings.EqualFold(e.Action, action) {
			return normDate(e.Date)
		}
	}
	return ""
}

func normDate(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.UTC().Format(time.RFC3339)
	}
	return s
}

func parseObject(body []byte) (*rdapObject, error) {
	var o rdapObject
	if err := json.Unmarshal(body, &o); err != nil {
		return nil, fmt.Errorf("réponse RDAP illisible : %v", err)
	}
	return &o, nil
}

// parseDomain maps an RDAP domain object to Domain.
func parseDomain(body []byte) (*Domain, *rdapObject, error) {
	o, err := parseObject(body)
	if err != nil {
		return nil, nil, err
	}
	d := &Domain{
		Name:        strings.ToLower(o.LDHName),
		Handle:      o.Handle,
		Status:      append([]string{}, o.Status...),
		Created:     eventDate(o.Events, "registration"),
		Updated:     eventDate(o.Events, "last changed"),
		Expires:     eventDate(o.Events, "expiration"),
		Nameservers: []string{},
		Registrant:  entityFn(o.Entities, "registrant"),
	}
	for _, ns := range o.Nameservers {
		if n := strings.TrimSuffix(strings.ToLower(ns.LDHName), "."); n != "" {
			d.Nameservers = append(d.Nameservers, n)
		}
	}
	if o.SecureDNS != nil {
		d.DNSSEC = o.SecureDNS.DelegationSigned
	}
	if r := findEntity(o.Entities, "registrar"); r != nil {
		d.Registrar = r.vcardProp("fn")
		d.RegistrarURL = registrarURL(r)
	}
	return d, o, nil
}

// relatedLink returns the first related RDAP link (thin registry → registrar).
func relatedLink(o *rdapObject) string {
	for _, l := range o.Links {
		if strings.EqualFold(l.Rel, "related") && strings.Contains(strings.ToLower(l.Type), "application/rdap+json") && l.Href != "" {
			return l.Href
		}
	}
	return ""
}

// mergeDomain fills empty fields of d from extra.
func mergeDomain(d, extra *Domain) {
	fill := func(dst *string, src string) {
		if *dst == "" {
			*dst = src
		}
	}
	fill(&d.Registrar, extra.Registrar)
	fill(&d.RegistrarURL, extra.RegistrarURL)
	fill(&d.Created, extra.Created)
	fill(&d.Updated, extra.Updated)
	fill(&d.Expires, extra.Expires)
	fill(&d.Registrant, extra.Registrant)
	fill(&d.Handle, extra.Handle)
	if len(d.Nameservers) == 0 {
		d.Nameservers = append(d.Nameservers, extra.Nameservers...)
	}
	if len(d.Status) == 0 {
		d.Status = append(d.Status, extra.Status...)
	}
	d.DNSSEC = d.DNSSEC || extra.DNSSEC
}

type domainResult struct {
	dom *Domain
	raw string
}

// parseDomainWithFollow parses the registry answer and, when it lacks the
// expiration event, follows one related link to the registrar's RDAP.
func (c *Client) parseDomainWithFollow(ctx context.Context, body []byte, name string) (domainResult, string) {
	raw := indent(body)
	d, o, err := parseDomain(body)
	if err != nil {
		return domainResult{dom: emptyDomain(name), raw: raw}, err.Error()
	}
	if d.Name == "" {
		d.Name = name
	}
	warn := ""
	if d.Expires == "" {
		if href := relatedLink(o); href != "" {
			extra, err := c.get(ctx, href, "application/rdap+json, application/json")
			if err != nil {
				warn = "RDAP du registrar injoignable (" + hostOf(href) + ") : " + err.Error()
			} else if ed, _, perr := parseDomain(extra); perr != nil {
				warn = "RDAP du registrar illisible (" + hostOf(href) + ")"
			} else {
				mergeDomain(d, ed)
				raw += "\n\n// --- " + hostOf(href) + " ---\n" + indent(extra)
			}
		}
	}
	return domainResult{dom: d, raw: raw}, warn
}

func emptyDomain(name string) *Domain {
	return &Domain{Name: name, Status: []string{}, Nameservers: []string{}}
}

// parseIP maps an RDAP ip network object to IP (RIR and ASN are set by the caller).
func parseIP(body []byte) (*IP, error) {
	o, err := parseObject(body)
	if err != nil {
		return nil, err
	}
	ip := &IP{
		Start:   o.StartAddress,
		End:     o.EndAddress,
		Name:    o.Name,
		Handle:  o.Handle,
		Country: o.Country,
		Org:     entityFn(o.Entities, "registrant"),
	}
	if len(o.CIDRs) > 0 {
		p := o.CIDRs[0].V4Prefix
		if p == "" {
			p = o.CIDRs[0].V6Prefix
		}
		if p != "" {
			ip.CIDR = p + "/" + strconv.Itoa(o.CIDRs[0].Length)
		}
	}
	if a := findEntity(o.Entities, "abuse"); a != nil {
		ip.Abuse = a.vcardProp("email")
	}
	return ip, nil
}

// parseASN maps an RDAP autnum object to ASN (number and RIR set by the caller).
func parseASN(body []byte) (*ASN, error) {
	o, err := parseObject(body)
	if err != nil {
		return nil, err
	}
	return &ASN{
		Number:  int(o.StartAutnum),
		Name:    o.Name,
		Country: o.Country,
		Org:     entityFn(o.Entities, "registrant"),
	}, nil
}

func indent(body []byte) string {
	var buf bytes.Buffer
	if json.Indent(&buf, body, "", "  ") != nil {
		return string(body)
	}
	return buf.String()
}

func hostOf(u string) string {
	if p, err := url.Parse(u); err == nil && p.Hostname() != "" {
		return p.Hostname()
	}
	return u
}

// rirOf deduces the RIR from an RDAP server host name.
func rirOf(host string) string {
	h := strings.ToLower(host)
	for _, r := range []string{"arin", "ripe", "apnic", "lacnic", "afrinic"} {
		if strings.Contains(h, r) {
			return r
		}
	}
	return ""
}
