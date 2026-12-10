// Package whois looks up registration data for domains, IP addresses and
// autonomous systems. RDAP is used first (IANA bootstrap), with a WHOIS
// port 43 fallback for TLDs that have no RDAP server. Only registries are
// queried, never the target itself.
package whois

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/idna"
)

// Query kinds and sources, as exposed to the UI.
const (
	KindDomain = "domain"
	KindIP     = "ip"
	KindASN    = "asn"

	SourceRDAP  = "rdap"
	SourceWHOIS = "whois"
)

const (
	httpTimeout  = 10 * time.Second
	whoisTimeout = 10 * time.Second
	ianaBase     = "https://data.iana.org/rdap/"
	ianaWhois    = "whois.iana.org:43"
	cymruServer  = "1.1.1.1:53"
)

// Report is the result of a lookup. Exactly one of Domain, IP and ASN is set.
type Report struct {
	At      time.Time `json:"at"`
	Query   string    `json:"query"`
	Kind    string    `json:"kind"`
	Source  string    `json:"source"`
	Server  string    `json:"server"`
	Domain  *Domain   `json:"domain"`
	IP      *IP       `json:"ip"`
	ASN     *ASN      `json:"asn"`
	Raw     string    `json:"raw"`
	Warning string    `json:"warning"`
}

// Domain holds registration data of a domain name.
type Domain struct {
	Name         string   `json:"name"`
	Handle       string   `json:"handle"`
	Status       []string `json:"status"`
	Registrar    string   `json:"registrar"`
	RegistrarURL string   `json:"registrarUrl"`
	Created      string   `json:"created"`
	Updated      string   `json:"updated"`
	Expires      string   `json:"expires"`
	Nameservers  []string `json:"nameservers"`
	DNSSEC       bool     `json:"dnssec"`
	Registrant   string   `json:"registrant"`
}

// IP holds the network block containing an address.
type IP struct {
	Start   string `json:"start"`
	End     string `json:"end"`
	CIDR    string `json:"cidr"`
	Name    string `json:"name"`
	Handle  string `json:"handle"`
	Country string `json:"country"`
	Org     string `json:"org"`
	RIR     string `json:"rir"`
	Abuse   string `json:"abuse"`
	ASN     int    `json:"asn"`
	ASNName string `json:"asnName"`
}

// ASN holds registration data of an autonomous system.
type ASN struct {
	Number  int    `json:"number"`
	Name    string `json:"name"`
	Country string `json:"country"`
	RIR     string `json:"rir"`
	Org     string `json:"org"`
}

type dialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// Client performs lookups. It caches the IANA bootstrap files for its lifetime.
type Client struct {
	userAgent     string
	http          *http.Client
	bootstrapBase string
	dial          dialFunc
	ianaWhois     string
	txt           func(ctx context.Context, name string) ([]string, error)

	mu   sync.Mutex
	boot map[string]*bootstrap
}

// NewClient returns a client using userAgent for HTTP requests.
func NewClient(userAgent string) *Client {
	if userAgent == "" {
		userAgent = "NetKit"
	}
	d := &net.Dialer{Timeout: whoisTimeout}
	c := &Client{
		userAgent:     userAgent,
		http:          &http.Client{Timeout: httpTimeout},
		bootstrapBase: ianaBase,
		dial:          d.DialContext,
		ianaWhois:     ianaWhois,
		boot:          map[string]*bootstrap{},
	}
	c.txt = func(ctx context.Context, name string) ([]string, error) { return lookupTXT(ctx, cymruServer, name) }
	return c
}

type parsedQuery struct {
	kind   string
	domain string     // punycode, lowercase, no trailing dot
	ip     netip.Addr // kind ip
	asn    uint32     // kind asn
}

// parseQuery detects the kind of query and normalizes it.
func parseQuery(q string) (parsedQuery, error) {
	q = strings.TrimSpace(q)
	if q == "" {
		return parsedQuery{}, errors.New("requête vide")
	}
	if ip, err := netip.ParseAddr(strings.Trim(q, "[]")); err == nil {
		return parsedQuery{kind: KindIP, ip: ip.Unmap().WithZone("")}, nil
	}
	num := q
	if len(num) > 2 && strings.EqualFold(num[:2], "as") {
		num = num[2:]
	}
	if n, err := strconv.ParseUint(num, 10, 32); err == nil {
		return parsedQuery{kind: KindASN, asn: uint32(n)}, nil
	}
	name := strings.TrimSuffix(strings.ToLower(q), ".")
	ascii, err := idna.Lookup.ToASCII(name)
	if err != nil || ascii == "" || !strings.Contains(ascii, ".") {
		return parsedQuery{}, fmt.Errorf("requête invalide : %q n'est ni un domaine, ni une IP, ni un ASN", q)
	}
	return parsedQuery{kind: KindDomain, domain: ascii}, nil
}

// DetectKind classifies query as KindIP, KindASN or KindDomain and returns
// its normalized form: the address, "AS<n>" or the lowercase ASCII domain.
// An invalid query returns a French error.
func DetectKind(query string) (kind, normalized string, err error) {
	pq, err := parseQuery(query)
	if err != nil {
		return "", "", err
	}
	switch pq.kind {
	case KindIP:
		return KindIP, pq.ip.String(), nil
	case KindASN:
		return KindASN, "AS" + strconv.FormatUint(uint64(pq.asn), 10), nil
	default:
		return KindDomain, pq.domain, nil
	}
}

// Lookup resolves query (domain, IP address or AS number). An error is
// returned only for an invalid query or when no server could answer.
func (c *Client) Lookup(ctx context.Context, query string) (Report, error) {
	pq, err := parseQuery(query)
	if err != nil {
		return Report{}, err
	}
	rep := Report{At: time.Now(), Query: strings.TrimSpace(query), Kind: pq.kind, Source: SourceRDAP}
	switch pq.kind {
	case KindDomain:
		err = c.lookupDomain(ctx, pq.domain, &rep)
	case KindIP:
		err = c.lookupIP(ctx, pq.ip, &rep)
	case KindASN:
		err = c.lookupASN(ctx, pq.asn, &rep)
	}
	if err != nil {
		return Report{}, err
	}
	return rep, nil
}

func (c *Client) lookupDomain(ctx context.Context, name string, rep *Report) error {
	base, berr := c.domainBase(ctx, name)
	if berr == nil && base != "" {
		body, err := c.getRDAP(ctx, base, "domain/"+name)
		if err == nil {
			d, warn := c.parseDomainWithFollow(ctx, body, name)
			rep.Domain, rep.Server, rep.Raw, rep.Warning = d.dom, hostOf(base), d.raw, warn
			return nil
		}
		var nf notFoundError
		if errors.As(err, &nf) {
			return fmt.Errorf("aucun enregistrement RDAP pour %s (domaine probablement libre)", name)
		}
		berr = err
	}
	// No RDAP server for this TLD (or RDAP unreachable): WHOIS port 43.
	d, server, raw, err := c.whoisDomain(ctx, name)
	if err != nil {
		if berr != nil {
			return fmt.Errorf("RDAP : %v ; WHOIS : %v", berr, err)
		}
		return err
	}
	rep.Source, rep.Domain, rep.Server, rep.Raw = SourceWHOIS, d, server, raw
	if d.Created == "" || d.Expires == "" {
		rep.Warning = "champs non reconnus, voir le texte brut"
	}
	if berr != nil {
		rep.Warning = joinWarn("RDAP indisponible ("+berr.Error()+"), repli WHOIS", rep.Warning)
	}
	return nil
}

func (c *Client) lookupIP(ctx context.Context, ip netip.Addr, rep *Report) error {
	base, err := c.ipBase(ctx, ip)
	if err != nil {
		return err
	}
	if base == "" {
		return fmt.Errorf("aucun serveur RDAP pour %s", ip)
	}
	body, err := c.getRDAP(ctx, base, "ip/"+ip.String())
	if err != nil {
		return fmt.Errorf("RDAP %s : %v", hostOf(base), err)
	}
	info, err := parseIP(body)
	if err != nil {
		return err
	}
	info.RIR = rirOf(hostOf(base))
	if o, aerr := c.cymruOrigin(ctx, ip); aerr == nil {
		info.ASN = o.asn
		if info.CIDR == "" {
			info.CIDR = o.prefix
		}
		if info.ASN > 0 {
			if name, nerr := c.cymruASName(ctx, info.ASN); nerr == nil {
				info.ASNName = name
			}
		}
	}
	rep.IP, rep.Server, rep.Raw = info, hostOf(base), indent(body)
	return nil
}

func (c *Client) lookupASN(ctx context.Context, n uint32, rep *Report) error {
	base, err := c.asnBase(ctx, n)
	if err != nil {
		return err
	}
	if base == "" {
		return fmt.Errorf("aucun serveur RDAP pour AS%d", n)
	}
	body, err := c.getRDAP(ctx, base, "autnum/"+strconv.FormatUint(uint64(n), 10))
	if err != nil {
		return fmt.Errorf("RDAP %s : %v", hostOf(base), err)
	}
	a, err := parseASN(body)
	if err != nil {
		return err
	}
	a.Number = int(n)
	a.RIR = rirOf(hostOf(base))
	rep.ASN, rep.Server, rep.Raw = a, hostOf(base), indent(body)
	return nil
}

func joinWarn(a, b string) string {
	switch {
	case a == "":
		return b
	case b == "":
		return a
	}
	return a + " ; " + b
}
