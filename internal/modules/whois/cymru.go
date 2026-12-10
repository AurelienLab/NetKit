package whois

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// lookupTXT queries TXT records of name against server.
func lookupTXT(ctx context.Context, server, name string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), dns.TypeTXT)
	m.RecursionDesired = true
	cl := &dns.Client{Timeout: 5 * time.Second}
	in, _, err := cl.ExchangeContext(ctx, m, server)
	if err != nil {
		return nil, err
	}
	if in.Rcode != dns.RcodeSuccess {
		return nil, fmt.Errorf("rcode %s", dns.RcodeToString[in.Rcode])
	}
	var out []string
	for _, rr := range in.Answer {
		if t, ok := rr.(*dns.TXT); ok {
			out = append(out, strings.Join(t.Txt, ""))
		}
	}
	if len(out) == 0 {
		return nil, errors.New("pas de TXT")
	}
	return out, nil
}

// cymruOriginName returns the origin query name for ip.
func cymruOriginName(ip netip.Addr) string {
	if ip.Is4() {
		b := ip.As4()
		return fmt.Sprintf("%d.%d.%d.%d.origin.asn.cymru.com", b[3], b[2], b[1], b[0])
	}
	b := ip.As16()
	const hex = "0123456789abcdef"
	var sb strings.Builder
	for i := len(b) - 1; i >= 0; i-- {
		sb.WriteByte(hex[b[i]&0x0f])
		sb.WriteByte('.')
		sb.WriteByte(hex[b[i]>>4])
		sb.WriteByte('.')
	}
	sb.WriteString("origin6.asn.cymru.com")
	return sb.String()
}

type cymruOrigin struct {
	asn     int
	prefix  string
	country string
	rir     string
}

func cymruFields(line string) []string {
	line = strings.Trim(strings.TrimSpace(line), `"`)
	parts := strings.Split(line, "|")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return parts
}

// parseCymruOrigin parses "13335 | 1.1.1.0/24 | AU | apnic | 2011-08-11".
func parseCymruOrigin(line string) (cymruOrigin, error) {
	f := cymruFields(line)
	if len(f) < 2 {
		return cymruOrigin{}, errors.New("ligne Cymru invalide")
	}
	asns := strings.Fields(f[0])
	if len(asns) == 0 {
		return cymruOrigin{}, errors.New("ligne Cymru sans ASN")
	}
	n, err := strconv.Atoi(asns[0])
	if err != nil {
		return cymruOrigin{}, err
	}
	o := cymruOrigin{asn: n, prefix: f[1]}
	if len(f) > 2 {
		o.country = f[2]
	}
	if len(f) > 3 {
		o.rir = f[3]
	}
	return o, nil
}

var trailingCC = regexp.MustCompile(`,\s*[A-Z]{2}$`)

// parseCymruAS parses "13335 | US | arin | 2010-07-14 | CLOUDFLARENET, US"
// into the AS name, country and registry.
func parseCymruAS(line string) (name, country, rir string, err error) {
	f := cymruFields(line)
	if len(f) < 5 {
		return "", "", "", errors.New("ligne Cymru invalide")
	}
	return strings.TrimSpace(trailingCC.ReplaceAllString(f[4], "")), f[1], f[2], nil
}

// parseCymruASName returns the AS name of a Cymru AS line.
func parseCymruASName(line string) (string, error) {
	name, _, _, err := parseCymruAS(line)
	if err == nil && name == "" {
		err = errors.New("ligne Cymru invalide")
	}
	return name, err
}

// txtFunc looks up the TXT records of a name.
type txtFunc func(ctx context.Context, name string) ([]string, error)

// originTXT is the TXT lookup used by OriginASN; tests replace it.
var originTXT txtFunc = func(ctx context.Context, name string) ([]string, error) {
	return lookupTXT(ctx, cymruServer, name)
}

// OriginASN returns the origin ASN of an IP via Team Cymru DNS (asn 0 when unknown).
// A missing AS name is not an error: name is then empty.
func OriginASN(ctx context.Context, ip netip.Addr) (asn int, name, prefix, country, rir string, err error) {
	o, err := lookupCymruOrigin(ctx, originTXT, ip.Unmap())
	if err != nil {
		return 0, "", "", "", "", err
	}
	if o.asn > 0 {
		if n, nerr := lookupCymruASName(ctx, originTXT, o.asn); nerr == nil {
			name = n
		}
	}
	return o.asn, name, o.prefix, o.country, o.rir, nil
}

// ASInfo returns the name, country and registry of an autonomous system
// via Team Cymru DNS (AS<n>.asn.cymru.com).
func ASInfo(ctx context.Context, asn int) (name, country, rir string, err error) {
	if asn <= 0 {
		return "", "", "", errors.New("ASN invalide")
	}
	txt, err := originTXT(ctx, fmt.Sprintf("AS%d.asn.cymru.com", asn))
	if err != nil {
		return "", "", "", err
	}
	return parseCymruAS(txt[0])
}

func (c *Client) cymruOrigin(ctx context.Context, ip netip.Addr) (cymruOrigin, error) {
	return lookupCymruOrigin(ctx, c.txt, ip)
}

func (c *Client) cymruASName(ctx context.Context, asn int) (string, error) {
	return lookupCymruASName(ctx, c.txt, asn)
}

func lookupCymruOrigin(ctx context.Context, txtLookup txtFunc, ip netip.Addr) (cymruOrigin, error) {
	txt, err := txtLookup(ctx, cymruOriginName(ip))
	if err != nil {
		return cymruOrigin{}, err
	}
	// Several lines may be returned (one per announced prefix): keep the most specific.
	var best cymruOrigin
	bestBits := -1
	for _, l := range txt {
		o, err := parseCymruOrigin(l)
		if err != nil {
			continue
		}
		bits := 0
		if p, perr := netip.ParsePrefix(o.prefix); perr == nil {
			bits = p.Bits()
		}
		if bits > bestBits {
			best, bestBits = o, bits
		}
	}
	if bestBits < 0 {
		return cymruOrigin{}, errors.New("réponse Cymru illisible")
	}
	return best, nil
}

func lookupCymruASName(ctx context.Context, txtLookup txtFunc, asn int) (string, error) {
	txt, err := txtLookup(ctx, fmt.Sprintf("AS%d.asn.cymru.com", asn))
	if err != nil {
		return "", err
	}
	return parseCymruASName(txt[0])
}
