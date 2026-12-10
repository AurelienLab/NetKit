package whois

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// whoisQuery sends one query to a port 43 server and reads the full answer.
func (c *Client) whoisQuery(ctx context.Context, server, query string) (string, error) {
	addr := server
	if _, _, err := net.SplitHostPort(addr); err != nil {
		addr = net.JoinHostPort(server, "43")
	}
	ctx, cancel := context.WithTimeout(ctx, whoisTimeout)
	defer cancel()
	conn, err := c.dial(ctx, "tcp", addr)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)
	if _, err := io.WriteString(conn, query+"\r\n"); err != nil {
		return "", err
	}
	b, err := io.ReadAll(io.LimitReader(conn, 1<<20))
	if err != nil && len(b) == 0 {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return "", errors.New("délai dépassé")
		}
		return "", err
	}
	return strings.ReplaceAll(string(b), "\r\n", "\n"), nil
}

// whoisDomain runs the WHOIS fallback: IANA → TLD server → registrar server.
func (c *Client) whoisDomain(ctx context.Context, name string) (*Domain, string, string, error) {
	tld := name[strings.LastIndex(name, ".")+1:]
	iana, err := c.whoisQuery(ctx, c.ianaWhois, tld)
	if err != nil {
		return nil, "", "", fmt.Errorf("whois.iana.org injoignable : %v", err)
	}
	server := ianaReferral(iana)
	if server == "" {
		return nil, "", "", fmt.Errorf("aucun serveur RDAP ni WHOIS pour .%s", tld)
	}
	text, err := c.whoisQuery(ctx, server, whoisQueryLine(server, name))
	if err != nil {
		return nil, "", "", fmt.Errorf("WHOIS %s : %v", server, err)
	}
	texts := []string{text}
	raw := "% --- " + server + " ---\n" + text
	if reg := registrarServer(text); reg != "" && !strings.EqualFold(reg, server) {
		if t2, err := c.whoisQuery(ctx, reg, name); err == nil && strings.TrimSpace(t2) != "" {
			texts = append(texts, t2)
			raw += "\n% --- " + reg + " ---\n" + t2
		}
	}
	d := parseWhoisText(texts...)
	if d.Name == "" {
		d.Name = name
	}
	return d, server, raw, nil
}

// splitLine returns the lowercase key and the value of a "Key: value" line.
// whoisQueryLine adapts the query to servers that need a special syntax to
// return more than a bare status line.
func whoisQueryLine(server, name string) string {
	switch strings.ToLower(server) {
	case "whois.denic.de":
		// DENIC only lists nameservers and dates with the -T option.
		return "-T dn,ace " + name
	case "whois.jprs.jp":
		return name + "/e"
	}
	return name
}

func splitLine(line string) (string, string, bool) {
	line = strings.TrimSpace(line)
	if line == "" || line[0] == '%' || line[0] == '#' || strings.HasPrefix(line, ">>>") {
		return "", "", false
	}
	k, v, ok := strings.Cut(line, ":")
	if !ok {
		return "", "", false
	}
	return strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v), true
}

// ianaReferral extracts the TLD WHOIS server from a whois.iana.org answer.
func ianaReferral(text string) string {
	refer := ""
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		k, v, ok := splitLine(sc.Text())
		if !ok || v == "" {
			continue
		}
		switch k {
		case "whois":
			return v
		case "refer":
			if refer == "" {
				refer = v
			}
		}
	}
	return refer
}

func registrarServer(text string) string {
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		k, v, ok := splitLine(sc.Text())
		if ok && k == "registrar whois server" && v != "" {
			v = strings.TrimPrefix(strings.TrimPrefix(v, "whois://"), "rwhois://")
			return strings.TrimSuffix(v, "/")
		}
	}
	return ""
}

var whoisKeys = map[string]string{
	"domain name": "name", "domain": "name",
	"registry domain id": "handle",
	"registrar":          "registrar", "registrar name": "registrar", "sponsoring registrar": "registrar",
	"registrar url": "registrarUrl",
	"creation date": "created", "created": "created", "created on": "created", "registered on": "created",
	"registration time": "created", "domain registration date": "created", "registered": "created",
	"registry expiry date": "expires", "registrar registration expiration date": "expires",
	"expiry date": "expires", "expiration date": "expires", "paid-till": "expires", "expires": "expires",
	"expires on": "expires", "expire date": "expires", "renewal date": "expires", "free-date": "",
	"updated date": "updated", "last updated": "updated", "last-update": "updated", "changed": "updated",
	"last modified": "updated", "updated": "updated",
	"name server": "ns", "nameserver": "ns", "nserver": "ns", "name servers": "ns",
	"domain status": "status", "status": "status", "state": "status",
	"dnssec":          "dnssec",
	"registrant name": "registrant", "registrant organization": "registrant", "registrant": "registrant",
	"org": "registrant",
}

// parseWhoisText extracts the usual fields; earlier texts take precedence.
func parseWhoisText(texts ...string) *Domain {
	d := &Domain{Status: []string{}, Nameservers: []string{}}
	seenNS, seenSt := map[string]bool{}, map[string]bool{}
	dnssecSeen := false
	for _, text := range texts {
		sc := bufio.NewScanner(strings.NewReader(text))
		for sc.Scan() {
			k, v, ok := splitLine(sc.Text())
			if !ok || v == "" {
				continue
			}
			field := whoisKeys[k]
			set := func(dst *string, val string) {
				if *dst == "" {
					*dst = val
				}
			}
			switch field {
			case "name":
				set(&d.Name, strings.TrimSuffix(strings.ToLower(v), "."))
			case "handle":
				set(&d.Handle, v)
			case "registrar":
				set(&d.Registrar, v)
			case "registrarUrl":
				set(&d.RegistrarURL, v)
			case "created":
				set(&d.Created, parseWhoisDate(v))
			case "expires":
				set(&d.Expires, parseWhoisDate(v))
			case "updated":
				set(&d.Updated, parseWhoisDate(v))
			case "registrant":
				set(&d.Registrant, v)
			case "ns":
				ns := strings.TrimSuffix(strings.ToLower(strings.Fields(v)[0]), ".")
				if !seenNS[ns] {
					seenNS[ns] = true
					d.Nameservers = append(d.Nameservers, ns)
				}
			case "status":
				st := strings.TrimRight(strings.Fields(v)[0], ",")
				if !seenSt[strings.ToLower(st)] {
					seenSt[strings.ToLower(st)] = true
					d.Status = append(d.Status, st)
				}
			case "dnssec":
				if !dnssecSeen {
					dnssecSeen = true
					lv := strings.ToLower(v)
					d.DNSSEC = !strings.HasPrefix(lv, "unsigned") && !strings.HasPrefix(lv, "no") &&
						(strings.HasPrefix(lv, "signed") || strings.HasPrefix(lv, "yes") || lv == "true")
				}
			}
		}
	}
	return d
}

var whoisDateLayouts = []string{
	time.RFC3339Nano,
	"2006-01-02T15:04:05",
	"2006-01-02T15:04:05Z0700",
	"2006-01-02 15:04:05Z07:00",
	"2006-01-02 15:04:05 MST",
	"2006-01-02 15:04:05",
	"2006-01-02",
	"2006.01.02",
	"2006/01/02",
	"02-Jan-2006",
	"02-Jan-2006 15:04:05 MST",
	"02.01.2006",
	"02/01/2006",
	"January 2 2006",
	"Mon Jan 2 15:04:05 MST 2006",
}

// parseWhoisDate normalizes a WHOIS date to RFC3339, or returns it unchanged.
func parseWhoisDate(s string) string {
	s = strings.TrimSpace(s)
	for _, l := range whoisDateLayouts {
		if t, err := time.Parse(l, s); err == nil {
			return t.UTC().Format(time.RFC3339)
		}
	}
	// "2026-01-01T00:00:00Z (some comment)" style suffixes
	if f := strings.Fields(s); len(f) > 1 {
		for _, l := range whoisDateLayouts {
			if t, err := time.Parse(l, f[0]); err == nil {
				return t.UTC().Format(time.RFC3339)
			}
		}
	}
	return s
}
