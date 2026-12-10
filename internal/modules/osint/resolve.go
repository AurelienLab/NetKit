package osint

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

// query asks the resolver one question over UDP, retrying over TCP when the
// answer is truncated, and returns the answer section.
func (m *Mapper) query(ctx context.Context, name string, qt uint16) ([]dns.RR, error) {
	ctx, cancel := context.WithTimeout(ctx, m.dnsTimeout)
	defer cancel()
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(name), qt)
	msg.RecursionDesired = true
	udp := &dns.Client{Net: "udp", Timeout: m.dnsTimeout}
	resp, _, err := udp.ExchangeContext(ctx, msg, m.resolver)
	if err == nil && resp != nil && resp.Truncated {
		tcp := &dns.Client{Net: "tcp", Timeout: m.dnsTimeout}
		resp, _, err = tcp.ExchangeContext(ctx, msg, m.resolver)
	}
	if err != nil {
		return nil, err
	}
	if resp.Rcode != dns.RcodeSuccess && resp.Rcode != dns.RcodeNameError {
		return nil, fmt.Errorf("rcode %s", dns.RcodeToString[resp.Rcode])
	}
	return resp.Answer, nil
}

// forEach runs fn on items with a bounded concurrency, stopping early when
// ctx is done, and calls after (serialized) once per completed item.
func forEach(ctx context.Context, items []string, workers int, fn func(string), after func(done int)) {
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		done int
		sem  = make(chan struct{}, workers)
	)
loop:
	for _, it := range items {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			break loop
		}
		if ctx.Err() != nil {
			<-sem
			break
		}
		wg.Add(1)
		go func(it string) {
			defer wg.Done()
			defer func() { <-sem }()
			fn(it)
			mu.Lock()
			done++
			after(done)
			mu.Unlock()
		}(it)
	}
	wg.Wait()
}

// resolve resolves the hosts (apex first, then alphabetical, up to
// MaxHosts), and the NS and MX of the queried domain.
func (r *run) resolve(ctx context.Context) {
	g := r.g
	var extra []string // ns/mx names to resolve on top of MaxHosts
	nsRR, _ := r.m.query(ctx, r.domain, dns.TypeNS)
	mxRR, _ := r.m.query(ctx, r.domain, dns.TypeMX)
	g.mu.Lock()
	addServer := func(name, kind, edgeKind string) {
		h, ok := normalizeHost(name)
		if !ok || h == g.domain {
			return
		}
		n := g.node(h, kind, h)
		if n.Kind == KindSubdomain {
			n.Kind = kind
		}
		addSource(n, SourceDNS)
		g.edge(g.domain, h, edgeKind)
		if !slices.Contains(extra, h) {
			extra = append(extra, h)
		}
	}
	for _, rr := range nsRR {
		if ns, ok := rr.(*dns.NS); ok {
			addServer(ns.Ns, KindNS, EdgeNS)
		}
	}
	for _, rr := range mxRR {
		if mx, ok := rr.(*dns.MX); ok {
			addServer(mx.Mx, KindMX, EdgeMX)
		}
	}
	hosts := g.hostsByName()
	if len(hosts) > r.opts.MaxHosts {
		hosts = hosts[:r.opts.MaxHosts]
		g.truncated = true
	}
	g.mu.Unlock()
	for _, h := range extra {
		if !slices.Contains(hosts, h) {
			hosts = append(hosts, h)
		}
	}

	total := len(hosts)
	r.progress(StageResolve, 0, total, fmt.Sprintf("Résolution DNS de %d hôtes", total))
	forEach(ctx, hosts, ResolveConcurrency, func(h string) { r.resolveHost(ctx, h) }, func(done int) {
		r.progress(StageResolve, done, total, fmt.Sprintf("Résolution DNS : %d / %d", done, total))
	})
}

// resolveHost queries A, AAAA and CNAME of host and records the answers.
func (r *run) resolveHost(ctx context.Context, host string) {
	var (
		ips   []netip.Addr
		cname string
	)
	fqdn := dns.Fqdn(host)
	for _, qt := range []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeCNAME} {
		ans, err := r.m.query(ctx, host, qt)
		if err != nil {
			continue
		}
		for _, rr := range ans {
			switch v := rr.(type) {
			case *dns.A:
				if ip, ok := netip.AddrFromSlice(v.A); ok && !slices.Contains(ips, ip.Unmap()) {
					ips = append(ips, ip.Unmap())
				}
			case *dns.AAAA:
				if ip, ok := netip.AddrFromSlice(v.AAAA); ok && !slices.Contains(ips, ip) {
					ips = append(ips, ip)
				}
			case *dns.CNAME:
				if cname == "" && strings.EqualFold(v.Hdr.Name, fqdn) {
					cname, _ = normalizeHost(v.Target)
				}
			}
		}
	}
	if len(ips) == 0 && cname == "" {
		return
	}
	g := r.g
	g.mu.Lock()
	defer g.mu.Unlock()
	n := g.nodes[host]
	if n == nil {
		return
	}
	addSource(n, SourceDNS)
	strs := make([]string, len(ips))
	for i, ip := range ips {
		g.addIP(host, ip, SourceDNS)
		strs[i] = ip.String()
	}
	if len(strs) > 0 {
		n.Data["ips"] = strings.Join(strs, ", ")
	}
	if cname != "" {
		n.Data["cname"] = cname
		if g.inScope(cname) {
			g.addHost(cname, SourceDNS)
			g.edge(host, cname, EdgeCNAME)
		}
	}
}

// enrich adds PTR, origin ASN, InternetDB and OTX facts to the IPs.
func (r *run) enrich(ctx context.Context) {
	g := r.g
	g.mu.Lock()
	ips := g.ipsByShare()
	g.mu.Unlock()
	if len(ips) > MaxEnrichedIPs {
		ips = ips[:MaxEnrichedIPs]
	}
	useIDB := r.enabled(SourceInternetDB)
	otxSet := map[string]bool{}
	if r.enabled(SourceOTX) {
		for _, s := range ips {
			if len(otxSet) >= MaxOTXIPs {
				break
			}
			if ip, err := netip.ParseAddr(s); err == nil && ip.Is4() {
				otxSet[s] = true
			}
		}
	}

	var (
		idbHits, idbErrs atomic.Int32
		idbLastErr       atomic.Value
	)
	t0 := time.Now()
	total := len(ips)
	r.progress(StageEnrich, 0, total, fmt.Sprintf("Enrichissement de %d IP", total))
	forEach(ctx, ips, EnrichConcurrency, func(s string) {
		ip, err := netip.ParseAddr(s)
		if err != nil {
			return
		}
		facts := map[string]string{}
		var asnID, asnName, country, rir string
		flagged := false

		if ans, err := r.m.query(ctx, ptrName(ip), dns.TypePTR); err == nil {
			var ptrs []string
			for _, rr := range ans {
				if p, ok := rr.(*dns.PTR); ok {
					if h, ok := normalizeHost(p.Ptr); ok {
						ptrs = append(ptrs, h)
					}
				}
			}
			if len(ptrs) > 0 {
				facts["ptr"] = strings.Join(ptrs, ", ")
			}
		}
		if r.m.originASN != nil {
			if n, name, prefix, cc, reg, err := r.m.originASN(ctx, ip); err == nil && n > 0 {
				asnID, asnName, country, rir = "AS"+strconv.Itoa(n), name, cc, reg
				facts["asn"] = asnID
				if name != "" {
					facts["asnName"] = name
				}
				if prefix != "" {
					facts["prefix"] = prefix
				}
			}
		}
		var idb *idbInfo
		if useIDB {
			body, err := r.m.get(ctx, r.m.idbBase+"/"+ip.String())
			switch {
			case err == nil:
				if d, perr := parseInternetDB(body); perr == nil {
					idb = &d
					idbHits.Add(1)
				} else {
					idbErrs.Add(1)
					idbLastErr.Store(perr.Error())
				}
			case errors.Is(err, errNotFound):
			default:
				idbErrs.Add(1)
				idbLastErr.Store(err.Error())
			}
		}
		if otxSet[s] {
			if body, err := r.m.get(ctx, r.m.otxBase+"/api/v1/indicators/IPv4/"+ip.String()+"/general"); err == nil {
				if n, err := parseOTXGeneral(body); err == nil {
					facts["pulses"] = strconv.Itoa(n)
					flagged = n > 0
				}
			}
		}

		g.mu.Lock()
		defer g.mu.Unlock()
		n := g.nodes[s]
		for k, v := range facts {
			n.Data[k] = v
		}
		if idb != nil {
			idb.apply(n)
			addSource(n, SourceInternetDB)
		}
		if flagged {
			n.Flagged = true
			addSource(n, SourceOTX)
		}
		if asnID != "" {
			a := g.node(asnID, KindASN, asnID)
			addSource(a, SourceDNS)
			if asnName != "" {
				a.Data["name"] = asnName
			}
			if country != "" {
				a.Data["country"] = country
			}
			if rir != "" {
				a.Data["rir"] = rir
			}
			g.edge(s, asnID, EdgeASN)
		}
	}, func(done int) {
		r.progress(StageEnrich, done, total, fmt.Sprintf("Enrichissement des IP : %d / %d", done, total))
	})

	if useIDB {
		src := r.sources[SourceInternetDB]
		src.Ms = time.Since(t0).Milliseconds()
		src.Count = int(idbHits.Load())
		src.Status = StatusOK
		switch {
		case ctx.Err() != nil && src.Count == 0 && total > 0:
			src.Status, src.Error = StatusError, "collecte annulée"
		case idbErrs.Load() > 0 && src.Count == 0:
			src.Status = StatusError
			if s, ok := idbLastErr.Load().(string); ok {
				src.Error = s
			}
		}
	}
}

// ptrName returns the reverse-lookup name of ip.
func ptrName(ip netip.Addr) string {
	name, err := dns.ReverseAddr(ip.String())
	if err != nil {
		return ""
	}
	return name
}

// pivot looks up other domains hosted on the most shared IPs.
func (r *run) pivot(ctx context.Context) {
	g := r.g
	g.mu.Lock()
	ips := g.ipsByShare()
	g.mu.Unlock()
	if len(ips) > MaxPivotIPs {
		ips = ips[:MaxPivotIPs]
	}
	total := len(ips)
	r.progress(StagePivot, 0, total, fmt.Sprintf("Recherche d'IP inverse sur %d IP", total))
	for i, ip := range ips {
		if ctx.Err() != nil {
			return
		}
		body, err := r.m.get(ctx, r.m.htBase+"/reverseiplookup/?q="+ip)
		var domains []string
		if err == nil {
			domains, err = parseReverseIP(body)
		}
		if err != nil {
			r.progress(StagePivot, i+1, total, fmt.Sprintf("IP inverse %s : erreur (%s)", ip, err.Error()))
			if strings.HasPrefix(strings.ToLower(err.Error()), "api count exceeded") {
				return // quota exhausted: the other lookups would fail too
			}
			continue
		}
		added := 0
		g.mu.Lock()
		for _, d := range domains {
			if added >= MaxPivotPerIP {
				break
			}
			if g.inScope(d) {
				continue
			}
			n, exists := g.nodes[d]
			if !exists {
				n = g.node(d, KindDomain, d)
				n.Data["pivot"] = "reverse-ip"
			}
			addSource(n, SourceHackerTarget)
			g.edge(ip, d, EdgeHosts)
			added++
		}
		g.mu.Unlock()
		r.progress(StagePivot, i+1, total, fmt.Sprintf("IP inverse %s : %d domaines", ip, added))
	}
}
