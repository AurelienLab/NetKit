package osint

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// markCancelled turns the enabled sources that never ran into errors when
// the run was cancelled.
func (r *run) markCancelled(ctx context.Context, applicable ...string) {
	if ctx.Err() == nil {
		return
	}
	for _, name := range applicable {
		if src := r.sources[name]; r.enabled(name) && src.Status == StatusSkipped {
			src.Status, src.Error = StatusError, "collecte annulée"
		}
	}
}

// setSource records the outcome of a source.
func (r *run) setSource(name string, count int, ms int64, err error) {
	src := r.sources[name]
	src.Ms = ms
	if err != nil {
		src.Status, src.Count, src.Error = StatusError, 0, err.Error()
		return
	}
	src.Status, src.Count, src.Error = StatusOK, count, ""
}

// --- IP target ---

// runIP maps an IP: enrich the IP, find the domains it hosts, resolve them,
// then (depth 2) look up their subdomains on crt.sh.
func (r *run) runIP(ctx context.Context) {
	defer r.markCancelled(ctx, SourceHackerTarget, SourceInternetDB, SourceOTX, SourceRIPEstat, SourceCrtsh)

	root := r.target
	ip := netip.MustParseAddr(root)
	r.progress(StageEnrich, 0, 1, "Enrichissement de "+root)
	t0 := time.Now()
	res := r.enrichIP(ctx, root, enrichPlan{
		ptr:  true,
		idb:  r.enabled(SourceInternetDB),
		otx:  r.enabled(SourceOTX),
		ripe: r.enabled(SourceRIPEstat),
	})
	if r.enabled(SourceRIPEstat) {
		count := 0
		if res.ripeOK {
			count = 1
		}
		var err error
		if res.ripeUsed && !res.ripeOK {
			err = res.ripeErr
		}
		if ctx.Err() == nil || res.ripeUsed {
			r.setSource(SourceRIPEstat, count, time.Since(t0).Milliseconds(), err)
		}
	}
	msg := root + " : ASN inconnu"
	if res.asn != "" {
		msg = strings.TrimSpace(root + " : " + res.asn + " " + res.asnName)
	}
	r.progress(StageEnrich, 1, 1, msg)
	if ctx.Err() != nil {
		return
	}

	r.collectIPSources(ctx, ip, res)
	if ctx.Err() == nil && r.opts.Resolve && len(r.ipDomains) > 0 {
		r.resolveIPDomains(ctx)
	}
	if ctx.Err() == nil && r.opts.Depth == 2 && r.enabled(SourceCrtsh) && len(r.ipDomains) > 0 {
		r.crtshSubdomains(ctx)
	}
}

// collectIPSources asks HackerTarget reverse IP and OTX passive DNS in
// parallel, takes the InternetDB hostnames found at the enrich stage, and
// adds the domains (at most MaxHosts) linked to the IP by "hosts" edges.
func (r *run) collectIPSources(ctx context.Context, ip netip.Addr, root enrichResult) {
	order := []string{SourceHackerTarget, SourceInternetDB, SourceOTX}
	var names []string
	for _, name := range order {
		if r.enabled(name) {
			names = append(names, name)
		}
	}
	total := len(names)
	r.progress(StageSources, 0, total, fmt.Sprintf("Interrogation de %d sources", total))
	if total == 0 {
		return
	}
	family := "IPv4"
	if ip.Is6() {
		family = "IPv6"
	}
	fetchers := map[string]func() ([]string, error){
		SourceHackerTarget: func() ([]string, error) {
			body, err := r.m.get(ctx, r.m.htBase+"/reverseiplookup/?q="+url.QueryEscape(ip.String()))
			if err != nil {
				return nil, err
			}
			d, err := parseReverseIP(body)
			if err != nil {
				return nil, err
			}
			return domainNames(d), nil
		},
		SourceInternetDB: func() ([]string, error) {
			if root.idbErr != nil {
				return nil, root.idbErr
			}
			if root.idb == nil {
				return []string{}, nil
			}
			return domainNames(root.idb.Hostnames), nil
		},
		SourceOTX: func() ([]string, error) {
			body, err := r.m.getOTX(ctx, r.m.otxBase+"/api/v1/indicators/"+family+"/"+ip.String()+"/passive_dns")
			if err != nil {
				return nil, err
			}
			return parseOTXHostnames(body)
		},
	}

	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		done  int
		found = map[string][]string{}
	)
	for _, name := range names {
		wg.Add(1)
		go func(name string) {
			defer wg.Done()
			t0 := time.Now()
			domains, err := fetchers[name]()
			ms := time.Since(t0).Milliseconds()
			mu.Lock()
			defer mu.Unlock()
			r.setSource(name, len(domains), ms, err)
			var msg string
			if err != nil {
				msg = fmt.Sprintf("%s : erreur (%s)", displayName[name], err.Error())
			} else {
				found[name] = domains
				msg = fmt.Sprintf("%s : %d domaines", displayName[name], len(domains))
			}
			done++
			r.progress(StageSources, done, total, msg)
		}(name)
	}
	wg.Wait()

	// Sources in order, then alphabetical; at most MaxHosts domains.
	var kept, all []string
	truncatedBy := []string{}
	for _, name := range order {
		for _, d := range found[name] {
			if slices.Contains(all, d) {
				continue
			}
			all = append(all, d)
			if len(kept) < r.opts.MaxHosts {
				kept = append(kept, d)
			} else if !slices.Contains(truncatedBy, displayName[name]) {
				truncatedBy = append(truncatedBy, displayName[name])
			}
		}
	}
	g := r.g
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, d := range kept {
		n := g.node(d, KindDomain, d)
		for _, name := range order {
			if slices.Contains(found[name], d) {
				addSource(n, name)
			}
		}
		g.edge(r.target, d, EdgeHosts)
	}
	if len(all) > len(kept) {
		g.limit(fmt.Sprintf("%d domaines retenus sur %d trouvés sur cette IP, liste tronquée (%s)",
			len(kept), len(all), strings.Join(truncatedBy, ", ")))
	}
	r.ipDomains = kept
}

// resolveIPDomains resolves the domains found on the IP (A and AAAA only)
// and enriches the other IPs: ASN for at most MaxOtherIPs, plus InternetDB
// and OTX when there are no more than MaxFullOtherIPs.
func (r *run) resolveIPDomains(ctx context.Context) {
	hosts := r.ipDomains
	total := len(hosts)
	r.progress(StageResolve, 0, total, fmt.Sprintf("Résolution DNS de %d domaines", total))
	forEach(ctx, hosts, ResolveConcurrency, func(h string) {
		r.resolveHostTypes(ctx, h, dns.TypeA, dns.TypeAAAA)
	}, func(done int) {
		r.progress(StageResolve, done, total, fmt.Sprintf("Résolution DNS : %d / %d", done, total))
	})
	if ctx.Err() != nil {
		return
	}

	g := r.g
	g.mu.Lock()
	var others []string
	for _, id := range g.ipsByShare() {
		if id != r.target {
			others = append(others, id)
		}
	}
	if len(others) > MaxOtherIPs {
		g.limit(fmt.Sprintf("%d IP enrichies sur %d", MaxOtherIPs, len(others)))
		others = others[:MaxOtherIPs]
	}
	g.mu.Unlock()
	if len(others) == 0 {
		return
	}
	full := len(others) <= MaxFullOtherIPs
	plan := enrichPlan{idb: full && r.enabled(SourceInternetDB), otx: full && r.enabled(SourceOTX)}
	n := len(others)
	r.progress(StageResolve, 0, n, fmt.Sprintf("Enrichissement de %d autres IP", n))
	forEach(ctx, others, EnrichConcurrency, func(s string) {
		r.enrichIP(ctx, s, plan)
	}, func(done int) {
		r.progress(StageResolve, done, n, fmt.Sprintf("Enrichissement des autres IP : %d / %d", done, n))
	})
}

// crtshSubdomains looks up on crt.sh the subdomains of the first
// MaxCrtshDomains domains found on the IP; they are not resolved.
func (r *run) crtshSubdomains(ctx context.Context) {
	domains := r.ipDomains
	if len(domains) > MaxCrtshDomains {
		domains = domains[:MaxCrtshDomains]
	}
	total := len(domains)
	r.progress(StagePivot, 0, total, fmt.Sprintf("Sous-domaines crt.sh de %d domaines (jusqu'à %s par domaine)", total, formatSeconds(r.m.crtshTimeout)))
	var (
		mu         sync.Mutex
		cited      = map[string]bool{}
		ok, capped int
		lastErr    error
		t0         = time.Now()
	)
	forEach(ctx, domains, 4, func(d string) {
		res, err := r.m.fetchCrtsh(ctx, d)
		mu.Lock()
		defer mu.Unlock()
		if err != nil {
			lastErr = err
			return
		}
		ok++
		subs := []string{}
		for _, h := range res.hits {
			if h.host != d && !slices.Contains(subs, h.host) {
				subs = append(subs, h.host)
			}
		}
		slices.Sort(subs)
		if len(subs) > MaxCrtshPerDomain {
			subs = subs[:MaxCrtshPerDomain]
			capped++
		}
		g := r.g
		g.mu.Lock()
		for _, s := range subs {
			n := g.node(s, KindSubdomain, s) // an existing node keeps its kind
			addSource(n, SourceCrtsh)
			cited[s] = true
			g.edge(d, s, EdgeSub)
		}
		g.mu.Unlock()
	}, func(done int) {
		r.progress(StagePivot, done, total, fmt.Sprintf("crt.sh : %d / %d domaines", done, total))
	})

	var err error
	if ok == 0 && lastErr != nil {
		err = lastErr
	}
	if ok == 0 && lastErr == nil && ctx.Err() != nil {
		err = errors.New("collecte annulée")
	}
	r.setSource(SourceCrtsh, len(cited), time.Since(t0).Milliseconds(), err)
	if capped > 0 {
		r.g.mu.Lock()
		r.g.limit(fmt.Sprintf("crt.sh : %d sous-domaines au plus par domaine (%d domaines tronqués)", MaxCrtshPerDomain, capped))
		r.g.mu.Unlock()
	}
}

// --- ASN target ---

// runASN maps an autonomous system: its name, then the prefixes it
// announces according to RIPEstat.
func (r *run) runASN(ctx context.Context) {
	defer r.markCancelled(ctx, SourceRIPEstat)
	asnID := r.target
	asn, _ := strconv.Atoi(strings.TrimPrefix(asnID, "AS"))
	g := r.g

	if r.opts.Depth == 2 {
		g.mu.Lock()
		g.limit("profondeur 2 sans effet pour un ASN")
		g.mu.Unlock()
	}

	r.progress(StageEnrich, 0, 1, "Informations sur "+asnID)
	msg := asnID + " : nom inconnu"
	if r.m.asInfo != nil {
		if name, country, rir, err := r.m.asInfo(ctx, asn); err == nil {
			g.mu.Lock()
			n := g.nodes[asnID]
			addSource(n, SourceDNS)
			for k, v := range map[string]string{"name": name, "country": country, "rir": rir} {
				if v != "" {
					n.Data[k] = v
				}
			}
			g.mu.Unlock()
			if name != "" {
				msg = asnID + " : " + name
				if country != "" {
					msg += " (" + country + ")"
				}
			}
		}
	}
	r.progress(StageEnrich, 1, 1, msg)
	if ctx.Err() != nil {
		return
	}

	if !r.enabled(SourceRIPEstat) {
		r.progress(StageSources, 0, 0, "Aucune source applicable à un ASN (RIPEstat non sélectionnée)")
		return
	}
	r.progress(StageSources, 0, 1, "Préfixes annoncés par "+asnID)
	t0 := time.Now()
	prefixes, err := r.m.fetchAnnouncedPrefixes(ctx, asnID)
	r.setSource(SourceRIPEstat, len(prefixes), time.Since(t0).Milliseconds(), err)
	if err != nil {
		r.progress(StageSources, 1, 1, fmt.Sprintf("RIPEstat : erreur (%s)", err.Error()))
		return
	}
	g.mu.Lock()
	root := g.nodes[asnID]
	root.Data["prefixes"] = strconv.Itoa(len(prefixes))
	addSource(root, SourceRIPEstat)
	shown := prefixes
	if len(shown) > MaxPrefixes {
		g.limit(fmt.Sprintf("%d préfixes affichés sur %d annoncés", MaxPrefixes, len(prefixes)))
		shown = shown[:MaxPrefixes]
	}
	for _, p := range shown {
		id := p.prefix.String()
		n := g.node(id, KindPrefix, id)
		addSource(n, SourceRIPEstat)
		n.Data["family"] = "IPv6"
		if p.prefix.Addr().Is4() {
			n.Data["family"] = "IPv4"
		}
		setFirstSeen(n, p.firstSeen)
		g.edge(asnID, id, EdgeAnnounces)
	}
	g.mu.Unlock()
	r.progress(StageSources, 1, 1, fmt.Sprintf("RIPEstat : %d préfixes annoncés", len(prefixes)))
}
