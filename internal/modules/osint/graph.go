package osint

import (
	"cmp"
	"net/netip"
	"slices"
	"sync"
)

// graph accumulates nodes and deduplicated edges; safe for concurrent use
// through its mutex (callers lock around batches of mutations).
type graph struct {
	mu        sync.Mutex
	domain    string
	nodes     map[string]*Node
	edges     map[Edge]struct{}
	truncated bool
}

func newGraph(domain string) *graph {
	g := &graph{domain: domain, nodes: map[string]*Node{}, edges: map[Edge]struct{}{}}
	g.node(domain, KindDomain, domain)
	return g
}

// inScope tells whether host is the queried domain or one of its subdomains.
func (g *graph) inScope(host string) bool {
	return inScope(g.domain, host)
}

// node returns the node id, creating it with kind and label when missing.
// Caller holds the lock.
func (g *graph) node(id, kind, label string) *Node {
	n, ok := g.nodes[id]
	if !ok {
		n = &Node{ID: id, Kind: kind, Label: label, Sources: []string{}, Data: map[string]string{}}
		g.nodes[id] = n
	}
	return n
}

// edge adds a deduplicated edge. Caller holds the lock.
func (g *graph) edge(from, to, kind string) {
	if from == to {
		return
	}
	g.edges[Edge{From: from, To: to, Kind: kind}] = struct{}{}
}

func addSource(n *Node, source string) {
	if source != "" && !slices.Contains(n.Sources, source) {
		n.Sources = append(n.Sources, source)
	}
}

// addHost records an in-scope host cited by source. Caller holds the lock.
func (g *graph) addHost(host, source string) *Node {
	if host == g.domain {
		n := g.nodes[host]
		addSource(n, source)
		return n
	}
	n := g.node(host, KindSubdomain, host)
	addSource(n, source)
	g.edge(g.domain, host, EdgeSub)
	return n
}

// addIP records an address linked to host. Caller holds the lock.
func (g *graph) addIP(host string, ip netip.Addr, source string) *Node {
	ip = ip.Unmap()
	id := ip.String()
	n := g.node(id, KindIP, id)
	addSource(n, source)
	kind := EdgeA
	if ip.Is6() {
		kind = EdgeAAAA
	}
	if host != "" {
		g.edge(host, id, kind)
	}
	return n
}

// setFirstSeen keeps the oldest date (YYYY-MM-DD strings compare lexically).
func setFirstSeen(n *Node, date string) {
	if len(date) >= 10 {
		date = date[:10]
	}
	if date == "" {
		return
	}
	if cur, ok := n.Data["firstSeen"]; !ok || date < cur {
		n.Data["firstSeen"] = date
	}
}

// hostsByName returns the domain and subdomain nodes, apex first then
// alphabetical. Pivot domains are excluded. Caller holds the lock.
func (g *graph) hostsByName() []string {
	var out []string
	for id, n := range g.nodes {
		if id == g.domain {
			continue
		}
		if n.Kind == KindSubdomain || ((n.Kind == KindNS || n.Kind == KindMX) && g.inScope(id)) {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return append([]string{g.domain}, out...)
}

// ipsByShare returns IP ids, most shared (linked to the most hosts) first.
// Caller holds the lock.
func (g *graph) ipsByShare() []string {
	share := map[string]int{}
	for e := range g.edges {
		if e.Kind == EdgeA || e.Kind == EdgeAAAA {
			share[e.To]++
		}
	}
	var out []string
	for id, n := range g.nodes {
		if n.Kind == KindIP {
			out = append(out, id)
		}
	}
	slices.SortFunc(out, func(a, b string) int {
		if c := cmp.Compare(share[b], share[a]); c != 0 {
			return c
		}
		return cmp.Compare(a, b)
	})
	return out
}

var kindRank = map[string]int{KindDomain: 0, KindSubdomain: 1, KindNS: 2, KindMX: 3, KindIP: 4, KindASN: 5}

// snapshot returns sorted copies of nodes and edges: queried domain first,
// then by kind and id.
func (g *graph) snapshot() ([]Node, []Edge, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	nodes := make([]Node, 0, len(g.nodes))
	for _, n := range g.nodes {
		c := *n
		c.Sources = slices.Clone(n.Sources)
		slices.Sort(c.Sources)
		c.Data = make(map[string]string, len(n.Data))
		for k, v := range n.Data {
			c.Data[k] = v
		}
		nodes = append(nodes, c)
	}
	slices.SortFunc(nodes, func(a, b Node) int {
		if (a.ID == g.domain) != (b.ID == g.domain) {
			if a.ID == g.domain {
				return -1
			}
			return 1
		}
		if c := cmp.Compare(kindRank[a.Kind], kindRank[b.Kind]); c != 0 {
			return c
		}
		return cmp.Compare(a.ID, b.ID)
	})
	edges := make([]Edge, 0, len(g.edges))
	for e := range g.edges {
		edges = append(edges, e)
	}
	slices.SortFunc(edges, func(a, b Edge) int {
		return cmp.Or(cmp.Compare(a.From, b.From), cmp.Compare(a.To, b.To), cmp.Compare(a.Kind, b.Kind))
	})
	return nodes, edges, g.truncated
}
