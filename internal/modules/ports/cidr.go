// Package ports holds the subnet calculator (pure computation) and the TCP
// connect port scanner.
package ports

import (
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"strconv"
	"strings"
)

// Info describes an address block as returned by CIDRInfo.
type Info struct {
	Input         string `json:"input"`
	CIDR          string `json:"cidr"`
	Version       int    `json:"version"`
	Prefix        int    `json:"prefix"`
	Address       string `json:"address"`
	Network       string `json:"network"`
	Broadcast     string `json:"broadcast"`
	FirstHost     string `json:"firstHost"`
	LastHost      string `json:"lastHost"`
	Hosts         string `json:"hosts"`
	Netmask       string `json:"netmask"`
	Wildcard      string `json:"wildcard"`
	NetmaskBinary string `json:"netmaskBinary"`
	Class         string `json:"class"`
	Scope         string `json:"scope"`
}

// MaxSubnets bounds the number of results of CIDRSplit.
const MaxSubnets = 1024

// CIDRInfo computes the properties of an address block. It never touches the network.
func CIDRInfo(input string) (Info, error) {
	addr, prefix, err := parseBlock(input)
	if err != nil {
		return Info{}, err
	}
	bits := addr.BitLen()
	pfx := netip.PrefixFrom(addr, prefix).Masked()
	network := pfx.Addr()
	mask := maskBytes(bits, prefix)
	last := lastAddr(network, mask)

	info := Info{
		Input:   strings.TrimSpace(input),
		CIDR:    pfx.String(),
		Prefix:  prefix,
		Address: addr.String(),
		Network: network.String(),
		Scope:   scopeOf(addr),
	}
	size := new(big.Int).Lsh(big.NewInt(1), uint(bits-prefix))

	if addr.Is4() {
		info.Version = 4
		info.Broadcast = last.String()
		info.Netmask = netip.AddrFrom4([4]byte(mask)).String()
		wild := make([]byte, 4)
		bin := make([]string, 4)
		for i, b := range mask {
			wild[i] = ^b
			bin[i] = fmt.Sprintf("%08b", b)
		}
		info.Wildcard = netip.AddrFrom4([4]byte(wild)).String()
		info.NetmaskBinary = strings.Join(bin, ".")
		info.Class = classOf(addr)
		switch prefix {
		case 32, 31:
			info.FirstHost = network.String()
			info.LastHost = last.String()
			info.Hosts = size.String()
		default:
			info.FirstHost = network.Next().String()
			info.LastHost = last.Prev().String()
			info.Hosts = size.Sub(size, big.NewInt(2)).String()
		}
		return info, nil
	}

	info.Version = 6
	info.FirstHost = network.String()
	info.LastHost = last.String()
	info.Hosts = size.String()
	groups := make([]string, 8)
	for i := range groups {
		groups[i] = fmt.Sprintf("%02x%02x", mask[2*i], mask[2*i+1])
	}
	info.Netmask = strings.Join(groups, ":")
	return info, nil
}

// CIDRSplit lists the subnets of size newPrefix contained in cidr.
func CIDRSplit(cidr string, newPrefix int) ([]string, error) {
	addr, prefix, err := parseBlock(cidr)
	if err != nil {
		return nil, err
	}
	bits := addr.BitLen()
	if newPrefix <= prefix || newPrefix > bits {
		return nil, fmt.Errorf("nouveau préfixe invalide : /%d (attendu entre /%d et /%d)", newPrefix, prefix+1, bits)
	}
	if newPrefix-prefix > 10 { // 2^10 = MaxSubnets
		return nil, fmt.Errorf("trop de sous-réseaux (max %d)", MaxSubnets)
	}
	count := 1 << (newPrefix - prefix)
	base := new(big.Int).SetBytes(addr.AsSlice())
	base.Rsh(base, uint(bits-prefix)).Lsh(base, uint(bits-prefix))
	step := new(big.Int).Lsh(big.NewInt(1), uint(bits-newPrefix))
	out := make([]string, 0, count)
	cur := new(big.Int).Set(base)
	buf := make([]byte, bits/8)
	for range count {
		cur.FillBytes(buf)
		a, _ := netip.AddrFromSlice(buf)
		out = append(out, netip.PrefixFrom(a, newPrefix).String())
		cur.Add(cur, step)
	}
	return out, nil
}

// parseBlock accepts "a/len", "a/dotted-mask", "a dotted-mask" or a bare address.
func parseBlock(input string) (netip.Addr, int, error) {
	s := strings.TrimSpace(input)
	if s == "" {
		return netip.Addr{}, 0, errors.New("adresse vide")
	}
	var addrPart, maskPart string
	if i := strings.IndexByte(s, '/'); i >= 0 {
		addrPart, maskPart = strings.TrimSpace(s[:i]), strings.TrimSpace(s[i+1:])
	} else if f := strings.Fields(s); len(f) == 2 {
		addrPart, maskPart = f[0], f[1]
	} else if len(f) == 1 {
		addrPart = f[0]
	} else {
		return netip.Addr{}, 0, fmt.Errorf("adresse invalide : %s", s)
	}
	addr, err := netip.ParseAddr(addrPart)
	if err != nil || addr.Zone() != "" {
		return netip.Addr{}, 0, fmt.Errorf("adresse invalide : %s", addrPart)
	}
	addr = addr.Unmap()
	bits := addr.BitLen()
	if maskPart == "" {
		if strings.Contains(s, "/") {
			return netip.Addr{}, 0, fmt.Errorf("préfixe manquant : %s", s)
		}
		return addr, bits, nil
	}
	if n, err := strconv.Atoi(maskPart); err == nil {
		if n < 0 || n > bits {
			return netip.Addr{}, 0, fmt.Errorf("préfixe invalide : /%s", maskPart)
		}
		return addr, n, nil
	}
	m, err := netip.ParseAddr(maskPart)
	if err != nil || !addr.Is4() || !m.Is4() {
		return netip.Addr{}, 0, fmt.Errorf("masque invalide : %s", maskPart)
	}
	n, ok := maskLen(m.AsSlice())
	if !ok {
		return netip.Addr{}, 0, fmt.Errorf("masque non contigu : %s", maskPart)
	}
	return addr, n, nil
}

// maskLen returns the prefix length of a contiguous mask.
func maskLen(mask []byte) (int, bool) {
	n, seenZero := 0, false
	for _, b := range mask {
		for i := 7; i >= 0; i-- {
			if b&(1<<i) != 0 {
				if seenZero {
					return 0, false
				}
				n++
			} else {
				seenZero = true
			}
		}
	}
	return n, true
}

func maskBytes(bits, prefix int) []byte {
	m := make([]byte, bits/8)
	for i := range m {
		switch {
		case prefix >= 8:
			m[i] = 0xff
			prefix -= 8
		case prefix > 0:
			m[i] = byte(0xff << (8 - prefix))
			prefix = 0
		}
	}
	return m
}

func lastAddr(network netip.Addr, mask []byte) netip.Addr {
	b := network.AsSlice()
	for i := range b {
		b[i] |= ^mask[i]
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

func classOf(a netip.Addr) string {
	switch first := a.As4()[0]; {
	case first < 128:
		return "A"
	case first < 192:
		return "B"
	case first < 224:
		return "C"
	case first < 240:
		return "D"
	default:
		return "E"
	}
}

type scopeRange struct {
	prefix netip.Prefix
	scope  string
}

// Scope labels shown in the UI.
const (
	ScopePublic        = "public"
	ScopePrivate       = "privé"
	ScopeLoopback      = "bouclage"
	ScopeLinkLocal     = "lien local"
	ScopeMulticast     = "multicast"
	ScopeReserved      = "réservé"
	ScopeShared        = "partagé"
	ScopeDocumentation = "documentation"
)

func mustRanges(pairs ...string) []scopeRange {
	out := make([]scopeRange, 0, len(pairs)/2)
	for i := 0; i < len(pairs); i += 2 {
		out = append(out, scopeRange{netip.MustParsePrefix(pairs[i]), pairs[i+1]})
	}
	return out
}

// Checked in order; the first match wins.
var v4Scopes = mustRanges(
	"0.0.0.0/8", ScopeReserved, // RFC 1122
	"127.0.0.0/8", ScopeLoopback, // RFC 1122
	"169.254.0.0/16", ScopeLinkLocal, // RFC 3927
	"10.0.0.0/8", ScopePrivate, // RFC 1918
	"172.16.0.0/12", ScopePrivate,
	"192.168.0.0/16", ScopePrivate,
	"100.64.0.0/10", ScopeShared, // RFC 6598
	"192.0.2.0/24", ScopeDocumentation, // RFC 5737
	"198.51.100.0/24", ScopeDocumentation,
	"203.0.113.0/24", ScopeDocumentation,
	"192.0.0.0/24", ScopeReserved,
	"198.18.0.0/15", ScopeReserved,
	"224.0.0.0/4", ScopeMulticast, // RFC 5771
	"240.0.0.0/4", ScopeReserved, // includes 255.255.255.255
)

var v6Scopes = mustRanges(
	"::1/128", ScopeLoopback, // RFC 4291
	"::/128", ScopeReserved,
	"fe80::/10", ScopeLinkLocal,
	"fc00::/7", ScopePrivate, // RFC 4193
	"ff00::/8", ScopeMulticast,
	"2001:db8::/32", ScopeDocumentation, // RFC 3849
	"2000::/3", ScopePublic,
)

func scopeOf(a netip.Addr) string {
	if a.Is4() {
		for _, r := range v4Scopes {
			if r.prefix.Contains(a) {
				return r.scope
			}
		}
		return ScopePublic
	}
	for _, r := range v6Scopes {
		if r.prefix.Contains(a) {
			return r.scope
		}
	}
	return ScopeReserved
}
