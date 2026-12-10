package ports

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// MaxPorts bounds the number of ports of one scan.
const MaxPorts = 1024

// CommonKeyword expands to CommonPorts in a port spec.
const CommonKeyword = "courants"

// CommonPorts is the list behind the "courants" keyword.
var CommonPorts = []int{21, 22, 23, 25, 53, 80, 110, 143, 443, 465, 587, 993, 995,
	1433, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 27017}

// ParsePortSpec expands "22,80,443,8000-8100" or "courants" (mixable) into a
// sorted list of unique ports, at most MaxPorts.
func ParsePortSpec(spec string) ([]int, error) {
	var seen [65536]bool
	count := 0
	add := func(p int) error {
		if !seen[p] {
			seen[p] = true
			count++
			if count > MaxPorts {
				return fmt.Errorf("trop de ports (max %d)", MaxPorts)
			}
		}
		return nil
	}
	tokens := strings.FieldsFunc(spec, func(r rune) bool { return r == ',' || r == ' ' || r == ';' || r == '\t' || r == '\n' })
	if len(tokens) == 0 {
		return nil, errors.New("liste de ports vide")
	}
	for _, tok := range tokens {
		if strings.EqualFold(tok, CommonKeyword) {
			for _, p := range CommonPorts {
				if err := add(p); err != nil {
					return nil, err
				}
			}
			continue
		}
		lo, hi := tok, tok
		if a, b, ok := strings.Cut(tok, "-"); ok {
			lo, hi = a, b
		}
		from, err1 := parsePort(lo)
		to, err2 := parsePort(hi)
		if err1 != nil || err2 != nil || from > to {
			return nil, fmt.Errorf("ports invalides : %s", tok)
		}
		if to-from+1 > MaxPorts {
			return nil, fmt.Errorf("trop de ports (max %d)", MaxPorts)
		}
		for p := from; p <= to; p++ {
			if err := add(p); err != nil {
				return nil, err
			}
		}
	}
	out := make([]int, 0, count)
	for p, ok := range seen {
		if ok {
			out = append(out, p)
		}
	}
	slices.Sort(out)
	return out, nil
}

func parsePort(s string) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("port invalide : %s", s)
	}
	return n, nil
}

// ServiceName returns the usual IANA service name of a TCP port, or "".
func ServiceName(port int) string {
	return services[port]
}

var services = map[int]string{
	7: "echo", 9: "discard", 13: "daytime", 19: "chargen", 20: "ftp-data", 21: "ftp", 22: "ssh",
	23: "telnet", 25: "smtp", 37: "time", 43: "whois", 49: "tacacs", 53: "domain", 67: "bootps",
	69: "tftp", 70: "gopher", 79: "finger", 80: "http", 88: "kerberos", 102: "iso-tsap",
	110: "pop3", 111: "sunrpc", 113: "ident", 119: "nntp", 123: "ntp", 135: "msrpc",
	137: "netbios-ns", 139: "netbios-ssn", 143: "imap", 161: "snmp", 179: "bgp", 194: "irc",
	389: "ldap", 427: "svrloc", 443: "https", 444: "snpp", 445: "microsoft-ds", 464: "kpasswd",
	465: "submissions", 497: "retrospect", 500: "isakmp", 512: "exec", 513: "login", 514: "shell",
	515: "printer", 543: "klogin", 544: "kshell", 548: "afp", 554: "rtsp", 587: "submission",
	631: "ipp", 636: "ldaps", 646: "ldp", 873: "rsync", 853: "domain-s", 902: "vmware-auth",
	989: "ftps-data", 990: "ftps", 993: "imaps", 995: "pop3s", 1025: "blackjack", 1080: "socks",
	1194: "openvpn", 1433: "ms-sql-s", 1434: "ms-sql-m", 1521: "oracle", 1723: "pptp",
	1883: "mqtt", 1900: "ssdp", 2049: "nfs", 2082: "cpanel", 2083: "cpanel-ssl", 2181: "zookeeper",
	2375: "docker", 2376: "docker-s", 2379: "etcd-client", 3000: "ppp", 3128: "squid", 3260: "iscsi",
	3306: "mysql", 3389: "ms-wbt-server", 3690: "svn", 4369: "epmd", 4443: "pharos", 5000: "commplex-main",
	5060: "sip", 5061: "sips", 5222: "xmpp-client", 5269: "xmpp-server", 5353: "mdns",
	5432: "postgresql", 5671: "amqps", 5672: "amqp", 5900: "vnc", 5985: "wsman", 5986: "wsmans",
	6379: "redis", 6443: "sun-sr-https", 6667: "ircd", 7000: "afs3-fileserver", 8000: "http-alt",
	8008: "http-alt", 8080: "http-alt", 8081: "sunproxyadmin", 8443: "https-alt", 8883: "secure-mqtt",
	8888: "ddi-tcp-1", 9000: "cslistener", 9090: "websm", 9100: "jetdirect", 9200: "wap-wsp",
	9418: "git", 9999: "distinct", 10000: "ndmp", 11211: "memcache", 25565: "minecraft",
	27017: "mongodb", 50000: "ibm-db2",
}
