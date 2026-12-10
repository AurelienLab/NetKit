// Package dnsprop checks how a DNS record propagates across public resolvers.
package dnsprop

// Resolver is a public recursive resolver queried on port 53.
type Resolver struct {
	Name    string `json:"name"`
	Addr    string `json:"addr"`
	Country string `json:"country"`
}

// DefaultResolvers is the list queried by the propagation tool.
// Only resolvers that answer third parties belong here: ISP resolvers
// (Orange, Free, SFR, Bouygues…) only serve their own customers.
func DefaultResolvers() []Resolver {
	return []Resolver{
		{"Cloudflare", "1.1.1.1", "Anycast"},
		{"Google", "8.8.8.8", "Anycast"},
		{"Quad9", "9.9.9.9", "Anycast"},
		{"OpenDNS", "208.67.222.222", "Anycast"},
		{"AdGuard", "94.140.14.14", "Anycast"},
		{"DNS.SB", "185.222.222.222", "Anycast"},
		{"Comodo", "8.26.56.26", "Anycast"},
		{"CleanBrowsing", "185.228.168.9", "Anycast"},
		{"Control D", "76.76.2.0", "Anycast"},
		{"NextDNS", "45.90.28.0", "Anycast"},
		{"Hurricane Electric", "74.82.42.42", "Anycast"},
		{"Neustar UltraDNS", "156.154.70.1", "États-Unis"},
		{"Dyn (Oracle)", "216.146.35.35", "États-Unis"},
		{"CIRA Canadian Shield", "149.112.121.10", "Canada"},
		{"Deutsche Telekom", "194.25.0.60", "Allemagne"},
		{"CZ.NIC ODVR", "193.17.47.1", "Tchéquie"},
		{"Gcore", "95.85.95.85", "Luxembourg"},
		{"OpenNIC", "94.247.43.254", "Pays-Bas"},
		{"Yandex", "77.88.8.8", "Russie"},
		{"NTT", "129.250.35.250", "Japon"},
		{"Quad101", "101.101.101.101", "Taïwan"},
		{"114DNS", "114.114.114.114", "Chine"},
	}
}
