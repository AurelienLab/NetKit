// Package tlscert opens a single TLS connection to a target and describes the
// certificate chain it presents, the negotiated parameters and the result of a
// separate chain verification against the system roots.
package tlscert

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	defaultPort = 443
	dialTimeout = 8 * time.Second
	hoursPerDay = 24
)

// Cert describes one certificate of the chain presented by the server.
type Cert struct {
	Subject    string    `json:"subject"`
	SubjectOrg string    `json:"subjectOrg"`
	Issuer     string    `json:"issuer"`
	IssuerOrg  string    `json:"issuerOrg"`
	Serial     string    `json:"serial"`
	NotBefore  time.Time `json:"notBefore"`
	NotAfter   time.Time `json:"notAfter"`
	DaysLeft   int       `json:"daysLeft"`
	SANs       []string  `json:"sans"`
	SigAlg     string    `json:"sigAlg"`
	KeyAlg     string    `json:"keyAlg"`
	KeyBits    int       `json:"keyBits"`
	SHA256     string    `json:"sha256"`
	IsCA       bool      `json:"isCA"`
}

// Report is the result of one inspection.
type Report struct {
	At            time.Time `json:"at"`
	Host          string    `json:"host"`
	Port          int       `json:"port"`
	ServerName    string    `json:"serverName"`
	IP            string    `json:"ip"`
	Protocol      string    `json:"protocol"`
	Cipher        string    `json:"cipher"`
	ALPN          string    `json:"alpn"`
	OCSPStapled   bool      `json:"ocspStapled"`
	Chain         []Cert    `json:"chain"`
	Valid         bool      `json:"valid"`
	VerifyError   string    `json:"verifyError"`
	HostnameMatch bool      `json:"hostnameMatch"`
	SelfSigned    bool      `json:"selfSigned"`
	Expired       bool      `json:"expired"`
	DaysLeft      int       `json:"daysLeft"`
	HandshakeMs   float64   `json:"handshakeMs"`
}

// options holds test hooks; the production path uses the zero value.
type options struct {
	roots *x509.CertPool // nil = system roots
	now   func() time.Time
}

// Inspect connects to host:port, performs a TLS handshake (SNI = serverName)
// and reports the presented chain. An invalid certificate is not an error.
func Inspect(ctx context.Context, host string, port int, serverName string) (Report, error) {
	return inspect(ctx, host, port, serverName, options{})
}

func inspect(ctx context.Context, host string, port int, serverName string, opt options) (Report, error) {
	if opt.now == nil {
		opt.now = time.Now
	}
	host, port, sni, err := normalize(host, port, serverName)
	if err != nil {
		return Report{}, err
	}
	rep := Report{
		At:         opt.now(),
		Host:       host,
		Port:       port,
		ServerName: sni,
		Chain:      []Cert{},
	}

	dctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	d := net.Dialer{Timeout: dialTimeout}
	raw, err := d.DialContext(dctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return Report{}, fmt.Errorf("connexion impossible : %w", err)
	}
	defer raw.Close()
	if ra, ok := raw.RemoteAddr().(*net.TCPAddr); ok {
		rep.IP = ra.IP.String()
	}

	conn := tls.Client(raw, &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true, //nolint:gosec // verification is done separately below
		NextProtos:         []string{"h2", "http/1.1"},
		MinVersion:         tls.VersionTLS10,
	})
	start := time.Now()
	if err := conn.HandshakeContext(dctx); err != nil {
		return Report{}, fmt.Errorf("connexion impossible : poignée de main TLS : %w", err)
	}
	rep.HandshakeMs = float64(time.Since(start).Microseconds()) / 1000
	defer conn.Close()

	st := conn.ConnectionState()
	rep.Protocol = tls.VersionName(st.Version)
	rep.Cipher = tls.CipherSuiteName(st.CipherSuite)
	rep.ALPN = st.NegotiatedProtocol
	rep.OCSPStapled = len(st.OCSPResponse) > 0

	now := opt.now()
	for _, c := range st.PeerCertificates {
		rep.Chain = append(rep.Chain, describe(c, now))
	}
	if len(st.PeerCertificates) == 0 {
		rep.VerifyError = "aucun certificat présenté par le serveur"
		return rep, nil
	}

	leaf := st.PeerCertificates[0]
	name := sni
	if name == "" {
		name = host // IP target: match against IP SANs
	}
	rep.Expired = now.Before(leaf.NotBefore) || now.After(leaf.NotAfter)
	rep.DaysLeft = daysUntil(leaf.NotAfter, now)
	rep.HostnameMatch = leaf.VerifyHostname(name) == nil
	rep.SelfSigned = bytes.Equal(leaf.RawIssuer, leaf.RawSubject) &&
		leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature) == nil

	inter := x509.NewCertPool()
	for _, c := range st.PeerCertificates[1:] {
		inter.AddCert(c)
	}
	_, verr := leaf.Verify(x509.VerifyOptions{
		DNSName:       name,
		Intermediates: inter,
		Roots:         opt.roots,
		CurrentTime:   now,
	})
	rep.Valid = verr == nil
	if verr != nil {
		rep.VerifyError = translate(verr, rep.Expired, rep.SelfSigned, name)
	}
	return rep, nil
}

// normalize strips a scheme, path, user info and port from host, and derives
// the port and SNI. SNI is empty when the target is an IP and no serverName is given.
func normalize(host string, port int, serverName string) (string, int, string, error) {
	h := strings.TrimSpace(host)
	if i := strings.Index(h, "://"); i >= 0 {
		h = h[i+3:]
	}
	if i := strings.IndexAny(h, "/?#"); i >= 0 {
		h = h[:i]
	}
	if i := strings.LastIndex(h, "@"); i >= 0 {
		h = h[i+1:]
	}
	hostPort := 0
	if net.ParseIP(h) == nil { // bare IPv6 has colons but no port
		if hh, p, err := net.SplitHostPort(h); err == nil {
			n, perr := strconv.Atoi(p)
			if perr != nil || n < 1 || n > 65535 {
				return "", 0, "", fmt.Errorf("port invalide : %s", p)
			}
			h, hostPort = hh, n
		}
	}
	h = strings.TrimSuffix(strings.Trim(h, "[]"), ".")
	if h == "" {
		return "", 0, "", errors.New("hôte vide")
	}
	if strings.ContainsAny(h, " \t") {
		return "", 0, "", fmt.Errorf("hôte invalide : %s", h)
	}
	if _, err := url.Parse("https://" + net.JoinHostPort(h, "1")); err != nil {
		return "", 0, "", fmt.Errorf("hôte invalide : %s", h)
	}
	switch {
	case port < 0 || port > 65535:
		return "", 0, "", fmt.Errorf("port invalide : %d", port)
	case port == 0 && hostPort != 0:
		port = hostPort
	case port == 0:
		port = defaultPort
	}
	sni := strings.TrimSpace(serverName)
	if sni == "" && net.ParseIP(h) == nil {
		sni = h
	}
	return h, port, sni, nil
}

func describe(c *x509.Certificate, now time.Time) Cert {
	out := Cert{
		Subject:    nameOf(c.Subject),
		SubjectOrg: first(c.Subject.Organization),
		Issuer:     nameOf(c.Issuer),
		IssuerOrg:  first(c.Issuer.Organization),
		Serial:     "",
		NotBefore:  c.NotBefore,
		NotAfter:   c.NotAfter,
		DaysLeft:   daysUntil(c.NotAfter, now),
		SANs:       []string{},
		SigAlg:     c.SignatureAlgorithm.String(),
		IsCA:       c.IsCA,
	}
	if c.SerialNumber != nil {
		out.Serial = hexColon(c.SerialNumber.Bytes())
	}
	sum := sha256.Sum256(c.Raw)
	out.SHA256 = hexColon(sum[:])
	out.SANs = append(out.SANs, c.DNSNames...)
	for _, ip := range c.IPAddresses {
		out.SANs = append(out.SANs, ip.String())
	}
	out.SANs = append(out.SANs, c.EmailAddresses...)
	for _, u := range c.URIs {
		out.SANs = append(out.SANs, u.String())
	}
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		out.KeyAlg, out.KeyBits = "RSA", k.N.BitLen()
	case *ecdsa.PublicKey:
		out.KeyAlg = "ECDSA"
		if k.Curve != nil {
			out.KeyBits = k.Curve.Params().BitSize
		}
	case ed25519.PublicKey:
		out.KeyAlg, out.KeyBits = "Ed25519", 256
	default:
		out.KeyAlg = strings.TrimPrefix(fmt.Sprintf("%T", c.PublicKey), "*")
	}
	return out
}

// nameOf returns the CN, else the first RDN of the DN as displayed (RFC 2253 order).
func nameOf(n pkix.Name) string {
	if n.CommonName != "" {
		return n.CommonName
	}
	seq := n.ToRDNSequence()
	if len(seq) == 0 {
		return ""
	}
	return pkix.RDNSequence{seq[len(seq)-1]}.String()
}

func first(s []string) string {
	if len(s) == 0 {
		return ""
	}
	return s[0]
}

func hexColon(b []byte) string {
	parts := make([]string, len(b))
	for i, v := range b {
		parts[i] = fmt.Sprintf("%02X", v)
	}
	return strings.Join(parts, ":")
}

func daysUntil(t, now time.Time) int {
	return int(math.Floor(t.Sub(now).Hours() / hoursPerDay))
}

// translate turns a verification error into a French message for the common cases.
func translate(err error, expired, selfSigned bool, name string) string {
	var ci x509.CertificateInvalidError
	var ua x509.UnknownAuthorityError
	var he x509.HostnameError
	switch {
	case errors.As(err, &ci) && ci.Reason == x509.Expired, expired:
		return "certificat expiré ou pas encore valide"
	case errors.As(err, &he):
		return fmt.Sprintf("le nom %s ne correspond pas au certificat", name)
	case errors.As(err, &ua), selfSigned:
		return "autorité de certification inconnue (certificat auto-signé ou chaîne incomplète)"
	}
	msg := err.Error()
	low := strings.ToLower(msg)
	switch {
	case strings.Contains(low, "expired") || strings.Contains(low, "not yet valid"):
		return "certificat expiré ou pas encore valide"
	case strings.Contains(low, "not valid for") || strings.Contains(low, "hostname"):
		return fmt.Sprintf("le nom %s ne correspond pas au certificat", name)
	case strings.Contains(low, "unknown authority") || strings.Contains(low, "not trusted"):
		return "autorité de certification inconnue (certificat auto-signé ou chaîne incomplète)"
	}
	return msg
}
