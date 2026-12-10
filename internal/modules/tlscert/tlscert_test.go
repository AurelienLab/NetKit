package tlscert

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func testCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	return ctx
}

type keyCert struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func mkCert(t *testing.T, tmpl *x509.Certificate, parent *keyCert) keyCert {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, parentCert := key, tmpl
	if parent != nil {
		signer, parentCert = parent.key, parent.cert
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parentCert, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return keyCert{c, key}
}

func tmpl(serial int64, cn string, ca bool, nb, na time.Time) *x509.Certificate {
	t := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: cn, Organization: []string{"NetKit Test"}},
		NotBefore:    nb,
		NotAfter:     na,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ca {
		t.IsCA, t.BasicConstraintsValid = true, true
		t.KeyUsage |= x509.KeyUsageCertSign
		t.ExtKeyUsage = nil
	} else {
		t.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		t.DNSNames = []string{"localhost"}
	}
	return t
}

// serve starts a TLS listener presenting chain (leaf first) and returns its port.
func serve(t *testing.T, key *ecdsa.PrivateKey, chain ...*x509.Certificate) int {
	t.Helper()
	tc := tls.Certificate{PrivateKey: key}
	for _, c := range chain {
		tc.Certificate = append(tc.Certificate, c.Raw)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{tc}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				_ = c.(*tls.Conn).Handshake()
				c.Close()
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestSelfSignedHTTPTest(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	rep, err := Inspect(testCtx(t), srv.URL, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	if rep.Host != "127.0.0.1" || rep.ServerName != "" || rep.IP != "127.0.0.1" {
		t.Errorf("host/sni/ip = %q %q %q", rep.Host, rep.ServerName, rep.IP)
	}
	if rep.Valid || !rep.SelfSigned || !rep.HostnameMatch || rep.Expired {
		t.Errorf("valid=%v selfSigned=%v hostnameMatch=%v expired=%v", rep.Valid, rep.SelfSigned, rep.HostnameMatch, rep.Expired)
	}
	if rep.VerifyError == "" {
		t.Error("verifyError empty")
	}
	if len(rep.Chain) != 1 || rep.Protocol == "" || rep.Cipher == "" || rep.DaysLeft <= 0 {
		t.Errorf("chain=%d protocol=%q cipher=%q daysLeft=%d", len(rep.Chain), rep.Protocol, rep.Cipher, rep.DaysLeft)
	}
	c := rep.Chain[0]
	if c.KeyAlg == "" || c.KeyBits == 0 || c.SigAlg == "" || len(c.SANs) == 0 || c.SubjectOrg != "Acme Co" {
		t.Errorf("cert fields: %+v", c)
	}
	if len(c.SHA256) != 32*3-1 || strings.ToUpper(c.SHA256) != c.SHA256 {
		t.Errorf("sha256 = %q", c.SHA256)
	}
}

func TestExpired(t *testing.T) {
	now := time.Now()
	kc := mkCert(t, tmpl(0x0A1B, "expired.test", false, now.Add(-60*24*time.Hour), now.Add(-3*24*time.Hour)), nil)
	port := serve(t, kc.key, kc.cert)
	rep, err := Inspect(testCtx(t), "127.0.0.1", port, "")
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Expired || rep.DaysLeft >= 0 || rep.Valid {
		t.Errorf("expired=%v daysLeft=%d valid=%v", rep.Expired, rep.DaysLeft, rep.Valid)
	}
	if !strings.Contains(rep.VerifyError, "expiré") {
		t.Errorf("verifyError = %q", rep.VerifyError)
	}
	c := rep.Chain[0]
	if c.Serial != "0A:1B" || c.Subject != "expired.test" || c.KeyAlg != "ECDSA" || c.KeyBits != 256 || c.DaysLeft >= 0 {
		t.Errorf("cert fields: %+v", c)
	}
	if !rep.SelfSigned {
		t.Error("non-CA self-signed leaf not detected")
	}
}

func TestChainWithCustomRoot(t *testing.T) {
	now := time.Now()
	root := mkCert(t, tmpl(1, "Test Root", true, now.Add(-time.Hour), now.Add(365*24*time.Hour)), nil)
	inter := mkCert(t, tmpl(2, "Test Intermediate", true, now.Add(-time.Hour), now.Add(180*24*time.Hour)), &root)
	leaf := mkCert(t, tmpl(3, "localhost", false, now.Add(-time.Hour), now.Add(30*24*time.Hour)), &inter)
	port := serve(t, leaf.key, leaf.cert, inter.cert)

	pool := x509.NewCertPool()
	pool.AddCert(root.cert)
	rep, err := inspect(testCtx(t), "localhost", port, "", options{roots: pool})
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Valid || rep.VerifyError != "" || !rep.HostnameMatch || rep.SelfSigned || rep.ServerName != "localhost" {
		t.Errorf("valid=%v err=%q match=%v self=%v sni=%q", rep.Valid, rep.VerifyError, rep.HostnameMatch, rep.SelfSigned, rep.ServerName)
	}
	if len(rep.Chain) != 2 || rep.Chain[0].IsCA || !rep.Chain[1].IsCA {
		t.Fatalf("chain = %+v", rep.Chain)
	}
	if rep.Chain[0].Issuer != "Test Intermediate" || rep.Chain[0].IssuerOrg != "NetKit Test" || rep.DaysLeft < 28 {
		t.Errorf("leaf = %+v daysLeft=%d", rep.Chain[0], rep.DaysLeft)
	}

	// Same server checked against another name: hostname mismatch.
	rep, err = inspect(testCtx(t), "127.0.0.1", port, "other.example", options{roots: pool})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Valid || rep.HostnameMatch || !strings.Contains(rep.VerifyError, "ne correspond pas") {
		t.Errorf("mismatch: valid=%v match=%v err=%q", rep.Valid, rep.HostnameMatch, rep.VerifyError)
	}
}

func TestNormalize(t *testing.T) {
	cases := []struct {
		host, sn      string
		port          int
		wantH, wantSN string
		wantP         int
	}{
		{"https://example.com/path?q=1", "", 0, "example.com", "example.com", 443},
		{"example.com:8443", "", 0, "example.com", "example.com", 8443},
		{"example.com:8443", "", 9000, "example.com", "example.com", 9000},
		{" example.com ", "alt.example.com", 0, "example.com", "alt.example.com", 443},
		{"1.2.3.4", "", 0, "1.2.3.4", "", 443},
		{"[2001:db8::1]:444", "", 0, "2001:db8::1", "", 444},
		{"2001:db8::1", "", 0, "2001:db8::1", "", 443},
	}
	for _, c := range cases {
		h, p, sn, err := normalize(c.host, c.port, c.sn)
		if err != nil || h != c.wantH || p != c.wantP || sn != c.wantSN {
			t.Errorf("normalize(%q,%d,%q) = %q %d %q %v", c.host, c.port, c.sn, h, p, sn, err)
		}
	}
	for _, bad := range []struct {
		host string
		port int
	}{{"", 0}, {"https://", 0}, {"example.com", 70000}, {"example.com:abc", 0}} {
		if _, _, _, err := normalize(bad.host, bad.port, ""); err == nil {
			t.Errorf("normalize(%q,%d) accepted", bad.host, bad.port)
		}
	}
}

func TestConnectionFailure(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	_, err = Inspect(testCtx(t), "127.0.0.1", port, "")
	if err == nil || !strings.Contains(err.Error(), "connexion impossible") {
		t.Errorf("err = %v", err)
	}
}
