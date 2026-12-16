//go:build go1.27

package crypto

import (
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/apiserver/pkg/authentication/user"
)

var mldsaParameterSets = []MLDSAParameterSet{MLDSA44, MLDSA65, MLDSA87}

func mustMLDSAGenerator(t *testing.T, ps MLDSAParameterSet) KeyPairGenerator {
	t.Helper()
	g, err := NewMLDSAKeyPairGenerator(ps)
	if err != nil {
		t.Fatalf("NewMLDSAKeyPairGenerator(%s) error = %v", ps, err)
	}
	return g
}

func TestNewMLDSAKeyPairGeneratorRejectsUnknownParameterSet(t *testing.T) {
	if _, err := NewMLDSAKeyPairGenerator("MLDSA99"); err == nil {
		t.Fatal("NewMLDSAKeyPairGenerator(MLDSA99) succeeded, want error")
	}
}

func TestMLDSAGenerateAndMatches(t *testing.T) {
	others := []KeyPairGenerator{
		rsaKeyPairGenerator{bits: 2048},
		ecdsaKeyPairGenerator{curve: P384},
	}
	for _, ps := range mldsaParameterSets {
		t.Run(string(ps), func(t *testing.T) {
			g := mustMLDSAGenerator(t, ps)
			pub, priv, err := g.GenerateKeyPair()
			if err != nil {
				t.Fatalf("GenerateKeyPair() error = %v", err)
			}
			if _, ok := pub.(*mldsa.PublicKey); !ok {
				t.Fatalf("public key is %T, want *mldsa.PublicKey", pub)
			}
			if _, ok := priv.(*mldsa.PrivateKey); !ok {
				t.Fatalf("private key is %T, want *mldsa.PrivateKey", priv)
			}
			if err := g.Matches(pub); err != nil {
				t.Errorf("Matches(own key) error = %v", err)
			}
			for _, other := range mldsaParameterSets {
				if other == ps {
					continue
				}
				if err := mustMLDSAGenerator(t, other).Matches(pub); err == nil {
					t.Errorf("%s generator matched a %s key", other, ps)
				}
			}
			for _, o := range others {
				opub, _, err := o.GenerateKeyPair()
				if err != nil {
					t.Fatal(err)
				}
				if err := g.Matches(opub); err == nil {
					t.Errorf("ML-DSA generator matched a %T key", opub)
				}
				if err := o.Matches(pub); err == nil {
					t.Errorf("%T generator matched an ML-DSA key", o)
				}
			}
			if got := KeyUsageForPublicKey(pub); got != x509.KeyUsageDigitalSignature {
				t.Errorf("KeyUsageForPublicKey() = %v, want DigitalSignature only", got)
			}
			skid, err := SubjectKeyIDFromPublicKey(pub)
			if err != nil {
				t.Fatalf("SubjectKeyIDFromPublicKey() error = %v", err)
			}
			if len(skid) != 20 {
				t.Errorf("subject key ID is %d bytes, want 20", len(skid))
			}
		})
	}
}

func TestMLDSACertificateChains(t *testing.T) {
	testCases := []struct {
		name   string
		caKG   KeyPairGenerator
		leafKG KeyPairGenerator
	}{
		{name: "ML-DSA CA, ML-DSA leaf", caKG: mustMLDSAGenerator(t, MLDSA87), leafKG: mustMLDSAGenerator(t, MLDSA65)},
		{name: "ML-DSA CA, ECDSA leaf", caKG: mustMLDSAGenerator(t, MLDSA65), leafKG: ecdsaKeyPairGenerator{curve: P256}},
		{name: "ECDSA CA, ML-DSA leaf", caKG: ecdsaKeyPairGenerator{curve: P384}, leafKG: mustMLDSAGenerator(t, MLDSA44)},
		{name: "RSA CA, ML-DSA leaf", caKG: rsaKeyPairGenerator{bits: 2048}, leafKG: mustMLDSAGenerator(t, MLDSA65)},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			caConfig, err := NewSigningCertificate("test-ca", tc.caKG)
			if err != nil {
				t.Fatalf("NewSigningCertificate() error = %v", err)
			}
			assertNoKeyEnciphermentUnlessRSA(t, caConfig.Certs[0])
			ca := &CA{Config: caConfig, SerialGenerator: &RandomSerialGenerator{}}

			server, err := ca.NewServerCertificate(sets.New("localhost", "127.0.0.1"), tc.leafKG, WithLifetime(time.Hour))
			if err != nil {
				t.Fatalf("NewServerCertificate() error = %v", err)
			}
			client, err := ca.NewClientCertificate(&user.DefaultInfo{Name: "test-user"}, tc.leafKG, WithLifetime(time.Hour))
			if err != nil {
				t.Fatalf("NewClientCertificate() error = %v", err)
			}

			roots := x509.NewCertPool()
			roots.AddCert(caConfig.Certs[0])
			for _, c := range []struct {
				cert *x509.Certificate
				eku  x509.ExtKeyUsage
			}{
				{server.Certs[0], x509.ExtKeyUsageServerAuth},
				{client.Certs[0], x509.ExtKeyUsageClientAuth},
			} {
				assertNoKeyEnciphermentUnlessRSA(t, c.cert)
				if _, err := c.cert.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{c.eku}}); err != nil {
					t.Errorf("Verify(%s) error = %v", c.cert.Subject.CommonName, err)
				}
			}
		})
	}
}

func assertNoKeyEnciphermentUnlessRSA(t *testing.T, cert *x509.Certificate) {
	t.Helper()
	if cert.PublicKeyAlgorithm == x509.RSA {
		return
	}
	if cert.KeyUsage&x509.KeyUsageKeyEncipherment != 0 {
		t.Errorf("%s (%v) has keyEncipherment", cert.Subject.CommonName, cert.PublicKeyAlgorithm)
	}
}

// TestMLDSAPEMRoundTripAndHandshake covers the path an operator takes: write
// the CA and serving cert to PEM, load them back, and serve TLS with them.
func TestMLDSAPEMRoundTripAndHandshake(t *testing.T) {
	caConfig, err := NewSigningCertificate("test-ca", mustMLDSAGenerator(t, MLDSA87))
	if err != nil {
		t.Fatal(err)
	}
	caCertPEM, caKeyPEM, err := caConfig.GetPEMBytes()
	if err != nil {
		t.Fatalf("GetPEMBytes() error = %v", err)
	}
	if block, _ := pem.Decode(caKeyPEM); block == nil || block.Type != "PRIVATE KEY" {
		t.Fatalf("CA key PEM block type is not PRIVATE KEY")
	}
	ca, err := GetCAFromBytes(caCertPEM, caKeyPEM)
	if err != nil {
		t.Fatalf("GetCAFromBytes() error = %v", err)
	}

	server, err := ca.NewServerCertificate(sets.New("127.0.0.1"), mustMLDSAGenerator(t, MLDSA65), WithLifetime(time.Hour))
	if err != nil {
		t.Fatalf("NewServerCertificate() from reloaded CA error = %v", err)
	}
	certPEM, keyPEM, err := server.GetPEMBytes()
	if err != nil {
		t.Fatal(err)
	}
	reloaded, err := GetTLSCertificateConfigFromBytes(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("GetTLSCertificateConfigFromBytes() error = %v", err)
	}
	serverCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("tls.X509KeyPair() error = %v", err)
	}
	if _, ok := reloaded.Key.(*mldsa.PrivateKey); !ok {
		t.Fatalf("reloaded key is %T, want *mldsa.PrivateKey", reloaded.Key)
	}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{serverCert}, MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.Copy(io.Discard, conn)
	}()

	roots := x509.NewCertPool()
	roots.AddCert(ca.Config.Certs[0])
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", ln.Addr().String(), &tls.Config{RootCAs: roots, ServerName: "127.0.0.1"})
	if err != nil {
		t.Fatalf("TLS handshake with ML-DSA serving cert failed: %v", err)
	}
	defer conn.Close()
	if got := conn.ConnectionState().PeerCertificates[0].PublicKeyAlgorithm; got == x509.RSA || got == x509.ECDSA {
		t.Errorf("peer certificate algorithm = %v, want ML-DSA", got)
	}
}

func TestStrongerKeyPairGeneratorMLDSA(t *testing.T) {
	mldsa65 := mustMLDSAGenerator(t, MLDSA65)
	mldsa87 := mustMLDSAGenerator(t, MLDSA87)
	p384 := ecdsaKeyPairGenerator{curve: P384}
	p521 := ecdsaKeyPairGenerator{curve: P521}

	testCases := []struct {
		name string
		a, b KeyPairGenerator
		want KeyPairGenerator
	}{
		{name: "equal strength prefers ML-DSA (a)", a: mldsa65, b: p384, want: mldsa65},
		{name: "equal strength prefers ML-DSA (b)", a: p384, b: mldsa65, want: mldsa65},
		{name: "stronger ECDSA wins over weaker ML-DSA", a: mldsa65, b: p521, want: p521},
		{name: "stronger ML-DSA wins", a: mldsa65, b: mldsa87, want: mldsa87},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := StrongerKeyPairGenerator(tc.a, tc.b)
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Errorf("StrongerKeyPairGenerator() = %#v, want %#v", got, tc.want)
			}
		})
	}
}
