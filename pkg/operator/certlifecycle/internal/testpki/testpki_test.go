package testpki

import (
	"crypto/x509"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/util/cert"

	"github.com/openshift/library-go/pkg/pki"
)

var t0 = time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)

func pool(certs ...*x509.Certificate) *x509.CertPool {
	p := x509.NewCertPool()
	for _, c := range certs {
		p.AddCert(c)
	}
	return p
}

func TestNewRootTimes(t *testing.T) {
	root := NewRoot(t, "root", t0, 10*time.Hour)
	c := root.Config.Certs[0]
	if !c.NotBefore.Equal(t0) {
		t.Errorf("NotBefore = %v, want %v", c.NotBefore, t0)
	}
	if want := t0.Add(10 * time.Hour); !c.NotAfter.Equal(want) {
		t.Errorf("NotAfter = %v, want %v", c.NotAfter, want)
	}
	if !c.IsCA || c.Subject.CommonName != "root" {
		t.Errorf("unexpected root: IsCA=%v CN=%q", c.IsCA, c.Subject.CommonName)
	}
}

func TestNewIntermediateAndLeaf(t *testing.T) {
	root := NewRoot(t, "root", t0, 10*time.Hour)
	intermediate := NewIntermediate(t, root, "intermediate", t0.Add(time.Hour), 5*time.Hour)
	ic := intermediate.Config.Certs[0]
	if !ic.NotBefore.Equal(t0.Add(time.Hour)) || !ic.NotAfter.Equal(t0.Add(6*time.Hour)) {
		t.Errorf("intermediate window = [%v, %v]", ic.NotBefore, ic.NotAfter)
	}

	testCases := []struct {
		name string
		kind pki.CertificateType
		eku  []x509.ExtKeyUsage
	}{
		{
			name: "serving",
			kind: pki.CertificateTypeServing,
			eku:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		},
		{
			name: "client",
			kind: pki.CertificateTypeClient,
			eku:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		},
		{
			name: "peer",
			kind: pki.CertificateTypePeer,
			eku:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		},
		{
			name: "signer",
			kind: pki.CertificateTypeSigner,
			eku:  []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			leaf := NewLeaf(t, intermediate, tc.kind, t0.Add(2*time.Hour), time.Hour)
			lc := leaf.Certs[0]
			if !lc.NotBefore.Equal(t0.Add(2*time.Hour)) || !lc.NotAfter.Equal(t0.Add(3*time.Hour)) {
				t.Errorf("leaf window = [%v, %v]", lc.NotBefore, lc.NotAfter)
			}
			if lc.IsCA != (tc.kind == pki.CertificateTypeSigner) {
				t.Errorf("IsCA = %v for %s", lc.IsCA, tc.kind)
			}
			_, err := lc.Verify(x509.VerifyOptions{
				Roots:         pool(root.Config.Certs[0]),
				Intermediates: pool(ic),
				CurrentTime:   t0.Add(150 * time.Minute),
				KeyUsages:     tc.eku,
			})
			if err != nil {
				t.Fatalf("verify: %v", err)
			}
		})
	}
}

func TestBridge(t *testing.T) {
	previous := NewRoot(t, "root", t0, 10*time.Hour)
	next := NewRoot(t, "root", t0.Add(5*time.Hour), 10*time.Hour)
	now := t0.Add(5 * time.Hour)
	bridge := Bridge(t, next, previous, now)

	if !bridge.NotAfter.Equal(previous.Config.Certs[0].NotAfter) {
		t.Errorf("bridge NotAfter = %v, want clamp to %v", bridge.NotAfter, previous.Config.Certs[0].NotAfter)
	}
	leaf := NewLeaf(t, next, pki.CertificateTypeServing, now, time.Hour)
	_, err := leaf.Certs[0].Verify(x509.VerifyOptions{
		Roots:         pool(previous.Config.Certs[0]),
		Intermediates: pool(bridge),
		CurrentTime:   now.Add(time.Minute),
	})
	if err != nil {
		t.Fatalf("leaf of next does not chain to previous through the bridge: %v", err)
	}
}

func TestSecretAndBundle(t *testing.T) {
	root := NewRoot(t, "root", t0, 10*time.Hour)
	next := NewRoot(t, "root-next", t0, 10*time.Hour)
	leaf := NewLeaf(t, root, pki.CertificateTypeClient, t0, time.Hour)

	secret := SecretFor(t, leaf, next.Config.Certs[0])
	if secret.Type != corev1.SecretTypeTLS {
		t.Errorf("Type = %q", secret.Type)
	}
	if secret.Name != "test" || secret.Namespace != "test" {
		t.Errorf("metadata = %s/%s", secret.Namespace, secret.Name)
	}
	certs, err := cert.ParseCertsPEM(secret.Data[corev1.TLSCertKey])
	if err != nil {
		t.Fatal(err)
	}
	want := append(append([]*x509.Certificate{}, leaf.Certs...), next.Config.Certs[0])
	if len(certs) != len(want) {
		t.Fatalf("tls.crt has %d certs, want %d", len(certs), len(want))
	}
	for i := range want {
		if !certs[i].Equal(want[i]) {
			t.Errorf("tls.crt[%d] mismatch", i)
		}
	}
	if len(secret.Data[corev1.TLSPrivateKeyKey]) == 0 {
		t.Errorf("tls.key is empty")
	}

	bundle := BundleFor(t, root.Config.Certs[0], next.Config.Certs[0])
	if bundle.Name != "test" || bundle.Namespace != "test" {
		t.Errorf("metadata = %s/%s", bundle.Namespace, bundle.Name)
	}
	bundleCerts, err := cert.ParseCertsPEM([]byte(bundle.Data["ca-bundle.crt"]))
	if err != nil {
		t.Fatal(err)
	}
	if len(bundleCerts) != 2 || !bundleCerts[0].Equal(root.Config.Certs[0]) || !bundleCerts[1].Equal(next.Config.Certs[0]) {
		t.Errorf("unexpected bundle contents")
	}
}
