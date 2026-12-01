// Package testpki mints deterministic certificates and Kubernetes objects for
// certlifecycle tests.
//
// Every helper takes the time a certificate starts being valid and pins the
// clock with crypto.WithNow, so results depend only on their arguments (and on
// freshly generated keys). Times are encoded with one-second precision, so
// pass second-aligned times when comparing them exactly.
package testpki

import (
	"crypto/x509"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/apiserver/pkg/authentication/user"

	"github.com/openshift/library-go/pkg/crypto"
	"github.com/openshift/library-go/pkg/pki"
)

const (
	// LeafHostname is the hostname of serving and peer leaves.
	LeafHostname = "leaf.test"
	// LeafUser is the user name of client and peer leaves.
	LeafUser = "system:test-leaf"
	// LeafGroup is the group of client and peer leaves.
	LeafGroup = "system:test-group"
	// LeafSignerName is the common name of signer leaves.
	LeafSignerName = "test-signer"

	placeholderName      = "test"
	placeholderNamespace = "test"
	bundleDataKey        = "ca-bundle.crt"
)

// keys returns the key generator used for every test certificate.
func keys() crypto.KeyPairGenerator {
	return crypto.ECDSAKeyPairGenerator{Curve: crypto.P256}
}

// window returns options that make crypto produce NotBefore == notBefore and
// NotAfter == notBefore+lifetime. crypto backdates NotBefore by one second
// from "now", so now is placed one second after notBefore and the lifetime is
// shortened by the same second.
func window(notBefore time.Time, lifetime time.Duration) []crypto.CertificateOption {
	now := notBefore.Add(time.Second)
	return []crypto.CertificateOption{
		crypto.WithNow(func() time.Time { return now }),
		crypto.WithLifetime(lifetime - time.Second),
	}
}

func toCA(cfg *crypto.TLSCertificateConfig) *crypto.CA {
	return &crypto.CA{
		Config:          cfg,
		SerialGenerator: &crypto.RandomSerialGenerator{},
	}
}

// NewRoot returns a self-signed root CA valid from notBefore for lifetime.
func NewRoot(t testing.TB, cn string, notBefore time.Time, lifetime time.Duration) *crypto.CA {
	t.Helper()
	cfg, err := crypto.NewSigningCertificate(cn, keys(), window(notBefore, lifetime)...)
	if err != nil {
		t.Fatalf("testpki: creating root %q: %v", cn, err)
	}
	return toCA(cfg)
}

// NewIntermediate returns an intermediate CA signed by parent, valid from
// notBefore for lifetime. Its Config.Certs holds the intermediate followed by
// parent's chain. The validity is not clamped to parent's.
func NewIntermediate(t testing.TB, parent *crypto.CA, cn string, notBefore time.Time, lifetime time.Duration) *crypto.CA {
	t.Helper()
	opts := append(window(notBefore, lifetime), crypto.WithSigner(parent))
	cfg, err := crypto.NewSigningCertificate(cn, keys(), opts...)
	if err != nil {
		t.Fatalf("testpki: creating intermediate %q: %v", cn, err)
	}
	return toCA(cfg)
}

// NewLeaf returns a certificate of the given kind signed by issuer, valid from
// notBefore for lifetime. Serving and peer leaves carry LeafHostname; client
// and peer leaves carry LeafUser in LeafGroup; signer leaves are CAs named
// LeafSignerName. Certs holds the leaf followed by issuer's chain.
func NewLeaf(t testing.TB, issuer *crypto.CA, kind pki.CertificateType, notBefore time.Time, lifetime time.Duration) *crypto.TLSCertificateConfig {
	t.Helper()
	opts := window(notBefore, lifetime)
	hostnames := sets.New(LeafHostname)
	identity := &user.DefaultInfo{Name: LeafUser, Groups: []string{LeafGroup}}

	var cfg *crypto.TLSCertificateConfig
	var err error
	switch kind {
	case pki.CertificateTypeServing:
		cfg, err = issuer.NewServerCertificate(hostnames, keys(), opts...)
	case pki.CertificateTypeClient:
		cfg, err = issuer.NewClientCertificate(identity, keys(), opts...)
	case pki.CertificateTypePeer:
		cfg, err = issuer.NewPeerCertificate(hostnames, identity, keys(), opts...)
	case pki.CertificateTypeSigner:
		cfg, err = crypto.NewSigningCertificate(LeafSignerName, keys(), append(opts, crypto.WithSigner(issuer))...)
	default:
		t.Fatalf("testpki: unknown certificate type %q", kind)
	}
	if err != nil {
		t.Fatalf("testpki: creating %s leaf: %v", kind, err)
	}
	return cfg
}

// Bridge cross-signs next's key with previous at now, so clients that trust
// previous can validate chains that end in next. The bridge's NotAfter is
// clamped to previous's.
func Bridge(t testing.TB, next, previous *crypto.CA, now time.Time) *x509.Certificate {
	t.Helper()
	bridge, err := crypto.CrossSignCA(next.Config, previous, crypto.WithNow(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("testpki: cross-signing: %v", err)
	}
	return bridge
}

// SecretFor returns a kubernetes.io/tls Secret named test/test whose tls.crt
// is cfg.Certs followed by extra, and whose tls.key is cfg.Key.
func SecretFor(t testing.TB, cfg *crypto.TLSCertificateConfig, extra ...*x509.Certificate) *corev1.Secret {
	t.Helper()
	certs := append(append([]*x509.Certificate{}, cfg.Certs...), extra...)
	certPEM, err := crypto.EncodeCertificates(certs...)
	if err != nil {
		t.Fatalf("testpki: encoding certificates: %v", err)
	}
	keyPEM, err := crypto.EncodeKey(cfg.Key)
	if err != nil {
		t.Fatalf("testpki: encoding key: %v", err)
	}
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      placeholderName,
			Namespace: placeholderNamespace,
		},
		Type: corev1.SecretTypeTLS,
		Data: map[string][]byte{
			corev1.TLSCertKey:       certPEM,
			corev1.TLSPrivateKeyKey: keyPEM,
		},
	}
}

// BundleFor returns a ConfigMap named test/test whose ca-bundle.crt holds
// certs in order.
func BundleFor(t testing.TB, certs ...*x509.Certificate) *corev1.ConfigMap {
	t.Helper()
	bundlePEM, err := crypto.EncodeCertificates(certs...)
	if err != nil {
		t.Fatalf("testpki: encoding bundle: %v", err)
	}
	return &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      placeholderName,
			Namespace: placeholderNamespace,
		},
		Data: map[string]string{
			bundleDataKey: string(bundlePEM),
		},
	}
}
