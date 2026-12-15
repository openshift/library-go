package certlifecycle

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"reflect"
	"strings"
	"testing"

	configv1alpha1 "github.com/openshift/api/config/v1alpha1"

	"github.com/openshift/library-go/pkg/crypto"
	"github.com/openshift/library-go/pkg/pki"
)

type errProvider struct{ err error }

func (p errProvider) PKIProfile() (*configv1alpha1.PKIProfile, error) { return nil, p.err }

func TestProfileKeysResolve(t *testing.T) {
	signerP384 := &configv1alpha1.PKIProfile{
		Defaults: configv1alpha1.DefaultCertificateConfig{
			Key: configv1alpha1.KeyConfig{
				Algorithm: configv1alpha1.KeyAlgorithmRSA,
				RSA:       configv1alpha1.RSAKeyConfig{KeySize: 2048},
			},
		},
		SignerCertificates: configv1alpha1.CertificateConfig{
			Key: configv1alpha1.KeyConfig{
				Algorithm: configv1alpha1.KeyAlgorithmECDSA,
				ECDSA:     configv1alpha1.ECDSAKeyConfig{Curve: configv1alpha1.ECDSACurveP384},
			},
		},
	}
	providerErr := errors.New("boom")

	testCases := []struct {
		name         string
		provider     pki.PKIProfileProvider
		wantErr      string
		wantUnwraps  error
		wantCurve    crypto.ECDSACurve
		wantNotCurve crypto.ECDSACurve
	}{
		{
			name:         "signer override resolves to ECDSA P-384",
			provider:     pki.NewStaticPKIProfileProvider(signerP384),
			wantCurve:    crypto.P384,
			wantNotCurve: crypto.P256,
		},
		{
			name:     "nil profile is unmanaged and an error",
			provider: pki.NewStaticPKIProfileProvider(nil),
			wantErr:  "unmanaged",
		},
		{
			name:        "provider error is wrapped",
			provider:    errProvider{err: providerErr},
			wantErr:     "boom",
			wantUnwraps: providerErr,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			src := ProfileKeys(tc.provider, "test")
			gen, err := src.Resolve(pki.CertificateTypeSigner)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("want error containing %q, got %v", tc.wantErr, err)
				}
				if tc.wantUnwraps != nil && !errors.Is(err, tc.wantUnwraps) {
					t.Fatalf("error %v does not wrap %v", err, tc.wantUnwraps)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			pub, _, err := gen.GenerateKeyPair()
			if err != nil {
				t.Fatal(err)
			}
			if err := (crypto.ECDSAKeyPairGenerator{Curve: tc.wantCurve}).Matches(pub); err != nil {
				t.Errorf("generated key does not match %s: %v", tc.wantCurve, err)
			}
			if err := (crypto.ECDSAKeyPairGenerator{Curve: tc.wantNotCurve}).Matches(pub); err == nil {
				t.Errorf("generated key unexpectedly matches %s", tc.wantNotCurve)
			}
		})
	}
}

func TestProfileKeysInputs(t *testing.T) {
	src := ProfileKeys(pki.NewStaticPKIProfileProvider(nil), "test")
	if got := src.Inputs(); len(got) != 0 {
		t.Errorf("want no inputs, got %d", len(got))
	}
}

func TestMatchingKeys(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p521, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	testCases := []struct {
		name    string
		pub     any
		want    crypto.KeyPairGenerator
		wantErr bool
	}{
		{
			name: "RSA 3072",
			pub:  &rsaKey.PublicKey,
			want: crypto.RSAKeyPairGenerator{Bits: 3072},
		},
		{
			name: "ECDSA P-256",
			pub:  &p256.PublicKey,
			want: crypto.ECDSAKeyPairGenerator{Curve: crypto.P256},
		},
		{
			name: "ECDSA P-384",
			pub:  &p384.PublicKey,
			want: crypto.ECDSAKeyPairGenerator{Curve: crypto.P384},
		},
		{
			name: "ECDSA P-521",
			pub:  &p521.PublicKey,
			want: crypto.ECDSAKeyPairGenerator{Curve: crypto.P521},
		},
		{
			name:    "ed25519 is unsupported",
			pub:     edPub,
			wantErr: true,
		},
		{
			name:    "nil is unsupported",
			pub:     nil,
			wantErr: true,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := MatchingKeys(tc.pub)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("want error, got %#v", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got %#v, want %#v", got, tc.want)
			}
		})
	}
}
