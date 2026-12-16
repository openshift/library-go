//go:build go1.27

package pki

import (
	"crypto/mldsa"
	"testing"

	configv1alpha1 "github.com/openshift/api/config/v1alpha1"
)

func TestKeyPairGeneratorFromAPIMLDSA(t *testing.T) {
	for _, tc := range []struct {
		ps   configv1alpha1.PKIMLDSAParameterSet
		want mldsa.Parameters
	}{
		{configv1alpha1.PKIMLDSAParameterSet44, mldsa.MLDSA44()},
		{configv1alpha1.PKIMLDSAParameterSet65, mldsa.MLDSA65()},
		{configv1alpha1.PKIMLDSAParameterSet87, mldsa.MLDSA87()},
	} {
		t.Run(string(tc.ps), func(t *testing.T) {
			g, err := KeyPairGeneratorFromAPI(configv1alpha1.PKIKeyConfig{
				Algorithm: configv1alpha1.PKIKeyAlgorithmMLDSA,
				MLDSA:     configv1alpha1.PKIMLDSAKeyConfig{ParameterSet: tc.ps},
			})
			if err != nil {
				t.Fatalf("KeyPairGeneratorFromAPI() error = %v", err)
			}
			pub, _, err := g.GenerateKeyPair()
			if err != nil {
				t.Fatalf("GenerateKeyPair() error = %v", err)
			}
			k, ok := pub.(*mldsa.PublicKey)
			if !ok {
				t.Fatalf("public key is %T, want *mldsa.PublicKey", pub)
			}
			if k.Parameters() != tc.want {
				t.Errorf("parameters = %v, want %v", k.Parameters(), tc.want)
			}
		})
	}
}

func TestKeyPairGeneratorFromAPIMLDSAUnknownParameterSet(t *testing.T) {
	_, err := KeyPairGeneratorFromAPI(configv1alpha1.PKIKeyConfig{
		Algorithm: configv1alpha1.PKIKeyAlgorithmMLDSA,
		MLDSA:     configv1alpha1.PKIMLDSAKeyConfig{ParameterSet: "MLDSA99"},
	})
	if err == nil {
		t.Fatal("KeyPairGeneratorFromAPI() with unknown parameter set succeeded, want error")
	}
}

func TestResolveCertificateConfigMLDSACategoryOverride(t *testing.T) {
	policy := configv1alpha1.PKICertificatePolicy{
		Defaults: configv1alpha1.PKIDefaultCertificateConfig{
			Key: configv1alpha1.PKIKeyConfig{
				Algorithm: configv1alpha1.PKIKeyAlgorithmECDSA,
				ECDSA:     configv1alpha1.PKIECDSAKeyConfig{Curve: configv1alpha1.PKIECDSACurveP384},
			},
		},
		ClientCertificates: configv1alpha1.PKICertificateConfig{
			Key: configv1alpha1.PKIKeyConfig{
				Algorithm: configv1alpha1.PKIKeyAlgorithmMLDSA,
				MLDSA:     configv1alpha1.PKIMLDSAKeyConfig{ParameterSet: configv1alpha1.PKIMLDSAParameterSet65},
			},
		},
	}
	cfg, err := ResolveCertificateConfig(policy, CertificateTypeClient, "openshift.io/test.client")
	if err != nil {
		t.Fatalf("ResolveCertificateConfig() error = %v", err)
	}
	pub, _, err := cfg.Key.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := pub.(*mldsa.PublicKey); !ok {
		t.Errorf("client certificate key is %T, want *mldsa.PublicKey", pub)
	}
}
