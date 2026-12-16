//go:build go1.27

package certgraphanalysis

import (
	"strings"
	"testing"
	"time"

	"github.com/openshift/library-go/pkg/crypto"
	"k8s.io/apimachinery/pkg/util/sets"
)

// An ML-DSA serving certificate and its PKCS#8 key on disk must both be
// recognized and carry the same identifier, so that they deduplicate.
func TestParseMLDSACertAndKey(t *testing.T) {
	caKG, err := crypto.NewMLDSAKeyPairGenerator(crypto.MLDSA87)
	if err != nil {
		t.Fatal(err)
	}
	leafKG, err := crypto.NewMLDSAKeyPairGenerator(crypto.MLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	caConfig, err := crypto.NewSigningCertificate("test-ca", caKG)
	if err != nil {
		t.Fatal(err)
	}
	ca := &crypto.CA{Config: caConfig, SerialGenerator: &crypto.RandomSerialGenerator{}}
	server, err := ca.NewServerCertificate(sets.New("localhost"), leafKG, crypto.WithLifetime(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM, err := server.GetPEMBytes()
	if err != nil {
		t.Fatal(err)
	}

	certDetail, _, err := parseBlockAsTLSArtifact("tls.crt", certPEM)
	if err != nil {
		t.Fatalf("parsing ML-DSA certificate: %v", err)
	}
	keyDetail, _, err := parseBlockAsTLSArtifact("tls.key", keyPEM)
	if err != nil {
		t.Fatalf("parsing ML-DSA PKCS#8 key: %v", err)
	}

	certID := certDetail.Spec.CertMetadata.CertIdentifier.PubkeyModulus
	keyID := keyDetail.Spec.CertMetadata.CertIdentifier.PubkeyModulus
	if !strings.HasPrefix(certID, "pkix:") {
		t.Errorf("certificate identifier = %q, want a pkix: identifier", certID)
	}
	if certID != keyID {
		t.Errorf("certificate identifier %q does not match key identifier %q", certID, keyID)
	}
}
