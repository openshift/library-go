package certlifecycle

import (
	"crypto/x509"
	"net"
	"reflect"
	"testing"
	"time"

	"github.com/openshift/library-go/pkg/operator/certlifecycle/internal/testpki"
	"github.com/openshift/library-go/pkg/pki"
)

func TestCertificateMetadata(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	root := testpki.NewRoot(t, "test-root", now, 24*time.Hour)

	servingLeaf := testpki.NewLeaf(t, root, pki.CertificateTypeServing, now, 12*time.Hour).Certs[0]
	servingLeaf.DNSNames = []string{"localhost", "localhost"}
	servingLeaf.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	clientLeaf := testpki.NewLeaf(t, root, pki.CertificateTypeClient, now, 12*time.Hour).Certs[0]
	signerLeaf := testpki.NewLeaf(t, root, pki.CertificateTypeSigner, now, 12*time.Hour).Certs[0]

	lifetime := Lifetime{Validity: 12 * time.Hour, RenewAfter: 6 * time.Hour}
	testCases := []struct {
		name            string
		spec            Certificate
		leaf            *x509.Certificate
		wantLabel       string
		wantHostnames   string
		wantNoHostnames bool
		wantExtra       map[string]string
	}{
		{
			name:          "serving",
			spec:          Certificate{Template: ServingTemplate{}, Lifetime: lifetime},
			leaf:          servingLeaf,
			wantLabel:     "target",
			wantHostnames: "127.0.0.1,localhost",
		},
		{
			name:            "client",
			spec:            Certificate{Template: ClientTemplate{}, Lifetime: lifetime},
			leaf:            clientLeaf,
			wantLabel:       "target",
			wantNoHostnames: true,
		},
		{
			name:            "signer with ownership",
			spec:            Certificate{Template: CATemplate{}, Lifetime: lifetime, Ownership: Ownership{Component: "comp", Description: "desc", TestName: "tn", AutoRegenerateAfterOfflineExpiry: "https://x"}},
			leaf:            signerLeaf,
			wantLabel:       "signer",
			wantNoHostnames: true,
			wantExtra: map[string]string{
				"openshift.io/owning-component":                                  "comp",
				"openshift.io/description":                                       "desc",
				"certificates.openshift.io/test-name":                            "tn",
				"certificates.openshift.io/auto-regenerate-after-offline-expiry": "https://x",
			},
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			leafCert := tc.leaf
			labels, annos := CertificateMetadata(tc.spec, leafCert)
			if labels["auth.openshift.io/managed-certificate-type"] != tc.wantLabel {
				t.Errorf("label = %v, want %q", labels, tc.wantLabel)
			}
			want := map[string]string{
				"auth.openshift.io/certificate-not-before": leafCert.NotBefore.Format(time.RFC3339),
				"auth.openshift.io/certificate-not-after":  leafCert.NotAfter.Format(time.RFC3339),
				"auth.openshift.io/certificate-issuer":     "test-root",
				"certificates.openshift.io/refresh-period": "6h0m0s",
			}
			if !tc.wantNoHostnames {
				want["auth.openshift.io/certificate-hostnames"] = tc.wantHostnames
			}
			for k, v := range tc.wantExtra {
				want[k] = v
			}
			if !reflect.DeepEqual(annos, want) {
				t.Errorf("annotations = %v, want %v", annos, want)
			}
		})
	}
}

func TestTrustBundleMetadata(t *testing.T) {
	labels, annos := TrustBundleMetadata(TrustBundle{Ownership: Ownership{Component: "comp"}})
	if !reflect.DeepEqual(labels, map[string]string{"auth.openshift.io/managed-certificate-type": "ca-bundle"}) {
		t.Errorf("labels = %v", labels)
	}
	if !reflect.DeepEqual(annos, map[string]string{"openshift.io/owning-component": "comp"}) {
		t.Errorf("annotations = %v", annos)
	}
}

func TestForceRegenerationRequested(t *testing.T) {
	testCases := []struct {
		name        string
		annotations map[string]string
		want        bool
	}{
		{
			name:        "sentinel",
			annotations: map[string]string{AnnotationNotAfter: "force-regeneration"},
			want:        true,
		},
		{
			name:        "timestamp",
			annotations: map[string]string{AnnotationNotAfter: "2026-01-02T03:04:05Z"},
			want:        false,
		},
		{
			name:        "missing",
			annotations: nil,
			want:        false,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ForceRegenerationRequested(tc.annotations); got != tc.want {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}
