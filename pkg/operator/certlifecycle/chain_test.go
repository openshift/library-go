package certlifecycle

import (
	"crypto/x509"
	"testing"
	"time"

	"github.com/openshift/library-go/pkg/operator/certlifecycle/internal/testpki"
	"github.com/openshift/library-go/pkg/pki"
)

var chainEpoch = time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)

func sameCerts(got, want []*x509.Certificate) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

func TestDirectChain(t *testing.T) {
	root := testpki.NewRoot(t, "root", chainEpoch, 10*time.Hour)
	inter := testpki.NewIntermediate(t, root, "inter", chainEpoch, 5*time.Hour)
	leaf := testpki.NewLeaf(t, inter, pki.CertificateTypeServing, chainEpoch, time.Hour)

	s1 := testpki.NewRoot(t, "s1", chainEpoch, 10*time.Hour)
	s2 := testpki.NewRoot(t, "s2", chainEpoch, 10*time.Hour)
	s3 := testpki.NewRoot(t, "s3", chainEpoch, 10*time.Hour)
	b32 := testpki.Bridge(t, s3, s2, chainEpoch)
	b21 := testpki.Bridge(t, s2, s1, chainEpoch)

	R := root.Config.Certs[0]
	I := inter.Config.Certs[0]
	L := leaf.Certs[0]
	S3 := s3.Config.Certs[0]

	testCases := []struct {
		name  string
		chain []*x509.Certificate
		want  []*x509.Certificate
	}{
		{
			name:  "empty",
			chain: nil,
			want:  nil,
		},
		{
			name:  "intermediate then root",
			chain: []*x509.Certificate{I, R},
			want:  []*x509.Certificate{I, R},
		},
		{
			name:  "bridges are ignored",
			chain: []*x509.Certificate{S3, b32, b21},
			want:  []*x509.Certificate{S3},
		},
		{
			name:  "leaf first chain",
			chain: []*x509.Certificate{L, I, R},
			want:  []*x509.Certificate{L, I, R},
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if got := directChain(tc.chain); !sameCerts(got, tc.want) {
				t.Fatalf("directChain() returned %d certs, want %d (or different certs)", len(got), len(tc.want))
			}
		})
	}
}

func TestBridgesFor(t *testing.T) {
	s1 := testpki.NewRoot(t, "s1", chainEpoch, 10*time.Hour)
	s2 := testpki.NewRoot(t, "s2", chainEpoch, 10*time.Hour)
	b21 := testpki.Bridge(t, s2, s1, chainEpoch)
	S2 := s2.Config.Certs[0]

	testCases := []struct {
		name  string
		chain []*x509.Certificate
		want  []*x509.Certificate
	}{
		{
			name:  "one bridge",
			chain: []*x509.Certificate{S2, b21},
			want:  []*x509.Certificate{b21},
		},
		{
			name:  "no bridges",
			chain: []*x509.Certificate{S2},
			want:  nil,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if got := bridgesFor(S2, tc.chain); !sameCerts(got, tc.want) {
				t.Fatalf("bridgesFor() returned %d certs, want %d (or different certs)", len(got), len(tc.want))
			}
		})
	}
}

func TestAnchorOf(t *testing.T) {
	root := testpki.NewRoot(t, "root", chainEpoch, 10*time.Hour)
	inter := testpki.NewIntermediate(t, root, "inter", chainEpoch, 5*time.Hour)
	R := root.Config.Certs[0]
	I := inter.Config.Certs[0]
	chain := []*x509.Certificate{I, R}

	testCases := []struct {
		name   string
		chain  []*x509.Certificate
		bundle []*x509.Certificate
		want   *x509.Certificate
	}{
		{
			name:   "bundle holds root",
			chain:  chain,
			bundle: []*x509.Certificate{R},
			want:   R,
		},
		{
			name:   "bundle holds intermediate",
			chain:  chain,
			bundle: []*x509.Certificate{I},
			want:   I,
		},
		{
			name:   "bundle holds neither",
			chain:  chain,
			bundle: nil,
			want:   R,
		},
		{
			name:   "empty chain",
			chain:  nil,
			bundle: []*x509.Certificate{R},
			want:   nil,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if got := anchorOf(tc.chain, tc.bundle); got != tc.want {
				t.Fatalf("anchorOf() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestParseChain(t *testing.T) {
	root := testpki.NewRoot(t, "root", chainEpoch, 10*time.Hour)
	inter := testpki.NewIntermediate(t, root, "inter", chainEpoch, 5*time.Hour)
	pem := testpki.SecretFor(t, inter.Config).Data["tls.crt"]

	got, err := ParseChain(pem)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || !InBundle(inter.Config.Certs[0], got[:1]) || !InBundle(root.Config.Certs[0], got[1:]) {
		t.Fatalf("unexpected chain of %d certs", len(got))
	}
	if _, err := ParseChain(nil); err == nil {
		t.Fatal("expected error for empty input")
	}
	if _, err := ParseChain([]byte("garbage")); err == nil {
		t.Fatal("expected error for non-PEM input")
	}
}
