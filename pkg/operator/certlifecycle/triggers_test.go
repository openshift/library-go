package certlifecycle

import (
	"crypto/x509"
	"errors"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/apiserver/pkg/authentication/user"

	"github.com/openshift/library-go/pkg/crypto"
	"github.com/openshift/library-go/pkg/operator/certlifecycle/internal/testpki"
	"github.com/openshift/library-go/pkg/pki"
)

var triggerEpoch = time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)

func TestTriggers(t *testing.T) {
	root := testpki.NewRoot(t, "root", triggerEpoch, 1000*time.Hour)
	other := testpki.NewRoot(t, "other", triggerEpoch, 1000*time.Hour)
	serving := testpki.NewLeaf(t, root, pki.CertificateTypeServing, triggerEpoch, 100*time.Hour)
	servingChain := serving.Certs
	client := testpki.NewLeaf(t, root, pki.CertificateTypeClient, triggerEpoch, 100*time.Hour)
	rsaGen := crypto.RSAKeyPairGenerator{Bits: 2048}
	rsaCfg, err := root.NewServerCertificate(sets.New("rsa.test"), rsaGen)
	if err != nil {
		t.Fatal(err)
	}
	p256 := crypto.ECDSAKeyPairGenerator{Curve: crypto.P256}
	p384 := crypto.ECDSAKeyPairGenerator{Curve: crypto.P384}

	at := func(d time.Duration) time.Time { return triggerEpoch.Add(d) }
	// The hostname source is never read: triggers see only the observed
	// TriggerInput.Hostnames.
	servingSpec := func() Certificate {
		return Certificate{
			Template: ServingTemplate{Hostnames: forbiddenHostnames(t)},
			Lifetime: Lifetime{Validity: 100 * time.Hour, RenewAfter: 50 * time.Hour},
		}
	}

	testCases := []struct {
		name      string
		trigger   Trigger
		input     TriggerInput
		wantName  string
		wantFires bool
	}{
		{
			name:      "Due just before renewal age",
			trigger:   Due(),
			input:     TriggerInput{Spec: servingSpec(), Chain: servingChain, Now: at(50*time.Hour - time.Second)},
			wantName:  "Due",
			wantFires: false,
		},
		{
			name:      "Due just after renewal age",
			trigger:   Due(),
			input:     TriggerInput{Spec: servingSpec(), Chain: servingChain, Now: at(50*time.Hour + time.Second)},
			wantName:  "Due",
			wantFires: true,
		},
		{
			name:      "NearExpiry at 79 percent",
			trigger:   NearExpiry(0.8),
			input:     TriggerInput{Chain: servingChain, Now: at(79 * time.Hour)},
			wantName:  "NearExpiry",
			wantFires: false,
		},
		{
			name:      "NearExpiry at 81 percent",
			trigger:   NearExpiry(0.8),
			input:     TriggerInput{Chain: servingChain, Now: at(81 * time.Hour)},
			wantName:  "NearExpiry",
			wantFires: true,
		},
		{
			name:      "KeyDrift RSA certificate against P-256 profile",
			trigger:   KeyDrift(),
			input:     TriggerInput{Chain: rsaCfg.Certs, Keys: KeyResolution{Generator: p256}},
			wantName:  "KeyDrift",
			wantFires: true,
		},
		{
			name:      "KeyDrift matching curve",
			trigger:   KeyDrift(),
			input:     TriggerInput{Chain: servingChain, Keys: KeyResolution{Generator: p256}},
			wantName:  "KeyDrift",
			wantFires: false,
		},
		{
			name:      "KeyDrift different curve",
			trigger:   KeyDrift(),
			input:     TriggerInput{Chain: servingChain, Keys: KeyResolution{Generator: p384}},
			wantName:  "KeyDrift",
			wantFires: true,
		},
		{
			name:      "KeyDrift with resolution error",
			trigger:   KeyDrift(),
			input:     TriggerInput{Chain: rsaCfg.Certs, Keys: KeyResolution{Generator: p256, Err: errors.New("boom")}},
			wantName:  "KeyDrift",
			wantFires: false,
		},
		{
			name:      "KeyDrift with nil generator",
			trigger:   KeyDrift(),
			input:     TriggerInput{Chain: rsaCfg.Certs},
			wantName:  "KeyDrift",
			wantFires: false,
		},
		{
			name:      "SubjectDrift serving gains a hostname",
			trigger:   SubjectDrift(),
			input:     TriggerInput{Spec: servingSpec(), Hostnames: HostnameResolution{Names: []string{testpki.LeafHostname, "b.test"}}, Chain: servingChain},
			wantName:  "SubjectDrift",
			wantFires: true,
		},
		{
			name:      "SubjectDrift serving unchanged",
			trigger:   SubjectDrift(),
			input:     TriggerInput{Spec: servingSpec(), Hostnames: HostnameResolution{Names: []string{testpki.LeafHostname}}, Chain: servingChain},
			wantName:  "SubjectDrift",
			wantFires: false,
		},
		{
			name:    "SubjectDrift hostnames error",
			trigger: SubjectDrift(),
			input: TriggerInput{
				Spec:      servingSpec(),
				Hostnames: HostnameResolution{Err: errors.New("boom")},
				Chain:     servingChain,
			},
			wantName:  "SubjectDrift",
			wantFires: false,
		},
		{
			name:    "SubjectDrift empty hostname source",
			trigger: SubjectDrift(),
			input: TriggerInput{
				Spec:      servingSpec(),
				Hostnames: HostnameResolution{Names: []string{}},
				Chain:     servingChain,
			},
			wantName:  "SubjectDrift",
			wantFires: false,
		},
		{
			name:    "SubjectDrift client unchanged",
			trigger: SubjectDrift(),
			input: TriggerInput{
				Spec:  Certificate{Template: ClientTemplate{Identity: &user.DefaultInfo{Name: testpki.LeafUser, Groups: []string{testpki.LeafGroup}}}},
				Chain: client.Certs,
			},
			wantName:  "SubjectDrift",
			wantFires: false,
		},
		{
			name:    "SubjectDrift client name differs",
			trigger: SubjectDrift(),
			input: TriggerInput{
				Spec:  Certificate{Template: ClientTemplate{Identity: &user.DefaultInfo{Name: "someone-else", Groups: []string{testpki.LeafGroup}}}},
				Chain: client.Certs,
			},
			wantName:  "SubjectDrift",
			wantFires: true,
		},
		{
			name:    "SubjectDrift client groups differ",
			trigger: SubjectDrift(),
			input: TriggerInput{
				Spec:  Certificate{Template: ClientTemplate{Identity: &user.DefaultInfo{Name: testpki.LeafUser}}},
				Chain: client.Certs,
			},
			wantName:  "SubjectDrift",
			wantFires: true,
		},
		{
			name:      "SubjectDrift CA never",
			trigger:   SubjectDrift(),
			input:     TriggerInput{Spec: Certificate{Template: CATemplate{}}, Chain: root.Config.Certs},
			wantName:  "SubjectDrift",
			wantFires: false,
		},
		{
			name:      "IssuerChanged with different issuer",
			trigger:   IssuerChanged(),
			input:     TriggerInput{Spec: Certificate{Issuer: IssuedBy(Certificate{Template: CATemplate{}}, TrustBundle{})}, Chain: servingChain, IssuerChain: other.Config.Certs},
			wantName:  "IssuerChanged",
			wantFires: true,
		},
		{
			name:      "IssuerChanged with same issuer",
			trigger:   IssuerChanged(),
			input:     TriggerInput{Spec: Certificate{Issuer: IssuedBy(Certificate{Template: CATemplate{}}, TrustBundle{})}, Chain: servingChain, IssuerChain: root.Config.Certs},
			wantName:  "IssuerChanged",
			wantFires: false,
		},
		{
			name:      "IssuerChanged self-signed never",
			trigger:   IssuerChanged(),
			input:     TriggerInput{Spec: Certificate{Issuer: SelfSigned()}, Chain: servingChain, IssuerChain: other.Config.Certs},
			wantName:  "IssuerChanged",
			wantFires: false,
		},
		{
			name:      "IssuerChanged empty issuer chain never",
			trigger:   IssuerChanged(),
			input:     TriggerInput{Spec: Certificate{Issuer: IssuedBy(Certificate{Template: CATemplate{}}, TrustBundle{})}, Chain: servingChain},
			wantName:  "IssuerChanged",
			wantFires: false,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.trigger.Name(); got != tc.wantName {
				t.Errorf("Name() = %q, want %q", got, tc.wantName)
			}
			tc.input.Key = tc.input.Chain[0].PublicKey
			reason := tc.trigger.Fire(tc.input)
			if (reason != "") != tc.wantFires {
				t.Errorf("Fire() = %q, wantFires %v", reason, tc.wantFires)
			}
		})
	}
}

func TestDrift(t *testing.T) {
	var names []string
	for _, tr := range Drift() {
		names = append(names, tr.Name())
	}
	want := []string{"KeyDrift", "SubjectDrift", "IssuerChanged"}
	if len(names) != len(want) {
		t.Fatalf("Drift() names = %v, want %v", names, want)
	}
	for i := range want {
		if names[i] != want[i] {
			t.Fatalf("Drift() names = %v, want %v", names, want)
		}
	}
}

func TestUnusable(t *testing.T) {
	root := testpki.NewRoot(t, "root", triggerEpoch, 1000*time.Hour)
	inter := testpki.NewIntermediate(t, root, "inter", triggerEpoch, 500*time.Hour)
	leaf := testpki.NewLeaf(t, root, pki.CertificateTypeServing, triggerEpoch, 100*time.Hour)
	viaInter := testpki.NewLeaf(t, inter, pki.CertificateTypeServing, triggerEpoch, 100*time.Hour)
	otherLeaf := testpki.NewLeaf(t, root, pki.CertificateTypeServing, triggerEpoch, 100*time.Hour)
	ca := testpki.NewLeaf(t, root, pki.CertificateTypeSigner, triggerEpoch, 100*time.Hour)
	stranger := testpki.NewRoot(t, "stranger", triggerEpoch, 1000*time.Hour)
	rootCerts := root.Config.Certs
	now := triggerEpoch.Add(10 * time.Hour)

	mismatched := testpki.SecretFor(t, leaf)
	mismatched.Data["tls.key"] = testpki.SecretFor(t, otherLeaf).Data["tls.key"]
	missingKey := testpki.SecretFor(t, leaf)
	delete(missingKey.Data, "tls.key")
	missingCert := testpki.SecretFor(t, leaf)
	delete(missingCert.Data, "tls.crt")
	badCert := testpki.SecretFor(t, leaf)
	badCert.Data["tls.crt"] = []byte("junk")
	badKey := testpki.SecretFor(t, leaf)
	badKey.Data["tls.key"] = []byte("junk")
	forced := testpki.SecretFor(t, leaf)
	forced.Annotations = map[string]string{AnnotationNotAfter: "force-regeneration"}

	servingSpec := Certificate{Template: ServingTemplate{Hostnames: StaticHostnames(testpki.LeafHostname)}}
	selfSignedCASpec := Certificate{Template: CATemplate{}, Issuer: SelfSigned()}
	issuedCASpec := Certificate{Template: CATemplate{}, Issuer: IssuedBy(Certificate{Template: CATemplate{}}, TrustBundle{})}

	testCases := []struct {
		name       string
		spec       Certificate
		secret     *corev1.Secret
		trustedVia []*x509.Certificate
		now        time.Time
		want       string
	}{
		{
			name:       "nil secret",
			spec:       servingSpec,
			trustedVia: rootCerts,
			now:        now,
			want:       "secret doesn't exist",
		},
		{
			name:       "missing certificate",
			spec:       servingSpec,
			secret:     missingCert,
			trustedVia: rootCerts,
			now:        now,
			want:       "missing tls.crt or tls.key",
		},
		{
			name:       "missing key",
			spec:       servingSpec,
			secret:     missingKey,
			trustedVia: rootCerts,
			now:        now,
			want:       "missing tls.crt or tls.key",
		},
		{
			name:       "unparsable certificate",
			spec:       servingSpec,
			secret:     badCert,
			trustedVia: rootCerts,
			now:        now,
			want:       "unparsable certificate",
		},
		{
			name:       "unparsable key",
			spec:       servingSpec,
			secret:     badKey,
			trustedVia: rootCerts,
			now:        now,
			want:       "unparsable key",
		},
		{
			name:       "key does not match",
			spec:       servingSpec,
			secret:     mismatched,
			trustedVia: rootCerts,
			now:        now,
			want:       "key does not match certificate",
		},
		{
			name:       "force regeneration",
			spec:       servingSpec,
			secret:     forced,
			trustedVia: rootCerts,
			now:        now,
			want:       "force regeneration requested",
		},
		{
			name:       "expired",
			spec:       servingSpec,
			secret:     testpki.SecretFor(t, leaf),
			trustedVia: rootCerts,
			now:        triggerEpoch.Add(100 * time.Hour),
			want:       "certificate expired",
		},
		{
			name:       "not trusted",
			spec:       servingSpec,
			secret:     testpki.SecretFor(t, leaf),
			trustedVia: stranger.Config.Certs,
			now:        now,
			want:       "chain does not verify against trust bundle",
		},
		{
			name:       "self-signed CA is not verified against trust",
			spec:       selfSignedCASpec,
			secret:     testpki.SecretFor(t, ca),
			trustedVia: stranger.Config.Certs,
			now:        now,
			want:       "",
		},
		{
			name:       "issued CA is verified against trust",
			spec:       issuedCASpec,
			secret:     testpki.SecretFor(t, ca),
			trustedVia: stranger.Config.Certs,
			now:        now,
			want:       "chain does not verify against trust bundle",
		},
		{
			name:       "issued CA that verifies",
			spec:       issuedCASpec,
			secret:     testpki.SecretFor(t, ca),
			trustedVia: rootCerts,
			now:        now,
			want:       "",
		},
		{
			name:       "valid leaf",
			spec:       servingSpec,
			secret:     testpki.SecretFor(t, leaf),
			trustedVia: rootCerts,
			now:        now,
			want:       "",
		},
		{
			name:       "valid leaf through intermediate in chain",
			spec:       servingSpec,
			secret:     testpki.SecretFor(t, viaInter),
			trustedVia: rootCerts,
			now:        now,
			want:       "",
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			in := TriggerInput{Spec: tc.spec, Now: tc.now}
			if got := unusable(in, tc.secret, tc.trustedVia); got != tc.want {
				t.Errorf("unusable() = %q, want %q", got, tc.want)
			}
		})
	}
}
