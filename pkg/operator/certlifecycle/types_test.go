package certlifecycle

import (
	"reflect"
	"testing"

	"k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/client-go/tools/cache"

	"github.com/openshift/library-go/pkg/controller/factory"
	"github.com/openshift/library-go/pkg/pki"
)

// fakeInformer is a distinguishable factory.Informer for identity checks.
type fakeInformer struct{ name string }

func (*fakeInformer) AddEventHandler(cache.ResourceEventHandler) (cache.ResourceEventHandlerRegistration, error) {
	return nil, nil
}

func (*fakeInformer) HasSynced() bool { return true }

func TestCertificateIssuerRefs(t *testing.T) {
	root := testRoot()
	bundle := testRootBundle()

	testCases := []struct {
		name     string
		issuer   Issuer
		wantRefs IssuerRefs
		wantOK   bool
	}{
		{
			name:   "self-signed",
			issuer: SelfSigned(),
			wantOK: false,
		},
		{
			name:   "nil issuer",
			issuer: nil,
			wantOK: false,
		},
		{
			name:   "issued by",
			issuer: IssuedBy(root, bundle),
			wantRefs: IssuerRefs{
				Secret:     Ref("ns", "root"),
				TrustedVia: Ref("ns", "root-bundle"),
			},
			wantOK: true,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			c := testLeaf(CATemplate{}, tc.issuer)
			refs, ok := c.IssuerRefs()
			if ok != tc.wantOK {
				t.Fatalf("ok = %v, want %v", ok, tc.wantOK)
			}
			if refs != tc.wantRefs {
				t.Fatalf("refs = %#v, want %#v", refs, tc.wantRefs)
			}
		})
	}
}

func TestCertificateTemplateInputs(t *testing.T) {
	a := &fakeInformer{name: "a"}
	b := &fakeInformer{name: "b"}
	identity := &user.DefaultInfo{Name: "system:test"}
	hostnames := HostnameSource{
		Inputs: []factory.Informer{a, b},
		Get:    func() ([]string, error) { return []string{"a.example.com"}, nil },
	}

	testCases := []struct {
		name       string
		template   Template
		wantInputs []factory.Informer
	}{
		{
			name:       "nil template",
			template:   nil,
			wantInputs: nil,
		},
		{
			name:       "ca",
			template:   CATemplate{},
			wantInputs: nil,
		},
		{
			name:       "client",
			template:   ClientTemplate{Identity: identity},
			wantInputs: nil,
		},
		{
			name:       "serving",
			template:   ServingTemplate{Hostnames: hostnames},
			wantInputs: []factory.Informer{a, b},
		},
		{
			name:       "peer",
			template:   PeerTemplate{Hostnames: hostnames, Identity: identity},
			wantInputs: []factory.Informer{a, b},
		},
		{
			name:       "serving with static hostnames",
			template:   ServingTemplate{Hostnames: StaticHostnames("a.example.com")},
			wantInputs: nil,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			c := testLeaf(tc.template, SelfSigned())
			got := c.TemplateInputs()
			if !reflect.DeepEqual(got, tc.wantInputs) {
				t.Fatalf("inputs = %v, want %v", got, tc.wantInputs)
			}
		})
	}
}

func TestTemplateCertificateType(t *testing.T) {
	testCases := []struct {
		name     string
		template Template
		want     pki.CertificateType
	}{
		{
			name:     "ca",
			template: CATemplate{},
			want:     pki.CertificateTypeSigner,
		},
		{
			name:     "serving",
			template: ServingTemplate{},
			want:     pki.CertificateTypeServing,
		},
		{
			name:     "client",
			template: ClientTemplate{},
			want:     pki.CertificateTypeClient,
		},
		{
			name:     "peer",
			template: PeerTemplate{},
			want:     pki.CertificateTypePeer,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.template.certificateType(); got != tc.want {
				t.Fatalf("certificateType() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestCertificateCertificateType(t *testing.T) {
	testCases := []struct {
		name     string
		template Template
		want     pki.CertificateType
	}{
		{
			name:     "ca",
			template: CATemplate{},
			want:     pki.CertificateTypeSigner,
		},
		{
			name:     "serving",
			template: ServingTemplate{},
			want:     pki.CertificateTypeServing,
		},
		{
			name:     "no template",
			template: nil,
			want:     "",
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			c := Certificate{Template: tc.template}
			if got := c.CertificateType(); got != tc.want {
				t.Fatalf("CertificateType() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestStaticHostnames(t *testing.T) {
	src := StaticHostnames("b.example.com", "a.example.com")
	if src.Inputs != nil {
		t.Fatalf("expected no inputs, got %v", src.Inputs)
	}
	got, err := src.Get()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []string{"b.example.com", "a.example.com"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Get() = %v, want %v", got, want)
	}
	// Mutating the returned slice must not affect later calls.
	got[0] = "mutated"
	again, err := src.Get()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !reflect.DeepEqual(again, want) {
		t.Fatalf("Get() after mutation = %v, want %v", again, want)
	}
}
