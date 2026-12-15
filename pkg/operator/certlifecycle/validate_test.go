package certlifecycle

import (
	"strings"
	"testing"
	"time"

	"k8s.io/apiserver/pkg/authentication/user"

	"github.com/openshift/library-go/pkg/controller/factory"
	"github.com/openshift/library-go/pkg/crypto"
	"github.com/openshift/library-go/pkg/pki"
)

// fakeKeys is a KeySource that never resolves; validation only checks presence.
type fakeKeys struct{}

func (fakeKeys) Inputs() []factory.Informer { return nil }

func (fakeKeys) Resolve(pki.CertificateType) (crypto.KeyPairGenerator, error) {
	return crypto.ECDSAKeyPairGenerator{Curve: crypto.P256}, nil
}

func testLifetime() Lifetime {
	return Lifetime{
		Validity:   10 * time.Hour,
		RenewAfter: 5 * time.Hour,
	}
}

func testRoot() Certificate {
	return Certificate{
		Name:     "TestRoot",
		Secret:   Ref("ns", "root"),
		Template: CATemplate{},
		Issuer:   SelfSigned(),
		Lifetime: testLifetime(),
		Keys:     fakeKeys{},
	}
}

func testRootBundle() TrustBundle {
	return TrustBundle{
		Name:      "TestRootBundle",
		ConfigMap: Ref("ns", "root-bundle"),
		Trusts:    []Certificate{testRoot()},
	}
}

func testLeaf(template Template, issuer Issuer) Certificate {
	return Certificate{
		Name:     "TestLeaf",
		Secret:   Ref("ns", "leaf"),
		Template: template,
		Issuer:   issuer,
		Lifetime: testLifetime(),
		Keys:     fakeKeys{},
	}
}

func modified(c Certificate, mutate func(*Certificate)) Certificate {
	mutate(&c)
	return c
}

func TestCertificateValidate(t *testing.T) {
	identity := &user.DefaultInfo{Name: "system:test"}
	clientLeaf := testLeaf(ClientTemplate{Identity: identity}, IssuedBy(testRoot(), testRootBundle()))

	testCases := []struct {
		name        string
		certificate Certificate
		wantErr     string
	}{
		{
			name:        "valid root",
			certificate: testRoot(),
		},
		{
			name:        "valid intermediate",
			certificate: testLeaf(CATemplate{}, IssuedBy(testRoot(), testRootBundle())),
		},
		{
			name:        "valid client",
			certificate: clientLeaf,
		},
		{
			name:        "valid serving",
			certificate: testLeaf(ServingTemplate{Hostnames: StaticHostnames("a.example.com")}, IssuedBy(testRoot(), testRootBundle())),
		},
		{
			name:        "valid peer",
			certificate: testLeaf(PeerTemplate{Hostnames: StaticHostnames("a.example.com"), Identity: identity}, IssuedBy(testRoot(), testRootBundle())),
		},
		{
			name:        "self-signed client",
			certificate: testLeaf(ClientTemplate{Identity: identity}, SelfSigned()),
			wantErr:     "SelfSigned requires CATemplate",
		},
		{
			name:        "issued by a non-CA",
			certificate: testLeaf(ClientTemplate{Identity: identity}, IssuedBy(clientLeaf, testRootBundle())),
			wantErr:     "issuer must have CATemplate",
		},
		{
			name:        "issued by a certificate without a template",
			certificate: testLeaf(ClientTemplate{Identity: identity}, IssuedBy(modified(testRoot(), func(c *Certificate) { c.Template = nil }), testRootBundle())),
			wantErr:     "issuer must have CATemplate",
		},
		{
			name:        "empty name",
			certificate: modified(testRoot(), func(c *Certificate) { c.Name = "" }),
			wantErr:     "name is required",
		},
		{
			name:        "nil keys",
			certificate: modified(testRoot(), func(c *Certificate) { c.Keys = nil }),
			wantErr:     "keys are required",
		},
		{
			name:        "nil template",
			certificate: modified(testRoot(), func(c *Certificate) { c.Template = nil }),
			wantErr:     "template is required",
		},
		{
			name:        "nil issuer",
			certificate: modified(testRoot(), func(c *Certificate) { c.Issuer = nil }),
			wantErr:     "issuer is required",
		},
		{
			name: "renewAfter equal to validity",
			certificate: modified(testRoot(), func(c *Certificate) {
				c.Lifetime = Lifetime{
					Validity:   time.Hour,
					RenewAfter: time.Hour,
				}
			}),
			wantErr: "renewAfter must be less than validity",
		},
		{
			name: "renewAfter greater than validity",
			certificate: modified(testRoot(), func(c *Certificate) {
				c.Lifetime = Lifetime{
					Validity:   time.Hour,
					RenewAfter: 2 * time.Hour,
				}
			}),
			wantErr: "renewAfter must be less than validity",
		},
		{
			name: "zero validity",
			certificate: modified(testRoot(), func(c *Certificate) {
				c.Lifetime = Lifetime{
					Validity:   0,
					RenewAfter: 0,
				}
			}),
			wantErr: "validity must be positive",
		},
		{
			name: "zero renewAfter",
			certificate: modified(testRoot(), func(c *Certificate) {
				c.Lifetime = Lifetime{
					Validity:   time.Hour,
					RenewAfter: 0,
				}
			}),
			wantErr: "renewAfter must be positive",
		},
		{
			name:        "client with nil identity",
			certificate: testLeaf(ClientTemplate{}, IssuedBy(testRoot(), testRootBundle())),
			wantErr:     "identity is required",
		},
		{
			name:        "client with empty identity name",
			certificate: testLeaf(ClientTemplate{Identity: &user.DefaultInfo{}}, IssuedBy(testRoot(), testRootBundle())),
			wantErr:     "identity is required",
		},
		{
			name:        "serving with nil hostnames getter",
			certificate: testLeaf(ServingTemplate{}, IssuedBy(testRoot(), testRootBundle())),
			wantErr:     "hostnames are required",
		},
		{
			name:        "peer with nil hostnames getter",
			certificate: testLeaf(PeerTemplate{Identity: identity}, IssuedBy(testRoot(), testRootBundle())),
			wantErr:     "hostnames are required",
		},
		{
			name:        "peer with nil identity",
			certificate: testLeaf(PeerTemplate{Hostnames: StaticHostnames("a.example.com")}, IssuedBy(testRoot(), testRootBundle())),
			wantErr:     "identity is required",
		},
		{
			name:        "nil trigger",
			certificate: modified(testRoot(), func(c *Certificate) { c.Policy = Routine().With(nil) }),
			wantErr:     "policy.triggers[5] is nil",
		},
		{
			name:        "nil gate",
			certificate: modified(testRoot(), func(c *Certificate) { c.Policy = Routine().GatedBy(BridgeAvailable(), nil) }),
			wantErr:     "policy.gates[1] is nil",
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.certificate.Validate()
			checkErr(t, err, tc.wantErr)
		})
	}
}

func TestTrustBundleValidate(t *testing.T) {
	identity := &user.DefaultInfo{Name: "system:test"}
	clientLeaf := testLeaf(ClientTemplate{Identity: identity}, IssuedBy(testRoot(), testRootBundle()))

	testCases := []struct {
		name    string
		bundle  TrustBundle
		wantErr string
	}{
		{
			name:   "valid routine bundle",
			bundle: testRootBundle(),
		},
		{
			name: "valid recovery bundle",
			bundle: TrustBundle{
				Name:      "TestRecoveryBundle",
				ConfigMap: Ref("ns", "root-bundle"),
				Trusts:    []Certificate{testRoot()},
				Mode:      RecoveryBundle,
			},
		},
		{
			name: "no trusted certificates",
			bundle: TrustBundle{
				Name:      "TestRootBundle",
				ConfigMap: Ref("ns", "root-bundle"),
			},
			wantErr: "at least one trusted certificate",
		},
		{
			name: "trusted certificate without CATemplate",
			bundle: TrustBundle{
				Name:      "TestRootBundle",
				ConfigMap: Ref("ns", "root-bundle"),
				Trusts:    []Certificate{testRoot(), clientLeaf},
			},
			wantErr: "must have CATemplate",
		},
		{
			name: "empty name",
			bundle: TrustBundle{
				ConfigMap: Ref("ns", "root-bundle"),
				Trusts:    []Certificate{testRoot()},
			},
			wantErr: "name is required",
		},
		{
			name: "unknown mode",
			bundle: TrustBundle{
				Name:      "TestRootBundle",
				ConfigMap: Ref("ns", "root-bundle"),
				Trusts:    []Certificate{testRoot()},
				Mode:      BundleMode(42),
			},
			wantErr: "unknown bundle mode",
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.bundle.Validate()
			checkErr(t, err, tc.wantErr)
		})
	}
}

func checkErr(t *testing.T, err error, wantErr string) {
	t.Helper()
	if wantErr == "" {
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		return
	}
	if err == nil {
		t.Fatalf("expected error containing %q, got nil", wantErr)
	}
	if !strings.Contains(err.Error(), wantErr) {
		t.Fatalf("expected error containing %q, got %q", wantErr, err.Error())
	}
}
