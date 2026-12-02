package certlifecycle

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"reflect"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/apiserver/pkg/authentication/user"

	"github.com/openshift/library-go/pkg/crypto"
	"github.com/openshift/library-go/pkg/operator/certlifecycle/internal/testpki"
	"github.com/openshift/library-go/pkg/pki"
)

var issueEpoch = time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)

// sameRaw reports whether got and want hold byte-identical certificates in
// the same order.
func sameRaw(got, want []*x509.Certificate) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if !bytes.Equal(got[i].Raw, want[i].Raw) {
			return false
		}
	}
	return true
}

// caFrom turns an issued CA certificate back into a signer, the way a
// controller reads it from the owned Secret.
func caFrom(t *testing.T, issued *IssuedCertificate) *crypto.CA {
	t.Helper()
	ca, err := crypto.GetCAFromBytes(issued.CertPEM, issued.KeyPEM)
	if err != nil {
		t.Fatalf("parsing issued CA: %v", err)
	}
	return ca
}

// pathLenRoot returns a self-signed root that allows at most maxPathLen CA
// certificates below it. crypto has no option for path length on CAs.
func pathLenRoot(t *testing.T, cn string, notBefore time.Time, lifetime time.Duration, maxPathLen int) *crypto.CA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             notBefore,
		NotAfter:              notBefore.Add(lifetime),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            maxPathLen,
		MaxPathLenZero:        maxPathLen == 0,
		SubjectKeyId:          []byte(cn),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatalf("creating root: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parsing root: %v", err)
	}
	return &crypto.CA{
		Config:          &crypto.TLSCertificateConfig{Certs: []*x509.Certificate{cert}, Key: key},
		SerialGenerator: &crypto.RandomSerialGenerator{},
	}
}

// checkBridge checks that bridge carries ca's subject and key and is signed
// by signer.
func checkBridge(t *testing.T, bridge, ca, signer *x509.Certificate) {
	t.Helper()
	if !bytes.Equal(bridge.RawSubject, ca.RawSubject) {
		t.Errorf("bridge subject %q, want %q", bridge.Subject.CommonName, ca.Subject.CommonName)
	}
	if !bytes.Equal(bridge.RawSubjectPublicKeyInfo, ca.RawSubjectPublicKeyInfo) {
		t.Errorf("bridge does not carry the new CA's key")
	}
	if err := bridge.CheckSignatureFrom(signer); err != nil {
		t.Errorf("bridge is not signed by %q: %v", signer.Subject.CommonName, err)
	}
}

func TestIssue(t *testing.T) {
	at := func(d time.Duration) time.Time { return issueEpoch.Add(d) }
	p256 := crypto.ECDSAKeyPairGenerator{Curve: crypto.P256}
	identity := &user.DefaultInfo{Name: "system:peer", Groups: []string{"system:peers"}}
	hostnames := []string{"svc.ns.svc", "10.0.0.1"}

	root := testpki.NewRoot(t, "root", issueEpoch, 100*time.Hour)
	inter := testpki.NewIntermediate(t, root, "inter", issueEpoch, 100*time.Hour)
	// short expires an hour after the clamp case's "now".
	short := testpki.NewRoot(t, "short", issueEpoch, 10*time.Hour)
	expiredIssuer := testpki.NewRoot(t, "expired-issuer", issueEpoch, time.Hour)

	// prev is the CA being replaced in the reissue cases.
	prev := testpki.NewRoot(t, "prev", issueEpoch, 100*time.Hour)
	expiredPrev := testpki.NewRoot(t, "expired-prev", issueEpoch, time.Hour)
	prevInter := testpki.NewIntermediate(t, root, "prev-inter", issueEpoch, 100*time.Hour)
	// deepPrev was issued by midOld, which has since been replaced by
	// midNew; both are intermediates under root.
	midOld := testpki.NewIntermediate(t, root, "mid-old", issueEpoch, 100*time.Hour)
	midNew := testpki.NewIntermediate(t, root, "mid-new", at(time.Hour), 100*time.Hour)
	deepPrev := testpki.NewIntermediate(t, midOld, "deep-prev", issueEpoch, 100*time.Hour)
	// bridgedRoot was bridged from root; its chain as stored carries that
	// bridge, and so does the chain of bridgedPrev, which it issued.
	bridgedRoot := testpki.NewRoot(t, "bridged-root", at(time.Hour), 100*time.Hour)
	bridgedRootChain := []*x509.Certificate{bridgedRoot.Config.Certs[0], testpki.Bridge(t, bridgedRoot, root, at(time.Hour))}
	bridgedPrev := testpki.NewIntermediate(t, bridgedRoot, "bridged-prev", at(time.Hour), 100*time.Hour)
	bridgedPrevChain := append([]*x509.Certificate{bridgedPrev.Config.Certs[0]}, bridgedRootChain...)

	// s2 was bridged from s1, which expired an hour into the epoch; the
	// bridge is clamped to s1 and expired with it.
	s1 := testpki.NewRoot(t, "s1", issueEpoch, time.Hour)
	s2 := testpki.NewRoot(t, "s2", at(30*time.Minute), 100*time.Hour)
	expiredBridge := testpki.Bridge(t, s2, s1, at(30*time.Minute))

	// m2 was bridged from m1 by a bridge that forbids any CA below it, so
	// it can't sit above the new bridge.
	m1 := testpki.NewRoot(t, "m1", issueEpoch, 100*time.Hour)
	m2 := testpki.NewRoot(t, "m2", at(time.Hour), 100*time.Hour)
	pathLenZeroBridge, err := crypto.CrossSignCA(m2.Config, m1,
		crypto.WithNow(func() time.Time { return at(time.Hour) }),
		crypto.WithExtensions(func(c *x509.Certificate) error {
			c.MaxPathLen = 0
			c.MaxPathLenZero = true
			return nil
		}),
	)
	if err != nil {
		t.Fatalf("cross-signing with path length 0: %v", err)
	}

	// p2 was bridged from p1, which allows one CA below it: enough for that
	// bridge, but not once the bridge is carried behind a newer one. p1 is
	// stored after the bridge, so its constraint is visible.
	p1 := pathLenRoot(t, "p1", issueEpoch, 100*time.Hour, 1)
	p2 := testpki.NewRoot(t, "p2", at(time.Hour), 100*time.Hour)
	p1Bridge := testpki.Bridge(t, p2, p1, at(time.Hour))

	rootSpec := testRoot()
	interSpec := modified(testRoot(), func(c *Certificate) {
		c.Secret = Ref("ns", "inter")
		c.Issuer = IssuedBy(testRoot(), testRootBundle())
	})
	noCrossSigning := modified(testRoot(), func(c *Certificate) {
		c.Template = CATemplate{DisableCrossSigning: true}
	})
	servingSpec := func(src HostnameSource) Certificate {
		return testLeaf(ServingTemplate{Hostnames: src}, IssuedBy(testRoot(), testRootBundle()))
	}
	clampSpec := modified(servingSpec(StaticHostnames(hostnames...)), func(c *Certificate) {
		c.Lifetime = Lifetime{Validity: 12 * time.Hour, RenewAfter: 6 * time.Hour}
	})
	peerSpec := testLeaf(PeerTemplate{Hostnames: StaticHostnames(hostnames...), Identity: identity}, IssuedBy(testRoot(), testRootBundle()))
	clientSpec := testLeaf(ClientTemplate{Identity: identity}, IssuedBy(testRoot(), testRootBundle()))

	testCases := []struct {
		name    string
		spec    Certificate
		in      IssueInput
		now     time.Time
		wantErr string
		wantLen int
		// wantSkipped is the expected IssuedCertificate.SkippedBridges.
		wantSkipped []string
		check       func(t *testing.T, now time.Time, got *IssuedCertificate)
	}{
		{
			name:    "self-signed root CA",
			spec:    rootSpec,
			in:      IssueInput{Keys: p256},
			now:     at(time.Hour),
			wantLen: 1,
			check: func(t *testing.T, now time.Time, got *IssuedCertificate) {
				ca := got.Certs[0]
				if !ca.IsCA {
					t.Errorf("IsCA = false, want true")
				}
				if !isSelfSigned(ca) {
					t.Errorf("root is not self-signed")
				}
				wantCN := fmt.Sprintf("ns_root@%d", now.Unix())
				if ca.Subject.CommonName != wantCN {
					t.Errorf("CN = %q, want %q", ca.Subject.CommonName, wantCN)
				}
				if want := now.Add(rootSpec.Lifetime.Validity); !ca.NotAfter.Equal(want) {
					t.Errorf("NotAfter = %v, want %v", ca.NotAfter, want)
				}
			},
		},
		{
			name: "serving leaf carries the issuer chain and the requested hostnames",
			spec: servingSpec(forbiddenHostnames(t)),
			in: IssueInput{
				Issuer:      inter,
				IssuerChain: inter.Config.Certs,
				Keys:        p256,
				Hostnames:   hostnames,
			},
			now:     at(time.Hour),
			wantLen: 3,
			check: func(t *testing.T, now time.Time, got *IssuedCertificate) {
				leaf := got.Certs[0]
				if !sameRaw(got.Certs[1:], inter.Config.Certs) {
					t.Errorf("chain after the leaf is not the issuer chain")
				}
				if err := leaf.CheckSignatureFrom(inter.Config.Certs[0]); err != nil {
					t.Errorf("leaf is not signed by the issuer: %v", err)
				}
				sans := sets.New(leaf.DNSNames...)
				for _, ip := range leaf.IPAddresses {
					sans.Insert(ip.String())
				}
				if !sans.Equal(sets.New(hostnames...)) {
					t.Errorf("SANs = %v, want %v", sets.List(sans), hostnames)
				}
				if leaf.IsCA {
					t.Errorf("serving leaf is a CA")
				}
				if want := now.Add(testLifetime().Validity); !leaf.NotAfter.Equal(want) {
					t.Errorf("NotAfter = %v, want %v", leaf.NotAfter, want)
				}
			},
		},
		{
			name: "validity is clamped to the issuer's expiry",
			spec: clampSpec,
			in: IssueInput{
				Issuer:      short,
				IssuerChain: short.Config.Certs,
				Keys:        p256,
				Hostnames:   hostnames,
			},
			now:     at(9 * time.Hour),
			wantLen: 2,
			check: func(t *testing.T, now time.Time, got *IssuedCertificate) {
				if want := short.Config.Certs[0].NotAfter; !got.Certs[0].NotAfter.Equal(want) {
					t.Errorf("NotAfter = %v, want issuer's %v", got.Certs[0].NotAfter, want)
				}
			},
		},
		{
			name: "CA reissue bridges from the previous CA",
			spec: rootSpec,
			in: IssueInput{
				Previous:      prev,
				PreviousChain: prev.Config.Certs,
				Keys:          p256,
			},
			now:     at(10 * time.Hour),
			wantLen: 2,
			check: func(t *testing.T, now time.Time, got *IssuedCertificate) {
				checkBridge(t, got.Certs[1], got.Certs[0], prev.Config.Certs[0])
				if !got.Certs[1].IsCA {
					t.Errorf("bridge is not a CA")
				}
				if want := prev.Config.Certs[0].NotAfter; got.Certs[1].NotAfter.After(want) {
					t.Errorf("bridge NotAfter %v outlives the previous CA's %v", got.Certs[1].NotAfter, want)
				}
				if want := got.Certs[0].NotAfter; got.Certs[1].NotAfter.After(want) {
					t.Errorf("bridge NotAfter %v outlives the new CA's %v", got.Certs[1].NotAfter, want)
				}
			},
		},
		{
			name: "cross-signing disabled",
			spec: noCrossSigning,
			in: IssueInput{
				Previous:      prev,
				PreviousChain: prev.Config.Certs,
				Keys:          p256,
			},
			now:     at(10 * time.Hour),
			wantLen: 1,
		},
		{
			name: "expired previous CA is not used to bridge",
			spec: rootSpec,
			in: IssueInput{
				Previous:      expiredPrev,
				PreviousChain: expiredPrev.Config.Certs,
				Keys:          p256,
			},
			now:         at(2 * time.Hour),
			wantLen:     1,
			wantSkipped: []string{`previous CA "expired-prev" expired`},
		},
		{
			name: "expired carried bridge is dropped",
			spec: rootSpec,
			in: IssueInput{
				Previous:      s2,
				PreviousChain: []*x509.Certificate{s2.Config.Certs[0], expiredBridge},
				Keys:          p256,
			},
			now:     at(2 * time.Hour),
			wantLen: 2,
			check: func(t *testing.T, now time.Time, got *IssuedCertificate) {
				checkBridge(t, got.Certs[1], got.Certs[0], s2.Config.Certs[0])
			},
		},
		{
			name: "carried bridge that would exceed its path length is dropped",
			spec: rootSpec,
			in: IssueInput{
				Previous:      m2,
				PreviousChain: []*x509.Certificate{m2.Config.Certs[0], pathLenZeroBridge},
				Keys:          p256,
			},
			now:         at(2 * time.Hour),
			wantLen:     2,
			wantSkipped: []string{`carried bridge "m2" exceeds path length`},
			check: func(t *testing.T, now time.Time, got *IssuedCertificate) {
				checkBridge(t, got.Certs[1], got.Certs[0], m2.Config.Certs[0])
			},
		},
		{
			name: "carried bridge that would exceed its issuer's path length is dropped",
			spec: rootSpec,
			in: IssueInput{
				Previous:      p2,
				PreviousChain: []*x509.Certificate{p2.Config.Certs[0], p1Bridge, p1.Config.Certs[0]},
				Keys:          p256,
			},
			now:         at(2 * time.Hour),
			wantLen:     2,
			wantSkipped: []string{`carried bridge "p2" exceeds path length`},
			check: func(t *testing.T, now time.Time, got *IssuedCertificate) {
				checkBridge(t, got.Certs[1], got.Certs[0], p2.Config.Certs[0])
			},
		},
		{
			name: "intermediate CA carries its issuer chain",
			spec: interSpec,
			in: IssueInput{
				Issuer:      root,
				IssuerChain: root.Config.Certs,
				Keys:        p256,
			},
			now:     at(time.Hour),
			wantLen: 2,
			check: func(t *testing.T, now time.Time, got *IssuedCertificate) {
				if !got.Certs[0].IsCA {
					t.Errorf("intermediate is not a CA")
				}
				if err := got.Certs[0].CheckSignatureFrom(root.Config.Certs[0]); err != nil {
					t.Errorf("intermediate is not signed by the root: %v", err)
				}
				if !sameRaw(got.Certs[1:], root.Config.Certs) {
					t.Errorf("chain after the intermediate is not the issuer chain")
				}
			},
		},
		{
			name: "intermediate reissue does not mistake its parent for a bridge",
			spec: interSpec,
			in: IssueInput{
				Issuer:        root,
				IssuerChain:   root.Config.Certs,
				Previous:      prevInter,
				PreviousChain: prevInter.Config.Certs,
				Keys:          p256,
			},
			now:     at(time.Hour),
			wantLen: 3,
			check: func(t *testing.T, now time.Time, got *IssuedCertificate) {
				checkBridge(t, got.Certs[1], got.Certs[0], prevInter.Config.Certs[0])
				if !sameRaw(got.Certs[2:], root.Config.Certs) {
					t.Errorf("chain after the bridge is not the issuer chain")
				}
			},
		},
		{
			name: "intermediate reissue under a reissued parent drops the old parent chain",
			spec: interSpec,
			in: IssueInput{
				Issuer:        midNew,
				IssuerChain:   midNew.Config.Certs,
				Previous:      deepPrev,
				PreviousChain: deepPrev.Config.Certs,
				Keys:          p256,
			},
			now:     at(2 * time.Hour),
			wantLen: 4,
			check: func(t *testing.T, now time.Time, got *IssuedCertificate) {
				checkBridge(t, got.Certs[1], got.Certs[0], deepPrev.Config.Certs[0])
				if !sameRaw(got.Certs[2:], midNew.Config.Certs) {
					t.Errorf("chain after the bridge is not the new issuer chain")
				}
			},
		},
		{
			name: "intermediate reissue does not carry its issuer's bridge twice",
			spec: interSpec,
			in: IssueInput{
				Issuer:        bridgedRoot,
				IssuerChain:   bridgedRootChain,
				Previous:      bridgedPrev,
				PreviousChain: bridgedPrevChain,
				Keys:          p256,
			},
			now:     at(2 * time.Hour),
			wantLen: 4,
			check: func(t *testing.T, now time.Time, got *IssuedCertificate) {
				checkBridge(t, got.Certs[1], got.Certs[0], bridgedPrev.Config.Certs[0])
				if !sameRaw(got.Certs[2:], bridgedRootChain) {
					t.Errorf("chain after the bridge is not the issuer chain")
				}
			},
		},
		{
			name: "peer leaf serves and authenticates as its identity",
			spec: peerSpec,
			in: IssueInput{
				Issuer:      root,
				IssuerChain: root.Config.Certs,
				Keys:        p256,
				Hostnames:   hostnames,
			},
			now:     at(time.Hour),
			wantLen: 2,
			check: func(t *testing.T, now time.Time, got *IssuedCertificate) {
				leaf := got.Certs[0]
				ekus := sets.New(leaf.ExtKeyUsage...)
				if !ekus.Equal(sets.New(x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth)) {
					t.Errorf("EKUs = %v, want ServerAuth and ClientAuth", leaf.ExtKeyUsage)
				}
				if leaf.Subject.CommonName != identity.Name {
					t.Errorf("CN = %q, want %q", leaf.Subject.CommonName, identity.Name)
				}
				if reason := peerSpec.Template.driftReason(leaf, HostnameResolution{Names: hostnames}); reason != "" {
					t.Errorf("issued peer leaf drifts from its template: %s", reason)
				}
			},
		},
		{
			name: "client leaf authenticates as its identity",
			spec: clientSpec,
			in: IssueInput{
				Issuer:      root,
				IssuerChain: root.Config.Certs,
				Keys:        p256,
			},
			now:     at(time.Hour),
			wantLen: 2,
			check: func(t *testing.T, now time.Time, got *IssuedCertificate) {
				leaf := got.Certs[0]
				if reason := clientSpec.Template.driftReason(leaf, HostnameResolution{}); reason != "" {
					t.Errorf("issued client leaf drifts from its template: %s", reason)
				}
				if !sets.New(leaf.ExtKeyUsage...).Has(x509.ExtKeyUsageClientAuth) {
					t.Errorf("EKUs = %v, want ClientAuth", leaf.ExtKeyUsage)
				}
			},
		},
		{
			name: "expired issuer is an error",
			spec: servingSpec(StaticHostnames(hostnames...)),
			in: IssueInput{
				Issuer:      expiredIssuer,
				IssuerChain: expiredIssuer.Config.Certs,
				Keys:        p256,
				Hostnames:   hostnames,
			},
			now:     at(2 * time.Hour),
			wantErr: "expired",
		},
		{
			name: "empty hostnames are an error",
			spec: servingSpec(forbiddenHostnames(t)),
			in: IssueInput{
				Issuer:      root,
				IssuerChain: root.Config.Certs,
				Keys:        p256,
			},
			now:     at(time.Hour),
			wantErr: "no hostnames",
		},
		{
			name:    "missing issuer CA is an error",
			spec:    servingSpec(StaticHostnames(hostnames...)),
			in:      IssueInput{Keys: p256},
			now:     at(time.Hour),
			wantErr: "issuer",
		},
		{
			name:    "missing keys are an error",
			spec:    rootSpec,
			in:      IssueInput{},
			now:     at(time.Hour),
			wantErr: "key",
		},
		{
			name:    "self-signed non-CA template is an error",
			spec:    modified(servingSpec(StaticHostnames(hostnames...)), func(c *Certificate) { c.Issuer = SelfSigned() }),
			in:      IssueInput{Keys: p256},
			now:     at(time.Hour),
			wantErr: "SelfSigned",
		},
		{
			name:    "non-positive validity is an error",
			spec:    modified(testRoot(), func(c *Certificate) { c.Lifetime.Validity = 0 }),
			in:      IssueInput{Keys: p256},
			now:     at(time.Hour),
			wantErr: "validity must be positive",
		},
		{
			name:    "missing template is an error",
			spec:    modified(testRoot(), func(c *Certificate) { c.Template = nil }),
			in:      IssueInput{Keys: p256},
			now:     at(time.Hour),
			wantErr: "template",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Issue(tc.spec, tc.in, tc.now)
			checkErr(t, err, tc.wantErr)
			if tc.wantErr != "" {
				return
			}
			if len(got.Certs) != tc.wantLen {
				t.Fatalf("len(Certs) = %d, want %d", len(got.Certs), tc.wantLen)
			}
			parsed, err := ParseChain(got.CertPEM)
			if err != nil {
				t.Fatalf("parsing CertPEM: %v", err)
			}
			if !sameRaw(parsed, got.Certs) {
				t.Errorf("CertPEM does not hold Certs in order")
			}
			if _, err := tls.X509KeyPair(got.CertPEM, got.KeyPEM); err != nil {
				t.Errorf("KeyPEM does not match the issued certificate: %v", err)
			}
			if !reflect.DeepEqual(got.SkippedBridges, tc.wantSkipped) {
				t.Errorf("SkippedBridges = %q, want %q", got.SkippedBridges, tc.wantSkipped)
			}
			if tc.check != nil {
				tc.check(t, tc.now, got)
			}
		})
	}
}

// TestIssueMultiGenerationBridges reissues a root twice while the first
// generation is still valid, and checks that a leaf of the newest generation
// verifies for a client that only trusts the first.
func TestIssueMultiGenerationBridges(t *testing.T) {
	at := func(d time.Duration) time.Time { return issueEpoch.Add(d) }
	p256 := crypto.ECDSAKeyPairGenerator{Curve: crypto.P256}
	spec := modified(testRoot(), func(c *Certificate) {
		c.Lifetime = Lifetime{Validity: 100 * time.Hour, RenewAfter: 50 * time.Hour}
	})

	g1, err := Issue(spec, IssueInput{Keys: p256}, issueEpoch)
	if err != nil {
		t.Fatalf("issuing S1: %v", err)
	}
	g2, err := Issue(spec, IssueInput{Previous: caFrom(t, g1), PreviousChain: g1.Certs, Keys: p256}, at(time.Hour))
	if err != nil {
		t.Fatalf("issuing S2: %v", err)
	}
	g3, err := Issue(spec, IssueInput{Previous: caFrom(t, g2), PreviousChain: g2.Certs, Keys: p256}, at(2*time.Hour))
	if err != nil {
		t.Fatalf("issuing S3: %v", err)
	}

	s1, s2, s3 := g1.Certs[0], g2.Certs[0], g3.Certs[0]
	if len(g2.Certs) != 2 {
		t.Fatalf("S2 chain has %d certificates, want 2", len(g2.Certs))
	}
	if len(g3.Certs) != 3 {
		t.Fatalf("S3 chain has %d certificates, want 3", len(g3.Certs))
	}
	if !bytes.Equal(g3.Certs[0].Raw, s3.Raw) {
		t.Errorf("S3 chain does not start with S3")
	}
	checkBridge(t, g3.Certs[1], s3, s2)
	if !bytes.Equal(g3.Certs[2].Raw, g2.Certs[1].Raw) {
		t.Errorf("S3 chain does not carry the S2-by-S1 bridge")
	}
	checkBridge(t, g3.Certs[2], s2, s1)

	leafSpec := testLeaf(ServingTemplate{Hostnames: StaticHostnames("svc.ns.svc")}, IssuedBy(spec, testRootBundle()))
	now := at(3 * time.Hour)
	leaf, err := Issue(leafSpec, IssueInput{Issuer: caFrom(t, g3), IssuerChain: g3.Certs, Keys: p256, Hostnames: []string{"svc.ns.svc"}}, now)
	if err != nil {
		t.Fatalf("issuing leaf: %v", err)
	}

	roots := x509.NewCertPool()
	roots.AddCert(s1)
	intermediates := x509.NewCertPool()
	for _, c := range leaf.Certs[1:] {
		intermediates.AddCert(c)
	}
	if _, err := leaf.Certs[0].Verify(x509.VerifyOptions{
		DNSName:       "svc.ns.svc",
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   now,
	}); err != nil {
		t.Fatalf("leaf of S3 does not verify against S1 alone: %v", err)
	}
}

// forbiddenHostnames is a HostnameSource that package code must never read:
// callers observe hostnames once and pass them in.
func forbiddenHostnames(t *testing.T) HostnameSource {
	return HostnameSource{Get: func() ([]string, error) {
		t.Errorf("HostnameSource.Get was called by package code")
		return nil, errors.New("forbidden")
	}}
}

func TestIssueInputFor(t *testing.T) {
	p256 := crypto.ECDSAKeyPairGenerator{Curve: crypto.P256}
	root := testpki.NewRoot(t, "root", issueEpoch, 100*time.Hour)
	next := testpki.NewRoot(t, "next", issueEpoch.Add(time.Hour), 100*time.Hour)
	bridge := testpki.Bridge(t, next, root, issueEpoch.Add(time.Hour))
	leaf := testpki.NewLeaf(t, root, pki.CertificateTypeServing, issueEpoch, 10*time.Hour)
	hostnames := []string{"svc.ns.svc", "10.0.0.1"}

	servingSpec := testLeaf(ServingTemplate{Hostnames: forbiddenHostnames(t)}, IssuedBy(testRoot(), testRootBundle()))
	rootSpec := testRoot()
	issuePlan := CertificatePlan{Action: ActionIssue, Keys: p256}

	testCases := []struct {
		name            string
		spec            Certificate
		obs             ObservedCertificate
		plan            CertificatePlan
		wantErr         string
		wantIssuer      *x509.Certificate
		wantIssuerChain []*x509.Certificate
		wantPrevious    []*x509.Certificate
		wantHostnames   []string
	}{
		{
			name: "leaf takes the issuer, its stored chain and the observed hostnames",
			spec: servingSpec,
			obs: ObservedCertificate{
				Secret:       testpki.SecretFor(t, leaf),
				IssuerSecret: testpki.SecretFor(t, next.Config, bridge),
				Hostnames:    HostnameResolution{Names: hostnames},
			},
			plan:            issuePlan,
			wantIssuer:      next.Config.Certs[0],
			wantIssuerChain: []*x509.Certificate{next.Config.Certs[0], bridge},
			wantHostnames:   hostnames,
		},
		{
			name: "CA reissue takes the previous CA and its chain",
			spec: rootSpec,
			obs: ObservedCertificate{
				Secret: testpki.SecretFor(t, root.Config, bridge),
			},
			plan:         issuePlan,
			wantPrevious: []*x509.Certificate{root.Config.Certs[0], bridge},
		},
		{
			name:         "missing Secret has no previous CA",
			spec:         rootSpec,
			obs:          ObservedCertificate{},
			plan:         issuePlan,
			wantPrevious: nil,
		},
		{
			name: "Secret holding a non-CA certificate has no previous CA",
			spec: rootSpec,
			obs: ObservedCertificate{
				Secret: testpki.SecretFor(t, leaf),
			},
			plan:         issuePlan,
			wantPrevious: nil,
		},
		{
			name: "missing issuer Secret is an error",
			spec: servingSpec,
			obs: ObservedCertificate{
				Hostnames: HostnameResolution{Names: hostnames},
			},
			plan:    issuePlan,
			wantErr: "issuer ns/root is not available",
		},
		{
			name: "issuer Secret holding a non-CA certificate is an error",
			spec: servingSpec,
			obs: ObservedCertificate{
				IssuerSecret: testpki.SecretFor(t, leaf),
				Hostnames:    HostnameResolution{Names: hostnames},
			},
			plan:    issuePlan,
			wantErr: "is not a CA",
		},
		{
			name: "unreadable hostnames are an error",
			spec: servingSpec,
			obs: ObservedCertificate{
				IssuerSecret: testpki.SecretFor(t, root.Config),
				Hostnames:    HostnameResolution{Err: errors.New("hostnames boom")},
			},
			plan:    issuePlan,
			wantErr: "hostnames are not available: hostnames boom",
		},
		{
			name: "empty hostnames are an error",
			spec: servingSpec,
			obs: ObservedCertificate{
				IssuerSecret: testpki.SecretFor(t, root.Config),
			},
			plan:    issuePlan,
			wantErr: "no hostnames",
		},
		{
			name:    "a plan that does not issue is an error",
			spec:    rootSpec,
			obs:     ObservedCertificate{},
			plan:    CertificatePlan{Action: ActionKeep},
			wantErr: "not Issue",
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := IssueInputFor(tc.spec, tc.obs, tc.plan)
			checkErr(t, err, tc.wantErr)
			if tc.wantErr != "" {
				return
			}
			if got.Keys != tc.plan.Keys {
				t.Errorf("Keys = %#v, want the plan's %#v", got.Keys, tc.plan.Keys)
			}
			switch {
			case tc.wantIssuer == nil && got.Issuer != nil:
				t.Errorf("Issuer = %q, want nil", got.Issuer.Config.Certs[0].Subject.CommonName)
			case tc.wantIssuer != nil && (got.Issuer == nil || !got.Issuer.Config.Certs[0].Equal(tc.wantIssuer)):
				t.Errorf("Issuer = %+v, want %q", got.Issuer, tc.wantIssuer.Subject.CommonName)
			case tc.wantIssuer != nil && got.Issuer.Config.Key == nil:
				t.Errorf("Issuer has no key")
			}
			if !sameRaw(got.IssuerChain, tc.wantIssuerChain) {
				t.Errorf("IssuerChain has %d certificates, want %d", len(got.IssuerChain), len(tc.wantIssuerChain))
			}
			switch {
			case tc.wantPrevious == nil && got.Previous != nil:
				t.Errorf("Previous = %q, want nil", got.Previous.Config.Certs[0].Subject.CommonName)
			case tc.wantPrevious != nil && (got.Previous == nil || !got.Previous.Config.Certs[0].Equal(tc.wantPrevious[0])):
				t.Errorf("Previous = %+v, want %q", got.Previous, tc.wantPrevious[0].Subject.CommonName)
			}
			if !sameRaw(got.PreviousChain, tc.wantPrevious) {
				t.Errorf("PreviousChain has %d certificates, want %d", len(got.PreviousChain), len(tc.wantPrevious))
			}
			if !reflect.DeepEqual(got.Hostnames, tc.wantHostnames) {
				t.Errorf("Hostnames = %q, want %q", got.Hostnames, tc.wantHostnames)
			}
		})
	}
}

// TestIssueCANameIsMonotonic checks that a reissued CA never reuses the name
// of a previous generation: a CA named after the same second as the CA it
// replaces would share its subject, and its bridge would not be recognized.
func TestIssueCANameIsMonotonic(t *testing.T) {
	p256 := crypto.ECDSAKeyPairGenerator{Curve: crypto.P256}
	spec := modified(testRoot(), func(c *Certificate) {
		c.Lifetime = Lifetime{Validity: 100 * time.Hour, RenewAfter: 50 * time.Hour}
	})
	prefix := spec.Secret.Namespace + "_" + spec.Secret.Name + "@"
	first, err := Issue(spec, IssueInput{Keys: p256}, issueEpoch)
	if err != nil {
		t.Fatalf("issuing first generation: %v", err)
	}
	firstSuffix := issueEpoch.Unix()

	testCases := []struct {
		name       string
		reissueAt  time.Time
		wantSuffix int64
	}{
		{
			name:       "later second uses the clock",
			reissueAt:  issueEpoch.Add(time.Hour),
			wantSuffix: issueEpoch.Add(time.Hour).Unix(),
		},
		{
			name:       "same second moves past the previous generation",
			reissueAt:  issueEpoch.Add(300 * time.Millisecond),
			wantSuffix: firstSuffix + 1,
		},
		{
			name:       "clock behind the previous generation moves past it",
			reissueAt:  issueEpoch.Add(-10 * time.Minute),
			wantSuffix: firstSuffix + 1,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			next, err := Issue(spec, IssueInput{Previous: caFrom(t, first), PreviousChain: first.Certs, Keys: p256}, tc.reissueAt)
			if err != nil {
				t.Fatalf("reissuing: %v", err)
			}
			want := fmt.Sprintf("%s%d", prefix, tc.wantSuffix)
			if got := next.Certs[0].Subject.CommonName; got != want {
				t.Errorf("new CA name = %q, want %q", got, want)
			}
			if len(next.Certs) != 2 {
				t.Fatalf("new CA chain has %d certificates, want 2 (CA and bridge)", len(next.Certs))
			}
			if bridges := bridgesFor(next.Certs[0], next.Certs); len(bridges) != 1 {
				t.Errorf("bridgesFor found %d bridges, want 1", len(bridges))
			}
			checkBridge(t, next.Certs[1], next.Certs[0], first.Certs[0])
		})
	}
}
