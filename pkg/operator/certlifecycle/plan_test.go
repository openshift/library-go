package certlifecycle

import (
	"context"
	"crypto/x509"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apiserver/pkg/authentication/user"

	"github.com/openshift/library-go/pkg/crypto"
	"github.com/openshift/library-go/pkg/operator/certlifecycle/internal/testpki"
	"github.com/openshift/library-go/pkg/pki"
)

var planEpoch = time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)

// closedGate is never open; a plan that consults it can only Wait.
func closedGate() Gate {
	return NewContextGate("Closed", func(GateContext) GateResult {
		return GateResult{Reason: "always closed"}
	})
}

func erroringHostnames() HostnameSource {
	return HostnameSource{Get: func() ([]string, error) { return nil, errors.New("hostnames boom") }}
}

func emptyHostnames() HostnameSource {
	return HostnameSource{Get: func() ([]string, error) { return []string{}, nil }}
}

// observeHostnames reads spec's hostname source once, as a controller does.
func observeHostnames(spec Certificate) HostnameResolution {
	var src HostnameSource
	switch t := spec.Template.(type) {
	case ServingTemplate:
		src = t.Hostnames
	case PeerTemplate:
		src = t.Hostnames
	default:
		return HostnameResolution{}
	}
	names, err := src.Get()
	return HostnameResolution{Names: names, Err: err}
}

func TestPlanCertificate(t *testing.T) {
	at := func(d time.Duration) time.Time { return planEpoch.Add(d) }

	// S1 is the signer today's leaf was issued by. S2 replaces it 4h later.
	s1 := testpki.NewRoot(t, "s1", planEpoch, 100*time.Hour)
	s2 := testpki.NewRoot(t, "s2", at(4*time.Hour), 100*time.Hour)
	bridge := testpki.Bridge(t, s2, s1, at(4*time.Hour))
	leaf := testpki.NewLeaf(t, s1, pki.CertificateTypeServing, planEpoch, 10*time.Hour)
	// expiredIssuer expired an hour before the leaf it signed did.
	expiredIssuer := testpki.NewRoot(t, "expired", planEpoch, 9*time.Hour)
	expiredIssuerLeaf := testpki.NewLeaf(t, expiredIssuer, pki.CertificateTypeServing, planEpoch, 10*time.Hour)
	notCA := testpki.NewLeaf(t, s1, pki.CertificateTypeClient, planEpoch, 10*time.Hour)

	p256 := crypto.ECDSAKeyPairGenerator{Curve: crypto.P256}
	resolved := KeyResolution{Generator: p256}
	unresolved := KeyResolution{Err: errors.New("pki boom")}

	signerSpec := func(policy Policy) Certificate {
		c := testRoot()
		c.Policy = policy
		return c
	}
	leafSpec := func(template Template, policy Policy) Certificate {
		c := testLeaf(template, IssuedBy(testRoot(), testRootBundle()))
		c.Policy = policy
		return c
	}
	serving := func(hostnames ...string) Template {
		return ServingTemplate{Hostnames: StaticHostnames(hostnames...)}
	}
	routineLeaf := leafSpec(serving(testpki.LeafHostname), Routine())

	// todaysLeafSecret is the Secret pkg/operator/certrotation writes today,
	// metadata included.
	todaysLeafSecret := testpki.SecretFor(t, leaf)
	todaysLeafSecret.Labels, todaysLeafSecret.Annotations = CertificateMetadata(routineLeaf, leaf.Certs[0])

	forceRegen := testpki.SecretFor(t, leaf)
	forceRegen.Annotations = map[string]string{AnnotationNotAfter: ForceRegenerationValue}

	s1Secret := testpki.SecretFor(t, s1.Config)
	s1Bundle := testpki.BundleFor(t, s1.Config.Certs...)
	s1s2Bundle := testpki.BundleFor(t, s1.Config.Certs[0], s2.Config.Certs[0])
	// A bundle holding s1 next to a CERTIFICATE block that does not parse and
	// a line that is not PEM, as a hand edit can leave it.
	const corruptBlock = "-----BEGIN CERTIFICATE-----\nanVuaw==\n-----END CERTIFICATE-----\n"
	s1CorruptBundle := testpki.BundleFor(t, s1.Config.Certs...)
	s1CorruptBundle.Data[BundleDataKey] += corruptBlock + "not PEM at all\n"
	garbageBundle := testpki.BundleFor(t, s1.Config.Certs...)
	garbageBundle.Data[BundleDataKey] = corruptBlock + "not PEM at all\n"

	observe := func(spec Certificate, secret, issuer *corev1.Secret, bundle *corev1.ConfigMap, keys KeyResolution) ObservedCertificate {
		return ObservedCertificate{
			Secret:       secret,
			IssuerSecret: issuer,
			TrustedVia:   bundle,
			Keys:         keys,
			Hostnames:    observeHostnames(spec),
			Gates:        ObserveGates(context.Background(), spec.Policy.Gates),
		}
	}
	invalid := routineLeaf
	invalid.Name = ""
	rootSpec := signerSpec(Routine())
	driftSpec := leafSpec(serving(testpki.LeafHostname, "new.test"), Routine().GatedBy(closedGate()))
	gatedLeaf := leafSpec(serving(testpki.LeafHostname), Routine().GatedBy(closedGate()))
	recoveryLeaf := leafSpec(serving(testpki.LeafHostname), Recovery())
	badHostsServing := leafSpec(ServingTemplate{Hostnames: erroringHostnames()}, Routine())
	emptyHostsServing := leafSpec(ServingTemplate{Hostnames: emptyHostnames()}, Routine())
	badHostsPeer := leafSpec(PeerTemplate{
		Hostnames: erroringHostnames(),
		Identity:  &user.DefaultInfo{Name: testpki.LeafUser},
	}, Routine())
	rotatedNoBridge := observe(routineLeaf, testpki.SecretFor(t, leaf), testpki.SecretFor(t, s2.Config), s1s2Bundle, resolved)
	unobserved := rotatedNoBridge
	unobserved.Gates = nil

	testCases := []struct {
		name                string
		spec                Certificate
		obs                 ObservedCertificate
		now                 time.Time
		wantAction          Action
		wantReasonContains  string
		wantReasons         []string
		wantProblemContains string
		wantRecheckAt       time.Time
		wantKeys            crypto.KeyPairGenerator
	}{
		{
			name:          "adopted today's Secret",
			spec:          routineLeaf,
			obs:           observe(routineLeaf, todaysLeafSecret, s1Secret, s1Bundle, resolved),
			now:           at(time.Hour),
			wantAction:    ActionKeep,
			wantRecheckAt: at(routineLeaf.Lifetime.RenewAfter),
		},
		{
			name:               "missing Secret",
			spec:               routineLeaf,
			obs:                observe(routineLeaf, nil, s1Secret, s1Bundle, resolved),
			now:                at(time.Hour),
			wantAction:         ActionIssue,
			wantReasonContains: "secret doesn't exist",
			wantReasons:        []string{"secret doesn't exist"},
			wantKeys:           p256,
		},
		{
			name:               "root CA past RenewAfter issues without consulting gates",
			spec:               rootSpec,
			obs:                observe(rootSpec, s1Secret, nil, nil, resolved),
			now:                at(6 * time.Hour),
			wantAction:         ActionIssue,
			wantReasonContains: "older than the renewal age",
			wantKeys:           p256,
		},
		{
			name:               "issuer rotated, new anchor trusted 10 minutes, no bridge",
			spec:               routineLeaf,
			obs:                rotatedNoBridge,
			now:                s2.Config.Certs[0].NotBefore.Add(10 * time.Minute),
			wantAction:         ActionWait,
			wantReasonContains: "not signed by the current issuer",
			wantRecheckAt:      s2.Config.Certs[0].NotBefore.Add(routineLeaf.Lifetime.RenewAfter / 10),
		},
		{
			name:               "issuer rotated, new anchor trusted 10 minutes, usable bridge",
			spec:               routineLeaf,
			obs:                observe(routineLeaf, testpki.SecretFor(t, leaf), testpki.SecretFor(t, s2.Config, bridge), s1s2Bundle, resolved),
			now:                s2.Config.Certs[0].NotBefore.Add(10 * time.Minute),
			wantAction:         ActionIssue,
			wantReasonContains: "not signed by the current issuer",
			wantKeys:           p256,
		},
		{
			name:               "hostname drift with an unchanged issuer issues without consulting gates",
			spec:               driftSpec,
			obs:                observe(driftSpec, testpki.SecretFor(t, leaf), s1Secret, s1Bundle, resolved),
			now:                at(time.Hour),
			wantAction:         ActionIssue,
			wantReasonContains: "subject alternative names differ",
			wantKeys:           p256,
		},
		{
			name:               "expired leaf bypasses closed gates",
			spec:               gatedLeaf,
			obs:                observe(gatedLeaf, testpki.SecretFor(t, leaf), s1Secret, s1Bundle, resolved),
			now:                at(11 * time.Hour),
			wantAction:         ActionIssue,
			wantReasonContains: "certificate expired",
			wantReasons:        []string{"certificate expired"},
			wantKeys:           p256,
		},
		{
			name:               "force regeneration bypasses closed gates",
			spec:               gatedLeaf,
			obs:                observe(gatedLeaf, forceRegen, s1Secret, s1Bundle, resolved),
			now:                at(time.Hour),
			wantAction:         ActionIssue,
			wantReasonContains: "force regeneration requested",
			wantKeys:           p256,
		},
		{
			name:                "issuer Secret missing",
			spec:                routineLeaf,
			obs:                 observe(routineLeaf, testpki.SecretFor(t, leaf), nil, s1Bundle, resolved),
			now:                 at(time.Hour),
			wantAction:          ActionBlocked,
			wantProblemContains: "issuer ns/root is not available",
		},
		{
			name:                "issuer Secret holds a non-CA certificate",
			spec:                routineLeaf,
			obs:                 observe(routineLeaf, testpki.SecretFor(t, leaf), testpki.SecretFor(t, notCA), s1Bundle, resolved),
			now:                 at(time.Hour),
			wantAction:          ActionBlocked,
			wantProblemContains: "issuer ns/root is not available",
		},
		{
			name:                "issuer certificate expired",
			spec:                routineLeaf,
			obs:                 observe(routineLeaf, testpki.SecretFor(t, expiredIssuerLeaf), testpki.SecretFor(t, expiredIssuer.Config), testpki.BundleFor(t, expiredIssuer.Config.Certs...), resolved),
			now:                 at(9*time.Hour + time.Minute),
			wantAction:          ActionBlocked,
			wantProblemContains: "issuer ns/root is not available: issuer certificate expired",
		},
		{
			name:                "trust bundle missing",
			spec:                routineLeaf,
			obs:                 observe(routineLeaf, testpki.SecretFor(t, leaf), s1Secret, nil, resolved),
			now:                 at(time.Hour),
			wantAction:          ActionBlocked,
			wantProblemContains: "trust bundle ns/root-bundle is not available",
		},
		{
			name:          "trust bundle with a corrupt block keeps a usable leaf",
			spec:          routineLeaf,
			obs:           observe(routineLeaf, todaysLeafSecret, s1Secret, s1CorruptBundle, resolved),
			now:           at(time.Hour),
			wantAction:    ActionKeep,
			wantRecheckAt: at(routineLeaf.Lifetime.RenewAfter),
		},
		{
			name:               "trust bundle with a corrupt block still lets a trigger issue",
			spec:               routineLeaf,
			obs:                observe(routineLeaf, todaysLeafSecret, s1Secret, s1CorruptBundle, resolved),
			now:                at(6 * time.Hour),
			wantAction:         ActionIssue,
			wantReasonContains: "older than the renewal age",
			wantKeys:           p256,
		},
		{
			name:                "trust bundle holding no parsable certificate",
			spec:                routineLeaf,
			obs:                 observe(routineLeaf, todaysLeafSecret, s1Secret, garbageBundle, resolved),
			now:                 at(time.Hour),
			wantAction:          ActionBlocked,
			wantProblemContains: "trust bundle ns/root-bundle is not available",
		},
		{
			name:                "invalid spec",
			spec:                invalid,
			obs:                 observe(invalid, testpki.SecretFor(t, leaf), s1Secret, s1Bundle, resolved),
			now:                 at(time.Hour),
			wantAction:          ActionBlocked,
			wantProblemContains: "name is required",
		},
		{
			name:               "PKI config unavailable, current leaf due, keeps the current key parameters",
			spec:               routineLeaf,
			obs:                observe(routineLeaf, testpki.SecretFor(t, leaf), s1Secret, s1Bundle, unresolved),
			now:                at(6 * time.Hour),
			wantAction:         ActionIssue,
			wantReasonContains: "older than the renewal age",
			wantKeys:           mustMatchingKeys(t, leaf),
		},
		{
			name:                "PKI config unavailable and Secret missing",
			spec:                routineLeaf,
			obs:                 observe(routineLeaf, nil, s1Secret, s1Bundle, unresolved),
			now:                 at(time.Hour),
			wantAction:          ActionBlocked,
			wantProblemContains: "PKI config unavailable",
		},
		{
			name:          "recovery policy, usable certificate past RenewAfter",
			spec:          recoveryLeaf,
			obs:           observe(recoveryLeaf, testpki.SecretFor(t, leaf), s1Secret, s1Bundle, resolved),
			now:           at(9 * time.Hour),
			wantAction:    ActionKeep,
			wantRecheckAt: leaf.Certs[0].NotAfter,
		},
		{
			name:               "recovery policy, expired certificate",
			spec:               recoveryLeaf,
			obs:                observe(recoveryLeaf, testpki.SecretFor(t, leaf), s1Secret, s1Bundle, resolved),
			now:                at(11 * time.Hour),
			wantAction:         ActionIssue,
			wantReasonContains: "certificate expired",
			wantKeys:           p256,
		},
		{
			name:                "serving leaf missing and hostnames cannot be read",
			spec:                badHostsServing,
			obs:                 observe(badHostsServing, nil, s1Secret, s1Bundle, resolved),
			now:                 at(time.Hour),
			wantAction:          ActionBlocked,
			wantProblemContains: "hostnames boom",
		},
		{
			name:                "peer leaf missing and hostnames cannot be read",
			spec:                badHostsPeer,
			obs:                 observe(badHostsPeer, nil, s1Secret, s1Bundle, resolved),
			now:                 at(time.Hour),
			wantAction:          ActionBlocked,
			wantProblemContains: "hostnames boom",
		},
		{
			name:          "usable serving leaf and hostnames cannot be read",
			spec:          badHostsServing,
			obs:           observe(badHostsServing, testpki.SecretFor(t, leaf), s1Secret, s1Bundle, resolved),
			now:           at(time.Hour),
			wantAction:    ActionKeep,
			wantRecheckAt: at(routineLeaf.Lifetime.RenewAfter),
		},
		{
			name:                "serving leaf missing and the hostname source is empty",
			spec:                emptyHostsServing,
			obs:                 observe(emptyHostsServing, nil, s1Secret, s1Bundle, resolved),
			now:                 at(time.Hour),
			wantAction:          ActionBlocked,
			wantProblemContains: "no hostnames",
		},
		{
			name:          "usable serving leaf and the hostname source is empty",
			spec:          emptyHostsServing,
			obs:           observe(emptyHostsServing, testpki.SecretFor(t, leaf), s1Secret, s1Bundle, resolved),
			now:           at(time.Hour),
			wantAction:    ActionKeep,
			wantRecheckAt: at(routineLeaf.Lifetime.RenewAfter),
		},
		{
			name:                "gates apply but were not observed",
			spec:                routineLeaf,
			obs:                 unobserved,
			now:                 s2.Config.Certs[0].NotBefore.Add(10 * time.Minute),
			wantAction:          ActionBlocked,
			wantReasonContains:  "not signed by the current issuer",
			wantProblemContains: "observed 0 gates",
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			got := PlanCertificate(tc.spec, tc.obs, tc.now)

			if got.Action != tc.wantAction {
				t.Fatalf("Action = %v, want %v (reasons %q, waiting %+v, problem %v)", got.Action, tc.wantAction, got.Reasons, got.Waiting, got.Problem)
			}
			if tc.wantReasonContains != "" && !strings.Contains(strings.Join(got.Reasons, "\n"), tc.wantReasonContains) {
				t.Errorf("Reasons = %q, want one containing %q", got.Reasons, tc.wantReasonContains)
			}
			if tc.wantReasons != nil && !reflect.DeepEqual(got.Reasons, tc.wantReasons) {
				t.Errorf("Reasons = %q, want exactly %q", got.Reasons, tc.wantReasons)
			}
			switch {
			case tc.wantProblemContains == "" && got.Problem != nil:
				t.Errorf("Problem = %v, want nil", got.Problem)
			case tc.wantProblemContains != "" && (got.Problem == nil || !strings.Contains(got.Problem.Error(), tc.wantProblemContains)):
				t.Errorf("Problem = %v, want it to contain %q", got.Problem, tc.wantProblemContains)
			}
			if !got.RecheckAt.Equal(tc.wantRecheckAt) {
				t.Errorf("RecheckAt = %v, want %v", got.RecheckAt, tc.wantRecheckAt)
			}
			if (got.Action == ActionWait) != (len(got.Waiting) > 0) {
				t.Errorf("Waiting = %+v for action %v", got.Waiting, got.Action)
			}
			for _, w := range got.Waiting {
				if w.Open {
					t.Errorf("Waiting holds an open gate: %+v", w)
				}
			}
			if !reflect.DeepEqual(got.Keys, tc.wantKeys) {
				t.Errorf("Keys = %#v, want %#v", got.Keys, tc.wantKeys)
			}
		})
	}
}

func mustMatchingKeys(t *testing.T, cfg *crypto.TLSCertificateConfig) crypto.KeyPairGenerator {
	t.Helper()
	gen, err := MatchingKeys(cfg.Certs[0].PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return gen
}

func TestPlanCertificateKeepRecheckAt(t *testing.T) {
	// The leaf is valid for 10h from planEpoch, and testLifetime renews after
	// 5h. A Keep plan rechecks at the earliest time one of the policy's timed
	// triggers fires, or at expiry, which always makes it unusable.
	root := testpki.NewRoot(t, "root", planEpoch, 100*time.Hour)
	leaf := testpki.NewLeaf(t, root, pki.CertificateTypeServing, planEpoch, 10*time.Hour)
	now := planEpoch.Add(time.Hour)

	leafSpec := func(policy Policy) Certificate {
		c := testLeaf(ServingTemplate{Hostnames: StaticHostnames(testpki.LeafHostname)}, IssuedBy(testRoot(), testRootBundle()))
		c.Policy = policy
		return c
	}
	rootSpec := testRoot()
	rootSpec.Policy = Routine()

	testCases := []struct {
		name          string
		spec          Certificate
		secret        *corev1.Secret
		wantRecheckAt time.Time
	}{
		{
			name:          "routine policy rechecks when due",
			spec:          leafSpec(Routine()),
			secret:        testpki.SecretFor(t, leaf),
			wantRecheckAt: planEpoch.Add(5 * time.Hour),
		},
		{
			name:          "an earlier NearExpiry point wins over Due",
			spec:          leafSpec(Routine().With(NearExpiry(0.3))),
			secret:        testpki.SecretFor(t, leaf),
			wantRecheckAt: planEpoch.Add(3 * time.Hour),
		},
		{
			name:          "NearExpiry alone",
			spec:          leafSpec(Recovery().With(NearExpiry(0.8))),
			secret:        testpki.SecretFor(t, leaf),
			wantRecheckAt: planEpoch.Add(8 * time.Hour),
		},
		{
			name:          "Due alone",
			spec:          leafSpec(Recovery().With(Due())),
			secret:        testpki.SecretFor(t, leaf),
			wantRecheckAt: planEpoch.Add(5 * time.Hour),
		},
		{
			name:          "triggers that do not depend on time recheck at expiry",
			spec:          leafSpec(Recovery().With(Drift()...)),
			secret:        testpki.SecretFor(t, leaf),
			wantRecheckAt: planEpoch.Add(10 * time.Hour),
		},
		{
			name:          "recovery policy rechecks at expiry",
			spec:          leafSpec(Recovery()),
			secret:        testpki.SecretFor(t, leaf),
			wantRecheckAt: planEpoch.Add(10 * time.Hour),
		},
		{
			name:          "self-signed root",
			spec:          rootSpec,
			secret:        testpki.SecretFor(t, root.Config),
			wantRecheckAt: planEpoch.Add(5 * time.Hour),
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			obs := ObservedCertificate{
				Secret:       tc.secret,
				IssuerSecret: testpki.SecretFor(t, root.Config),
				TrustedVia:   testpki.BundleFor(t, root.Config.Certs[0]),
				Keys:         KeyResolution{Generator: crypto.ECDSAKeyPairGenerator{Curve: crypto.P256}},
				Hostnames:    observeHostnames(tc.spec),
				Gates:        ObserveGates(context.Background(), tc.spec.Policy.Gates),
			}
			got := PlanCertificate(tc.spec, obs, now)
			if got.Action != ActionKeep {
				t.Fatalf("Action = %v, want Keep (reasons %q, waiting %+v, problem %v)", got.Action, got.Reasons, got.Waiting, got.Problem)
			}
			if !got.RecheckAt.Equal(tc.wantRecheckAt) {
				t.Errorf("RecheckAt = %v, want %v", got.RecheckAt, tc.wantRecheckAt)
			}
		})
	}
}

func TestPlanCertificateWaitRecheckAtIsEarliest(t *testing.T) {
	s1 := testpki.NewRoot(t, "s1", planEpoch, 100*time.Hour)
	s2 := testpki.NewRoot(t, "s2", planEpoch.Add(4*time.Hour), 100*time.Hour)
	leaf := testpki.NewLeaf(t, s1, pki.CertificateTypeServing, planEpoch, 10*time.Hour)
	later := planEpoch.Add(8 * time.Hour)
	sooner := planEpoch.Add(5 * time.Hour)
	recheckAt := func(name string, at time.Time) Gate {
		return NewContextGate(name, func(GateContext) GateResult {
			return GateResult{Reason: "closed", RecheckAt: at}
		})
	}
	open := NewContextGate("Open", func(GateContext) GateResult { return GateResult{Open: true} })
	noRecheck := NewContextGate("NoRecheck", func(GateContext) GateResult { return GateResult{Reason: "closed"} })

	spec := testLeaf(ServingTemplate{Hostnames: StaticHostnames(testpki.LeafHostname)}, IssuedBy(testRoot(), testRootBundle()))
	spec.Policy = Routine().GatedBy(recheckAt("Later", later), open, noRecheck, recheckAt("Sooner", sooner))
	obs := ObservedCertificate{
		Secret:       testpki.SecretFor(t, leaf),
		IssuerSecret: testpki.SecretFor(t, s2.Config),
		TrustedVia:   testpki.BundleFor(t, s1.Config.Certs[0], s2.Config.Certs[0]),
		Keys:         KeyResolution{Generator: crypto.ECDSAKeyPairGenerator{Curve: crypto.P256}},
		Gates:        ObserveGates(context.Background(), spec.Policy.Gates),
	}

	got := PlanCertificate(spec, obs, planEpoch.Add(4*time.Hour+time.Minute))
	if got.Action != ActionWait {
		t.Fatalf("Action = %v, want Wait (problem %v)", got.Action, got.Problem)
	}
	if !got.RecheckAt.Equal(sooner) {
		t.Errorf("RecheckAt = %v, want %v", got.RecheckAt, sooner)
	}
	var names []string
	for _, w := range got.Waiting {
		names = append(names, w.Gate)
	}
	if want := []string{"Later", "NoRecheck", "Sooner"}; !reflect.DeepEqual(names, want) {
		t.Errorf("Waiting gates = %q, want %q", names, want)
	}
	if got.Keys != nil {
		t.Errorf("Keys = %#v, want nil for Wait", got.Keys)
	}
}

func TestPlanCertificateGateContext(t *testing.T) {
	s1 := testpki.NewRoot(t, "s1", planEpoch, 100*time.Hour)
	s2 := testpki.NewRoot(t, "s2", planEpoch.Add(4*time.Hour), 100*time.Hour)
	leaf := testpki.NewLeaf(t, s1, pki.CertificateTypeServing, planEpoch, 10*time.Hour)
	now := planEpoch.Add(4*time.Hour + time.Minute)

	var seen GateContext
	record := NewContextGate("Record", func(in GateContext) GateResult {
		seen = in
		return GateResult{Reason: "closed"}
	})
	spec := testLeaf(ServingTemplate{Hostnames: StaticHostnames(testpki.LeafHostname)}, IssuedBy(testRoot(), testRootBundle()))
	spec.Policy = Routine().GatedBy(record)
	obs := ObservedCertificate{
		Secret:       testpki.SecretFor(t, leaf),
		IssuerSecret: testpki.SecretFor(t, s2.Config),
		TrustedVia:   testpki.BundleFor(t, s1.Config.Certs[0], s2.Config.Certs[0]),
		Keys:         KeyResolution{Generator: crypto.ECDSAKeyPairGenerator{Curve: crypto.P256}},
		Gates:        ObserveGates(context.Background(), spec.Policy.Gates),
	}

	if got := PlanCertificate(spec, obs, now); got.Action != ActionWait {
		t.Fatalf("Action = %v, want Wait (problem %v)", got.Action, got.Problem)
	}
	equalChains := func(a, b []*x509.Certificate) bool {
		if len(a) != len(b) {
			return false
		}
		for i := range a {
			if !a[i].Equal(b[i]) {
				return false
			}
		}
		return true
	}
	if seen.Certificate.Name != spec.Name {
		t.Errorf("Certificate = %q, want %q", seen.Certificate.Name, spec.Name)
	}
	if !equalChains(seen.Current, leaf.Certs) {
		t.Errorf("Current has %d certificates, want the owned Secret's chain", len(seen.Current))
	}
	if !equalChains(seen.IssuerChain, s2.Config.Certs) {
		t.Errorf("IssuerChain has %d certificates, want the issuer Secret's chain", len(seen.IssuerChain))
	}
	if !equalChains(seen.TrustedVia, []*x509.Certificate{s1.Config.Certs[0], s2.Config.Certs[0]}) {
		t.Errorf("TrustedVia has %d certificates, want the observed bundle", len(seen.TrustedVia))
	}
	if seen.Anchor == nil || !seen.Anchor.Equal(s2.Config.Certs[0]) {
		t.Errorf("Anchor = %v, want s2", seen.Anchor)
	}
	if !seen.Now.Equal(now) {
		t.Errorf("Now = %v, want %v", seen.Now, now)
	}
}

func TestActionString(t *testing.T) {
	testCases := []struct {
		action Action
		want   string
	}{
		{
			action: ActionKeep,
			want:   "Keep",
		},
		{
			action: ActionWait,
			want:   "Wait",
		},
		{
			action: ActionIssue,
			want:   "Issue",
		},
		{
			action: ActionBlocked,
			want:   "Blocked",
		},
		{
			action: Action(42),
			want:   "Action(42)",
		},
	}
	for _, tc := range testCases {
		if got := tc.action.String(); got != tc.want {
			t.Errorf("Action(%d).String() = %q, want %q", int(tc.action), got, tc.want)
		}
	}
}

func TestPlanCertificateUntrustedIssuer(t *testing.T) {
	// The bundle trusts only s1, but the issuer is s2: reissuing from s2
	// cannot produce a chain that verifies until s2 is in the bundle.
	s1 := testpki.NewRoot(t, "s1", planEpoch, 100*time.Hour)
	s2 := testpki.NewRoot(t, "s2", planEpoch, 100*time.Hour)
	now := planEpoch.Add(time.Hour)

	spec := testLeaf(ServingTemplate{Hostnames: StaticHostnames(testpki.LeafHostname)}, IssuedBy(testRoot(), testRootBundle()))
	spec.Policy = Routine()
	obs := ObservedCertificate{
		IssuerSecret: testpki.SecretFor(t, s2.Config),
		TrustedVia:   testpki.BundleFor(t, s1.Config.Certs[0]),
		Keys:         KeyResolution{Generator: crypto.ECDSAKeyPairGenerator{Curve: crypto.P256}},
		Hostnames:    observeHostnames(spec),
		Gates:        ObserveGates(context.Background(), spec.Policy.Gates),
	}

	// Pass 1: the Secret is missing, which reissuing repairs.
	first := PlanCertificate(spec, obs, now)
	if first.Action != ActionIssue {
		t.Fatalf("pass 1 Action = %v, want Issue (reasons %q, waiting %+v, problem %v)", first.Action, first.Reasons, first.Waiting, first.Problem)
	}
	in, err := IssueInputFor(spec, obs, first)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := Issue(spec, in, now)
	if err != nil {
		t.Fatal(err)
	}
	obs.Secret = &corev1.Secret{
		Type: corev1.SecretTypeTLS,
		Data: map[string][]byte{
			corev1.TLSCertKey:       issued.CertPEM,
			corev1.TLSPrivateKeyKey: issued.KeyPEM,
		},
	}

	// Pass 2: the new chain does not verify either, and reissuing again
	// cannot fix that: wait for the bundle instead.
	second := PlanCertificate(spec, obs, now)
	if second.Action != ActionWait {
		t.Fatalf("pass 2 Action = %v, want Wait (reasons %q, waiting %+v, problem %v)", second.Action, second.Reasons, second.Waiting, second.Problem)
	}
	want := []GateResult{
		{
			Gate:   "IssuerTrusted",
			Reason: `issuer "s2" does not verify against trust bundle ns/root-bundle: x509: certificate signed by unknown authority`,
		},
	}
	if !reflect.DeepEqual(second.Waiting, want) {
		t.Errorf("Waiting = %+v, want %+v", second.Waiting, want)
	}
	if !second.RecheckAt.IsZero() {
		t.Errorf("RecheckAt = %v, want zero", second.RecheckAt)
	}
	if second.Problem != nil {
		t.Errorf("Problem = %v, want nil", second.Problem)
	}

	// Once s2 is trusted the issued chain verifies and is kept.
	obs.TrustedVia = testpki.BundleFor(t, s1.Config.Certs[0], s2.Config.Certs[0])
	if third := PlanCertificate(spec, obs, now); third.Action != ActionKeep {
		t.Errorf("pass 3 Action = %v, want Keep (reasons %q, waiting %+v, problem %v)", third.Action, third.Reasons, third.Waiting, third.Problem)
	}
}

func TestPlanCertificateIntermediateAfterRootPrune(t *testing.T) {
	// The intermediate was issued by r1, which the admin pruned from the
	// bundle. Its issuer is now r2, which the bundle trusts, so reissuing
	// repairs it without consulting the (closed) gates.
	r1 := testpki.NewRoot(t, "r1", planEpoch, 100*time.Hour)
	r2 := testpki.NewRoot(t, "r2", planEpoch.Add(time.Hour), 100*time.Hour)
	inter := testpki.NewIntermediate(t, r1, "inter", planEpoch, 50*time.Hour)
	now := planEpoch.Add(2 * time.Hour)

	spec := Certificate{
		Name:     "TestIntermediate",
		Secret:   Ref("ns", "intermediate"),
		Template: CATemplate{},
		Issuer:   IssuedBy(testRoot(), testRootBundle()),
		Lifetime: testLifetime(),
		Keys:     fakeKeys{},
		Policy:   Routine().GatedBy(closedGate()),
	}
	obs := ObservedCertificate{
		Secret:       testpki.SecretFor(t, inter.Config),
		IssuerSecret: testpki.SecretFor(t, r2.Config),
		TrustedVia:   testpki.BundleFor(t, r2.Config.Certs[0]),
		Keys:         KeyResolution{Generator: crypto.ECDSAKeyPairGenerator{Curve: crypto.P256}},
		Gates:        ObserveGates(context.Background(), spec.Policy.Gates),
	}

	got := PlanCertificate(spec, obs, now)
	if got.Action != ActionIssue {
		t.Fatalf("Action = %v, want Issue (reasons %q, waiting %+v, problem %v)", got.Action, got.Reasons, got.Waiting, got.Problem)
	}
	if want := []string{"chain does not verify against trust bundle"}; !reflect.DeepEqual(got.Reasons, want) {
		t.Errorf("Reasons = %q, want %q", got.Reasons, want)
	}
}

func TestPlanCertificateIssuerChainExpired(t *testing.T) {
	// The issuer inter is valid, but its root r1 expired while the bundle
	// still holds it. Every leaf issued from inter fails verification, so
	// reissuing cannot help: after the first issuance the plan waits instead
	// of rewriting the Secret on every pass.
	r1 := testpki.NewRoot(t, "r1", planEpoch, 10*time.Hour)
	inter := testpki.NewIntermediate(t, r1, "inter", planEpoch, 50*time.Hour)
	now := planEpoch.Add(20 * time.Hour)

	spec := testLeaf(ServingTemplate{Hostnames: StaticHostnames(testpki.LeafHostname)}, IssuedBy(testRoot(), testRootBundle()))
	spec.Policy = Routine()
	obs := ObservedCertificate{
		IssuerSecret: testpki.SecretFor(t, inter.Config),
		TrustedVia:   testpki.BundleFor(t, r1.Config.Certs[0]),
		Keys:         KeyResolution{Generator: crypto.ECDSAKeyPairGenerator{Curve: crypto.P256}},
		Hostnames:    observeHostnames(spec),
		Gates:        ObserveGates(context.Background(), spec.Policy.Gates),
	}

	// Pass 1: the Secret is missing, which reissuing repairs.
	first := PlanCertificate(spec, obs, now)
	if first.Action != ActionIssue {
		t.Fatalf("pass 1 Action = %v, want Issue (reasons %q, waiting %+v, problem %v)", first.Action, first.Reasons, first.Waiting, first.Problem)
	}
	in, err := IssueInputFor(spec, obs, first)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := Issue(spec, in, now)
	if err != nil {
		t.Fatal(err)
	}
	obs.Secret = &corev1.Secret{
		Type: corev1.SecretTypeTLS,
		Data: map[string][]byte{
			corev1.TLSCertKey:       issued.CertPEM,
			corev1.TLSPrivateKeyKey: issued.KeyPEM,
		},
	}

	// Later passes: the issued chain does not verify, and neither would the
	// next one. The waiting reason must not change as time passes, because
	// the controller dedups waiting events on it.
	var reasons []string
	for _, at := range []time.Time{now, now.Add(3 * time.Hour)} {
		got := PlanCertificate(spec, obs, at)
		if got.Action != ActionWait {
			t.Fatalf("at %v Action = %v, want Wait (reasons %q, waiting %+v, problem %v)", at, got.Action, got.Reasons, got.Waiting, got.Problem)
		}
		if len(got.Waiting) != 1 || got.Waiting[0].Gate != "IssuerTrusted" {
			t.Fatalf("at %v Waiting = %+v, want one IssuerTrusted gate", at, got.Waiting)
		}
		reasons = append(reasons, got.Waiting[0].Reason)
	}
	want := `issuer "inter" does not verify against trust bundle ns/root-bundle: certificate "r1" has expired`
	for _, r := range reasons {
		if r != want {
			t.Errorf("waiting reason = %q, want %q", r, want)
		}
	}
}

func TestPlanCertificateIssuerNotYetValid(t *testing.T) {
	// Under clock skew the issuer inter is not valid yet. The existing leaf
	// it issued fails verification, and so would a reissued one.
	r := testpki.NewRoot(t, "r", planEpoch, 100*time.Hour)
	interNotBefore := planEpoch.Add(2 * time.Hour)
	inter := testpki.NewIntermediate(t, r, "inter", interNotBefore, 50*time.Hour)
	leaf := testpki.NewLeaf(t, inter, pki.CertificateTypeServing, planEpoch, 10*time.Hour)

	spec := testLeaf(ServingTemplate{Hostnames: StaticHostnames(testpki.LeafHostname)}, IssuedBy(testRoot(), testRootBundle()))
	spec.Policy = Routine()
	obs := ObservedCertificate{
		Secret:       testpki.SecretFor(t, leaf),
		IssuerSecret: testpki.SecretFor(t, inter.Config),
		TrustedVia:   testpki.BundleFor(t, r.Config.Certs[0]),
		Keys:         KeyResolution{Generator: crypto.ECDSAKeyPairGenerator{Curve: crypto.P256}},
		Hostnames:    observeHostnames(spec),
		Gates:        ObserveGates(context.Background(), spec.Policy.Gates),
	}
	const reason = `issuer "inter" does not verify against trust bundle ns/root-bundle: certificate "inter" is not yet valid`

	testCases := []struct {
		name          string
		now           time.Time
		wantRecheckAt time.Time
	}{
		{
			name:          "within the tolerated clock skew the wait ends when inter becomes valid",
			now:           interNotBefore.Add(-maxClockSkew),
			wantRecheckAt: interNotBefore,
		},
		{
			name: "beyond the tolerated clock skew the resync rechecks",
			now:  interNotBefore.Add(-maxClockSkew - time.Second),
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			got := PlanCertificate(spec, obs, tc.now)
			if got.Action != ActionWait {
				t.Fatalf("Action = %v, want Wait (reasons %q, waiting %+v, problem %v)", got.Action, got.Reasons, got.Waiting, got.Problem)
			}
			if want := []string{"chain does not verify against trust bundle"}; !reflect.DeepEqual(got.Reasons, want) {
				t.Errorf("Reasons = %q, want %q", got.Reasons, want)
			}
			want := []GateResult{
				{
					Gate:      "IssuerTrusted",
					Reason:    reason,
					RecheckAt: tc.wantRecheckAt,
				},
			}
			if !reflect.DeepEqual(got.Waiting, want) {
				t.Errorf("Waiting = %+v, want %+v", got.Waiting, want)
			}
			if !got.RecheckAt.Equal(tc.wantRecheckAt) {
				t.Errorf("RecheckAt = %v, want %v", got.RecheckAt, tc.wantRecheckAt)
			}
		})
	}
}

func TestPlanCertificateLeafNotYetValid(t *testing.T) {
	// Under clock skew a host whose clock is ahead wrote a leaf that is not
	// valid yet here. Its key matches and its chain verifies from its
	// NotBefore on, so within the tolerated clock skew it waits for that
	// instead of being reissued.
	r := testpki.NewRoot(t, "r", planEpoch, 100*time.Hour)
	other := testpki.NewRoot(t, "other", planEpoch, 100*time.Hour)
	notBefore := planEpoch.Add(2 * time.Hour)
	leaf := testpki.NewLeaf(t, r, pki.CertificateTypeServing, notBefore, 10*time.Hour)
	untrustedLeaf := testpki.NewLeaf(t, other, pki.CertificateTypeServing, notBefore, 10*time.Hour)
	mismatchedKey := testpki.SecretFor(t, leaf)
	mismatchedKey.Data[corev1.TLSPrivateKeyKey] = testpki.SecretFor(t, untrustedLeaf).Data[corev1.TLSPrivateKeyKey]

	spec := testLeaf(ServingTemplate{Hostnames: StaticHostnames(testpki.LeafHostname)}, IssuedBy(testRoot(), testRootBundle()))
	spec.Policy = Routine().GatedBy(closedGate())
	observe := func(secret *corev1.Secret) ObservedCertificate {
		return ObservedCertificate{
			Secret:       secret,
			IssuerSecret: testpki.SecretFor(t, r.Config),
			TrustedVia:   testpki.BundleFor(t, r.Config.Certs[0]),
			Keys:         KeyResolution{Generator: crypto.ECDSAKeyPairGenerator{Curve: crypto.P256}},
			Hostnames:    observeHostnames(spec),
			Gates:        ObserveGates(context.Background(), spec.Policy.Gates),
		}
	}
	waiting := []GateResult{
		{
			Gate:      "CertificateValid",
			Reason:    `certificate "leaf.test" is not valid before 2030-01-01T02:00:00Z`,
			RecheckAt: notBefore,
		},
	}

	testCases := []struct {
		name          string
		obs           ObservedCertificate
		now           time.Time
		wantAction    Action
		wantReasons   []string
		wantWaiting   []GateResult
		wantRecheckAt time.Time
	}{
		{
			name:          "waits for its NotBefore within the tolerated clock skew",
			obs:           observe(testpki.SecretFor(t, leaf)),
			now:           notBefore.Add(-maxClockSkew),
			wantAction:    ActionWait,
			wantReasons:   []string{"certificate is not yet valid"},
			wantWaiting:   waiting,
			wantRecheckAt: notBefore,
		},
		{
			name:        "is unusable beyond the tolerated clock skew",
			obs:         observe(testpki.SecretFor(t, leaf)),
			now:         notBefore.Add(-maxClockSkew - time.Second),
			wantAction:  ActionIssue,
			wantReasons: []string{"certificate is not valid until 2030-01-01T02:00:00Z, beyond the tolerated clock skew"},
		},
		{
			name:        "the unusable reason does not depend on now",
			obs:         observe(testpki.SecretFor(t, leaf)),
			now:         planEpoch,
			wantAction:  ActionIssue,
			wantReasons: []string{"certificate is not valid until 2030-01-01T02:00:00Z, beyond the tolerated clock skew"},
		},
		{
			name:          "the waiting reason does not depend on now",
			obs:           observe(testpki.SecretFor(t, leaf)),
			now:           notBefore.Add(-time.Second),
			wantAction:    ActionWait,
			wantReasons:   []string{"certificate is not yet valid"},
			wantWaiting:   waiting,
			wantRecheckAt: notBefore,
		},
		{
			name:          "is kept once valid",
			obs:           observe(testpki.SecretFor(t, leaf)),
			now:           notBefore,
			wantAction:    ActionKeep,
			wantRecheckAt: notBefore.Add(spec.Lifetime.RenewAfter),
		},
		{
			name:        "a chain that would not verify at its NotBefore is unusable",
			obs:         observe(testpki.SecretFor(t, untrustedLeaf)),
			now:         notBefore.Add(-time.Minute),
			wantAction:  ActionIssue,
			wantReasons: []string{"chain does not verify against trust bundle"},
		},
		{
			name:        "a key that does not match is unusable",
			obs:         observe(mismatchedKey),
			now:         notBefore.Add(-time.Minute),
			wantAction:  ActionIssue,
			wantReasons: []string{"key does not match certificate"},
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			got := PlanCertificate(spec, tc.obs, tc.now)
			if got.Action != tc.wantAction {
				t.Fatalf("Action = %v, want %v (reasons %q, waiting %+v, problem %v)", got.Action, tc.wantAction, got.Reasons, got.Waiting, got.Problem)
			}
			if !reflect.DeepEqual(got.Reasons, tc.wantReasons) {
				t.Errorf("Reasons = %q, want %q", got.Reasons, tc.wantReasons)
			}
			if !reflect.DeepEqual(got.Waiting, tc.wantWaiting) {
				t.Errorf("Waiting = %+v, want %+v", got.Waiting, tc.wantWaiting)
			}
			if !got.RecheckAt.Equal(tc.wantRecheckAt) {
				t.Errorf("RecheckAt = %v, want %v", got.RecheckAt, tc.wantRecheckAt)
			}
		})
	}
}

func TestPlanCertificateReadsOnlyObservedHostnames(t *testing.T) {
	root := testpki.NewRoot(t, "root", planEpoch, 100*time.Hour)
	leaf := testpki.NewLeaf(t, root, pki.CertificateTypeServing, planEpoch, 10*time.Hour)
	now := planEpoch.Add(time.Hour)

	spec := testLeaf(ServingTemplate{Hostnames: forbiddenHostnames(t)}, IssuedBy(testRoot(), testRootBundle()))
	spec.Policy = Routine()
	observed := func(secret *corev1.Secret, hostnames HostnameResolution) ObservedCertificate {
		return ObservedCertificate{
			Secret:       secret,
			IssuerSecret: testpki.SecretFor(t, root.Config),
			TrustedVia:   testpki.BundleFor(t, root.Config.Certs[0]),
			Keys:         KeyResolution{Generator: crypto.ECDSAKeyPairGenerator{Curve: crypto.P256}},
			Hostnames:    hostnames,
			Gates:        ObserveGates(context.Background(), spec.Policy.Gates),
		}
	}

	testCases := []struct {
		name                string
		obs                 ObservedCertificate
		wantAction          Action
		wantReasonContains  string
		wantProblemContains string
	}{
		{
			name:       "missing Secret issues for the observed hostnames",
			obs:        observed(nil, HostnameResolution{Names: []string{testpki.LeafHostname}}),
			wantAction: ActionIssue,
		},
		{
			name:                "missing Secret and the hostnames could not be read",
			obs:                 observed(nil, HostnameResolution{Err: errors.New("hostnames boom")}),
			wantAction:          ActionBlocked,
			wantProblemContains: "hostnames are not available: hostnames boom",
		},
		{
			name:                "missing Secret and no hostnames were observed",
			obs:                 observed(nil, HostnameResolution{}),
			wantAction:          ActionBlocked,
			wantProblemContains: "no hostnames",
		},
		{
			name:       "usable leaf matching the observed hostnames is kept",
			obs:        observed(testpki.SecretFor(t, leaf), HostnameResolution{Names: []string{testpki.LeafHostname}}),
			wantAction: ActionKeep,
		},
		{
			name:               "usable leaf drifts from the observed hostnames",
			obs:                observed(testpki.SecretFor(t, leaf), HostnameResolution{Names: []string{testpki.LeafHostname, "new.test"}}),
			wantAction:         ActionIssue,
			wantReasonContains: "subject alternative names differ",
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			got := PlanCertificate(spec, tc.obs, now)
			if got.Action != tc.wantAction {
				t.Fatalf("Action = %v, want %v (reasons %q, problem %v)", got.Action, tc.wantAction, got.Reasons, got.Problem)
			}
			if tc.wantReasonContains != "" && !strings.Contains(strings.Join(got.Reasons, "\n"), tc.wantReasonContains) {
				t.Errorf("Reasons = %q, want one containing %q", got.Reasons, tc.wantReasonContains)
			}
			if tc.wantProblemContains != "" && (got.Problem == nil || !strings.Contains(got.Problem.Error(), tc.wantProblemContains)) {
				t.Errorf("Problem = %v, want it to contain %q", got.Problem, tc.wantProblemContains)
			}
		})
	}
}

func TestPlanCertificateNonCanonicalIPsDoNotDrift(t *testing.T) {
	root := testpki.NewRoot(t, "root", planEpoch, 100*time.Hour)
	now := planEpoch.Add(time.Hour)
	hostnames := HostnameResolution{Names: []string{"svc.test", "0:0:0:0:0:0:0:1", "::ffff:10.0.0.1"}}

	spec := testLeaf(ServingTemplate{Hostnames: forbiddenHostnames(t)}, IssuedBy(testRoot(), testRootBundle()))
	spec.Policy = Routine()
	obs := ObservedCertificate{
		IssuerSecret: testpki.SecretFor(t, root.Config),
		TrustedVia:   testpki.BundleFor(t, root.Config.Certs[0]),
		Keys:         KeyResolution{Generator: crypto.ECDSAKeyPairGenerator{Curve: crypto.P256}},
		Hostnames:    hostnames,
		Gates:        ObserveGates(context.Background(), spec.Policy.Gates),
	}

	plan := PlanCertificate(spec, obs, now)
	if plan.Action != ActionIssue {
		t.Fatalf("Action = %v, want Issue (problem %v)", plan.Action, plan.Problem)
	}
	in, err := IssueInputFor(spec, obs, plan)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := Issue(spec, in, now)
	if err != nil {
		t.Fatal(err)
	}
	if reason := spec.Template.driftReason(issued.Certs[0], hostnames); reason != "" {
		t.Errorf("issued certificate drifts from the hostnames it was issued for: %s", reason)
	}

	obs.Secret = &corev1.Secret{
		Type: corev1.SecretTypeTLS,
		Data: map[string][]byte{
			corev1.TLSCertKey:       issued.CertPEM,
			corev1.TLSPrivateKeyKey: issued.KeyPEM,
		},
	}
	if got := PlanCertificate(spec, obs, now); got.Action != ActionKeep {
		t.Errorf("Action after issuance = %v, want Keep (reasons %q)", got.Action, got.Reasons)
	}
}

func TestPlanCertificateWaitsForIssuerKeyDrift(t *testing.T) {
	// The issuer and its leaf both carry P-256 keys. A profile that asks for
	// RSA makes both drift; the leaf must wait for its issuer instead of
	// issuing once now and again after the issuer rotates.
	root := testpki.NewRoot(t, "root", planEpoch, 100*time.Hour)
	leaf := testpki.NewLeaf(t, root, pki.CertificateTypeServing, planEpoch, 10*time.Hour)
	now := planEpoch.Add(time.Hour)

	rsa := crypto.RSAKeyPairGenerator{Bits: 2048}
	p256 := crypto.ECDSAKeyPairGenerator{Curve: crypto.P256}

	leafIssuedBy := func(issuerPolicy Policy) Certificate {
		issuer := testRoot()
		issuer.Policy = issuerPolicy
		spec := testLeaf(ServingTemplate{Hostnames: StaticHostnames(testpki.LeafHostname)}, IssuedBy(issuer, testRootBundle()))
		spec.Policy = Routine()
		return spec
	}
	routineIssuer := leafIssuedBy(Routine())
	observed := func(spec Certificate, secret *corev1.Secret, issuerKeys KeyResolution) ObservedCertificate {
		return ObservedCertificate{
			Secret:       secret,
			IssuerSecret: testpki.SecretFor(t, root.Config),
			TrustedVia:   testpki.BundleFor(t, root.Config.Certs[0]),
			Keys:         KeyResolution{Generator: rsa},
			IssuerKeys:   issuerKeys,
			Hostnames:    observeHostnames(spec),
			Gates:        ObserveGates(context.Background(), spec.Policy.Gates),
		}
	}

	testCases := []struct {
		name               string
		spec               Certificate
		obs                ObservedCertificate
		wantAction         Action
		wantReasonContains string
		wantWaiting        []GateResult
	}{
		{
			name:               "issuer key drifts too: wait for the issuer",
			spec:               routineIssuer,
			obs:                observed(routineIssuer, testpki.SecretFor(t, leaf), KeyResolution{Generator: rsa}),
			wantAction:         ActionWait,
			wantReasonContains: "key does not match the PKI profile",
			wantWaiting: []GateResult{
				{
					Gate:   "IssuerPending",
					Reason: "issuer ns/root will be reissued: key does not match the PKI profile: " + rsa.Matches(root.Config.Certs[0].PublicKey).Error(),
				},
			},
		},
		{
			name:               "issuer key matches its profile",
			spec:               routineIssuer,
			obs:                observed(routineIssuer, testpki.SecretFor(t, leaf), KeyResolution{Generator: p256}),
			wantAction:         ActionIssue,
			wantReasonContains: "key does not match the PKI profile",
		},
		{
			name:               "issuer keys unknown",
			spec:               routineIssuer,
			obs:                observed(routineIssuer, testpki.SecretFor(t, leaf), KeyResolution{}),
			wantAction:         ActionIssue,
			wantReasonContains: "key does not match the PKI profile",
		},
		{
			name:               "issuer keys failed to resolve",
			spec:               routineIssuer,
			obs:                observed(routineIssuer, testpki.SecretFor(t, leaf), KeyResolution{Err: errors.New("pki boom")}),
			wantAction:         ActionIssue,
			wantReasonContains: "key does not match the PKI profile",
		},
		{
			name:               "unusable leaf never waits for its issuer",
			spec:               routineIssuer,
			obs:                observed(routineIssuer, nil, KeyResolution{Generator: rsa}),
			wantAction:         ActionIssue,
			wantReasonContains: "secret doesn't exist",
		},
		{
			name:               "issuer policy without KeyDrift",
			spec:               leafIssuedBy(Routine().Without(KeyDrift())),
			obs:                observed(leafIssuedBy(Routine().Without(KeyDrift())), testpki.SecretFor(t, leaf), KeyResolution{Generator: rsa}),
			wantAction:         ActionIssue,
			wantReasonContains: "key does not match the PKI profile",
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			got := PlanCertificate(tc.spec, tc.obs, now)
			if got.Action != tc.wantAction {
				t.Fatalf("Action = %v, want %v (reasons %q, waiting %+v, problem %v)", got.Action, tc.wantAction, got.Reasons, got.Waiting, got.Problem)
			}
			if !strings.Contains(strings.Join(got.Reasons, "\n"), tc.wantReasonContains) {
				t.Errorf("Reasons = %q, want one containing %q", got.Reasons, tc.wantReasonContains)
			}
			if !reflect.DeepEqual(got.Waiting, tc.wantWaiting) {
				t.Errorf("Waiting = %+v, want %+v", got.Waiting, tc.wantWaiting)
			}
			if !got.RecheckAt.IsZero() {
				t.Errorf("RecheckAt = %v, want zero", got.RecheckAt)
			}
		})
	}
}
