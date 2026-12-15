package certlifecycle

import (
	"bytes"
	"crypto/x509"
	"sort"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"

	"github.com/openshift/library-go/pkg/crypto"
	"github.com/openshift/library-go/pkg/operator/certlifecycle/internal/testpki"
)

var bundleEpoch = time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)

func bundleSpec(mode BundleMode, refs ...ObjectRef) TrustBundle {
	var trusts []Certificate
	for _, r := range refs {
		trusts = append(trusts, Certificate{Name: r.Name, Secret: r, Template: CATemplate{}})
	}
	return TrustBundle{
		Name:      "bundle",
		ConfigMap: Ref("ns", "bundle"),
		Trusts:    trusts,
		Mode:      mode,
	}
}

func srcSecret(t *testing.T, ref ObjectRef, ca *crypto.CA, extra ...*x509.Certificate) *corev1.Secret {
	s := testpki.SecretFor(t, ca.Config, extra...)
	s.Namespace, s.Name = ref.Namespace, ref.Name
	return s
}

func sortedPEM(t *testing.T, certs ...*x509.Certificate) string {
	sorted := append([]*x509.Certificate{}, certs...)
	sort.Slice(sorted, func(i, j int) bool { return bytes.Compare(sorted[i].Raw, sorted[j].Raw) < 0 })
	pem, err := crypto.EncodeCertificates(sorted...)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem)
}

func TestPlanTrustBundle(t *testing.T) {
	refA, refB := Ref("ns", "a"), Ref("ns", "b")
	ref := func(n string) ObjectRef { return Ref("ns", n) }
	a := testpki.NewRoot(t, "a", bundleEpoch, 10*time.Hour)
	b := testpki.NewRoot(t, "b", bundleEpoch, 10*time.Hour)
	old := testpki.NewRoot(t, "old", bundleEpoch, 10*time.Hour)
	short := testpki.NewRoot(t, "short", bundleEpoch, time.Hour)
	A, B, OLD, SHORT := a.Config.Certs[0], b.Config.Certs[0], old.Config.Certs[0], short.Config.Certs[0]
	now := bundleEpoch.Add(2 * time.Hour)
	bridge := testpki.Bridge(t, b, old, bundleEpoch)

	badCM := testpki.BundleFor(t, A)
	badCM.Data[BundleDataKey] = "garbage"
	// corruptBlock is a CERTIFICATE block whose content does not parse.
	const corruptBlock = "-----BEGIN CERTIFICATE-----\nanVuaw==\n-----END CERTIFICATE-----\n"
	// keyBlock is a block that is not a certificate.
	const keyBlock = "-----BEGIN PRIVATE KEY-----\nanVuaw==\n-----END PRIVATE KEY-----\n"
	oldAndCorrupt := testpki.BundleFor(t, OLD)
	oldAndCorrupt.Data[BundleDataKey] += corruptBlock
	aAndKey := testpki.BundleFor(t, A)
	aAndKey.Data[BundleDataKey] = sortedPEM(t, A) + keyBlock

	// fresh was issued two minutes ago; freshBridge cross-signs it with old,
	// staleBridge with short, which has expired (so the bridge has too).
	refF := ref("fresh")
	fresh := testpki.NewRoot(t, "fresh", now.Add(-2*time.Minute), 10*time.Hour)
	FRESH := fresh.Config.Certs[0]
	freshBridge := testpki.Bridge(t, fresh, old, now.Add(-2*time.Minute))
	staleBridge := testpki.Bridge(t, fresh, short, bundleEpoch)
	freshDue := FRESH.NotBefore.Add(RecoveryBundleDelay)

	testCases := []struct {
		name        string
		spec        TrustBundle
		obs         ObservedTrustBundle
		action      BundleAction
		wantData    string
		wantAdded   []*x509.Certificate
		wantRemoved []*x509.Certificate
		// wantDiscarded is the number of stored blocks that were dropped.
		wantDiscarded int
		wantProblem   string
		wantDeferred  []*x509.Certificate
		wantRecheckAt time.Time
	}{
		{
			name: "bridged fresh source deferred in recovery mode",
			spec: bundleSpec(RecoveryBundle, refF),
			obs: ObservedTrustBundle{
				ConfigMap: testpki.BundleFor(t, OLD),
				Sources:   map[ObjectRef]*corev1.Secret{refF: srcSecret(t, refF, fresh, freshBridge)},
			},
			action:        BundleKeep,
			wantData:      sortedPEM(t, OLD),
			wantDeferred:  []*x509.Certificate{FRESH},
			wantRecheckAt: freshDue,
		},
		{
			name: "bridged source added in recovery mode once overdue",
			spec: bundleSpec(RecoveryBundle, refB),
			obs: ObservedTrustBundle{
				ConfigMap: testpki.BundleFor(t, OLD),
				Sources:   map[ObjectRef]*corev1.Secret{refB: srcSecret(t, refB, b, bridge)},
			},
			action:    BundleWrite,
			wantData:  sortedPEM(t, OLD, B),
			wantAdded: []*x509.Certificate{B},
		},
		{
			name: "unbridged fresh source added at once in recovery mode",
			spec: bundleSpec(RecoveryBundle, refF),
			obs: ObservedTrustBundle{
				ConfigMap: testpki.BundleFor(t, OLD),
				Sources:   map[ObjectRef]*corev1.Secret{refF: srcSecret(t, refF, fresh)},
			},
			action:    BundleWrite,
			wantData:  sortedPEM(t, OLD, FRESH),
			wantAdded: []*x509.Certificate{FRESH},
		},
		{
			name: "bridge from a certificate outside the bundle does not defer",
			spec: bundleSpec(RecoveryBundle, refF),
			obs: ObservedTrustBundle{
				ConfigMap: testpki.BundleFor(t, A),
				Sources:   map[ObjectRef]*corev1.Secret{refF: srcSecret(t, refF, fresh, freshBridge)},
			},
			action:    BundleWrite,
			wantData:  sortedPEM(t, A, FRESH),
			wantAdded: []*x509.Certificate{FRESH},
		},
		{
			name: "expired bridge does not defer",
			spec: bundleSpec(RecoveryBundle, refF),
			obs: ObservedTrustBundle{
				ConfigMap: testpki.BundleFor(t, SHORT),
				Sources:   map[ObjectRef]*corev1.Secret{refF: srcSecret(t, refF, fresh, staleBridge)},
			},
			action:    BundleWrite,
			wantData:  sortedPEM(t, SHORT, FRESH),
			wantAdded: []*x509.Certificate{FRESH},
		},
		{
			name: "routine mode never defers",
			spec: bundleSpec(RoutineBundle, refF),
			obs: ObservedTrustBundle{
				ConfigMap: testpki.BundleFor(t, OLD),
				Sources:   map[ObjectRef]*corev1.Secret{refF: srcSecret(t, refF, fresh, freshBridge)},
			},
			action:    BundleWrite,
			wantData:  sortedPEM(t, OLD, FRESH),
			wantAdded: []*x509.Certificate{FRESH},
		},
		{
			name: "deferral does not hold back other sources",
			spec: bundleSpec(RecoveryBundle, refA, refF),
			obs: ObservedTrustBundle{
				ConfigMap: testpki.BundleFor(t, OLD),
				Sources:   map[ObjectRef]*corev1.Secret{refA: srcSecret(t, refA, a), refF: srcSecret(t, refF, fresh, freshBridge)},
			},
			action:        BundleWrite,
			wantData:      sortedPEM(t, OLD, A),
			wantAdded:     []*x509.Certificate{A},
			wantDeferred:  []*x509.Certificate{FRESH},
			wantRecheckAt: freshDue,
		},
		{
			name: "new source is added",
			spec: bundleSpec(RoutineBundle, refA, refB),
			obs: ObservedTrustBundle{
				ConfigMap: testpki.BundleFor(t, A),
				Sources:   map[ObjectRef]*corev1.Secret{refA: srcSecret(t, refA, a), refB: srcSecret(t, refB, b)},
			},
			action:    BundleWrite,
			wantData:  sortedPEM(t, A, B),
			wantAdded: []*x509.Certificate{B},
		},
		{
			name: "pruned superseded cert is not resurrected",
			spec: bundleSpec(RoutineBundle, refB),
			obs: ObservedTrustBundle{
				ConfigMap: testpki.BundleFor(t, B),
				// the source still carries an older generation as a bridge
				Sources: map[ObjectRef]*corev1.Secret{refB: srcSecret(t, refB, b, bridge, OLD)},
			},
			action:   BundleKeep,
			wantData: sortedPEM(t, B),
		},
		{
			name: "expired cert dropped in routine mode",
			spec: bundleSpec(RoutineBundle, refA),
			obs: ObservedTrustBundle{
				ConfigMap: testpki.BundleFor(t, A, SHORT),
				Sources:   map[ObjectRef]*corev1.Secret{refA: srcSecret(t, refA, a)},
			},
			action:      BundleWrite,
			wantData:    sortedPEM(t, A),
			wantRemoved: []*x509.Certificate{SHORT},
		},
		{
			name: "expired cert kept in recovery mode",
			spec: bundleSpec(RecoveryBundle, refA),
			obs: ObservedTrustBundle{
				ConfigMap: testpki.BundleFor(t, A, SHORT),
				Sources:   map[ObjectRef]*corev1.Secret{refA: srcSecret(t, refA, a)},
			},
			action:   BundleKeep,
			wantData: sortedPEM(t, A, SHORT),
		},
		{
			name: "garbage bundle is rebuilt from sources",
			spec: bundleSpec(RoutineBundle, refA, refB),
			obs: ObservedTrustBundle{
				ConfigMap: badCM,
				Sources:   map[ObjectRef]*corev1.Secret{refA: srcSecret(t, refA, a), refB: srcSecret(t, refB, b)},
			},
			action:    BundleWrite,
			wantData:  sortedPEM(t, A, B),
			wantAdded: []*x509.Certificate{A, B},
		},
		{
			name: "corrupt block does not drop the valid certificates around it",
			spec: bundleSpec(RoutineBundle, refA),
			obs: ObservedTrustBundle{
				ConfigMap: oldAndCorrupt,
				Sources:   map[ObjectRef]*corev1.Secret{refA: srcSecret(t, refA, a)},
			},
			action:        BundleWrite,
			wantData:      sortedPEM(t, A, OLD),
			wantAdded:     []*x509.Certificate{A},
			wantDiscarded: 1,
		},
		{
			name: "non-certificate block is discarded",
			spec: bundleSpec(RoutineBundle, refA),
			obs: ObservedTrustBundle{
				ConfigMap: aAndKey,
				Sources:   map[ObjectRef]*corev1.Secret{refA: srcSecret(t, refA, a)},
			},
			action:        BundleWrite,
			wantData:      sortedPEM(t, A),
			wantDiscarded: 1,
		},
		{
			name: "nil configmap starts empty",
			spec: bundleSpec(RoutineBundle, refA),
			obs: ObservedTrustBundle{
				Sources: map[ObjectRef]*corev1.Secret{refA: srcSecret(t, refA, a)},
			},
			action:    BundleWrite,
			wantData:  sortedPEM(t, A),
			wantAdded: []*x509.Certificate{A},
		},
		{
			name: "missing source secret blocks",
			spec: bundleSpec(RoutineBundle, refA, refB),
			obs: ObservedTrustBundle{
				ConfigMap: testpki.BundleFor(t, A),
				Sources:   map[ObjectRef]*corev1.Secret{refA: srcSecret(t, refA, a)},
			},
			action:      BundleBlocked,
			wantProblem: "ns/b",
		},
		{
			name: "unparsable source tls.crt blocks",
			spec: bundleSpec(RoutineBundle, refA),
			obs: ObservedTrustBundle{
				ConfigMap: testpki.BundleFor(t, A),
				Sources: map[ObjectRef]*corev1.Secret{refA: {
					Data: map[string][]byte{corev1.TLSCertKey: []byte("nope")},
				}},
			},
			action:      BundleBlocked,
			wantProblem: "ns/a",
		},
		{
			name:        "invalid spec blocks",
			spec:        TrustBundle{Name: "bundle"},
			obs:         ObservedTrustBundle{},
			action:      BundleBlocked,
			wantProblem: "invalid trust bundle",
		},
		{
			name: "expired current source blocks in routine mode",
			spec: bundleSpec(RoutineBundle, ref("short")),
			obs: ObservedTrustBundle{
				ConfigMap: testpki.BundleFor(t, A),
				Sources:   map[ObjectRef]*corev1.Secret{ref("short"): srcSecret(t, ref("short"), short)},
			},
			action:      BundleBlocked,
			wantProblem: "omit a current source",
		},
		{
			name: "expired current source kept in recovery mode",
			spec: bundleSpec(RecoveryBundle, ref("short")),
			obs: ObservedTrustBundle{
				Sources: map[ObjectRef]*corev1.Secret{ref("short"): srcSecret(t, ref("short"), short)},
			},
			action:    BundleWrite,
			wantData:  sortedPEM(t, SHORT),
			wantAdded: []*x509.Certificate{SHORT},
		},
		{
			name: "unchanged bundle keeps",
			spec: bundleSpec(RoutineBundle, refA, refB),
			obs: ObservedTrustBundle{
				ConfigMap: func() *corev1.ConfigMap {
					cm := testpki.BundleFor(t, A, B)
					cm.Data[BundleDataKey] = sortedPEM(t, A, B)
					return cm
				}(),
				Sources: map[ObjectRef]*corev1.Secret{refA: srcSecret(t, refA, a), refB: srcSecret(t, refB, b)},
			},
			action:   BundleKeep,
			wantData: sortedPEM(t, A, B),
		},
		{
			name: "existing expired cert dropped and replaced by current source",
			spec: bundleSpec(RoutineBundle, refA),
			obs: ObservedTrustBundle{
				ConfigMap: testpki.BundleFor(t, SHORT),
				Sources:   map[ObjectRef]*corev1.Secret{refA: srcSecret(t, refA, a)},
			},
			action:      BundleWrite,
			wantData:    sortedPEM(t, A),
			wantAdded:   []*x509.Certificate{A},
			wantRemoved: []*x509.Certificate{SHORT},
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			got := PlanTrustBundle(tc.spec, tc.obs, now)
			if got.Action != tc.action {
				t.Fatalf("action = %v, want %v (problem: %v)", got.Action, tc.action, got.Problem)
			}
			if tc.action == BundleBlocked {
				if got.Problem == nil || !strings.Contains(got.Problem.Error(), tc.wantProblem) {
					t.Fatalf("problem = %v, want containing %q", got.Problem, tc.wantProblem)
				}
				return
			}
			if got.Problem != nil {
				t.Fatalf("unexpected problem: %v", got.Problem)
			}
			if got.Data != tc.wantData {
				t.Errorf("data mismatch:\n got %q\nwant %q", got.Data, tc.wantData)
			}
			if !sameSet(got.Added, tc.wantAdded) {
				t.Errorf("added = %d certs, want %d", len(got.Added), len(tc.wantAdded))
			}
			if !sameSet(got.Removed, tc.wantRemoved) {
				t.Errorf("removed = %d certs, want %d", len(got.Removed), len(tc.wantRemoved))
			}
			if got.Discarded != tc.wantDiscarded {
				t.Errorf("discarded = %d, want %d", got.Discarded, tc.wantDiscarded)
			}
			if !sameSet(got.Deferred, tc.wantDeferred) {
				t.Errorf("deferred = %d certs, want %d", len(got.Deferred), len(tc.wantDeferred))
			}
			if !got.RecheckAt.Equal(tc.wantRecheckAt) {
				t.Errorf("recheckAt = %v, want %v", got.RecheckAt, tc.wantRecheckAt)
			}
		})
	}
}

func sameSet(got, want []*x509.Certificate) bool {
	if len(got) != len(want) {
		return false
	}
	for _, w := range want {
		if !InBundle(w, got) {
			return false
		}
	}
	return true
}

func TestPlanTrustBundleStableOrder(t *testing.T) {
	var refs []ObjectRef
	sources := map[ObjectRef]*corev1.Secret{}
	for _, n := range []string{"a", "b", "c", "d", "e"} {
		ref := Ref("ns", n)
		refs = append(refs, ref)
		sources[ref] = srcSecret(t, ref, testpki.NewRoot(t, n, bundleEpoch, 10*time.Hour))
	}
	spec := bundleSpec(RoutineBundle, refs...)
	reversed := bundleSpec(RoutineBundle, refs[4], refs[3], refs[2], refs[1], refs[0])
	now := bundleEpoch.Add(time.Hour)
	first := PlanTrustBundle(spec, ObservedTrustBundle{Sources: sources}, now)
	if first.Action != BundleWrite {
		t.Fatalf("action = %v, problem %v", first.Action, first.Problem)
	}
	for i := 0; i < 20; i++ {
		again := PlanTrustBundle(reversed, ObservedTrustBundle{Sources: sources}, now)
		if again.Data != first.Data {
			t.Fatalf("iteration %d: data differs", i)
		}
	}
	// feeding the result back is a fixed point.
	cm := testpki.BundleFor(t)
	cm.Data[BundleDataKey] = first.Data
	if next := PlanTrustBundle(spec, ObservedTrustBundle{ConfigMap: cm, Sources: sources}, now); next.Action != BundleKeep {
		t.Fatalf("second plan action = %v, want keep", next.Action)
	}
}
