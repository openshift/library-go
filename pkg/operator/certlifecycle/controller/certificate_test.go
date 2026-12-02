package controller

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/kubernetes/fake"
	clienttesting "k8s.io/client-go/testing"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/workqueue"
	clocktesting "k8s.io/utils/clock/testing"

	operatorv1 "github.com/openshift/api/operator/v1"

	"github.com/openshift/library-go/pkg/controller/factory"
	"github.com/openshift/library-go/pkg/crypto"
	"github.com/openshift/library-go/pkg/operator/certlifecycle"
	"github.com/openshift/library-go/pkg/operator/certlifecycle/internal/testpki"
	"github.com/openshift/library-go/pkg/operator/events"
	"github.com/openshift/library-go/pkg/operator/v1helpers"
	"github.com/openshift/library-go/pkg/pki"
)

const (
	signerNS = "signer-ns"
	bundleNS = "bundle-ns"
	targetNS = "target-ns"
)

var epoch = time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)

// staticKeys always resolves to P-256.
type staticKeys struct{}

func (staticKeys) Inputs() []factory.Informer { return nil }

func (staticKeys) Resolve(pki.CertificateType) (crypto.KeyPairGenerator, error) {
	return crypto.ECDSAKeyPairGenerator{Curve: crypto.P256}, nil
}

func testSignerSpec() certlifecycle.Certificate {
	return certlifecycle.Certificate{
		Name:     "TestSigner",
		Secret:   certlifecycle.Ref(signerNS, "signer"),
		Template: certlifecycle.CATemplate{DisableCrossSigning: true},
		Issuer:   certlifecycle.SelfSigned(),
		Lifetime: certlifecycle.Lifetime{
			Validity:   100 * time.Hour,
			RenewAfter: 50 * time.Hour,
		},
		Keys:      staticKeys{},
		Policy:    certlifecycle.Routine(),
		Ownership: certlifecycle.Ownership{Component: "test"},
	}
}

func testBundleSpec() certlifecycle.TrustBundle {
	return certlifecycle.TrustBundle{
		Name:      "TestSignerBundle",
		ConfigMap: certlifecycle.Ref(bundleNS, "signer-bundle"),
		Trusts:    []certlifecycle.Certificate{testSignerSpec()},
	}
}

func testServingSpec(policy certlifecycle.Policy) certlifecycle.Certificate {
	return certlifecycle.Certificate{
		Name:     "TestServing",
		Secret:   certlifecycle.Ref(targetNS, "serving"),
		Template: certlifecycle.ServingTemplate{Hostnames: certlifecycle.StaticHostnames(testpki.LeafHostname)},
		Issuer:   certlifecycle.IssuedBy(testSignerSpec(), testBundleSpec()),
		Lifetime: certlifecycle.Lifetime{
			Validity:   10 * time.Hour,
			RenewAfter: 5 * time.Hour,
		},
		Keys:      staticKeys{},
		Policy:    policy,
		Ownership: certlifecycle.Ownership{Component: "test"},
	}
}

// fakeSyncContext records AddAfter calls; every other queue method panics.
type fakeSyncContext struct {
	workqueue.RateLimitingInterface
	recorder events.Recorder
	addAfter []time.Duration
}

func (f *fakeSyncContext) Queue() workqueue.RateLimitingInterface { return f }
func (f *fakeSyncContext) QueueKey() string                       { return "key" }
func (f *fakeSyncContext) Recorder() events.Recorder              { return f.recorder }

func (f *fakeSyncContext) AddAfter(item interface{}, d time.Duration) {
	if item != "key" {
		panic("unexpected queue key")
	}
	f.addAfter = append(f.addAfter, d)
}

type testEnv struct {
	client   *fake.Clientset
	clock    *clocktesting.FakePassiveClock
	operator v1helpers.OperatorClient
	recorder events.InMemoryRecorder
	syncCtx  *fakeSyncContext
	ctrl     *certificateController
}

// newTestEnv builds the controller over a fake clientset seeded with objs,
// starts and syncs its informers, and pins the clock at now.
func newTestEnv(t *testing.T, spec certlifecycle.Certificate, now time.Time, objs ...runtime.Object) *testEnv {
	t.Helper()
	client := fake.NewSimpleClientset(objs...)
	clock := clocktesting.NewFakePassiveClock(now)
	operator := v1helpers.NewFakeOperatorClient(&operatorv1.OperatorSpec{}, &operatorv1.OperatorStatus{}, nil)
	recorder := events.NewInMemoryRecorder("test", clock)
	informers := v1helpers.NewKubeInformersForNamespaces(client, signerNS, bundleNS, targetNS)

	ctrl, err := newCertificateController(spec, Dependencies{
		Client:    client,
		Informers: informers,
		Clock:     clock,
		Recorder:  recorder,
		Reporter:  NewOperatorConditionReporter(operator),
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	informers.Start(ctx.Done())
	informers.WaitForCacheSync(ctx.Done())

	return &testEnv{
		client:   client,
		clock:    clock,
		operator: operator,
		recorder: recorder,
		syncCtx:  &fakeSyncContext{recorder: recorder},
		ctrl:     ctrl,
	}
}

func (e *testEnv) sync(t *testing.T) error {
	t.Helper()
	return e.ctrl.sync(context.Background(), e.syncCtx)
}

func (e *testEnv) condition(t *testing.T) *operatorv1.OperatorCondition {
	t.Helper()
	_, status, _, err := e.operator.GetOperatorState()
	if err != nil {
		t.Fatal(err)
	}
	return v1helpers.FindOperatorCondition(status.Conditions, CertificateConditionType(e.ctrl.spec))
}

func (e *testEnv) secret(t *testing.T, ref certlifecycle.ObjectRef) *corev1.Secret {
	t.Helper()
	s, err := e.client.CoreV1().Secrets(ref.Namespace).Get(context.Background(), ref.Name, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// writes returns the create, update and delete actions on Secrets.
func (e *testEnv) writes() []clienttesting.Action {
	var out []clienttesting.Action
	for _, a := range e.client.Actions() {
		if a.GetResource().Resource != "secrets" {
			continue
		}
		switch a.GetVerb() {
		case "create", "update", "delete", "patch":
			out = append(out, a)
		}
	}
	return out
}

func (e *testEnv) events(reason string) []*corev1.Event {
	var out []*corev1.Event
	for _, ev := range e.recorder.Events() {
		if ev.Reason == reason {
			out = append(out, ev)
		}
	}
	return out
}

func verbs(actions []clienttesting.Action) []string {
	out := make([]string, 0, len(actions))
	for _, a := range actions {
		out = append(out, a.GetVerb())
	}
	return out
}

func placed(s *corev1.Secret, ref certlifecycle.ObjectRef) *corev1.Secret {
	s.Namespace, s.Name = ref.Namespace, ref.Name
	return s
}

func placedBundle(cm *corev1.ConfigMap, ref certlifecycle.ObjectRef) *corev1.ConfigMap {
	cm.Namespace, cm.Name = ref.Namespace, ref.Name
	return cm
}

func leafOf(t *testing.T, s *corev1.Secret) *x509.Certificate {
	t.Helper()
	chain, err := certlifecycle.ParseChain(s.Data[corev1.TLSCertKey])
	if err != nil {
		t.Fatal(err)
	}
	return chain[0]
}

func TestCertificateControllerCreatesRoot(t *testing.T) {
	spec := testSignerSpec()
	env := newTestEnv(t, spec, epoch)

	if err := env.sync(t); err != nil {
		t.Fatal(err)
	}

	if got := verbs(env.writes()); len(got) != 1 || got[0] != "create" {
		t.Fatalf("writes = %v, want [create]", got)
	}
	s := env.secret(t, spec.Secret)
	if s.Type != corev1.SecretTypeTLS {
		t.Errorf("type = %q, want %q", s.Type, corev1.SecretTypeTLS)
	}
	if got := s.Labels[certlifecycle.LabelManagedCertificateType]; got != "signer" {
		t.Errorf("label %s = %q, want signer", certlifecycle.LabelManagedCertificateType, got)
	}
	if leaf := leafOf(t, s); !leaf.IsCA {
		t.Errorf("issued certificate is not a CA")
	}
	if got := s.Annotations[certlifecycle.AnnotationNotAfter]; got == "" {
		t.Errorf("missing %s annotation", certlifecycle.AnnotationNotAfter)
	}
	c := env.condition(t)
	if c == nil || c.Status != operatorv1.ConditionFalse {
		t.Errorf("condition = %+v, want TestSignerDegraded False", c)
	}
	if got := len(env.events("CertificateIssued")); got != 1 {
		t.Errorf("CertificateIssued events = %d, want 1", got)
	}
}

func TestCertificateControllerWaitsThenIssues(t *testing.T) {
	spec := testServingSpec(certlifecycle.Routine())
	issuerRefs, _ := spec.IssuerRefs()

	// The leaf was issued by S1. S2 replaced S1 without cross-signing, so
	// there is no bridge and the new anchor must settle in the bundle.
	s1 := testpki.NewRoot(t, "s1", epoch, 100*time.Hour)
	s2 := testpki.NewRoot(t, "s2", epoch.Add(4*time.Hour), 100*time.Hour)
	leaf := testpki.NewLeaf(t, s1, pki.CertificateTypeServing, epoch, 10*time.Hour)

	leafSecret := placed(testpki.SecretFor(t, leaf), spec.Secret)
	leafSecret.Labels, leafSecret.Annotations = certlifecycle.CertificateMetadata(spec, leaf.Certs[0])
	issuerSecret := placed(testpki.SecretFor(t, s2.Config), issuerRefs.Secret)
	bundle := placedBundle(testpki.BundleFor(t, s1.Config.Certs[0], s2.Config.Certs[0]), issuerRefs.TrustedVia)

	s2NotBefore := s2.Config.Certs[0].NotBefore
	settledAt := s2NotBefore.Add(spec.Lifetime.RenewAfter / 10)
	env := newTestEnv(t, spec, s2NotBefore.Add(10*time.Minute), leafSecret, issuerSecret, bundle)

	// Two syncs while waiting: one event, no writes, a recheck each time.
	for i := 0; i < 2; i++ {
		if err := env.sync(t); err != nil {
			t.Fatalf("sync %d: %v", i, err)
		}
	}
	if got := verbs(env.writes()); len(got) != 0 {
		t.Fatalf("writes while waiting = %v, want none", got)
	}
	wantDelay := settledAt.Sub(env.clock.Now())
	if len(env.syncCtx.addAfter) != 2 || env.syncCtx.addAfter[0] != wantDelay {
		t.Errorf("AddAfter = %v, want [%v %v]", env.syncCtx.addAfter, wantDelay, wantDelay)
	}
	if got := len(env.events("CertificateWaiting")); got != 1 {
		t.Errorf("CertificateWaiting events = %d, want 1", got)
	}
	c := env.condition(t)
	if c == nil || c.Status != operatorv1.ConditionFalse || !strings.Contains(c.Message, "TrustSettled") {
		t.Errorf("condition while waiting = %+v, want False mentioning TrustSettled", c)
	}

	// Past the gate: the leaf is reissued from S2.
	env.clock.SetTime(settledAt.Add(time.Minute))
	if err := env.sync(t); err != nil {
		t.Fatal(err)
	}
	if got := verbs(env.writes()); len(got) != 1 || got[0] != "update" {
		t.Fatalf("writes = %v, want [update]", got)
	}
	issued := leafOf(t, env.secret(t, spec.Secret))
	if err := issued.CheckSignatureFrom(s2.Config.Certs[0]); err != nil {
		t.Errorf("reissued leaf is not signed by S2: %v", err)
	}
	if got := len(env.events("CertificateIssued")); got != 1 {
		t.Errorf("CertificateIssued events = %d, want 1", got)
	}
}

func TestCertificateControllerWaitingIsStableAcrossResyncs(t *testing.T) {
	spec := testServingSpec(certlifecycle.Routine())
	issuerRefs, _ := spec.IssuerRefs()

	s1 := testpki.NewRoot(t, "s1", epoch, 100*time.Hour)
	s2 := testpki.NewRoot(t, "s2", epoch.Add(4*time.Hour), 100*time.Hour)
	leaf := testpki.NewLeaf(t, s1, pki.CertificateTypeServing, epoch, 10*time.Hour)

	leafSecret := placed(testpki.SecretFor(t, leaf), spec.Secret)
	leafSecret.Labels, leafSecret.Annotations = certlifecycle.CertificateMetadata(spec, leaf.Certs[0])
	issuerSecret := placed(testpki.SecretFor(t, s2.Config), issuerRefs.Secret)
	bundle := placedBundle(testpki.BundleFor(t, s1.Config.Certs[0], s2.Config.Certs[0]), issuerRefs.TrustedVia)

	// The settle window is RenewAfter/10 = 30m after S2's NotBefore.
	s2NotBefore := s2.Config.Certs[0].NotBefore
	env := newTestEnv(t, spec, s2NotBefore.Add(10*time.Minute), leafSecret, issuerSecret, bundle)

	if err := env.sync(t); err != nil {
		t.Fatal(err)
	}
	first := env.condition(t)
	if first == nil || first.Status != operatorv1.ConditionFalse || first.Message == "" {
		t.Fatalf("condition after first sync = %+v, want False with a waiting message", first)
	}

	// A resync later, still inside the settle window.
	env.clock.SetTime(s2NotBefore.Add(12 * time.Minute))
	if err := env.sync(t); err != nil {
		t.Fatal(err)
	}
	if got := verbs(env.writes()); len(got) != 0 {
		t.Fatalf("writes while waiting = %v, want none", got)
	}
	if got := len(env.events("CertificateWaiting")); got != 1 {
		t.Errorf("CertificateWaiting events = %d, want 1", got)
	}
	if second := env.condition(t); second == nil || second.Message != first.Message {
		t.Errorf("condition message changed while waiting: %q then %+v", first.Message, second)
	}
}

func TestCertificateControllerConflictIsNotDegraded(t *testing.T) {
	spec := testSignerSpec()
	s1 := testpki.NewRoot(t, "s1", epoch, 100*time.Hour)
	existing := placed(testpki.SecretFor(t, s1.Config), spec.Secret)

	// Past RenewAfter, so the signer is reissued with an Update.
	env := newTestEnv(t, spec, epoch.Add(60*time.Hour), existing)
	env.client.PrependReactor("update", "secrets", func(clienttesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewConflict(schema.GroupResource{Resource: "secrets"}, spec.Secret.Name, errors.New("stale"))
	})

	err := env.sync(t)
	if err != factory.SyntheticRequeueError {
		t.Fatalf("err = %v, want SyntheticRequeueError", err)
	}
	if c := env.condition(t); c != nil && c.Status == operatorv1.ConditionTrue {
		t.Errorf("condition = %+v, want not True", c)
	}
}

func TestCertificateControllerKeepRequeuesAtNextTransition(t *testing.T) {
	issuerRefs, _ := testServingSpec(certlifecycle.Routine()).IssuerRefs()
	s1 := testpki.NewRoot(t, "s1", epoch, 100*time.Hour)
	leaf := testpki.NewLeaf(t, s1, pki.CertificateTypeServing, epoch, 10*time.Hour)
	now := epoch.Add(time.Hour)

	testCases := []struct {
		name      string
		policy    certlifecycle.Policy
		wantDelay time.Duration
	}{
		{
			name:      "routine policy requeues when due",
			policy:    certlifecycle.Routine(),
			wantDelay: 4 * time.Hour,
		},
		{
			name:      "recovery policy requeues at expiry",
			policy:    certlifecycle.Recovery(),
			wantDelay: 9 * time.Hour,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			spec := testServingSpec(tc.policy)
			leafSecret := placed(testpki.SecretFor(t, leaf), spec.Secret)
			leafSecret.Labels, leafSecret.Annotations = certlifecycle.CertificateMetadata(spec, leaf.Certs[0])
			issuerSecret := placed(testpki.SecretFor(t, s1.Config), issuerRefs.Secret)
			bundle := placedBundle(testpki.BundleFor(t, s1.Config.Certs[0]), issuerRefs.TrustedVia)

			env := newTestEnv(t, spec, now, leafSecret, issuerSecret, bundle)
			if err := env.sync(t); err != nil {
				t.Fatal(err)
			}
			if got := verbs(env.writes()); len(got) != 0 {
				t.Errorf("writes = %v, want none", got)
			}
			if want := []time.Duration{tc.wantDelay}; !reflect.DeepEqual(env.syncCtx.addAfter, want) {
				t.Errorf("AddAfter = %v, want %v", env.syncCtx.addAfter, want)
			}
		})
	}
}

func TestCertificateControllerWaitingEventText(t *testing.T) {
	issuerRefs, _ := testServingSpec(certlifecycle.Routine()).IssuerRefs()
	s1 := testpki.NewRoot(t, "s1", epoch, 100*time.Hour)
	s2 := testpki.NewRoot(t, "s2", epoch.Add(4*time.Hour), 100*time.Hour)
	leaf := testpki.NewLeaf(t, s1, pki.CertificateTypeServing, epoch, 10*time.Hour)
	// futureLeaf was written by a host whose clock is a minute ahead.
	futureLeaf := testpki.NewLeaf(t, s1, pki.CertificateTypeServing, epoch.Add(time.Hour), 10*time.Hour)

	testCases := []struct {
		name    string
		leaf    *crypto.TLSCertificateConfig
		issuer  *crypto.CA
		bundle  []*x509.Certificate
		now     time.Time
		message string
	}{
		{
			name:    "a fired trigger says why the certificate should be reissued",
			leaf:    leaf,
			issuer:  s2,
			bundle:  []*x509.Certificate{s1.Config.Certs[0], s2.Config.Certs[0]},
			now:     epoch.Add(4*time.Hour + 10*time.Minute),
			message: "Certificate target-ns/serving should be reissued (certificate was not signed by the current issuer: ",
		},
		{
			name:    "a certificate that is not valid yet is only waiting",
			leaf:    futureLeaf,
			issuer:  s1,
			bundle:  []*x509.Certificate{s1.Config.Certs[0]},
			now:     epoch.Add(time.Hour - time.Minute),
			message: `Certificate target-ns/serving is waiting: CertificateValid: certificate "leaf.test" is not valid before 2030-01-01T01:00:00Z`,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			spec := testServingSpec(certlifecycle.Routine())
			leafSecret := placed(testpki.SecretFor(t, tc.leaf), spec.Secret)
			leafSecret.Labels, leafSecret.Annotations = certlifecycle.CertificateMetadata(spec, tc.leaf.Certs[0])
			issuerSecret := placed(testpki.SecretFor(t, tc.issuer.Config), issuerRefs.Secret)
			bundle := placedBundle(testpki.BundleFor(t, tc.bundle...), issuerRefs.TrustedVia)

			env := newTestEnv(t, spec, tc.now, leafSecret, issuerSecret, bundle)
			if err := env.sync(t); err != nil {
				t.Fatal(err)
			}
			events := env.events("CertificateWaiting")
			if len(events) != 1 {
				t.Fatalf("CertificateWaiting events = %d, want 1", len(events))
			}
			if got := events[0].Message; !strings.HasPrefix(got, tc.message) {
				t.Errorf("message = %q, want prefix %q", got, tc.message)
			}
		})
	}
}

func TestRecoveryControllerLeavesUsableCertAlone(t *testing.T) {
	spec := testServingSpec(certlifecycle.Recovery())
	spec.Name = "TestServingRecovery"
	issuerRefs, _ := spec.IssuerRefs()
	s1 := testpki.NewRoot(t, "s1", epoch, 100*time.Hour)
	leaf := testpki.NewLeaf(t, s1, pki.CertificateTypeServing, epoch, 10*time.Hour)

	testCases := []struct {
		name     string
		metadata func(*corev1.Secret)
	}{
		{
			name: "past RenewAfter with current metadata",
			metadata: func(s *corev1.Secret) {
				s.Labels, s.Annotations = certlifecycle.CertificateMetadata(spec, leaf.Certs[0])
			},
		},
		{
			name: "past RenewAfter with metadata drift",
			metadata: func(s *corev1.Secret) {
				s.Labels = map[string]string{"unrelated": "label"}
				s.Annotations = nil
			},
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			leafSecret := placed(testpki.SecretFor(t, leaf), spec.Secret)
			tc.metadata(leafSecret)
			issuerSecret := placed(testpki.SecretFor(t, s1.Config), issuerRefs.Secret)
			bundle := placedBundle(testpki.BundleFor(t, s1.Config.Certs[0]), issuerRefs.TrustedVia)

			// Past RenewAfter (5h), before NotAfter (10h).
			env := newTestEnv(t, spec, epoch.Add(6*time.Hour), leafSecret, issuerSecret, bundle)
			if err := env.sync(t); err != nil {
				t.Fatal(err)
			}
			if got := verbs(env.writes()); len(got) != 0 {
				t.Errorf("writes = %v, want none", got)
			}
			if c := env.condition(t); c == nil || c.Status != operatorv1.ConditionFalse {
				t.Errorf("condition = %+v, want False", c)
			}
		})
	}
}

func TestCertificateControllerBlockedWhenIssuerMissing(t *testing.T) {
	spec := testServingSpec(certlifecycle.Routine())
	issuerRefs, _ := spec.IssuerRefs()
	s1 := testpki.NewRoot(t, "s1", epoch, 100*time.Hour)
	bundle := placedBundle(testpki.BundleFor(t, s1.Config.Certs[0]), issuerRefs.TrustedVia)

	env := newTestEnv(t, spec, epoch.Add(time.Hour), bundle)
	if err := env.sync(t); err != nil {
		t.Fatalf("sync: %v", err)
	}

	c := env.condition(t)
	if c == nil || c.Status != operatorv1.ConditionTrue || !strings.Contains(c.Message, "is not available") {
		t.Fatalf("condition = %+v, want True with message containing %q", c, "is not available")
	}
	for _, a := range env.writes() {
		if a.GetVerb() == "create" {
			t.Errorf("unexpected create: %v", a)
		}
	}
	if got := len(env.events("CertificateBlocked")); got != 1 {
		t.Errorf("CertificateBlocked events = %d, want 1", got)
	}
}

func TestCertificateControllerReplacesWrongSecretType(t *testing.T) {
	spec := testSignerSpec()
	s1 := testpki.NewRoot(t, "s1", epoch, 100*time.Hour)
	const uid = types.UID("old-uid")

	testCases := []struct {
		name         string
		existing     func() *corev1.Secret
		wantSameCert bool
	}{
		{
			name: "opaque without data is reissued",
			existing: func() *corev1.Secret {
				return &corev1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: spec.Secret.Namespace,
						Name:      spec.Secret.Name,
					},
					Type: corev1.SecretTypeOpaque,
				}
			},
			wantSameCert: false,
		},
		{
			name: "opaque with a usable certificate keeps it",
			existing: func() *corev1.Secret {
				s := placed(testpki.SecretFor(t, s1.Config), spec.Secret)
				s.Type = corev1.SecretTypeOpaque
				return s
			},
			wantSameCert: true,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			existing := tc.existing()
			existing.UID = uid
			env := newTestEnv(t, spec, epoch.Add(time.Hour), existing)
			if err := env.sync(t); err != nil {
				t.Fatal(err)
			}

			writes := env.writes()
			if got := verbs(writes); len(got) != 2 || got[0] != "delete" || got[1] != "create" {
				t.Fatalf("writes = %v, want [delete create]", got)
			}
			pre := writes[0].(clienttesting.DeleteAction).GetDeleteOptions().Preconditions
			if pre == nil || pre.UID == nil || *pre.UID != uid {
				t.Errorf("delete preconditions = %+v, want UID %q", pre, uid)
			}
			created := writes[1].(clienttesting.CreateAction).GetObject().(*corev1.Secret)
			if created.Type != corev1.SecretTypeTLS {
				t.Errorf("created type = %q, want %q", created.Type, corev1.SecretTypeTLS)
			}
			if created.ResourceVersion != "" || created.UID != "" {
				t.Errorf("created carries resourceVersion %q / uid %q", created.ResourceVersion, created.UID)
			}
			same := bytes.Equal(created.Data[corev1.TLSCertKey], existing.Data[corev1.TLSCertKey])
			if same != tc.wantSameCert {
				t.Errorf("kept certificate = %v, want %v", same, tc.wantSameCert)
			}
		})
	}
}

func TestCertificateControllerReconcilesMetadata(t *testing.T) {
	spec := testSignerSpec()
	s1 := testpki.NewRoot(t, "s1", epoch, 100*time.Hour)
	wantLabels, wantAnnos := certlifecycle.CertificateMetadata(spec, s1.Config.Certs[0])

	testCases := []struct {
		name       string
		metadata   func(*corev1.Secret)
		wantWrites []string
	}{
		{
			name: "adopted Secret with current metadata is not written",
			metadata: func(s *corev1.Secret) {
				s.Labels, s.Annotations = certlifecycle.CertificateMetadata(spec, s1.Config.Certs[0])
			},
			wantWrites: []string{},
		},
		{
			name: "drifted metadata is merged",
			metadata: func(s *corev1.Secret) {
				s.Labels = map[string]string{"unrelated": "label"}
				s.Annotations = map[string]string{"unrelated": "annotation"}
			},
			wantWrites: []string{"update"},
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			existing := placed(testpki.SecretFor(t, s1.Config), spec.Secret)
			tc.metadata(existing)
			env := newTestEnv(t, spec, epoch.Add(time.Hour), existing)
			if err := env.sync(t); err != nil {
				t.Fatal(err)
			}
			got := verbs(env.writes())
			if strings.Join(got, ",") != strings.Join(tc.wantWrites, ",") {
				t.Fatalf("writes = %v, want %v", got, tc.wantWrites)
			}
			s := env.secret(t, spec.Secret)
			for k, v := range wantLabels {
				if s.Labels[k] != v {
					t.Errorf("label %s = %q, want %q", k, s.Labels[k], v)
				}
			}
			for k, v := range wantAnnos {
				if s.Annotations[k] != v {
					t.Errorf("annotation %s = %q, want %q", k, s.Annotations[k], v)
				}
			}
			if len(tc.wantWrites) > 0 && (s.Labels["unrelated"] != "label" || s.Annotations["unrelated"] != "annotation") {
				t.Errorf("unrelated metadata dropped: labels %v annotations %v", s.Labels, s.Annotations)
			}
			if !bytes.Equal(s.Data[corev1.TLSCertKey], existing.Data[corev1.TLSCertKey]) {
				t.Errorf("certificate changed on a metadata-only write")
			}
		})
	}
}

func TestCertificateControllerPreserveTouchesOnlyTimingAnnotations(t *testing.T) {
	spec := testSignerSpec()
	spec.Policy = certlifecycle.Recovery()
	expired := testpki.NewRoot(t, "expired", epoch, time.Hour)
	existing := placed(testpki.SecretFor(t, expired.Config), spec.Secret)
	existing.Labels = map[string]string{"keep": "label"}
	existing.Annotations = map[string]string{
		"keep":                                "annotation",
		certlifecycle.AnnotationNotAfter:      "stale",
		certlifecycle.AnnotationRefreshPeriod: "stale",
	}

	env := newTestEnv(t, spec, epoch.Add(2*time.Hour), existing)
	if err := env.sync(t); err != nil {
		t.Fatal(err)
	}
	if got := verbs(env.writes()); len(got) != 1 || got[0] != "update" {
		t.Fatalf("writes = %v, want [update]", got)
	}
	s := env.secret(t, spec.Secret)
	leaf := leafOf(t, s)
	if got, want := s.Annotations[certlifecycle.AnnotationNotAfter], leaf.NotAfter.Format(time.RFC3339); got != want {
		t.Errorf("not-after = %q, want %q", got, want)
	}
	if got := s.Annotations[certlifecycle.AnnotationRefreshPeriod]; got != "stale" {
		t.Errorf("refresh-period = %q, want it preserved", got)
	}
	if _, ok := s.Labels[certlifecycle.LabelManagedCertificateType]; ok {
		t.Errorf("Preserve added label %s", certlifecycle.LabelManagedCertificateType)
	}
	if s.Labels["keep"] != "label" || s.Annotations["keep"] != "annotation" {
		t.Errorf("unrelated metadata dropped: labels %v annotations %v", s.Labels, s.Annotations)
	}
}

func TestNewCertificateControllerValidation(t *testing.T) {
	validDeps := func() Dependencies {
		client := fake.NewSimpleClientset()
		clock := clocktesting.NewFakePassiveClock(epoch)
		return Dependencies{
			Client:    client,
			Informers: v1helpers.NewKubeInformersForNamespaces(client, signerNS, bundleNS, targetNS),
			Clock:     clock,
			Recorder:  events.NewInMemoryRecorder("test", clock),
			Reporter:  NewOperatorConditionReporter(nil),
		}
	}
	otherSigner := testSignerSpec()
	otherSigner.Secret = certlifecycle.Ref(signerNS, "")
	emptyBundle := testBundleSpec()
	emptyBundle.ConfigMap = certlifecycle.Ref("", "signer-bundle")

	testCases := []struct {
		name    string
		spec    func() certlifecycle.Certificate
		deps    func() Dependencies
		wantErr string
	}{
		{
			name:    "valid signer",
			spec:    testSignerSpec,
			deps:    validDeps,
			wantErr: "",
		},
		{
			name: "valid leaf",
			spec: func() certlifecycle.Certificate {
				return testServingSpec(certlifecycle.Routine())
			},
			deps:    validDeps,
			wantErr: "",
		},
		{
			name: "invalid spec",
			spec: func() certlifecycle.Certificate {
				s := testSignerSpec()
				s.Name = ""
				return s
			},
			deps:    validDeps,
			wantErr: "name is required",
		},
		{
			name: "invalid deps",
			spec: testSignerSpec,
			deps: func() Dependencies {
				d := validDeps()
				d.Clock = nil
				return d
			},
			wantErr: "Clock is required",
		},
		{
			name: "empty Secret namespace",
			spec: func() certlifecycle.Certificate {
				s := testSignerSpec()
				s.Secret.Namespace = ""
				return s
			},
			deps:    validDeps,
			wantErr: "secret namespace and name are required",
		},
		{
			name: "empty issuer Secret name",
			spec: func() certlifecycle.Certificate {
				s := testServingSpec(certlifecycle.Routine())
				s.Issuer = certlifecycle.IssuedBy(otherSigner, testBundleSpec())
				return s
			},
			deps:    validDeps,
			wantErr: "issuer secret namespace and name are required",
		},
		{
			name: "empty trustedVia namespace",
			spec: func() certlifecycle.Certificate {
				s := testServingSpec(certlifecycle.Routine())
				s.Issuer = certlifecycle.IssuedBy(testSignerSpec(), emptyBundle)
				return s
			},
			deps:    validDeps,
			wantErr: "trustedVia configmap namespace and name are required",
		},
		{
			name: "namespace without informers",
			spec: func() certlifecycle.Certificate {
				s := testSignerSpec()
				s.Secret.Namespace = "elsewhere"
				return s
			},
			deps:    validDeps,
			wantErr: `no informers for namespace "elsewhere"`,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctrl, err := NewCertificateController(tc.spec(), tc.deps())
			if tc.wantErr == "" {
				if err != nil || ctrl == nil {
					t.Fatalf("got %v, %v; want a controller", ctrl, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want it to contain %q", err, tc.wantErr)
			}
		})
	}
}

func TestCertificateControllerEventFilter(t *testing.T) {
	spec := testServingSpec(certlifecycle.Routine())
	issuerRefs, _ := spec.IssuerRefs()
	secret := func(ref certlifecycle.ObjectRef) *corev1.Secret {
		return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ref.Namespace, Name: ref.Name}}
	}
	configMap := func(ref certlifecycle.ObjectRef) *corev1.ConfigMap {
		return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: ref.Namespace, Name: ref.Name}}
	}

	testCases := []struct {
		name string
		obj  interface{}
		want bool
	}{
		{
			name: "owned Secret",
			obj:  secret(spec.Secret),
			want: true,
		},
		{
			name: "issuer Secret",
			obj:  secret(issuerRefs.Secret),
			want: true,
		},
		{
			name: "trustedVia ConfigMap",
			obj:  configMap(issuerRefs.TrustedVia),
			want: true,
		},
		{
			name: "deleted owned Secret tombstone",
			obj:  cache.DeletedFinalStateUnknown{Key: "k", Obj: secret(spec.Secret)},
			want: true,
		},
		{
			name: "other Secret",
			obj:  secret(certlifecycle.Ref(targetNS, "other")),
			want: false,
		},
		{
			name: "Secret named like the trustedVia ConfigMap",
			obj:  secret(issuerRefs.TrustedVia),
			want: false,
		},
		{
			name: "other ConfigMap",
			obj:  configMap(certlifecycle.Ref(bundleNS, "other")),
			want: false,
		},
		{
			name: "other type",
			obj:  &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: targetNS, Name: "pod"}},
			want: true,
		},
	}
	filter := eventFilter(spec)
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if got := filter(tc.obj); got != tc.want {
				t.Errorf("filter = %v, want %v", got, tc.want)
			}
		})
	}
}

// waitForOwnedSecret blocks until the controller's lister agrees with the
// clientset on the owned Secret.
func (e *testEnv) waitForOwnedSecret(t *testing.T) {
	t.Helper()
	ref := e.ctrl.spec.Secret
	err := wait.PollUntilContextTimeout(context.Background(), time.Millisecond, 10*time.Second, true, func(ctx context.Context) (bool, error) {
		want, err := e.client.CoreV1().Secrets(ref.Namespace).Get(ctx, ref.Name, metav1.GetOptions{})
		got, listerErr := e.ctrl.secrets.Get(ref.Name)
		return sameObject(want, err, got, listerErr), nil
	})
	if err != nil {
		t.Fatalf("informer did not catch up: %v", err)
	}
}

func TestCertificateControllerUntrustedIssuerWritesOnce(t *testing.T) {
	spec := testServingSpec(certlifecycle.Routine())
	issuerRefs, _ := spec.IssuerRefs()

	// The bundle trusts only S1, but the issuer is S2.
	s1 := testpki.NewRoot(t, "s1", epoch, 100*time.Hour)
	s2 := testpki.NewRoot(t, "s2", epoch, 100*time.Hour)
	issuerSecret := placed(testpki.SecretFor(t, s2.Config), issuerRefs.Secret)
	bundle := placedBundle(testpki.BundleFor(t, s1.Config.Certs[0]), issuerRefs.TrustedVia)

	env := newTestEnv(t, spec, epoch.Add(time.Hour), issuerSecret, bundle)
	for i := 0; i < 5; i++ {
		if err := env.sync(t); err != nil {
			t.Fatalf("sync %d: %v", i, err)
		}
		env.waitForOwnedSecret(t)
	}

	if got := verbs(env.writes()); len(got) > 1 {
		t.Fatalf("writes = %v, want at most one", got)
	}
	c := env.condition(t)
	if c == nil || c.Status != operatorv1.ConditionFalse || !strings.Contains(c.Message, "IssuerTrusted") {
		t.Errorf("condition = %+v, want False mentioning IssuerTrusted", c)
	}
}

func TestCertificateControllerReadsHostnamesOncePerSync(t *testing.T) {
	var calls int
	spec := testServingSpec(certlifecycle.Routine())
	spec.Template = certlifecycle.ServingTemplate{Hostnames: certlifecycle.HostnameSource{
		Get: func() ([]string, error) {
			calls++
			return []string{testpki.LeafHostname}, nil
		},
	}}
	issuerRefs, _ := spec.IssuerRefs()
	s1 := testpki.NewRoot(t, "s1", epoch, 100*time.Hour)
	issuerSecret := placed(testpki.SecretFor(t, s1.Config), issuerRefs.Secret)
	bundle := placedBundle(testpki.BundleFor(t, s1.Config.Certs[0]), issuerRefs.TrustedVia)
	env := newTestEnv(t, spec, epoch.Add(time.Hour), issuerSecret, bundle)

	// The first sync issues, the second keeps.
	for i := 1; i <= 2; i++ {
		if err := env.sync(t); err != nil {
			t.Fatalf("sync %d: %v", i, err)
		}
		if calls != i {
			t.Fatalf("after sync %d HostnameSource.Get was called %d times, want %d", i, calls, i)
		}
		env.waitForOwnedSecret(t)
	}
	if got := verbs(env.writes()); len(got) != 1 || got[0] != "create" {
		t.Errorf("writes = %v, want [create]", got)
	}
	issued := leafOf(t, env.secret(t, spec.Secret))
	if len(issued.DNSNames) != 1 || issued.DNSNames[0] != testpki.LeafHostname {
		t.Errorf("DNSNames = %v, want [%s]", issued.DNSNames, testpki.LeafHostname)
	}
}

// seedCondition writes cond as the operator's only condition, as a previous
// sync would have.
func (e *testEnv) seedCondition(t *testing.T, cond operatorv1.OperatorCondition) {
	t.Helper()
	if _, _, err := v1helpers.UpdateStatus(context.Background(), e.operator, v1helpers.UpdateConditionFn(cond)); err != nil {
		t.Fatal(err)
	}
}

// waitFor polls until done reports true.
func waitFor(t *testing.T, done func() bool) {
	t.Helper()
	err := wait.PollUntilContextTimeout(context.Background(), time.Millisecond, 10*time.Second, true, func(context.Context) (bool, error) {
		return done(), nil
	})
	if err != nil {
		t.Fatalf("condition not reached: %v", err)
	}
}

func TestCertificateControllerBlockedEventIsDeduplicated(t *testing.T) {
	spec := testServingSpec(certlifecycle.Routine())
	issuerRefs, _ := spec.IssuerRefs()
	s1 := testpki.NewRoot(t, "s1", epoch, 100*time.Hour)
	leaf := testpki.NewLeaf(t, s1, pki.CertificateTypeServing, epoch, 10*time.Hour)
	leafSecret := placed(testpki.SecretFor(t, leaf), spec.Secret)
	leafSecret.Labels, leafSecret.Annotations = certlifecycle.CertificateMetadata(spec, leaf.Certs[0])
	issuerSecret := placed(testpki.SecretFor(t, s1.Config), issuerRefs.Secret)
	bundle := placedBundle(testpki.BundleFor(t, s1.Config.Certs[0]), issuerRefs.TrustedVia)

	// The issuer Secret is missing: blocked.
	env := newTestEnv(t, spec, epoch.Add(time.Hour), leafSecret, bundle)
	for i := 0; i < 3; i++ {
		if err := env.sync(t); err != nil {
			t.Fatalf("sync %d: %v", i, err)
		}
	}
	if got := len(env.events("CertificateBlocked")); got != 1 {
		t.Fatalf("CertificateBlocked events = %d, want 1 across repeated identical syncs", got)
	}

	// The issuer appears: no longer blocked.
	ctx := context.Background()
	if _, err := env.client.CoreV1().Secrets(issuerRefs.Secret.Namespace).Create(ctx, issuerSecret, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool {
		_, err := env.ctrl.issuers.Get(issuerRefs.Secret.Name)
		return err == nil
	})
	if err := env.sync(t); err != nil {
		t.Fatal(err)
	}
	if c := env.condition(t); c == nil || c.Status != operatorv1.ConditionFalse {
		t.Fatalf("condition with the issuer present = %+v, want False", c)
	}

	// The issuer disappears again: blocked again, recorded again.
	if err := env.client.CoreV1().Secrets(issuerRefs.Secret.Namespace).Delete(ctx, issuerRefs.Secret.Name, metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool {
		_, err := env.ctrl.issuers.Get(issuerRefs.Secret.Name)
		return apierrors.IsNotFound(err)
	})
	if err := env.sync(t); err != nil {
		t.Fatal(err)
	}
	if got := len(env.events("CertificateBlocked")); got != 2 {
		t.Errorf("CertificateBlocked events = %d, want 2 after blocking again", got)
	}
}

func TestCertificateControllerWarnsWhenCrossSigningIsSkipped(t *testing.T) {
	spec := testSignerSpec()
	spec.Template = certlifecycle.CATemplate{}
	expired := testpki.NewRoot(t, "expired", epoch, time.Hour)
	existing := placed(testpki.SecretFor(t, expired.Config), spec.Secret)

	env := newTestEnv(t, spec, epoch.Add(2*time.Hour), existing)
	if err := env.sync(t); err != nil {
		t.Fatal(err)
	}
	if got := len(env.events("CertificateIssued")); got != 1 {
		t.Fatalf("CertificateIssued events = %d, want 1", got)
	}
	skipped := env.events("CrossSigningSkipped")
	if len(skipped) != 1 || skipped[0].Type != corev1.EventTypeWarning || !strings.Contains(skipped[0].Message, `previous CA "expired" expired`) {
		t.Errorf("CrossSigningSkipped events = %v, want one warning naming the expired previous CA", skipped)
	}
}

func TestRecoveryControllerMetadata(t *testing.T) {
	spec := testServingSpec(certlifecycle.Recovery())
	spec.Name = "TestServingRecovery"
	spec.Ownership = certlifecycle.Ownership{
		Component:                        "test",
		Description:                      "test serving certificate",
		TestName:                         "[sig-test] serving",
		AutoRegenerateAfterOfflineExpiry: "https://example.test/pr, [sig-test] serving",
	}
	issuerRefs, _ := spec.IssuerRefs()
	s1 := testpki.NewRoot(t, "s1", epoch, 100*time.Hour)
	expiredLeaf := testpki.NewLeaf(t, s1, pki.CertificateTypeServing, epoch, time.Hour)
	// staleMetadata differs from the spec in every ownership annotation and
	// in every annotation that describes the certificate.
	staleMetadata := map[string]string{
		"openshift.io/owning-component":                          "other",
		"openshift.io/description":                               "old description",
		certlifecycle.AnnotationTestName:                         "old test",
		certlifecycle.AnnotationAutoRegenerateAfterOfflineExpiry: "old",
		certlifecycle.AnnotationRefreshPeriod:                    "stale",
		certlifecycle.AnnotationNotBefore:                        "stale",
		certlifecycle.AnnotationNotAfter:                         "stale",
		certlifecycle.AnnotationIssuer:                           "stale",
		certlifecycle.AnnotationHostnames:                        "stale",
		"unrelated":                                              "annotation",
	}

	testCases := []struct {
		name          string
		existing      *corev1.Secret
		wantVerb      string
		wantOwnership bool
	}{
		{
			name:          "creating a missing Secret writes the full metadata",
			existing:      nil,
			wantVerb:      "create",
			wantOwnership: true,
		},
		{
			name: "regenerating an existing Secret leaves its ownership metadata alone",
			existing: func() *corev1.Secret {
				s := placed(testpki.SecretFor(t, expiredLeaf), spec.Secret)
				s.Labels = map[string]string{"unrelated": "label"}
				s.Annotations = map[string]string{}
				for k, v := range staleMetadata {
					s.Annotations[k] = v
				}
				return s
			}(),
			wantVerb:      "update",
			wantOwnership: false,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			objs := []runtime.Object{
				placed(testpki.SecretFor(t, s1.Config), issuerRefs.Secret),
				placedBundle(testpki.BundleFor(t, s1.Config.Certs[0]), issuerRefs.TrustedVia),
			}
			if tc.existing != nil {
				objs = append(objs, tc.existing)
			}
			env := newTestEnv(t, spec, epoch.Add(2*time.Hour), objs...)
			if err := env.sync(t); err != nil {
				t.Fatal(err)
			}
			if got := verbs(env.writes()); len(got) != 1 || got[0] != tc.wantVerb {
				t.Fatalf("writes = %v, want [%s]", got, tc.wantVerb)
			}

			s := env.secret(t, spec.Secret)
			leaf := leafOf(t, s)
			wantLabels, wantAnnos := certlifecycle.CertificateMetadata(spec, leaf)
			timing := timingAnnotations(wantAnnos)
			for k, v := range timing {
				if s.Annotations[k] != v {
					t.Errorf("annotation %s = %q, want %q", k, s.Annotations[k], v)
				}
			}
			if tc.wantOwnership {
				for k, v := range wantLabels {
					if s.Labels[k] != v {
						t.Errorf("label %s = %q, want %q", k, s.Labels[k], v)
					}
				}
				for k, v := range wantAnnos {
					if s.Annotations[k] != v {
						t.Errorf("annotation %s = %q, want %q", k, s.Annotations[k], v)
					}
				}
				return
			}
			if _, ok := s.Labels[certlifecycle.LabelManagedCertificateType]; ok {
				t.Errorf("Preserve added label %s to an existing Secret", certlifecycle.LabelManagedCertificateType)
			}
			if s.Labels["unrelated"] != "label" {
				t.Errorf("unrelated label dropped: %v", s.Labels)
			}
			for k, v := range staleMetadata {
				if _, isTiming := timing[k]; isTiming {
					continue
				}
				if s.Annotations[k] != v {
					t.Errorf("annotation %s = %q, want it preserved as %q", k, s.Annotations[k], v)
				}
			}
		})
	}
}

func TestCertificateControllerConflictKeepsCondition(t *testing.T) {
	spec := testSignerSpec()
	s1 := testpki.NewRoot(t, "s1", epoch, 100*time.Hour)
	existing := placed(testpki.SecretFor(t, s1.Config), spec.Secret)

	// Past RenewAfter, so the signer is reissued with an Update.
	env := newTestEnv(t, spec, epoch.Add(60*time.Hour), existing)
	previous := operatorv1.OperatorCondition{
		Type:    CertificateConditionType(spec),
		Status:  operatorv1.ConditionTrue,
		Reason:  "RotationError",
		Message: "previous failure",
	}
	env.seedCondition(t, previous)
	env.client.PrependReactor("update", "secrets", func(clienttesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewConflict(schema.GroupResource{Resource: "secrets"}, spec.Secret.Name, errors.New("stale"))
	})

	if err := env.sync(t); err != factory.SyntheticRequeueError {
		t.Fatalf("err = %v, want SyntheticRequeueError", err)
	}
	c := env.condition(t)
	if c == nil || c.Status != previous.Status || c.Reason != previous.Reason || c.Message != previous.Message {
		t.Errorf("condition = %+v, want it unchanged from %+v", c, previous)
	}
}
