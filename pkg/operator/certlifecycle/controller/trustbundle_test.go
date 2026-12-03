package controller

import (
	"context"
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
	"k8s.io/client-go/kubernetes/fake"
	clienttesting "k8s.io/client-go/testing"
	"k8s.io/client-go/tools/cache"
	clocktesting "k8s.io/utils/clock/testing"

	operatorv1 "github.com/openshift/api/operator/v1"

	"github.com/openshift/library-go/pkg/controller/factory"
	"github.com/openshift/library-go/pkg/operator/certlifecycle"
	"github.com/openshift/library-go/pkg/operator/certlifecycle/internal/testpki"
	"github.com/openshift/library-go/pkg/operator/events"
	"github.com/openshift/library-go/pkg/operator/v1helpers"
)

type bundleTestEnv struct {
	client   *fake.Clientset
	operator v1helpers.OperatorClient
	recorder events.InMemoryRecorder
	syncCtx  *fakeSyncContext
	ctrl     *trustBundleController
}

// newBundleTestEnv builds the trust bundle controller over a fake clientset
// seeded with objs, starts and syncs its informers, and pins the clock at now.
func newBundleTestEnv(t *testing.T, spec certlifecycle.TrustBundle, now time.Time, objs ...runtime.Object) *bundleTestEnv {
	t.Helper()
	client := fake.NewSimpleClientset(objs...)
	clock := clocktesting.NewFakePassiveClock(now)
	operator := v1helpers.NewFakeOperatorClient(&operatorv1.OperatorSpec{}, &operatorv1.OperatorStatus{}, nil)
	recorder := events.NewInMemoryRecorder("test", clock)
	informers := v1helpers.NewKubeInformersForNamespaces(client, signerNS, bundleNS, targetNS)

	ctrl, err := newTrustBundleController(spec, Dependencies{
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

	return &bundleTestEnv{
		client:   client,
		operator: operator,
		recorder: recorder,
		syncCtx:  &fakeSyncContext{recorder: recorder},
		ctrl:     ctrl,
	}
}

func (e *bundleTestEnv) sync(t *testing.T) error {
	t.Helper()
	return e.ctrl.sync(context.Background(), e.syncCtx)
}

func (e *bundleTestEnv) condition(t *testing.T) *operatorv1.OperatorCondition {
	t.Helper()
	_, status, _, err := e.operator.GetOperatorState()
	if err != nil {
		t.Fatal(err)
	}
	return v1helpers.FindOperatorCondition(status.Conditions, TrustBundleConditionType(e.ctrl.spec))
}

func (e *bundleTestEnv) configMap(t *testing.T, ref certlifecycle.ObjectRef) *corev1.ConfigMap {
	t.Helper()
	cm, err := e.client.CoreV1().ConfigMaps(ref.Namespace).Get(context.Background(), ref.Name, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return cm
}

// writes returns the create, update, delete and patch actions on ConfigMaps
// and Secrets.
func (e *bundleTestEnv) writes() []clienttesting.Action {
	return writeActions(e.client.Actions())
}

func (e *bundleTestEnv) events(reason string) []*corev1.Event {
	var out []*corev1.Event
	for _, ev := range e.recorder.Events() {
		if ev.Reason == reason {
			out = append(out, ev)
		}
	}
	return out
}

// writeActions returns the create, update, delete and patch actions on
// ConfigMaps and Secrets.
func writeActions(actions []clienttesting.Action) []clienttesting.Action {
	var out []clienttesting.Action
	for _, a := range actions {
		switch a.GetResource().Resource {
		case "secrets", "configmaps":
		default:
			continue
		}
		switch a.GetVerb() {
		case "create", "update", "delete", "patch":
			out = append(out, a)
		}
	}
	return out
}

func TestTrustBundleControllerNeverWritesEmpty(t *testing.T) {
	spec := testBundleSpec()
	env := newBundleTestEnv(t, spec, epoch)

	for i := 0; i < 2; i++ {
		if err := env.sync(t); err != nil {
			t.Fatalf("sync %d: %v", i, err)
		}
	}

	if got := verbs(env.writes()); len(got) != 0 {
		t.Fatalf("writes = %v, want none", got)
	}
	c := env.condition(t)
	if c == nil || c.Status != operatorv1.ConditionTrue {
		t.Fatalf("condition = %+v, want TestSignerBundleDegraded True", c)
	}
	if !strings.Contains(c.Message, "not found") {
		t.Errorf("condition message = %q, want it to name the missing source", c.Message)
	}
	if got := len(env.events("TrustBundleBlocked")); got != 1 {
		t.Errorf("TrustBundleBlocked events = %d, want 1 across repeated identical syncs", got)
	}
}

func TestTrustBundleControllerCreatesBundle(t *testing.T) {
	testCases := []struct {
		name string
		mode certlifecycle.BundleMode
	}{
		{
			name: "routine writes the full metadata",
			mode: certlifecycle.RoutineBundle,
		},
		{
			name: "recovery writes the full metadata on create",
			mode: certlifecycle.RecoveryBundle,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			spec := testBundleSpec()
			spec.Mode = tc.mode
			spec.Ownership = certlifecycle.Ownership{
				Component:   "test",
				Description: "test bundle",
				TestName:    "[sig-test] bundle",
			}
			s1 := testpki.NewRoot(t, "s1", epoch, 100*time.Hour)
			source := placed(testpki.SecretFor(t, s1.Config), testSignerSpec().Secret)
			env := newBundleTestEnv(t, spec, epoch.Add(time.Hour), source)

			if err := env.sync(t); err != nil {
				t.Fatal(err)
			}

			if got := verbs(env.writes()); len(got) != 1 || got[0] != "create" {
				t.Fatalf("writes = %v, want [create]", got)
			}
			cm := env.configMap(t, spec.ConfigMap)
			certs, err := certlifecycle.ParseChain([]byte(cm.Data[certlifecycle.BundleDataKey]))
			if err != nil {
				t.Fatal(err)
			}
			if len(certs) != 1 || !certs[0].Equal(s1.Config.Certs[0]) {
				t.Errorf("bundle holds %d certificates, want only s1", len(certs))
			}
			wantLabels, wantAnnos := certlifecycle.TrustBundleMetadata(spec)
			if !reflect.DeepEqual(cm.Labels, wantLabels) || !reflect.DeepEqual(cm.Annotations, wantAnnos) {
				t.Errorf("metadata = %v %v, want %v %v", cm.Labels, cm.Annotations, wantLabels, wantAnnos)
			}
			c := env.condition(t)
			if c == nil || c.Status != operatorv1.ConditionFalse {
				t.Errorf("condition = %+v, want False", c)
			}
			updated := env.events("TrustBundleUpdated")
			if len(updated) != 1 || !strings.Contains(updated[0].Message, "s1") {
				t.Errorf("TrustBundleUpdated events = %v, want one naming s1", updated)
			}
		})
	}
}

func TestTrustBundleControllerAddsRotatedSource(t *testing.T) {
	spec := testBundleSpec()
	s1 := testpki.NewRoot(t, "s1", epoch, 100*time.Hour)
	s2 := testpki.NewRoot(t, "s2", epoch.Add(time.Hour), 100*time.Hour)
	source := placed(testpki.SecretFor(t, s2.Config), testSignerSpec().Secret)
	existing := placedBundle(testpki.BundleFor(t, s1.Config.Certs[0]), spec.ConfigMap)
	existing.Labels, existing.Annotations = certlifecycle.TrustBundleMetadata(spec)
	env := newBundleTestEnv(t, spec, epoch.Add(2*time.Hour), source, existing)

	if err := env.sync(t); err != nil {
		t.Fatal(err)
	}

	if got := verbs(env.writes()); len(got) != 1 || got[0] != "update" {
		t.Fatalf("writes = %v, want [update]", got)
	}
	certs, err := certlifecycle.ParseChain([]byte(env.configMap(t, spec.ConfigMap).Data[certlifecycle.BundleDataKey]))
	if err != nil {
		t.Fatal(err)
	}
	if len(certs) != 2 || !certlifecycle.InBundle(s1.Config.Certs[0], certs) || !certlifecycle.InBundle(s2.Config.Certs[0], certs) {
		t.Errorf("bundle holds %d certificates, want s1 and s2", len(certs))
	}
	updated := env.events("TrustBundleUpdated")
	if len(updated) != 1 || !strings.Contains(updated[0].Message, "s2") || strings.Contains(updated[0].Message, "s1") {
		t.Errorf("TrustBundleUpdated events = %v, want one naming only the added s2", updated)
	}
}

func TestTrustBundleControllerRecoveryWritePreservesMetadata(t *testing.T) {
	spec := testBundleSpec()
	spec.Mode = certlifecycle.RecoveryBundle
	spec.Ownership = certlifecycle.Ownership{
		Component:   "test",
		Description: "test bundle",
	}
	s1 := testpki.NewRoot(t, "s1", epoch, 100*time.Hour)
	s2 := testpki.NewRoot(t, "s2", epoch.Add(time.Hour), 100*time.Hour)
	source := placed(testpki.SecretFor(t, s2.Config), testSignerSpec().Secret)
	existing := placedBundle(testpki.BundleFor(t, s1.Config.Certs[0]), spec.ConfigMap)
	existing.Labels = map[string]string{"unrelated": "label"}
	existing.Annotations = map[string]string{
		"openshift.io/owning-component": "other",
		"openshift.io/description":      "old description",
	}
	env := newBundleTestEnv(t, spec, epoch.Add(2*time.Hour), source, existing)

	if err := env.sync(t); err != nil {
		t.Fatal(err)
	}

	if got := verbs(env.writes()); len(got) != 1 || got[0] != "update" {
		t.Fatalf("writes = %v, want [update]", got)
	}
	cm := env.configMap(t, spec.ConfigMap)
	certs, err := certlifecycle.ParseChain([]byte(cm.Data[certlifecycle.BundleDataKey]))
	if err != nil {
		t.Fatal(err)
	}
	if !certlifecycle.InBundle(s2.Config.Certs[0], certs) {
		t.Errorf("bundle does not hold the rotated source s2")
	}
	if !reflect.DeepEqual(cm.Labels, existing.Labels) || !reflect.DeepEqual(cm.Annotations, existing.Annotations) {
		t.Errorf("metadata = %v %v, want it untouched as %v %v", cm.Labels, cm.Annotations, existing.Labels, existing.Annotations)
	}
}

func TestTrustBundleControllerRecoveryDefersBridgedRotation(t *testing.T) {
	spec := testBundleSpec()
	spec.Mode = certlifecycle.RecoveryBundle
	issued := epoch.Add(time.Hour)
	s1 := testpki.NewRoot(t, "s1", epoch, 100*time.Hour)
	s2 := testpki.NewRoot(t, "s2", issued, 100*time.Hour)
	bridge := testpki.Bridge(t, s2, s1, issued)
	due := s2.Config.Certs[0].NotBefore.Add(certlifecycle.RecoveryBundleDelay)

	testCases := []struct {
		name         string
		now          time.Time
		wantWrites   []string
		wantAddAfter []time.Duration
	}{
		{
			name:         "within the delay the routine controller is left to write",
			now:          issued.Add(2 * time.Minute),
			wantWrites:   []string{},
			wantAddAfter: []time.Duration{due.Sub(issued.Add(2 * time.Minute))},
		},
		{
			name:         "after the delay recovery adds the source",
			now:          due,
			wantWrites:   []string{"update"},
			wantAddAfter: nil,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			source := placed(testpki.SecretFor(t, s2.Config, bridge), testSignerSpec().Secret)
			existing := placedBundle(testpki.BundleFor(t, s1.Config.Certs[0]), spec.ConfigMap)
			env := newBundleTestEnv(t, spec, tc.now, source, existing)

			if err := env.sync(t); err != nil {
				t.Fatal(err)
			}

			if got := verbs(env.writes()); !reflect.DeepEqual(got, tc.wantWrites) {
				t.Errorf("writes = %v, want %v", got, tc.wantWrites)
			}
			if !reflect.DeepEqual(env.syncCtx.addAfter, tc.wantAddAfter) {
				t.Errorf("requeues = %v, want %v", env.syncCtx.addAfter, tc.wantAddAfter)
			}
			if c := env.condition(t); c == nil || c.Status != operatorv1.ConditionFalse {
				t.Errorf("condition = %v, want False", c)
			}
		})
	}
}

func TestTrustBundleControllerReconcilesMetadata(t *testing.T) {
	s1 := testpki.NewRoot(t, "s1", epoch, 100*time.Hour)
	source := placed(testpki.SecretFor(t, s1.Config), testSignerSpec().Secret)

	testCases := []struct {
		name       string
		mode       certlifecycle.BundleMode
		metadata   func(spec certlifecycle.TrustBundle, cm *corev1.ConfigMap)
		wantWrites []string
	}{
		{
			name: "routine with current metadata is not written",
			mode: certlifecycle.RoutineBundle,
			metadata: func(spec certlifecycle.TrustBundle, cm *corev1.ConfigMap) {
				cm.Labels, cm.Annotations = certlifecycle.TrustBundleMetadata(spec)
			},
			wantWrites: []string{},
		},
		{
			name: "routine merges drifted metadata",
			mode: certlifecycle.RoutineBundle,
			metadata: func(spec certlifecycle.TrustBundle, cm *corev1.ConfigMap) {
				cm.Labels = map[string]string{"unrelated": "label"}
				cm.Annotations = map[string]string{"unrelated": "annotation"}
			},
			wantWrites: []string{"update"},
		},
		{
			name: "recovery never touches metadata",
			mode: certlifecycle.RecoveryBundle,
			metadata: func(spec certlifecycle.TrustBundle, cm *corev1.ConfigMap) {
				cm.Labels = map[string]string{"unrelated": "label"}
				cm.Annotations = map[string]string{"unrelated": "annotation"}
			},
			wantWrites: []string{},
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			spec := testBundleSpec()
			spec.Mode = tc.mode
			spec.Ownership = certlifecycle.Ownership{Component: "test"}
			existing := placedBundle(testpki.BundleFor(t, s1.Config.Certs[0]), spec.ConfigMap)
			tc.metadata(spec, existing)
			env := newBundleTestEnv(t, spec, epoch.Add(time.Hour), source, existing)

			if err := env.sync(t); err != nil {
				t.Fatal(err)
			}

			got := verbs(env.writes())
			if strings.Join(got, ",") != strings.Join(tc.wantWrites, ",") {
				t.Fatalf("writes = %v, want %v", got, tc.wantWrites)
			}
			cm := env.configMap(t, spec.ConfigMap)
			if cm.Data[certlifecycle.BundleDataKey] != existing.Data[certlifecycle.BundleDataKey] {
				t.Errorf("bundle data changed on a metadata-only sync")
			}
			if len(tc.wantWrites) > 0 {
				wantLabels, wantAnnos := certlifecycle.TrustBundleMetadata(spec)
				for k, v := range wantLabels {
					if cm.Labels[k] != v {
						t.Errorf("label %s = %q, want %q", k, cm.Labels[k], v)
					}
				}
				for k, v := range wantAnnos {
					if cm.Annotations[k] != v {
						t.Errorf("annotation %s = %q, want %q", k, cm.Annotations[k], v)
					}
				}
				if cm.Labels["unrelated"] != "label" || cm.Annotations["unrelated"] != "annotation" {
					t.Errorf("unrelated metadata dropped: labels %v annotations %v", cm.Labels, cm.Annotations)
				}
			}
			if got := len(env.events("TrustBundleUpdated")); got != 0 {
				t.Errorf("TrustBundleUpdated events = %d, want 0 for unchanged data", got)
			}
		})
	}
}

func TestTrustBundleControllerConflictIsNotDegraded(t *testing.T) {
	spec := testBundleSpec()
	s1 := testpki.NewRoot(t, "s1", epoch, 100*time.Hour)
	s2 := testpki.NewRoot(t, "s2", epoch.Add(time.Hour), 100*time.Hour)
	source := placed(testpki.SecretFor(t, s2.Config), testSignerSpec().Secret)
	existing := placedBundle(testpki.BundleFor(t, s1.Config.Certs[0]), spec.ConfigMap)
	env := newBundleTestEnv(t, spec, epoch.Add(2*time.Hour), source, existing)
	env.client.PrependReactor("update", "configmaps", func(clienttesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewConflict(schema.GroupResource{Resource: "configmaps"}, spec.ConfigMap.Name, errors.New("stale"))
	})

	err := env.sync(t)
	if err != factory.SyntheticRequeueError {
		t.Fatalf("err = %v, want SyntheticRequeueError", err)
	}
	if c := env.condition(t); c != nil && c.Status == operatorv1.ConditionTrue {
		t.Errorf("condition = %+v, want not True", c)
	}
	if got := len(env.events("TrustBundleUpdated")); got != 0 {
		t.Errorf("TrustBundleUpdated events = %d, want 0 after a failed write", got)
	}
}

func TestTrustBundleControllerAPIErrorIsDegraded(t *testing.T) {
	spec := testBundleSpec()
	s1 := testpki.NewRoot(t, "s1", epoch, 100*time.Hour)
	source := placed(testpki.SecretFor(t, s1.Config), testSignerSpec().Secret)
	env := newBundleTestEnv(t, spec, epoch.Add(time.Hour), source)
	env.client.PrependReactor("create", "configmaps", func(clienttesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewInternalError(errors.New("boom"))
	})

	if err := env.sync(t); err == nil {
		t.Fatal("sync succeeded, want an error")
	}
	c := env.condition(t)
	if c == nil || c.Status != operatorv1.ConditionTrue || !strings.Contains(c.Message, "boom") {
		t.Errorf("condition = %+v, want True naming the API error", c)
	}
}

func TestNewTrustBundleControllerValidation(t *testing.T) {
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

	testCases := []struct {
		name    string
		spec    func() certlifecycle.TrustBundle
		deps    func() Dependencies
		wantErr string
	}{
		{
			name:    "valid",
			spec:    testBundleSpec,
			deps:    validDeps,
			wantErr: "",
		},
		{
			name: "invalid spec",
			spec: func() certlifecycle.TrustBundle {
				s := testBundleSpec()
				s.Name = ""
				return s
			},
			deps:    validDeps,
			wantErr: "name is required",
		},
		{
			name: "invalid deps",
			spec: testBundleSpec,
			deps: func() Dependencies {
				d := validDeps()
				d.Clock = nil
				return d
			},
			wantErr: "Clock is required",
		},
		{
			name: "empty ConfigMap name",
			spec: func() certlifecycle.TrustBundle {
				s := testBundleSpec()
				s.ConfigMap.Name = ""
				return s
			},
			deps:    validDeps,
			wantErr: "configmap namespace and name are required",
		},
		{
			name: "empty source Secret namespace",
			spec: func() certlifecycle.TrustBundle {
				s := testBundleSpec()
				s.Trusts[0].Secret.Namespace = ""
				return s
			},
			deps:    validDeps,
			wantErr: "source secret namespace and name are required",
		},
		{
			name: "ConfigMap namespace without informers",
			spec: func() certlifecycle.TrustBundle {
				s := testBundleSpec()
				s.ConfigMap.Namespace = "elsewhere"
				return s
			},
			deps:    validDeps,
			wantErr: `no informers for namespace "elsewhere"`,
		},
		{
			name: "source namespace without informers",
			spec: func() certlifecycle.TrustBundle {
				s := testBundleSpec()
				s.Trusts[0].Secret.Namespace = "elsewhere"
				return s
			},
			deps:    validDeps,
			wantErr: `no informers for namespace "elsewhere"`,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctrl, err := NewTrustBundleController(tc.spec(), tc.deps())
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

func TestTrustBundleControllerEventFilter(t *testing.T) {
	spec := testBundleSpec()
	other := testSignerSpec()
	other.Name = "OtherSigner"
	other.Secret = certlifecycle.Ref(targetNS, "other-signer")
	spec.Trusts = append(spec.Trusts, other)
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
			name: "owned ConfigMap",
			obj:  configMap(spec.ConfigMap),
			want: true,
		},
		{
			name: "first source Secret",
			obj:  secret(spec.Trusts[0].Secret),
			want: true,
		},
		{
			name: "second source Secret",
			obj:  secret(other.Secret),
			want: true,
		},
		{
			name: "deleted owned ConfigMap tombstone",
			obj:  cache.DeletedFinalStateUnknown{Key: "k", Obj: configMap(spec.ConfigMap)},
			want: true,
		},
		{
			name: "Secret named like the owned ConfigMap",
			obj:  secret(spec.ConfigMap),
			want: false,
		},
		{
			name: "ConfigMap named like a source Secret",
			obj:  configMap(spec.Trusts[0].Secret),
			want: false,
		},
		{
			name: "other ConfigMap",
			obj:  configMap(certlifecycle.Ref(bundleNS, "other")),
			want: false,
		},
		{
			name: "other Secret",
			obj:  secret(certlifecycle.Ref(signerNS, "other")),
			want: false,
		},
		{
			name: "other type",
			obj:  &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: bundleNS, Name: "pod"}},
			want: true,
		},
	}
	filter := bundleEventFilter(spec)
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if got := filter(tc.obj); got != tc.want {
				t.Errorf("filter = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestTrustBundleControllerWarnsOnDiscardedData(t *testing.T) {
	spec := testBundleSpec()
	s1 := testpki.NewRoot(t, "s1", epoch, 100*time.Hour)
	source := placed(testpki.SecretFor(t, s1.Config), testSignerSpec().Secret)
	existing := placedBundle(testpki.BundleFor(t, s1.Config.Certs[0]), spec.ConfigMap)
	existing.Labels, existing.Annotations = certlifecycle.TrustBundleMetadata(spec)
	existing.Data[certlifecycle.BundleDataKey] += "-----BEGIN CERTIFICATE-----\nanVuaw==\n-----END CERTIFICATE-----\n"
	env := newBundleTestEnv(t, spec, epoch.Add(time.Hour), source, existing)

	if err := env.sync(t); err != nil {
		t.Fatal(err)
	}

	if got := verbs(env.writes()); len(got) != 1 || got[0] != "update" {
		t.Fatalf("writes = %v, want [update]", got)
	}
	certs, err := certlifecycle.ParseChain([]byte(env.configMap(t, spec.ConfigMap).Data[certlifecycle.BundleDataKey]))
	if err != nil {
		t.Fatal(err)
	}
	if len(certs) != 1 || !certs[0].Equal(s1.Config.Certs[0]) {
		t.Errorf("bundle holds %d certificates, want only s1", len(certs))
	}
	discarded := env.events("TrustBundleDiscardedData")
	if len(discarded) != 1 || discarded[0].Type != corev1.EventTypeWarning || !strings.Contains(discarded[0].Message, "1 ") {
		t.Errorf("TrustBundleDiscardedData events = %v, want one warning with the count 1", discarded)
	}
}

func TestTrustBundleControllerConflictKeepsCondition(t *testing.T) {
	spec := testBundleSpec()
	s1 := testpki.NewRoot(t, "s1", epoch, 100*time.Hour)
	s2 := testpki.NewRoot(t, "s2", epoch.Add(time.Hour), 100*time.Hour)
	source := placed(testpki.SecretFor(t, s2.Config), testSignerSpec().Secret)
	existing := placedBundle(testpki.BundleFor(t, s1.Config.Certs[0]), spec.ConfigMap)
	env := newBundleTestEnv(t, spec, epoch.Add(2*time.Hour), source, existing)
	previous := operatorv1.OperatorCondition{
		Type:    TrustBundleConditionType(spec),
		Status:  operatorv1.ConditionTrue,
		Reason:  "RotationError",
		Message: "previous failure",
	}
	if _, _, err := v1helpers.UpdateStatus(context.Background(), env.operator, v1helpers.UpdateConditionFn(previous)); err != nil {
		t.Fatal(err)
	}
	env.client.PrependReactor("update", "configmaps", func(clienttesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewConflict(schema.GroupResource{Resource: "configmaps"}, spec.ConfigMap.Name, errors.New("stale"))
	})

	if err := env.sync(t); err != factory.SyntheticRequeueError {
		t.Fatalf("err = %v, want SyntheticRequeueError", err)
	}
	c := env.condition(t)
	if c == nil || c.Status != previous.Status || c.Reason != previous.Reason || c.Message != previous.Message {
		t.Errorf("condition = %+v, want it unchanged from %+v", c, previous)
	}
}
