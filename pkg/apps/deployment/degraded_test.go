package deployment

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	appsv1listers "k8s.io/client-go/listers/apps/v1"
	"k8s.io/client-go/tools/cache"
	"k8s.io/utils/ptr"

	operatorv1 "github.com/openshift/api/operator/v1"
)

var testLabels = map[string]string{"app": "web"}

func testDeployment(replicas, available int32, conds ...appsv1.DeploymentCondition) *appsv1.Deployment {
	return &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "ns", UID: "web-deployment"},
		Spec: appsv1.DeploymentSpec{
			Replicas: ptr.To(replicas),
			Selector: &metav1.LabelSelector{MatchLabels: testLabels},
			Template: corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: testLabels}},
		},
		Status: appsv1.DeploymentStatus{AvailableReplicas: available, Conditions: conds},
	}
}

var (
	progressed  = appsv1.DeploymentCondition{Type: appsv1.DeploymentProgressing, Status: corev1.ConditionTrue, Reason: "NewReplicaSetAvailable"}
	progressing = appsv1.DeploymentCondition{Type: appsv1.DeploymentProgressing, Status: corev1.ConditionTrue, Reason: "ReplicaSetUpdated"}
	timedOut    = appsv1.DeploymentCondition{Type: appsv1.DeploymentProgressing, Status: corev1.ConditionFalse, Reason: "ProgressDeadlineExceeded", Message: "timed out"}
)

func testReplicaSet(name string, deployment *appsv1.Deployment) *appsv1.ReplicaSet {
	return &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{
		Name: name, Namespace: deployment.Namespace, UID: types.UID(name), Labels: testLabels,
		OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(deployment, appsv1.SchemeGroupVersion.WithKind("Deployment"))},
	}}
}

// newReplicaSetLister returns a lister backed by a real indexer.
func newReplicaSetLister(t *testing.T, replicaSets ...*appsv1.ReplicaSet) appsv1listers.ReplicaSetLister {
	indexer := cache.NewIndexer(cache.MetaNamespaceKeyFunc, cache.Indexers{cache.NamespaceIndex: cache.MetaNamespaceIndexFunc})
	for _, rs := range replicaSets {
		if err := indexer.Add(rs); err != nil {
			t.Fatal(err)
		}
	}
	return appsv1listers.NewReplicaSetLister(indexer)
}

// failingReplicaSetLister fails to list ReplicaSets in any namespace.
type failingReplicaSetLister struct {
	appsv1listers.ReplicaSetLister
	err error
}

func (l failingReplicaSetLister) ReplicaSets(string) appsv1listers.ReplicaSetNamespaceLister {
	return failingReplicaSetNamespaceLister{err: l.err}
}

type failingReplicaSetNamespaceLister struct {
	appsv1listers.ReplicaSetNamespaceLister
	err error
}

func (l failingReplicaSetNamespaceLister) List(labels.Selector) ([]*appsv1.ReplicaSet, error) {
	return nil, l.err
}

func testPod(name string, created time.Time, ready *corev1.PodCondition) *corev1.Pod {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:              name,
			Namespace:         "ns",
			UID:               types.UID(name),
			Labels:            testLabels,
			CreationTimestamp: metav1.NewTime(created),
			OwnerReferences:   []metav1.OwnerReference{{Name: "web-rs", Kind: "ReplicaSet", APIVersion: "apps/v1", UID: "web-rs", Controller: ptr.To(true)}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	if ready != nil {
		ready.Type = corev1.PodReady
		pod.Status.Conditions = []corev1.PodCondition{*ready}
	}
	return pod
}

func notReady() *corev1.PodCondition { return &corev1.PodCondition{Status: corev1.ConditionFalse} }

func notReadySince(t time.Time) *corev1.PodCondition {
	return &corev1.PodCondition{Status: corev1.ConditionFalse, LastTransitionTime: metav1.NewTime(t)}
}

func readySince(t time.Time) *corev1.PodCondition {
	return &corev1.PodCondition{Status: corev1.ConditionTrue, LastTransitionTime: metav1.NewTime(t)}
}

func TestDegradedCondition(t *testing.T) {
	failedCreate := appsv1.DeploymentCondition{
		Type: appsv1.DeploymentReplicaFailure, Status: corev1.ConditionTrue,
		Reason: "FailedCreate", Message: "exceeded namespace quota",
	}
	healthy := operatorv1.OperatorCondition{Type: operatorv1.OperatorStatusTypeDegraded, Status: operatorv1.ConditionFalse, Reason: "AsExpected"}
	quotaFailure := operatorv1.OperatorCondition{
		Type: operatorv1.OperatorStatusTypeDegraded, Status: operatorv1.ConditionTrue,
		Reason: "FailedCreate", Message: "exceeded namespace quota",
	}
	now := time.Now()
	old := now.Add(-time.Hour)
	recent := now.Add(-time.Minute)

	tests := []struct {
		name            string
		deployment      *appsv1.Deployment
		lister          *fakePodLister
		expected        operatorv1.OperatorCondition
		expectedRecheck time.Duration
		expectErr       string
	}{
		{
			name:       "progress deadline exceeded is degraded even if all replicas are available",
			deployment: testDeployment(3, 3, timedOut),
			lister:     &fakePodLister{},
			expected: operatorv1.OperatorCondition{
				Type: operatorv1.OperatorStatusTypeDegraded, Status: operatorv1.ConditionTrue, Reason: "ProgressDeadlineExceeded",
				Message: "deployment/web.ns has timed out progressing: timed out",
			},
		},
		{
			name:       "scale-up denied before a pod is created",
			deployment: testDeployment(3, 2, progressed, failedCreate),
			expected:   quotaFailure,
		},
		{
			name:       "replica failure during an active rollout",
			deployment: testDeployment(3, 1, progressing, failedCreate),
			expected:   quotaFailure,
		},
		{
			name:       "replica failure with desired availability restored",
			deployment: testDeployment(3, 3, progressed, failedCreate),
			expected:   healthy,
		},
		{
			name:       "rollout in progress is not degraded",
			deployment: testDeployment(3, 1, progressing),
			lister:     &fakePodLister{pods: []*corev1.Pod{testPod("a", old, notReady())}},
			expected:   healthy,
		},
		{
			name:       "fully available",
			deployment: testDeployment(3, 3, progressed),
			lister:     &fakePodLister{},
			expected:   healthy,
		},
		{
			name:       "more available than desired during maxSurge",
			deployment: testDeployment(3, 4, progressed),
			lister:     &fakePodLister{},
			expected:   healthy,
		},
		{
			name:            "partially available, pods still starting, recheck at the deadline",
			deployment:      testDeployment(3, 2, progressed),
			lister:          &fakePodLister{pods: []*corev1.Pod{testPod("a", recent, notReady())}},
			expected:        healthy,
			expectedRecheck: 9*time.Minute + recheckMargin,
		},
		{
			name:       "partially available, pod failing past deadline",
			deployment: testDeployment(3, 2, progressed),
			lister:     &fakePodLister{pods: []*corev1.Pod{testPod("a", old, notReady())}},
			expected: operatorv1.OperatorCondition{
				Type: operatorv1.OperatorStatusTypeDegraded, Status: operatorv1.ConditionTrue, Reason: "UnavailablePod",
				Message: "1 of 3 requested instances are unavailable for web.ns",
			},
		},
		{
			name:       "partially available, evicted pod left behind while its replacement starts",
			deployment: testDeployment(3, 2, progressed),
			lister: &fakePodLister{pods: []*corev1.Pod{
				func() *corev1.Pod {
					p := testPod("evicted", old, notReady())
					p.Status.Phase = corev1.PodFailed
					return p
				}(),
				testPod("replacement", recent, notReady()),
			}},
			expected:        healthy,
			expectedRecheck: 9*time.Minute + recheckMargin,
		},
		{
			name:       "no replicas available and no pods",
			deployment: testDeployment(3, 0, progressed),
			lister:     &fakePodLister{},
			expected: operatorv1.OperatorCondition{
				Type: operatorv1.OperatorStatusTypeDegraded, Status: operatorv1.ConditionTrue, Reason: "UnavailablePod",
				Message: `3 of 3 requested instances are unavailable for web.ns (no active pods owned by this deployment)`,
			},
		},
		{
			name: "invalid deployment selector",
			deployment: func() *appsv1.Deployment {
				d := testDeployment(2, 1, progressed)
				d.Spec.Selector = &metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{{Key: "app", Operator: "Bogus"}}}
				return d
			}(),
			expected:  healthy,
			expectErr: "Bogus",
		},
		{
			name:       "pod list error with partial availability is reported, not degraded",
			deployment: testDeployment(3, 2, progressed),
			lister:     &fakePodLister{err: errors.New("boom")},
			expected:   healthy,
			expectErr:  "boom",
		},
		{
			name:       "pod list error with zero availability is still degraded",
			deployment: testDeployment(3, 0, progressed),
			lister:     &fakePodLister{err: errors.New("boom")},
			expected: operatorv1.OperatorCondition{
				Type: operatorv1.OperatorStatusTypeDegraded, Status: operatorv1.ConditionTrue, Reason: "UnavailablePod",
				Message: "3 of 3 requested instances are unavailable for web.ns",
			},
			expectErr: "boom",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			rsLister := newReplicaSetLister(t, testReplicaSet("web-rs", test.deployment))
			var tracker PodFailureTracker
			actual, recheckAfter, err := tracker.DegradedCondition(test.deployment, test.lister, rsLister, now)
			if (err != nil) != (test.expectErr != "") {
				t.Fatalf("unexpected error: %v", err)
			}
			if recheckAfter != test.expectedRecheck {
				t.Errorf("expected recheckAfter %v, got %v", test.expectedRecheck, recheckAfter)
			}
			if err != nil && !strings.Contains(err.Error(), test.expectErr) {
				t.Errorf("expected error to contain %q, got %v", test.expectErr, err)
			}
			if diff := cmp.Diff(test.expected, actual); diff != "" {
				t.Errorf("unexpected condition (-want +got):\n%s", diff)
			}
		})
	}
}

func TestDegradedPodReadiness(t *testing.T) {
	now := time.Now()
	old := now.Add(-24 * time.Hour)
	terminating := testPod("deleting", old, nil)
	terminating.DeletionTimestamp = ptr.To(metav1.NewTime(now))
	succeeded := testPod("completed", old, nil)
	succeeded.Status.Phase = corev1.PodSucceeded
	scheduled := testPod("pending", old, nil)
	scheduled.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodScheduled, Status: corev1.ConditionTrue}}
	tests := []struct {
		name string
		pod  *corev1.Pod
		fail bool
	}{
		{"recent loss of readiness", testPod("a", old, notReadySince(now.Add(-time.Minute))), false},
		{"readiness lost past the deadline", testPod("a", old, notReadySince(now.Add(-11*time.Minute))), true},
		{"transition before creation", testPod("a", now.Add(-time.Minute), notReadySince(old)), false},
		{"scheduled with no Ready condition", scheduled, true},
		{"waiting for minReadySeconds after an unobserved outage", testPod("a", old, readySince(now.Add(-time.Second))), false},
		{"terminating", terminating, false},
		{"succeeded", succeeded, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			d := testDeployment(2, 1, progressed)
			d.Spec.MinReadySeconds = 60
			rsLister := newReplicaSetLister(t, testReplicaSet("web-rs", d))
			var tracker PodFailureTracker
			cond, _, err := tracker.DegradedCondition(d, &fakePodLister{pods: []*corev1.Pod{test.pod}}, rsLister, now)
			if err != nil {
				t.Fatal(err)
			}
			if (cond.Status == operatorv1.ConditionTrue) != test.fail {
				t.Errorf("got %#v, want degraded %t", cond, test.fail)
			}
		})
	}
}

func TestPodFailureTracker(t *testing.T) {
	t0 := time.Now()
	old := t0.Add(-24 * time.Hour)
	down := func(at time.Duration) *corev1.Pod { return testPod("a", old, notReadySince(t0.Add(at))) }
	up := func(at time.Duration) *corev1.Pod { return testPod("a", old, readySince(t0.Add(at))) }
	replacement := testPod("a", t0.Add(11*time.Minute), nil)
	replacement.UID = "replacement-uid"
	type observation struct {
		at           time.Duration
		pod          *corev1.Pod
		allAvailable bool
		degraded     bool
		recheck      time.Duration
	}
	const deadline = 10 * time.Minute
	const brief = 10 * time.Second
	tests := []struct {
		name     string
		minReady int32
		steps    []observation
	}{
		{
			name:     "one short outage on an old pod and ordinary recovery",
			minReady: 60,
			steps: []observation{
				{pod: down(0), recheck: deadline + recheckMargin},
				{at: brief, pod: up(brief)},
				{at: time.Minute + brief, pod: up(brief), allAvailable: true},
			},
		},
		{
			name:     "six seconds Ready across the deadline preserves the observed outage",
			minReady: 120,
			steps: []observation{
				{pod: down(0), recheck: deadline + recheckMargin},
				{at: deadline - time.Second, pod: up(deadline - time.Second), recheck: time.Second + recheckMargin},
				{at: deadline + time.Second, pod: up(deadline - time.Second), degraded: true, recheck: 118 * time.Second},
				{at: deadline + 5*time.Second, pod: down(deadline + 5*time.Second), degraded: true},
				{at: 11 * time.Minute, pod: up(11 * time.Minute), degraded: true, recheck: 2 * time.Minute},
				{at: 13 * time.Minute, pod: up(11 * time.Minute)},
			},
		},
		{
			name: "brief full availability preserves the actual Ready transition",
			steps: []observation{
				{pod: down(0), recheck: deadline + recheckMargin},
				{at: deadline - time.Second, pod: up(deadline - time.Second), allAvailable: true},
				{at: deadline + 5*time.Second, pod: down(deadline + 5*time.Second), degraded: true},
				{at: 11 * time.Minute, pod: up(11 * time.Minute), allAvailable: true},
				{at: 22 * time.Minute, pod: down(22 * time.Minute), recheck: deadline + recheckMargin},
			},
		},
		{
			name: "missed transitions allow a fresh deadline after a possible stable recovery",
			steps: []observation{
				{pod: down(0), recheck: deadline + recheckMargin},
				{at: time.Minute, pod: down(time.Minute), recheck: 9*time.Minute + recheckMargin},
				{at: 30 * time.Minute, pod: down(30 * time.Minute), recheck: deadline + recheckMargin},
			},
		},
		{
			name:     "a later Ready transition after a possible stable interval",
			minReady: 60,
			steps: []observation{
				{pod: down(0), recheck: deadline + recheckMargin},
				{at: brief, pod: up(brief)},
				{at: 15 * time.Minute, pod: up(15 * time.Minute)},
			},
		},
		{
			name: "a replacement gets a fresh deadline",
			steps: []observation{
				{pod: down(0), recheck: deadline + recheckMargin},
				{at: 9 * time.Minute, pod: down(0), recheck: time.Minute + recheckMargin},
				{at: 11 * time.Minute, pod: replacement, recheck: deadline + recheckMargin},
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var tracker PodFailureTracker
			d := testDeployment(2, 1, progressed)
			d.Spec.MinReadySeconds = test.minReady
			rsLister := newReplicaSetLister(t, testReplicaSet("web-rs", d))
			peer := testPod("peer", old, readySince(old))
			for _, step := range test.steps {
				d.Status.AvailableReplicas = 1
				if step.allAvailable {
					d.Status.AvailableReplicas = 2
				}
				lister := &fakePodLister{pods: []*corev1.Pod{step.pod, peer}}
				cond, recheck, err := tracker.DegradedCondition(d, lister, rsLister, t0.Add(step.at))
				if err != nil {
					t.Fatal(err)
				}
				if (cond.Status == operatorv1.ConditionTrue) != step.degraded || recheck != step.recheck {
					t.Fatalf("at %s: got status %s and recheck %s, want degraded %t and recheck %s", step.at, cond.Status, recheck, step.degraded, step.recheck)
				}
			}
		})
	}
}

func TestDegradedConditionPodOwnership(t *testing.T) {
	now := time.Now()
	old := now.Add(-24 * time.Hour)
	d := testDeployment(2, 1, progressed)
	other := d.DeepCopy()
	other.UID = "previous-deployment-with-same-name"
	rs := testReplicaSet("web-rs", d)
	foreignRS := testReplicaSet("foreign-rs", other)
	rsLister := newReplicaSetLister(t, rs, foreignRS)
	jobPod := testPod("job", old, nil)
	jobPod.OwnerReferences = []metav1.OwnerReference{{APIVersion: "batch/v1", Kind: "Job", Name: "job", UID: "job-uid", Controller: ptr.To(true)}}
	foreignPod := testPod("foreign", old, nil)
	foreignPod.OwnerReferences = []metav1.OwnerReference{*metav1.NewControllerRef(foreignRS, appsv1.SchemeGroupVersion.WithKind("ReplicaSet"))}
	orphan := testPod("orphan", old, nil)
	orphan.OwnerReferences = nil
	evicted := testPod("evicted", old, nil)
	evicted.Status.Phase = corev1.PodFailed
	replacement := testPod("replacement", now, nil)
	peer := testPod("peer", old, readySince(old))
	lister := &fakePodLister{pods: []*corev1.Pod{jobPod, foreignPod, orphan, evicted, replacement, peer}}
	for _, pod := range lister.pods {
		if pod != peer {
			pod.Status.ContainerStatuses = []corev1.ContainerStatus{{State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{}}}}
		}
	}
	var tracker PodFailureTracker
	cond, _, err := tracker.DegradedCondition(d, lister, rsLister, now)
	if err != nil || cond.Status != operatorv1.ConditionFalse {
		t.Fatalf("replacement starting: condition %#v, error %v", cond, err)
	}
	cond, _, err = tracker.DegradedCondition(d, lister, rsLister, now.Add(time.Hour))
	want := "1 of 2 requested instances are unavailable for web.ns (container is waiting in replacement pod)"
	if err != nil || cond.Status != operatorv1.ConditionTrue || cond.Message != want {
		t.Fatalf("replacement overdue: condition %#v, error %v, want message %q", cond, err, want)
	}
}

func TestDegradedConditionReplicaSetListError(t *testing.T) {
	d := testDeployment(2, 1, progressed)
	now := time.Now()
	pods := &fakePodLister{pods: []*corev1.Pod{testPod("a", now, nil)}}
	listErr := errors.New("ReplicaSet list denied")
	rsLister := failingReplicaSetLister{err: listErr}
	var tracker PodFailureTracker
	cond, _, err := tracker.DegradedCondition(d, pods, rsLister, now)
	if !errors.Is(err, listErr) || cond.Status != operatorv1.ConditionFalse {
		t.Fatalf("partial availability: condition %#v, error %v", cond, err)
	}
	d.Status.AvailableReplicas = 0
	cond, _, err = tracker.DegradedCondition(d, pods, rsLister, now)
	if !errors.Is(err, listErr) || cond.Reason != "UnavailablePod" {
		t.Fatalf("zero availability: condition %#v, error %v", cond, err)
	}
}
