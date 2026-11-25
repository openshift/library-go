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
	corev1listers "k8s.io/client-go/listers/core/v1"
	"k8s.io/utils/ptr"

	operatorv1 "github.com/openshift/api/operator/v1"
)

type stubPodLister struct {
	pods []*corev1.Pod
	err  error
}

func (f *stubPodLister) List(labels.Selector) ([]*corev1.Pod, error) { return f.pods, f.err }
func (f *stubPodLister) Pods(string) corev1listers.PodNamespaceLister {
	return &stubPodNamespaceLister{f}
}

type stubPodNamespaceLister struct{ lister *stubPodLister }

func (f *stubPodNamespaceLister) List(labels.Selector) ([]*corev1.Pod, error) {
	return f.lister.pods, f.lister.err
}
func (f *stubPodNamespaceLister) Get(string) (*corev1.Pod, error) { panic("not implemented") }

var testLabels = map[string]string{"app": "web"}

func testDeployment(replicas, available int32, conds ...appsv1.DeploymentCondition) *appsv1.Deployment {
	return &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "ns"},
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

func testPod(name string, created time.Time, ready *corev1.PodCondition) *corev1.Pod {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "ns", Labels: testLabels, CreationTimestamp: metav1.NewTime(created)},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning},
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

func TestDeploymentDegradedCondition(t *testing.T) {
	now := time.Now()
	old := now.Add(-time.Hour)
	recent := now.Add(-time.Minute)

	tests := []struct {
		name       string
		deployment *appsv1.Deployment
		lister     *stubPodLister
		expected   operatorv1.OperatorCondition
		expectErr  bool
	}{
		{
			name:       "progress deadline exceeded is degraded even if all replicas are available",
			deployment: testDeployment(3, 3, timedOut),
			lister:     &stubPodLister{},
			expected: operatorv1.OperatorCondition{
				Type: operatorv1.OperatorStatusTypeDegraded, Status: operatorv1.ConditionTrue, Reason: "ProgressDeadlineExceeded",
				Message: "deployment/web.ns has timed out progressing: timed out",
			},
		},
		{
			name:       "rollout in progress is not degraded",
			deployment: testDeployment(3, 1, progressing),
			lister:     &stubPodLister{pods: []*corev1.Pod{testPod("a", old, notReady())}},
			expected:   degradedAsExpected(),
		},
		{
			name:       "fully available",
			deployment: testDeployment(3, 3, progressed),
			lister:     &stubPodLister{},
			expected:   degradedAsExpected(),
		},
		{
			name:       "more available than desired during maxSurge",
			deployment: testDeployment(3, 4, progressed),
			lister:     &stubPodLister{},
			expected:   degradedAsExpected(),
		},
		{
			name:       "partially available, pods still starting",
			deployment: testDeployment(3, 2, progressed),
			lister:     &stubPodLister{pods: []*corev1.Pod{testPod("a", recent, notReady())}},
			expected:   degradedAsExpected(),
		},
		{
			name:       "partially available, pod failing past deadline",
			deployment: testDeployment(3, 2, progressed),
			lister:     &stubPodLister{pods: []*corev1.Pod{testPod("a", old, notReady())}},
			expected: operatorv1.OperatorCondition{
				Type: operatorv1.OperatorStatusTypeDegraded, Status: operatorv1.ConditionTrue, Reason: "UnavailablePod",
				Message: "1 of 3 requested instances are unavailable for web.ns",
			},
		},
		{
			name:       "partially available, evicted pod left behind while its replacement starts",
			deployment: testDeployment(3, 2, progressed),
			lister: &stubPodLister{pods: []*corev1.Pod{
				func() *corev1.Pod {
					p := testPod("evicted", old, notReady())
					p.Status.Phase = corev1.PodFailed
					return p
				}(),
				testPod("replacement", recent, notReady()),
			}},
			expected: degradedAsExpected(),
		},
		{
			name:       "no replicas available and no pods",
			deployment: testDeployment(3, 0, progressed),
			lister:     &stubPodLister{},
			expected: operatorv1.OperatorCondition{
				Type: operatorv1.OperatorStatusTypeDegraded, Status: operatorv1.ConditionTrue, Reason: "UnavailablePod",
				Message: `3 of 3 requested instances are unavailable for web.ns (no pods found with labels "app=web")`,
			},
		},
		{
			name:       "pod list error with partial availability is reported, not degraded",
			deployment: testDeployment(3, 2, progressed),
			lister:     &stubPodLister{err: errors.New("boom")},
			expected:   degradedAsExpected(),
			expectErr:  true,
		},
		{
			name:       "pod list error with zero availability is still degraded",
			deployment: testDeployment(3, 0, progressed),
			lister:     &stubPodLister{err: errors.New("boom")},
			expected: operatorv1.OperatorCondition{
				Type: operatorv1.OperatorStatusTypeDegraded, Status: operatorv1.ConditionTrue, Reason: "UnavailablePod",
				Message: "3 of 3 requested instances are unavailable for web.ns",
			},
			expectErr: true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			actual, err := DeploymentDegradedCondition(test.deployment, test.lister, now)
			if (err != nil) != test.expectErr {
				t.Fatalf("unexpected error: %v", err)
			}
			if test.expectErr && !strings.Contains(err.Error(), "boom") {
				t.Errorf("expected error to contain %q, got %v", "boom", err)
			}
			if diff := cmp.Diff(test.expected, actual); diff != "" {
				t.Errorf("unexpected condition (-want +got):\n%s", diff)
			}
		})
	}
}

func TestHasFailingPods(t *testing.T) {
	now := time.Now()
	deadline := 600 * time.Second // default ProgressDeadlineSeconds
	minReady := 60 * time.Second

	withMinReady := func(d *appsv1.Deployment) *appsv1.Deployment {
		d.Spec.MinReadySeconds = int32(minReady / time.Second)
		return d
	}
	terminating := func(p *corev1.Pod) *corev1.Pod {
		p.DeletionTimestamp = ptr.To(metav1.NewTime(now))
		return p
	}
	inPhase := func(phase corev1.PodPhase, p *corev1.Pod) *corev1.Pod {
		p.Status.Phase = phase
		return p
	}

	tests := []struct {
		name       string
		deployment *appsv1.Deployment
		pods       []*corev1.Pod
		listErr    error
		expected   bool
		expectErr  bool
	}{
		{
			name:       "no pods",
			deployment: testDeployment(1, 0),
		},
		{
			name:       "not ready within the deadline",
			deployment: testDeployment(1, 0),
			pods:       []*corev1.Pod{testPod("a", now.Add(-deadline+time.Minute), notReady())},
		},
		{
			name:       "not ready past the deadline",
			deployment: testDeployment(1, 0),
			pods:       []*corev1.Pod{testPod("a", now.Add(-deadline-time.Minute), notReady())},
			expected:   true,
		},
		{
			name:       "long-running pod that recently became not ready is not failing",
			deployment: testDeployment(1, 0),
			pods:       []*corev1.Pod{testPod("a", now.Add(-24*time.Hour), notReadySince(now.Add(-time.Minute)))},
		},
		{
			name:       "long-running pod not ready past the deadline since the last transition",
			deployment: testDeployment(1, 0),
			pods:       []*corev1.Pod{testPod("a", now.Add(-24*time.Hour), notReadySince(now.Add(-deadline-time.Minute)))},
			expected:   true,
		},
		{
			name:       "Ready transition before creation is ignored",
			deployment: testDeployment(1, 0),
			pods:       []*corev1.Pod{testPod("a", now.Add(-time.Minute), notReadySince(now.Add(-time.Hour)))},
		},
		{
			name:       "missing Ready condition past the deadline",
			deployment: testDeployment(1, 0),
			pods:       []*corev1.Pod{testPod("a", now.Add(-deadline-time.Minute), nil)},
			expected:   true,
		},
		{
			name: "custom progress deadline is honoured",
			deployment: func() *appsv1.Deployment {
				d := testDeployment(1, 0)
				d.Spec.ProgressDeadlineSeconds = ptr.To[int32](60)
				return d
			}(),
			pods:     []*corev1.Pod{testPod("a", now.Add(-2*time.Minute), notReady())},
			expected: true,
		},
		{
			name:       "terminating pod past the deadline is ignored",
			deployment: testDeployment(1, 0),
			pods:       []*corev1.Pod{terminating(testPod("a", now.Add(-time.Hour), notReady()))},
		},
		{
			name:       "failed pod past the deadline is ignored",
			deployment: testDeployment(1, 0),
			pods:       []*corev1.Pod{inPhase(corev1.PodFailed, testPod("a", now.Add(-time.Hour), notReady()))},
		},
		{
			name:       "succeeded pod past the deadline is ignored",
			deployment: testDeployment(1, 0),
			pods:       []*corev1.Pod{inPhase(corev1.PodSucceeded, testPod("a", now.Add(-time.Hour), notReady()))},
		},
		{
			name:       "failed pod is ignored but a remaining failing pod is not",
			deployment: testDeployment(2, 0),
			pods: []*corev1.Pod{
				inPhase(corev1.PodFailed, testPod("a", now.Add(-time.Hour), notReady())),
				testPod("b", now.Add(-time.Hour), notReady()),
			},
			expected: true,
		},
		{
			name:       "stably ready pod is not failing",
			deployment: withMinReady(testDeployment(1, 1)),
			pods:       []*corev1.Pod{testPod("a", now.Add(-time.Hour), readySince(now.Add(-30*time.Minute)))},
		},
		{
			name:       "flapping Ready past the combined deadline is failing",
			deployment: withMinReady(testDeployment(1, 0)),
			pods:       []*corev1.Pod{testPod("a", now.Add(-deadline-2*minReady), readySince(now.Add(-minReady/2)))},
			expected:   true,
		},
		{
			name:       "flapping Ready within the combined deadline is not flagged",
			deployment: withMinReady(testDeployment(1, 0)),
			pods:       []*corev1.Pod{testPod("a", now.Add(-deadline-minReady/2), readySince(now.Add(-minReady/2)))},
		},
		{
			name:       "recently Ready is ignored without MinReadySeconds",
			deployment: testDeployment(1, 0),
			pods:       []*corev1.Pod{testPod("a", now.Add(-time.Hour), readySince(now.Add(-time.Second)))},
		},
		{
			name:       "one failing pod among healthy ones",
			deployment: testDeployment(3, 2),
			pods: []*corev1.Pod{
				testPod("a", now.Add(-time.Hour), readySince(now.Add(-time.Hour))),
				testPod("b", now.Add(-time.Hour), notReady()),
			},
			expected: true,
		},
		{
			name: "invalid selector",
			deployment: func() *appsv1.Deployment {
				d := testDeployment(1, 0)
				d.Spec.Selector = &metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{{Key: "app", Operator: "Bogus"}}}
				return d
			}(),
			expectErr: true,
		},
		{
			name:       "list error",
			deployment: testDeployment(1, 0),
			listErr:    errors.New("boom"),
			expectErr:  true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			actual, err := HasFailingPods(test.deployment, &stubPodLister{pods: test.pods, err: test.listErr}, now)
			if (err != nil) != test.expectErr {
				t.Fatalf("unexpected error: %v", err)
			}
			if actual != test.expected {
				t.Errorf("expected %v, got %v", test.expected, actual)
			}
		})
	}
}

func TestFindPodReadyCondition(t *testing.T) {
	if got := findPodReadyCondition(&corev1.Pod{}); got != nil {
		t.Errorf("expected nil for a pod without conditions, got %v", got)
	}

	pod := &corev1.Pod{Status: corev1.PodStatus{Conditions: []corev1.PodCondition{
		{Type: corev1.PodScheduled, Status: corev1.ConditionTrue},
		{Type: corev1.PodReady, Status: corev1.ConditionFalse, Reason: "x"},
	}}}
	got := findPodReadyCondition(pod)
	if got == nil || got.Type != corev1.PodReady || got.Reason != "x" {
		t.Errorf("unexpected condition: %v", got)
	}
}
