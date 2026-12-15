package deployment

import (
	"fmt"
	"strings"
	"sync"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	corev1listers "k8s.io/client-go/listers/core/v1"
	"k8s.io/utils/ptr"

	operatorv1 "github.com/openshift/api/operator/v1"
)

// PodFailureTracker computes the operator Degraded condition of a deployment.
//
// It remembers, across evaluations, since when each pod of the deployment has been
// unhealthy, so that a pod flapping between Ready and NotReady does not restart its
// failure deadline on every transition (see HasFailingPods).
//
// A tracker must be used with a single deployment only, since it forgets pods that are
// not selected by the evaluated deployment. It is safe for concurrent use. The state is
// kept in memory only, so after a process restart every pod starts with a fresh streak.
type PodFailureTracker struct {
	lock sync.Mutex
	pods map[types.UID]podUnhealthyStreak
}

type podUnhealthyStreak struct {
	// since is when the current unhealthy streak started.
	since time.Time
	// lastSeenNotReady is the last evaluation time at which the pod was not Ready.
	lastSeenNotReady time.Time
}

// NewPodFailureTracker returns an empty PodFailureTracker.
func NewPodFailureTracker() *PodFailureTracker {
	return &PodFailureTracker{pods: map[types.UID]podUnhealthyStreak{}}
}

// DegradedCondition computes an operator Degraded condition from the
// deployment's own status conditions, replica counts and the state of its pods.
//
// Returns Degraded=True with reason ProgressDeadlineExceeded if the deployment has
// timed out progressing. Returns Degraded=True with reason UnavailablePod if the
// deployment is not rolling out, not all replicas are available and either no
// replica is available at all or some pods are failing (see HasFailingPods).
// Returns Degraded=False with reason AsExpected otherwise.
//
// Having no replica available is deliberately reported right away, without waiting
// for the progress deadline, so that a full outage is never masked. This also applies
// to short windows such as a single-replica pod being rescheduled during a node drain.
//
// A positive recheckAfter means that the result may change after that duration even
// if nothing else changes, e.g. when a pod that is not Ready yet reaches its deadline.
// The caller is expected to evaluate the condition again by then.
//
// A non-nil error means that pod details could not be fully retrieved. The returned
// condition is still valid and the caller is expected to surface the error.
func (t *PodFailureTracker) DegradedCondition(deployment *appsv1.Deployment, podsLister corev1listers.PodLister, now time.Time) (condition operatorv1.OperatorCondition, recheckAfter time.Duration, err error) {
	desiredReplicas := ptr.Deref(deployment.Spec.Replicas, 1)
	timedOutMessage, timedOut := HasDeploymentTimedOutProgressing(deployment.Status)

	switch {
	case timedOut:
		return operatorv1.OperatorCondition{
			Type:    operatorv1.OperatorStatusTypeDegraded,
			Status:  operatorv1.ConditionTrue,
			Reason:  "ProgressDeadlineExceeded",
			Message: fmt.Sprintf("deployment/%s.%s has timed out progressing: %s", deployment.Name, deployment.Namespace, timedOutMessage),
		}, 0, nil

	// Degraded is only evaluated once the deployment is done progressing.
	// Scaling a completed deployment keeps it in this state, so scale-ups land here too.
	// A rollout in flight is reported via Progressing.
	case HasDeploymentProgressed(deployment.Status) && deployment.Status.AvailableReplicas < desiredReplicas:
		return t.unavailableReplicasCondition(deployment, podsLister, now)

	default:
		return degradedAsExpected(), 0, nil
	}
}

// unavailableReplicasCondition computes the Degraded condition for a deployment that
// is done progressing but has fewer available replicas than desired. Such a deployment
// is degraded only when no replica is available or when some pods are failing.
func (t *PodFailureTracker) unavailableReplicasCondition(deployment *appsv1.Deployment, podsLister corev1listers.PodLister, now time.Time) (operatorv1.OperatorCondition, time.Duration, error) {
	// The pods are listed once and shared by the failure check and the message
	// so that both look at the same set of pods.
	pods, selector, err := listDeploymentPods(deployment, podsLister)
	if err != nil {
		if deployment.Status.AvailableReplicas != 0 {
			return degradedAsExpected(), 0, err
		}
		return degradedUnavailablePod(deployment, nil), 0, err
	}

	// The pods are always evaluated, even when no replica is available,
	// so that the tracker keeps following them.
	failing, recheckAfter := t.evaluatePods(deployment, pods, now)
	if deployment.Status.AvailableReplicas != 0 && !failing {
		return degradedAsExpected(), recheckAfter, nil
	}
	return degradedUnavailablePod(deployment, podContainersStatus(pods, selector)), recheckAfter, nil
}

func degradedUnavailablePod(deployment *appsv1.Deployment, containerMessages []string) operatorv1.OperatorCondition {
	var failureDescription string
	if len(containerMessages) > 0 {
		failureDescription = " (" + strings.Join(containerMessages, ", ") + ")"
	}

	desiredReplicas := ptr.Deref(deployment.Spec.Replicas, 1)
	numUnavailable := desiredReplicas - deployment.Status.AvailableReplicas
	return operatorv1.OperatorCondition{
		Type:    operatorv1.OperatorStatusTypeDegraded,
		Status:  operatorv1.ConditionTrue,
		Reason:  "UnavailablePod",
		Message: fmt.Sprintf("%d of %d requested instances are unavailable for %s.%s%s", numUnavailable, desiredReplicas, deployment.Name, deployment.Namespace, failureDescription),
	}
}

func degradedAsExpected() operatorv1.OperatorCondition {
	return operatorv1.OperatorCondition{
		Type:   operatorv1.OperatorStatusTypeDegraded,
		Status: operatorv1.ConditionFalse,
		Reason: "AsExpected",
	}
}

// HasFailingPods returns true if any pod selected by the deployment is failing.
// Terminating pods and pods in a terminal phase (Succeeded or Failed, e.g. evicted
// or stopped by a node shutdown) are ignored, since the ReplicaSet controller
// replaces them. A remaining pod is failing if:
//
//   - it is not Ready and its unhealthy streak is longer than the deployment's
//     ProgressDeadlineSeconds. A streak starts at pod creation or at the last Ready
//     condition transition, whichever is later, so a long-running pod gets the full
//     deadline to recover from a restart. A pod that goes NotReady again without having
//     stayed Ready for max(ProgressDeadlineSeconds, MinReadySeconds) continues its
//     previous streak instead of starting a new one, so a pod flapping between Ready
//     and NotReady is eventually reported.
//   - its Ready condition is flapping, i.e. the pod is Ready but has not stayed Ready
//     for MinReadySeconds, either well after ProgressDeadlineSeconds + MinReadySeconds
//     since creation, or while its tracked unhealthy streak is past the deadline.
func (t *PodFailureTracker) HasFailingPods(deployment *appsv1.Deployment, podsLister corev1listers.PodLister, now time.Time) (bool, error) {
	pods, _, err := listDeploymentPods(deployment, podsLister)
	if err != nil {
		return false, err
	}
	failing, _ := t.evaluatePods(deployment, pods, now)
	return failing, nil
}

// observeNotReady records that the pod has been not Ready since notReadySince and
// returns the start of its unhealthy streak. A pod that is NotReady again continues
// its previous streak, unless it may have been Ready for stableAfter in between.
// The pod was last seen NotReady at lastSeenNotReady and went NotReady again at
// notReadySince, so it cannot have been Ready for longer than the time in between.
func (t *PodFailureTracker) observeNotReady(uid types.UID, notReadySince, now time.Time, stableAfter time.Duration) time.Time {
	streak, tracked := t.pods[uid]
	switch {
	case !tracked || notReadySince.Sub(streak.lastSeenNotReady) >= stableAfter:
		streak.since = notReadySince
	case notReadySince.Before(streak.since):
		streak.since = notReadySince
	}
	streak.lastSeenNotReady = now
	t.pods[uid] = streak
	return streak.since
}

// observeReady forgets the pod's unhealthy streak once the pod has stayed Ready for
// stableAfter. It returns the start of the streak if the pod is still tracked.
func (t *PodFailureTracker) observeReady(uid types.UID, readyFor, stableAfter time.Duration) (time.Time, bool) {
	streak, tracked := t.pods[uid]
	if !tracked {
		return time.Time{}, false
	}
	if readyFor >= stableAfter {
		delete(t.pods, uid)
		return time.Time{}, false
	}
	return streak.since, true
}

// forgetMissing drops the streaks of pods that are not in the given list.
func (t *PodFailureTracker) forgetMissing(pods []*corev1.Pod) {
	present := make(map[types.UID]bool, len(pods))
	for _, pod := range pods {
		present[pod.UID] = true
	}
	for uid := range t.pods {
		if !present[uid] {
			delete(t.pods, uid)
		}
	}
}

func (t *PodFailureTracker) forget(uid types.UID) {
	delete(t.pods, uid)
}

// listDeploymentPods lists the pods matched by the deployment's selector.
func listDeploymentPods(deployment *appsv1.Deployment, podsLister corev1listers.PodLister) ([]*corev1.Pod, labels.Selector, error) {
	selector, err := metav1.LabelSelectorAsSelector(deployment.Spec.Selector)
	if err != nil {
		return nil, nil, err
	}
	pods, err := podsLister.Pods(deployment.Namespace).List(selector)
	if err != nil {
		return nil, nil, err
	}
	return pods, selector, nil
}

// recheckMargin is added to recheck durations, since the deadlines are exclusive.
const recheckMargin = time.Second

// evaluatePods implements HasFailingPods for already listed pods. It also returns the
// shortest duration after which a pod that is not failing yet may become failing, or 0.
// All pods are evaluated, so that the tracker follows each of them.
func (t *PodFailureTracker) evaluatePods(deployment *appsv1.Deployment, pods []*corev1.Pod, now time.Time) (failing bool, recheckAfter time.Duration) {
	progressDeadline := time.Duration(ptr.Deref(deployment.Spec.ProgressDeadlineSeconds, 600)) * time.Second
	minReady := time.Duration(deployment.Spec.MinReadySeconds) * time.Second

	t.lock.Lock()
	defer t.lock.Unlock()
	t.forgetMissing(pods)

	for _, pod := range pods {
		podFailing, podRecheckAfter := t.evaluatePod(pod, progressDeadline, minReady, now)
		failing = failing || podFailing
		if podRecheckAfter > 0 && (recheckAfter == 0 || podRecheckAfter < recheckAfter) {
			recheckAfter = podRecheckAfter
		}
	}
	return failing, recheckAfter
}

// evaluatePod implements the per-pod check of HasFailingPods. When the pod is not
// failing, it also returns after how long it may become failing, or 0.
// The caller must hold the tracker lock.
func (t *PodFailureTracker) evaluatePod(pod *corev1.Pod, progressDeadline, minReady time.Duration, now time.Time) (bool, time.Duration) {
	if pod.DeletionTimestamp != nil || pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed {
		t.forget(pod.UID)
		return false, 0
	}

	// A pod must stay Ready this long for its earlier unhealthy streak to be forgotten.
	stableAfter := max(progressDeadline, minReady)
	readyCond := findPodReadyCondition(pod)

	if readyCond == nil || readyCond.Status != corev1.ConditionTrue {
		// A pod that was Ready before gets the full deadline to recover,
		// e.g. after a container restart, instead of failing immediately.
		notReadySince := pod.CreationTimestamp.Time
		if readyCond != nil && readyCond.LastTransitionTime.After(notReadySince) {
			notReadySince = readyCond.LastTransitionTime.Time
		}
		failingAt := t.observeNotReady(pod.UID, notReadySince, now, stableAfter).Add(progressDeadline)
		if now.After(failingAt) {
			return true, 0
		}
		return false, failingAt.Sub(now) + recheckMargin
	}

	readyFor := now.Sub(readyCond.LastTransitionTime.Time)
	streakSince, tracked := t.observeReady(pod.UID, readyFor, stableAfter)
	if minReady == 0 || readyFor >= minReady {
		return false, 0
	}

	// The pod is Ready, but its Ready condition transitioned too recently to count
	// as available (it hasn't stayed continuously Ready for MinReadySeconds).
	// This is only considered after ProgressDeadlineSeconds + MinReadySeconds since
	// creation, so that pods that are just starting are not flagged, or when the pod
	// is still within an unhealthy streak that has exceeded the deadline.
	failingAt := pod.CreationTimestamp.Time.Add(progressDeadline + minReady)
	if tracked {
		failingAt = minTime(failingAt, streakSince.Add(progressDeadline))
	}
	if now.After(failingAt) {
		return true, 0
	}
	return false, failingAt.Sub(now) + recheckMargin
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func findPodReadyCondition(pod *corev1.Pod) *corev1.PodCondition {
	for i := range pod.Status.Conditions {
		if pod.Status.Conditions[i].Type == corev1.PodReady {
			return &pod.Status.Conditions[i]
		}
	}
	return nil
}
