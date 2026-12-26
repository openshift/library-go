package deployment

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/sets"
	appsv1listers "k8s.io/client-go/listers/apps/v1"
	corev1listers "k8s.io/client-go/listers/core/v1"
	"k8s.io/utils/ptr"

	operatorv1 "github.com/openshift/api/operator/v1"
)

// PodFailureTracker follows readiness across reconciliations of a single deployment.
// Its zero value is ready to use. A process restart loses the history of brief recoveries.
type PodFailureTracker struct {
	lock sync.Mutex
	// streaks holds the unhealthy streaks of the deployment's pods, by pod UID.
	streaks map[types.UID]podUnhealthyStreak
}

// DegradedCondition computes the operator Degraded condition of the deployment.
//
// The condition is True when:
//   - the deployment has exceeded its progress deadline (reason ProgressDeadlineExceeded),
//   - replicas are missing and the deployment reports a ReplicaFailure, e.g. exceeded quota
//     (the reason and message are copied from that condition),
//   - the latest rollout has completed, replicas are missing, and either no replica is
//     available or a pod owned by the deployment has been unhealthy for longer than
//     ProgressDeadlineSeconds (reason UnavailablePod). A pod that recovers only briefly
//     keeps its unhealthy streak, see PodFailureTracker.
//
// Otherwise the condition is False. In particular, pods are not inspected until the
// latest rollout has completed (Progressing reason NewReplicaSetAvailable): missing
// replicas during a rollout are reported by the Available and Progressing conditions,
// and a stuck rollout becomes Degraded once it exceeds its progress deadline. A paused
// deployment is not considered complete either (Progressing reason DeploymentPaused),
// so its pods are not inspected while it stays paused.
//
// A positive duration means that the condition should be computed again after that time,
// because a pod deadline expires then and nothing else may trigger a new evaluation.
//
// A non-nil error means that pods or ReplicaSets could not be listed. The returned
// condition is still valid, and the caller should surface the error as well.
func (t *PodFailureTracker) DegradedCondition(deployment *appsv1.Deployment, podsLister corev1listers.PodLister, replicaSetsLister appsv1listers.ReplicaSetLister, now time.Time) (operatorv1.OperatorCondition, time.Duration, error) {
	if message, timedOut := HasDeploymentTimedOutProgressing(deployment.Status); timedOut {
		return operatorv1.OperatorCondition{
			Type:    operatorv1.OperatorStatusTypeDegraded,
			Status:  operatorv1.ConditionTrue,
			Reason:  "ProgressDeadlineExceeded",
			Message: fmt.Sprintf("deployment/%s.%s has timed out progressing: %s", deployment.Name, deployment.Namespace, message),
		}, 0, nil
	}

	replicasMissing := deployment.Status.AvailableReplicas < ptr.Deref(deployment.Spec.Replicas, 1)
	if replicasMissing {
		for _, cond := range deployment.Status.Conditions {
			if cond.Type == appsv1.DeploymentReplicaFailure && cond.Status == corev1.ConditionTrue {
				return operatorv1.OperatorCondition{
					Type:    operatorv1.OperatorStatusTypeDegraded,
					Status:  operatorv1.ConditionTrue,
					Reason:  cond.Reason,
					Message: cond.Message,
				}, 0, nil
			}
		}
	}

	if !HasDeploymentProgressed(deployment.Status) {
		return degradedAsExpected(), 0, nil
	}

	// Hold the lock while listing pods so that each evaluation applies its pod
	// snapshot to the tracker atomically and concurrent evaluations cannot apply
	// an older snapshot after a newer one.
	t.lock.Lock()
	defer t.lock.Unlock()

	// With no replicas missing, the deployment is not degraded, but pods still need to be
	// observed while the tracker follows an unhealthy streak: a pod flapping between Ready
	// and NotReady makes the deployment fully available whenever it is Ready. Recording when
	// it became Ready lets a quick relapse continue its streak instead of being mistaken
	// for a long recovery, and lets a pod that stays Ready long enough be forgotten.
	if !replicasMissing && len(t.streaks) == 0 {
		return degradedAsExpected(), 0, nil
	}

	pods, err := listDeploymentPods(deployment, podsLister, replicaSetsLister)
	if err != nil {
		if replicasMissing && deployment.Status.AvailableReplicas == 0 {
			return degradedUnavailablePod(deployment, nil), 0, err
		}
		return degradedAsExpected(), 0, err
	}

	failing, recheckAfter := t.evaluatePodsUnsafe(deployment, pods, now)
	// When no replicas are missing, evaluatePodsUnsafe is only called for its side effects.
	if !replicasMissing {
		return degradedAsExpected(), 0, nil
	}
	if deployment.Status.AvailableReplicas == 0 || failing {
		messages := podContainersStatus(pods)
		if len(pods) == 0 {
			messages = []string{"no active pods owned by this deployment"}
		}
		return degradedUnavailablePod(deployment, messages), recheckAfter, nil
	}
	return degradedAsExpected(), recheckAfter, nil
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

// listDeploymentPods returns active pods claimed by this deployment's ReplicaSets.
// A Job or another deployment in the same namespace can use the same pod labels.
func listDeploymentPods(deployment *appsv1.Deployment, podsLister corev1listers.PodLister, replicaSetsLister appsv1listers.ReplicaSetLister) ([]*corev1.Pod, error) {
	selector, err := metav1.LabelSelectorAsSelector(deployment.Spec.Selector)
	if err != nil {
		return nil, err
	}

	pods, err := podsLister.Pods(deployment.Namespace).List(selector)
	if err != nil || len(pods) == 0 {
		return nil, err
	}

	replicaSets, err := replicaSetsLister.ReplicaSets(deployment.Namespace).List(selector)
	if err != nil {
		return nil, fmt.Errorf("list ReplicaSets for deployment %s/%s: %w", deployment.Namespace, deployment.Name, err)
	}

	owned := sets.New[types.UID]()
	for _, rs := range replicaSets {
		if metav1.IsControlledBy(rs, deployment) {
			owned.Insert(rs.UID)
		}
	}

	var active []*corev1.Pod
	for _, pod := range pods {
		if pod.DeletionTimestamp != nil || pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed {
			continue
		}
		if owner := metav1.GetControllerOfNoCopy(pod); owner != nil && owned.Has(owner.UID) {
			active = append(active, pod)
		}
	}

	// Keep the status message stable across informer list orderings.
	sort.Slice(active, func(i, j int) bool { return active[i].Name < active[j].Name })
	return active, nil
}

// evaluatePodsUnsafe updates the streaks with the current state of the pods. It returns
// whether any pod is failing and, if positive, the shortest time after which that may
// change without any pod event. It must be called with the tracker lock acquired.
func (t *PodFailureTracker) evaluatePodsUnsafe(deployment *appsv1.Deployment, pods []*corev1.Pod, now time.Time) (failing bool, recheckAfter time.Duration) {
	progressDeadline := time.Duration(ptr.Deref(deployment.Spec.ProgressDeadlineSeconds, 600)) * time.Second
	minReady := time.Duration(deployment.Spec.MinReadySeconds) * time.Second

	// Rebuild the streaks from the listed pods, so that pods that are gone are forgotten.
	nextStreaks := make(map[types.UID]podUnhealthyStreak)
	for _, pod := range pods {
		streak := t.streaks[pod.UID]
		podFailing, podRecheckAfter := streak.observe(pod, now, progressDeadline, minReady)
		if streak.tracked() {
			nextStreaks[pod.UID] = streak
		}
		failing = failing || podFailing
		if podRecheckAfter > 0 && (recheckAfter == 0 || podRecheckAfter < recheckAfter) {
			recheckAfter = podRecheckAfter
		}
	}
	t.streaks = nextStreaks
	return failing, recheckAfter
}

// podUnhealthyStreak tracks a period during which a pod has not been reliably Ready.
// A streak survives brief recoveries, so that a pod flapping between Ready and NotReady
// keeps a single streak and is eventually reported as failing. A pod that may have
// stayed Ready for a whole progress deadline gets a fresh start.
type podUnhealthyStreak struct {
	// start is when the pod became NotReady without having recovered for a whole
	// progress deadline since. The zero value means that the pod is not tracked.
	start time.Time
	// lastKnownUnhealthy is the latest time the pod is known to have been unhealthy:
	// the last observation of the pod being NotReady, or the start of a Ready interval
	// observed since. Observations are snapshots and can miss transitions, so the time
	// between lastKnownUnhealthy and the pod's next transition is an upper bound on how
	// long the pod could have been healthy in between.
	lastKnownUnhealthy time.Time
}

// Deadlines are exclusive, so schedule the check just after the boundary.
const recheckMargin = time.Second

func (s *podUnhealthyStreak) tracked() bool {
	return !s.start.IsZero()
}

// observe updates the streak with the current state of the pod. It returns whether the
// pod is failing and, if positive, after how long the result may change without any
// pod event, so that the caller can evaluate the pod again by then.
func (s *podUnhealthyStreak) observe(pod *corev1.Pod, now time.Time, progressDeadline, minReady time.Duration) (failing bool, recheckAfter time.Duration) {
	ready := findPodReadyCondition(pod)
	if ready == nil || ready.Status != corev1.ConditionTrue {
		// The pod is not Ready. Its current NotReady period began at the last Ready
		// condition transition, or at pod creation if that is later or the pod has
		// no Ready condition yet.
		notReadySince := pod.CreationTimestamp.Time
		if ready != nil && ready.LastTransitionTime.After(notReadySince) {
			notReadySince = ready.LastTransitionTime.Time
		}

		// If the pod could have been healthy for a whole progress deadline since it was
		// last known unhealthy, this is a new failure rather than flapping. When the pod
		// stayed NotReady since the last observation, notReadySince is before
		// lastKnownUnhealthy, so this is false.
		mayHaveRecovered := notReadySince.Sub(s.lastKnownUnhealthy) >= progressDeadline
		// The pod may report being NotReady since earlier than the tracked start.
		notReadyLonger := notReadySince.Before(s.start)
		if !s.tracked() || mayHaveRecovered || notReadyLonger {
			s.start = notReadySince
		}
		s.lastKnownUnhealthy = now
		return s.checkDeadline(now, progressDeadline)
	}

	if !s.tracked() {
		// A Ready pod that is not tracked is never failing, even while it waits for
		// MinReadySeconds, e.g. after a single missed readiness probe that no
		// observation caught.
		return false, 0
	}

	// The pod is Ready again within a tracked streak. Forget the streak if the pod has
	// stayed Ready for a whole progress deadline, or if a whole progress deadline could
	// have passed between the last time it was known unhealthy and this Ready transition.
	// Observations can miss a stable Ready interval followed by another brief failure,
	// so the pod gets the benefit of the doubt.
	readySince := ready.LastTransitionTime.Time
	readyFor := now.Sub(readySince)
	stayedReady := readyFor >= progressDeadline
	mayHaveRecovered := readySince.Sub(s.lastKnownUnhealthy) >= progressDeadline
	if stayedReady || mayHaveRecovered {
		*s = podUnhealthyStreak{}
		return false, 0
	}

	// The pod was unhealthy until this Ready interval started, so a quick relapse
	// continues the streak.
	s.lastKnownUnhealthy = readySince
	if readyFor >= minReady {
		// The pod counts as available. If it fails again, the deployment's available
		// replicas change, which triggers a new evaluation.
		return false, 0
	}

	// The pod is Ready but not available yet because of MinReadySeconds, so it is
	// failing once the streak exceeds the progress deadline. The streak can cross the
	// deadline or the pod can become available, whichever happens first. Neither
	// requires a pod event, so request an evaluation at the earlier one.
	failing, untilDeadline := s.checkDeadline(now, progressDeadline)
	untilAvailable := minReady - readyFor
	if failing {
		return true, untilAvailable
	}
	if untilDeadline >= untilAvailable {
		return false, 0
	}
	return false, untilDeadline
}

// checkDeadline returns whether the streak has exceeded the progress deadline and,
// if not, the time until it does plus recheckMargin.
func (s *podUnhealthyStreak) checkDeadline(now time.Time, progressDeadline time.Duration) (exceeded bool, untilExceeded time.Duration) {
	remaining := s.start.Add(progressDeadline).Sub(now)
	if remaining < 0 {
		return true, 0
	}
	return false, remaining + recheckMargin
}

func findPodReadyCondition(pod *corev1.Pod) *corev1.PodCondition {
	for i := range pod.Status.Conditions {
		if pod.Status.Conditions[i].Type == corev1.PodReady {
			return &pod.Status.Conditions[i]
		}
	}
	return nil
}
