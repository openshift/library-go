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
	pods map[types.UID]podUnhealthyStreak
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

	missing := deployment.Status.AvailableReplicas < ptr.Deref(deployment.Spec.Replicas, 1)
	if missing {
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
	if !missing && len(t.pods) == 0 {
		return degradedAsExpected(), 0, nil
	}

	pods, err := listDeploymentPods(deployment, podsLister, replicaSetsLister)
	if err != nil {
		if missing && deployment.Status.AvailableReplicas == 0 {
			return degradedUnavailablePod(deployment, nil), 0, err
		}
		return degradedAsExpected(), 0, err
	}

	failing, recheck := t.evaluatePodsUnsafe(deployment, pods, now)
	// When no pods are missing, we still need to return after evaluatePods for its side effects.
	if !missing {
		return degradedAsExpected(), 0, nil
	}
	if deployment.Status.AvailableReplicas == 0 || failing {
		messages := podContainersStatus(pods)
		if len(pods) == 0 {
			messages = []string{"no active pods owned by this deployment"}
		}
		return degradedUnavailablePod(deployment, messages), recheck, nil
	}
	return degradedAsExpected(), recheck, nil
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

// evaluatePodsUnsafe must be called with the tracker lock acquired.
func (t *PodFailureTracker) evaluatePodsUnsafe(deployment *appsv1.Deployment, pods []*corev1.Pod, now time.Time) (failing bool, recheck time.Duration) {
	deadline := time.Duration(ptr.Deref(deployment.Spec.ProgressDeadlineSeconds, 600)) * time.Second
	minReady := time.Duration(deployment.Spec.MinReadySeconds) * time.Second
	next := make(map[types.UID]podUnhealthyStreak)
	for _, pod := range pods {
		streak := t.pods[pod.UID]
		podFailing, after := streak.observe(pod, now, deadline, minReady)
		if !streak.since.IsZero() {
			next[pod.UID] = streak
		}
		failing = failing || podFailing
		if after > 0 && (recheck == 0 || after < recheck) {
			recheck = after
		}
	}
	t.pods = next
	return failing, recheck
}

type podUnhealthyStreak struct {
	since time.Time
	// earliestReady is the start of the last observed Ready interval, or the
	// last NotReady observation if we missed the transition to Ready.
	earliestReady time.Time
}

// Deadlines are exclusive, so schedule the check just after the boundary.
const recheckMargin = time.Second

func (s *podUnhealthyStreak) observe(pod *corev1.Pod, now time.Time, deadline, minReady time.Duration) (bool, time.Duration) {
	ready := findPodReadyCondition(pod)
	if ready == nil || ready.Status != corev1.ConditionTrue {
		transition := pod.CreationTimestamp.Time
		if ready != nil && ready.LastTransitionTime.After(transition) {
			transition = ready.LastTransitionTime.Time
		}
		// With no observed Ready transition, the gap between NotReady
		// observations bounds how long a recovery could have lasted.
		if s.since.IsZero() || transition.Sub(s.earliestReady) >= deadline || transition.Before(s.since) {
			s.since = transition
		}
		s.earliestReady = now
		return s.atDeadline(now, deadline)
	}

	if s.since.IsZero() {
		// Even an old pod can recover from a single missed readiness probe.
		return false, 0
	}

	// Informer updates can coalesce. If an entire stable interval could have
	// elapsed before this new Ready transition, give the pod a fresh start.
	readySince := ready.LastTransitionTime.Time
	readyFor := now.Sub(readySince)
	if readyFor >= deadline || readySince.Sub(s.earliestReady) >= deadline {
		*s = podUnhealthyStreak{}
		return false, 0
	}

	s.earliestReady = readySince
	if readyFor >= minReady {
		return false, 0
	}

	// The streak can cross its deadline or the pod can become available,
	// whichever happens first. Neither transition requires a pod event.
	failing, after := s.atDeadline(now, deadline)
	untilAvailable := minReady - readyFor
	if failing {
		return true, untilAvailable
	}
	if after >= untilAvailable {
		return false, 0
	}
	return false, after
}

func (s *podUnhealthyStreak) atDeadline(now time.Time, deadline time.Duration) (bool, time.Duration) {
	remaining := s.since.Add(deadline).Sub(now)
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
