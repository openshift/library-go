package deployment

import (
	"fmt"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	corev1listers "k8s.io/client-go/listers/core/v1"
	"k8s.io/utils/ptr"

	operatorv1 "github.com/openshift/api/operator/v1"
)

// DeploymentDegradedCondition computes an operator Degraded condition from the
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
// A non-nil error means that pod details could not be fully retrieved. The returned
// condition is still valid and the caller is expected to surface the error.
func DeploymentDegradedCondition(deployment *appsv1.Deployment, podsLister corev1listers.PodLister, now time.Time) (operatorv1.OperatorCondition, error) {
	desiredReplicas := ptr.Deref(deployment.Spec.Replicas, 1)
	timedOutMessage, timedOut := HasDeploymentTimedOutProgressing(deployment.Status)

	switch {
	case timedOut:
		return operatorv1.OperatorCondition{
			Type:    operatorv1.OperatorStatusTypeDegraded,
			Status:  operatorv1.ConditionTrue,
			Reason:  "ProgressDeadlineExceeded",
			Message: fmt.Sprintf("deployment/%s.%s has timed out progressing: %s", deployment.Name, deployment.Namespace, timedOutMessage),
		}, nil

	// Degraded is only evaluated once the deployment is done progressing.
	// Scaling a completed deployment keeps it in this state, so scale-ups land here too.
	// A rollout in flight is reported via Progressing.
	case HasDeploymentProgressed(deployment.Status) && deployment.Status.AvailableReplicas < desiredReplicas:
		return unavailableReplicasCondition(deployment, podsLister, now)

	default:
		return degradedAsExpected(), nil
	}
}

// unavailableReplicasCondition computes the Degraded condition for a deployment that
// is done progressing but has fewer available replicas than desired. Such a deployment
// is degraded only when no replica is available or when some pods are failing.
func unavailableReplicasCondition(deployment *appsv1.Deployment, podsLister corev1listers.PodLister, now time.Time) (operatorv1.OperatorCondition, error) {
	// The pods are listed once and shared by the failure check and the message
	// so that both look at the same set of pods.
	pods, selector, err := listDeploymentPods(deployment, podsLister)
	if err != nil {
		if deployment.Status.AvailableReplicas != 0 {
			return degradedAsExpected(), err
		}
		return degradedUnavailablePod(deployment, nil), err
	}

	if deployment.Status.AvailableReplicas != 0 && !hasFailingPods(deployment, pods, now) {
		return degradedAsExpected(), nil
	}
	return degradedUnavailablePod(deployment, podContainersStatus(pods, selector)), nil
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
// replaces them. A remaining pod is failing if it has been continuously not Ready
// for longer than the deployment's ProgressDeadlineSeconds (counted from pod creation
// or from the last Ready condition transition, whichever is later), or if its Ready
// condition is flapping, i.e. the pod is Ready but has not stayed Ready for
// MinReadySeconds well after ProgressDeadlineSeconds + MinReadySeconds since creation.
func HasFailingPods(deployment *appsv1.Deployment, podsLister corev1listers.PodLister, now time.Time) (bool, error) {
	pods, _, err := listDeploymentPods(deployment, podsLister)
	if err != nil {
		return false, err
	}
	return hasFailingPods(deployment, pods, now), nil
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

func hasFailingPods(deployment *appsv1.Deployment, pods []*corev1.Pod, now time.Time) bool {
	progressDeadline := time.Duration(ptr.Deref(deployment.Spec.ProgressDeadlineSeconds, 600)) * time.Second
	minReady := time.Duration(deployment.Spec.MinReadySeconds) * time.Second

	for _, pod := range pods {
		if isPodFailing(pod, progressDeadline, minReady, now) {
			return true
		}
	}
	return false
}

// isPodFailing implements the per-pod check of HasFailingPods.
func isPodFailing(pod *corev1.Pod, progressDeadline, minReady time.Duration, now time.Time) bool {
	if pod.DeletionTimestamp != nil {
		return false
	}
	if pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed {
		return false
	}

	age := now.Sub(pod.CreationTimestamp.Time)
	readyCond := findPodReadyCondition(pod)

	if readyCond == nil || readyCond.Status != corev1.ConditionTrue {
		// A pod that was Ready before gets the full deadline to recover,
		// e.g. after a container restart, instead of failing immediately.
		notReadySince := pod.CreationTimestamp.Time
		if readyCond != nil && readyCond.LastTransitionTime.After(notReadySince) {
			notReadySince = readyCond.LastTransitionTime.Time
		}
		return now.Sub(notReadySince) > progressDeadline
	}

	// The pod is Ready, but its Ready condition transitioned too recently to count
	// as available (it hasn't stayed continuously Ready for MinReadySeconds).
	// This is only considered after ProgressDeadlineSeconds + MinReadySeconds
	// so that pods that are just starting are not flagged.
	readyFor := now.Sub(readyCond.LastTransitionTime.Time)
	return minReady > 0 && age > progressDeadline+minReady && readyFor < minReady
}

func findPodReadyCondition(pod *corev1.Pod) *corev1.PodCondition {
	for i := range pod.Status.Conditions {
		if pod.Status.Conditions[i].Type == corev1.PodReady {
			return &pod.Status.Conditions[i]
		}
	}
	return nil
}
