package workload

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/labels"
	appsv1listers "k8s.io/client-go/listers/apps/v1"
	corev1listers "k8s.io/client-go/listers/core/v1"
	"k8s.io/client-go/tools/cache"
	clocktesting "k8s.io/utils/clock/testing"
	"k8s.io/utils/ptr"

	operatorv1 "github.com/openshift/api/operator/v1"
	applyoperatorv1 "github.com/openshift/client-go/operator/applyconfigurations/operator/v1"
	"github.com/openshift/library-go/pkg/controller/factory"
	"github.com/openshift/library-go/pkg/operator/events"
	"github.com/openshift/library-go/pkg/operator/v1helpers"
	appsv1 "k8s.io/api/apps/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/diff"
)

const (
	defaultControllerName = ""
)

var _ Delegate = &testDelegate{}

type testDelegate struct {
	// for preconditions
	preconditionReady bool
	preconditionErr   error

	// for Sync
	syncWorkload            *appsv1.Deployment
	syncIsAtHighestRevision bool
	syncErrrors             []error
}

func (d *testDelegate) WorkloadDeleted(_ context.Context) (bool, string, error) {
	return false, "", nil
}

func (d *testDelegate) PreconditionFulfilled(_ context.Context) (bool, error) {
	return d.preconditionReady, d.preconditionErr
}

func (d *testDelegate) Sync(_ context.Context, _ factory.SyncContext) (*appsv1.Deployment, bool, []error) {
	return d.syncWorkload, d.syncIsAtHighestRevision, d.syncErrrors
}

func TestUpdateOperatorStatus(t *testing.T) {
	scenarios := []struct {
		name string

		workload                        *appsv1.Deployment
		pods                            []*corev1.Pod
		operatorConfigAtHighestRevision bool
		operatorPreconditionsNotReady   bool
		preconditionError               error
		errors                          []error
		podListErr                      error
		previousConditions              []operatorv1.OperatorCondition

		validateOperatorStatus func(*operatorv1.OperatorStatus) error
	}{
		{
			name: "scenario: no workload, no errors thus we are degraded and we are progressing",
			validateOperatorStatus: func(actualStatus *operatorv1.OperatorStatus) error {
				expectedConditions := []operatorv1.OperatorCondition{
					{
						Type:    fmt.Sprintf("%sDeployment%s", defaultControllerName, operatorv1.OperatorStatusTypeAvailable),
						Status:  operatorv1.ConditionFalse,
						Reason:  "NoDeployment",
						Message: "deployment for namespace : could not be retrieved",
					},
					{
						Type:    fmt.Sprintf("%sWorkloadDegraded", defaultControllerName),
						Status:  operatorv1.ConditionTrue,
						Reason:  "NoDeployment",
						Message: "deployment for namespace : could not be retrieved",
					},
					{
						Type:    fmt.Sprintf("%sDeploymentDegraded", defaultControllerName),
						Status:  operatorv1.ConditionTrue,
						Reason:  "NoDeployment",
						Message: "deployment for namespace : could not be retrieved",
					},

					{
						Type:    fmt.Sprintf("%sDeployment%s", defaultControllerName, operatorv1.OperatorStatusTypeProgressing),
						Status:  operatorv1.ConditionTrue,
						Reason:  "NoDeployment",
						Message: "deployment for namespace : could not be retrieved",
					},
				}
				return areConditionsEqual(expectedConditions, actualStatus.Conditions)
			},
		},
		{
			name:   "scenario: no workload but errors thus we are degraded and we are progressing",
			errors: []error{fmt.Errorf("nasty error")},
			validateOperatorStatus: func(actualStatus *operatorv1.OperatorStatus) error {
				expectedConditions := []operatorv1.OperatorCondition{
					{
						Type:    fmt.Sprintf("%sDeployment%s", defaultControllerName, operatorv1.OperatorStatusTypeAvailable),
						Status:  operatorv1.ConditionFalse,
						Reason:  "NoDeployment",
						Message: "deployment for namespace : could not be retrieved",
					},
					{
						Type:    fmt.Sprintf("%sWorkloadDegraded", defaultControllerName),
						Status:  operatorv1.ConditionTrue,
						Message: "nasty error",
						Reason:  "SyncError",
					},
					{
						Type:    fmt.Sprintf("%sDeploymentDegraded", defaultControllerName),
						Status:  operatorv1.ConditionTrue,
						Reason:  "NoDeployment",
						Message: "deployment for namespace : could not be retrieved",
					},

					{
						Type:    fmt.Sprintf("%sDeployment%s", defaultControllerName, operatorv1.OperatorStatusTypeProgressing),
						Status:  operatorv1.ConditionTrue,
						Reason:  "NoDeployment",
						Message: "deployment for namespace : could not be retrieved",
					},
				}
				return areConditionsEqual(expectedConditions, actualStatus.Conditions)
			},
		},
		{
			name: "scenario: unavailable workload with progress deadline exceeded",
			workload: &appsv1.Deployment{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "apiserver",
					Namespace: "openshift-apiserver",
				},
				Spec: appsv1.DeploymentSpec{
					Replicas: ptr.To[int32](3),
					Selector: testSelector(),
				},
				Status: appsv1.DeploymentStatus{
					AvailableReplicas: 0,
					Conditions: []appsv1.DeploymentCondition{
						{Type: appsv1.DeploymentProgressing, Status: corev1.ConditionFalse, LastUpdateTime: metav1.Now(), LastTransitionTime: metav1.Now(), Reason: "ProgressDeadlineExceeded", Message: "timed out"},
					},
				},
			},
			pods: []*corev1.Pod{
				{
					ObjectMeta: metav1.ObjectMeta{Labels: testPodLabels(), Name: "apiserver", Namespace: "openshift-apiserver"},
					Status: corev1.PodStatus{
						Phase: corev1.PodPending,
						ContainerStatuses: []corev1.ContainerStatus{
							{
								Name:  "test",
								Ready: false,
								State: corev1.ContainerState{
									Waiting: &corev1.ContainerStateWaiting{
										Reason:  "ImagePull",
										Message: "slow registry",
									},
								},
							},
						},
					},
				},
			},
			validateOperatorStatus: func(actualStatus *operatorv1.OperatorStatus) error {
				expectedConditions := []operatorv1.OperatorCondition{
					{
						Type:    fmt.Sprintf("%sDeployment%s", defaultControllerName, operatorv1.OperatorStatusTypeAvailable),
						Status:  operatorv1.ConditionFalse,
						Reason:  "NoPod",
						Message: "no apiserver.openshift-apiserver pods available on any node",
					},
					{
						Type:   fmt.Sprintf("%sWorkloadDegraded", defaultControllerName),
						Status: operatorv1.ConditionFalse,
					},
					{
						Type:    fmt.Sprintf("%sDeploymentDegraded", defaultControllerName),
						Status:  operatorv1.ConditionTrue,
						Reason:  "ProgressDeadlineExceeded",
						Message: "deployment/apiserver.openshift-apiserver has timed out progressing: timed out",
					},
					{
						Type:    fmt.Sprintf("%sDeployment%s", defaultControllerName, operatorv1.OperatorStatusTypeProgressing),
						Status:  operatorv1.ConditionFalse,
						Reason:  "ProgressDeadlineExceeded",
						Message: "deployment/apiserver.openshift-apiserver has timed out progressing: timed out",
					},
				}
				return areConditionsEqual(expectedConditions, actualStatus.Conditions)
			},
		},
		{
			name: "scenario: unavailable workload progressing normally",
			workload: &appsv1.Deployment{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "apiserver",
					Namespace: "openshift-apiserver",
				},
				Spec: appsv1.DeploymentSpec{
					Replicas: ptr.To[int32](3),
					Selector: testSelector(),
				},
				Status: appsv1.DeploymentStatus{
					AvailableReplicas: 0,
					Conditions: []appsv1.DeploymentCondition{
						{Type: appsv1.DeploymentProgressing, Status: corev1.ConditionTrue, LastUpdateTime: metav1.Now(), LastTransitionTime: metav1.Now(), Reason: "ReplicaSetUpdated", Message: "progressing"},
					},
				},
			},
			pods: []*corev1.Pod{
				{
					ObjectMeta: metav1.ObjectMeta{Labels: testPodLabels(), Name: "apiserver", Namespace: "openshift-apiserver"},
					Status: corev1.PodStatus{
						Phase: corev1.PodPending,
						ContainerStatuses: []corev1.ContainerStatus{
							{
								Name:  "test",
								Ready: false,
								State: corev1.ContainerState{
									Waiting: &corev1.ContainerStateWaiting{
										Reason: "ContainerCreating",
									},
								},
							},
						},
					},
				},
			},
			validateOperatorStatus: func(actualStatus *operatorv1.OperatorStatus) error {
				expectedConditions := []operatorv1.OperatorCondition{
					{
						Type:    fmt.Sprintf("%sDeployment%s", defaultControllerName, operatorv1.OperatorStatusTypeAvailable),
						Status:  operatorv1.ConditionFalse,
						Reason:  "NoPod",
						Message: "no apiserver.openshift-apiserver pods available on any node",
					},
					{
						Type:   fmt.Sprintf("%sWorkloadDegraded", defaultControllerName),
						Status: operatorv1.ConditionFalse,
					},
					{
						Type:   fmt.Sprintf("%sDeploymentDegraded", defaultControllerName),
						Status: operatorv1.ConditionFalse,
						Reason: "AsExpected",
					},
					{
						Type:    fmt.Sprintf("%sDeployment%s", defaultControllerName, operatorv1.OperatorStatusTypeProgressing),
						Status:  operatorv1.ConditionTrue,
						Reason:  "PodsUpdating",
						Message: "deployment/apiserver.openshift-apiserver: 0/3 pods have been updated to the latest revision and 0/3 pods are available",
					},
				}
				return areConditionsEqual(expectedConditions, actualStatus.Conditions)
			},
		},
		{
			name: "scenario: we have a complete workload and no errors thus we are available",
			workload: &appsv1.Deployment{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "apiserver",
					Namespace: "openshift-apiserver",
				},
				Spec: appsv1.DeploymentSpec{
					Replicas: ptr.To[int32](3),
					Selector: testSelector(),
				},
				Status: appsv1.DeploymentStatus{
					AvailableReplicas: 3,
					UpdatedReplicas:   3,
					Conditions: []appsv1.DeploymentCondition{
						{Type: appsv1.DeploymentProgressing, Status: corev1.ConditionTrue, LastUpdateTime: metav1.Now(), LastTransitionTime: metav1.Now(), Reason: "NewReplicaSetAvailable", Message: "has successfully progressed"},
					},
				},
			},
			validateOperatorStatus: func(actualStatus *operatorv1.OperatorStatus) error {
				expectedConditions := []operatorv1.OperatorCondition{
					{
						Type:    fmt.Sprintf("%sDeployment%s", defaultControllerName, operatorv1.OperatorStatusTypeAvailable),
						Status:  operatorv1.ConditionTrue,
						Reason:  "AsExpected",
						Message: "",
					},
					{
						Type:   fmt.Sprintf("%sWorkloadDegraded", defaultControllerName),
						Status: operatorv1.ConditionFalse,
					},
					{
						Type:    fmt.Sprintf("%sDeploymentDegraded", defaultControllerName),
						Status:  operatorv1.ConditionFalse,
						Reason:  "AsExpected",
						Message: "",
					},
					{
						Type:    fmt.Sprintf("%sDeployment%s", defaultControllerName, operatorv1.OperatorStatusTypeProgressing),
						Status:  operatorv1.ConditionFalse,
						Reason:  "AsExpected",
						Message: "",
					},
				}
				return areConditionsEqual(expectedConditions, actualStatus.Conditions)
			},
		},
		{
			name: "scenario: generation mismatch does not trigger progressing",
			workload: &appsv1.Deployment{
				ObjectMeta: metav1.ObjectMeta{
					Name:       "apiserver",
					Namespace:  "openshift-apiserver",
					Generation: 100,
				},
				Spec: appsv1.DeploymentSpec{
					Replicas: ptr.To[int32](3),
					Selector: testSelector(),
				},
				Status: appsv1.DeploymentStatus{
					Replicas:           3,
					ReadyReplicas:      3,
					AvailableReplicas:  3,
					UpdatedReplicas:    3,
					ObservedGeneration: 99,
					Conditions: []appsv1.DeploymentCondition{
						{Type: appsv1.DeploymentProgressing, Status: corev1.ConditionTrue, LastUpdateTime: metav1.Now(), LastTransitionTime: metav1.Now(), Reason: "NewReplicaSetAvailable", Message: "has successfully progressed"},
					},
				},
			},
			validateOperatorStatus: func(actualStatus *operatorv1.OperatorStatus) error {
				expectedConditions := []operatorv1.OperatorCondition{
					{
						Type:    fmt.Sprintf("%sDeployment%s", defaultControllerName, operatorv1.OperatorStatusTypeAvailable),
						Status:  operatorv1.ConditionTrue,
						Reason:  "AsExpected",
						Message: "",
					},
					{
						Type:   fmt.Sprintf("%sWorkloadDegraded", defaultControllerName),
						Status: operatorv1.ConditionFalse,
					},
					{
						Type:    fmt.Sprintf("%sDeploymentDegraded", defaultControllerName),
						Status:  operatorv1.ConditionFalse,
						Reason:  "AsExpected",
						Message: "",
					},
					{
						Type:    fmt.Sprintf("%sDeployment%s", defaultControllerName, operatorv1.OperatorStatusTypeProgressing),
						Status:  operatorv1.ConditionFalse,
						Reason:  "AsExpected",
						Message: "",
					},
				}
				return areConditionsEqual(expectedConditions, actualStatus.Conditions)
			},
		},
		{
			name:                          "preconditions not fulfilled",
			operatorPreconditionsNotReady: true,
			validateOperatorStatus: func(actualStatus *operatorv1.OperatorStatus) error {
				expectedConditions := []operatorv1.OperatorCondition{
					{
						Type:    fmt.Sprintf("%sDeployment%s", defaultControllerName, operatorv1.OperatorStatusTypeAvailable),
						Status:  operatorv1.ConditionFalse,
						Reason:  "PreconditionNotFulfilled",
						Message: "",
					},
					{
						Type:    fmt.Sprintf("%sDeploymentDegraded", defaultControllerName),
						Status:  operatorv1.ConditionTrue,
						Reason:  "PreconditionNotFulfilled",
						Message: "the operator didn't specify what preconditions are missing",
					},
					{
						Type:    fmt.Sprintf("%sDeployment%s", defaultControllerName, operatorv1.OperatorStatusTypeProgressing),
						Status:  operatorv1.ConditionFalse,
						Reason:  "PreconditionNotFulfilled",
						Message: "",
					},
					{
						Type:    fmt.Sprintf("%sWorkloadDegraded", defaultControllerName),
						Status:  operatorv1.ConditionTrue,
						Reason:  "PreconditionNotFulfilled",
						Message: "the operator didn't specify what preconditions are missing",
					},
				}
				return areConditionsEqual(expectedConditions, actualStatus.Conditions)
			},
		},
		{
			name:                          "the deployment is progressing to rollout pods, but not all replicas have been updated yet",
			operatorPreconditionsNotReady: false,
			workload: &appsv1.Deployment{
				ObjectMeta: metav1.ObjectMeta{
					Name:       "apiserver",
					Namespace:  "openshift-apiserver",
					Generation: 2,
				},
				Spec: appsv1.DeploymentSpec{
					Replicas: ptr.To[int32](3),
					Selector: testSelector(),
				},
				Status: appsv1.DeploymentStatus{
					ReadyReplicas:      2,
					AvailableReplicas:  2,
					UpdatedReplicas:    1,
					ObservedGeneration: 2,
					Conditions: []appsv1.DeploymentCondition{
						{Type: appsv1.DeploymentProgressing, Status: corev1.ConditionTrue, LastUpdateTime: metav1.Now(), LastTransitionTime: metav1.Now(), Reason: "ReplicaSetUpdated", Message: "progressing"},
					},
				},
			},
			validateOperatorStatus: func(actualStatus *operatorv1.OperatorStatus) error {
				expectedConditions := []operatorv1.OperatorCondition{
					{
						Type:    fmt.Sprintf("%sDeployment%s", defaultControllerName, operatorv1.OperatorStatusTypeAvailable),
						Status:  operatorv1.ConditionTrue,
						Reason:  "AsExpected",
						Message: "",
					},
					{
						Type:   fmt.Sprintf("%sWorkloadDegraded", defaultControllerName),
						Status: operatorv1.ConditionFalse,
					},
					{
						Type:    fmt.Sprintf("%sDeploymentDegraded", defaultControllerName),
						Status:  operatorv1.ConditionFalse,
						Reason:  "AsExpected",
						Message: "",
					},
					{
						Type:    fmt.Sprintf("%sDeployment%s", defaultControllerName, operatorv1.OperatorStatusTypeProgressing),
						Status:  operatorv1.ConditionTrue,
						Reason:  "PodsUpdating",
						Message: "deployment/apiserver.openshift-apiserver: 1/3 pods have been updated to the latest revision and 2/3 pods are available",
					},
				}
				return areConditionsEqual(expectedConditions, actualStatus.Conditions)
			},
		},
		{
			name: "scenario: all pods updated but not all available yet",
			workload: &appsv1.Deployment{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "apiserver",
					Namespace: "openshift-apiserver",
				},
				Spec: appsv1.DeploymentSpec{
					Replicas: ptr.To[int32](3),
					Selector: testSelector(),
				},
				Status: appsv1.DeploymentStatus{
					AvailableReplicas: 2,
					ReadyReplicas:     2,
					UpdatedReplicas:   3,
					Conditions: []appsv1.DeploymentCondition{
						{Type: appsv1.DeploymentProgressing, Status: corev1.ConditionTrue, LastUpdateTime: metav1.Now(), LastTransitionTime: metav1.Now(), Reason: "ReplicaSetUpdated", Message: "progressing"},
					},
				},
			},
			validateOperatorStatus: func(actualStatus *operatorv1.OperatorStatus) error {
				expectedConditions := []operatorv1.OperatorCondition{
					{
						Type:    fmt.Sprintf("%sDeployment%s", defaultControllerName, operatorv1.OperatorStatusTypeAvailable),
						Status:  operatorv1.ConditionTrue,
						Reason:  "AsExpected",
						Message: "",
					},
					{
						Type:   fmt.Sprintf("%sWorkloadDegraded", defaultControllerName),
						Status: operatorv1.ConditionFalse,
					},
					{
						Type:    fmt.Sprintf("%sDeploymentDegraded", defaultControllerName),
						Status:  operatorv1.ConditionFalse,
						Reason:  "AsExpected",
						Message: "",
					},
					{
						Type:    fmt.Sprintf("%sDeployment%s", defaultControllerName, operatorv1.OperatorStatusTypeProgressing),
						Status:  operatorv1.ConditionTrue,
						Reason:  "PodsUpdating",
						Message: "deployment/apiserver.openshift-apiserver: 3/3 pods have been updated to the latest revision and 2/3 pods are available",
					},
				}
				return areConditionsEqual(expectedConditions, actualStatus.Conditions)
			},
		},
		{
			name: "scenario: available workload with progress deadline exceeded",
			workload: &appsv1.Deployment{
				ObjectMeta: metav1.ObjectMeta{
					Name:       "apiserver",
					Namespace:  "openshift-apiserver",
					Generation: 2,
				},
				Spec: appsv1.DeploymentSpec{
					Replicas: ptr.To[int32](3),
					Selector: testSelector(),
				},
				Status: appsv1.DeploymentStatus{
					AvailableReplicas:  2,
					UpdatedReplicas:    1,
					ObservedGeneration: 2,
					Conditions: []appsv1.DeploymentCondition{
						{
							Type:               appsv1.DeploymentProgressing,
							Status:             corev1.ConditionFalse,
							Reason:             "ProgressDeadlineExceeded",
							Message:            "deployment has timed out",
							LastUpdateTime:     metav1.Now(),
							LastTransitionTime: metav1.Now(),
						},
					},
				},
			},
			validateOperatorStatus: func(actualStatus *operatorv1.OperatorStatus) error {
				expectedConditions := []operatorv1.OperatorCondition{
					{
						Type:   fmt.Sprintf("%sDeployment%s", defaultControllerName, operatorv1.OperatorStatusTypeAvailable),
						Status: operatorv1.ConditionTrue,
						Reason: "AsExpected",
					},
					{
						Type:   fmt.Sprintf("%sWorkloadDegraded", defaultControllerName),
						Status: operatorv1.ConditionFalse,
					},
					{
						Type:    fmt.Sprintf("%sDeploymentDegraded", defaultControllerName),
						Status:  operatorv1.ConditionTrue,
						Reason:  "ProgressDeadlineExceeded",
						Message: "deployment/apiserver.openshift-apiserver has timed out progressing: deployment has timed out",
					},
					{
						Type:    fmt.Sprintf("%sDeployment%s", defaultControllerName, operatorv1.OperatorStatusTypeProgressing),
						Status:  operatorv1.ConditionFalse,
						Reason:  "ProgressDeadlineExceeded",
						Message: "deployment/apiserver.openshift-apiserver has timed out progressing: deployment has timed out",
					},
				}
				return areConditionsEqual(expectedConditions, actualStatus.Conditions)
			},
		},
		{
			name: "scenario: workload rollout with maxSurge (4 of 3 replicas available)",
			workload: &appsv1.Deployment{
				ObjectMeta: metav1.ObjectMeta{
					Name:       "apiserver",
					Namespace:  "openshift-apiserver",
					Generation: 5,
				},
				Spec: appsv1.DeploymentSpec{
					Replicas: ptr.To[int32](3),
					Selector: testSelector(),
				},
				Status: appsv1.DeploymentStatus{
					Replicas:           4,
					AvailableReplicas:  4,
					UpdatedReplicas:    2,
					ObservedGeneration: 5,
					Conditions: []appsv1.DeploymentCondition{
						{Type: appsv1.DeploymentProgressing, Status: corev1.ConditionTrue, LastUpdateTime: metav1.Now(), LastTransitionTime: metav1.Now(), Reason: "ReplicaSetUpdated", Message: "progressing"},
					},
				},
			},
			validateOperatorStatus: func(actualStatus *operatorv1.OperatorStatus) error {
				expectedConditions := []operatorv1.OperatorCondition{
					{
						Type:    fmt.Sprintf("%sDeployment%s", defaultControllerName, operatorv1.OperatorStatusTypeAvailable),
						Status:  operatorv1.ConditionTrue,
						Reason:  "AsExpected",
						Message: "",
					},
					{
						Type:   fmt.Sprintf("%sWorkloadDegraded", defaultControllerName),
						Status: operatorv1.ConditionFalse,
					},
					{
						Type:    fmt.Sprintf("%sDeploymentDegraded", defaultControllerName),
						Status:  operatorv1.ConditionFalse,
						Reason:  "AsExpected",
						Message: "",
					},
					{
						Type:    fmt.Sprintf("%sDeployment%s", defaultControllerName, operatorv1.OperatorStatusTypeProgressing),
						Status:  operatorv1.ConditionTrue,
						Reason:  "PodsUpdating",
						Message: "deployment/apiserver.openshift-apiserver: 2/3 pods have been updated to the latest revision and 4/3 pods are available",
					},
				}
				return areConditionsEqual(expectedConditions, actualStatus.Conditions)
			},
		},
		{
			// Old RS pods still cover all desired replicas while the new RS is stuck.
			// The rollout is stuck past its progress deadline, so the workload is
			// reported Degraded even though all replicas are available.
			name: "scenario: progress deadline exceeded, old RS pods still covering all replicas",
			workload: &appsv1.Deployment{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "apiserver",
					Namespace: "openshift-apiserver",
				},
				Spec: appsv1.DeploymentSpec{
					Replicas: ptr.To[int32](3),
					Selector: testSelector(),
				},
				Status: appsv1.DeploymentStatus{
					AvailableReplicas: 3,
					UpdatedReplicas:   1,
					Conditions: []appsv1.DeploymentCondition{
						{Type: appsv1.DeploymentProgressing, Status: corev1.ConditionFalse, LastUpdateTime: metav1.Now(), LastTransitionTime: metav1.Now(), Reason: "ProgressDeadlineExceeded", Message: "deployment has timed out"},
					},
				},
			},
			validateOperatorStatus: func(actualStatus *operatorv1.OperatorStatus) error {
				expectedConditions := []operatorv1.OperatorCondition{
					{
						Type:   fmt.Sprintf("%sDeployment%s", defaultControllerName, operatorv1.OperatorStatusTypeAvailable),
						Status: operatorv1.ConditionTrue,
						Reason: "AsExpected",
					},
					{
						Type:   fmt.Sprintf("%sWorkloadDegraded", defaultControllerName),
						Status: operatorv1.ConditionFalse,
					},
					{
						Type:    fmt.Sprintf("%sDeploymentDegraded", defaultControllerName),
						Status:  operatorv1.ConditionTrue,
						Reason:  "ProgressDeadlineExceeded",
						Message: "deployment/apiserver.openshift-apiserver has timed out progressing: deployment has timed out",
					},
					{
						Type:    fmt.Sprintf("%sDeployment%s", defaultControllerName, operatorv1.OperatorStatusTypeProgressing),
						Status:  operatorv1.ConditionFalse,
						Reason:  "ProgressDeadlineExceeded",
						Message: "deployment/apiserver.openshift-apiserver has timed out progressing: deployment has timed out",
					},
				}
				return areConditionsEqual(expectedConditions, actualStatus.Conditions)
			},
		},
		{
			name: "scenario: unavailable workload that previously progressed successfully",
			workload: &appsv1.Deployment{
				ObjectMeta: metav1.ObjectMeta{
					Name:       "apiserver",
					Namespace:  "openshift-apiserver",
					Generation: 5,
				},
				Spec: appsv1.DeploymentSpec{
					Replicas: ptr.To[int32](3),
					Selector: testSelector(),
				},
				Status: appsv1.DeploymentStatus{
					AvailableReplicas:  0,
					UpdatedReplicas:    3,
					ObservedGeneration: 5,
					Conditions: []appsv1.DeploymentCondition{
						{Type: appsv1.DeploymentProgressing, Status: corev1.ConditionTrue, LastUpdateTime: metav1.Now(), LastTransitionTime: metav1.Now(), Reason: "NewReplicaSetAvailable", Message: "has successfully progressed"},
					},
				},
			},
			pods: []*corev1.Pod{
				{
					ObjectMeta: metav1.ObjectMeta{Labels: testPodLabels(), Name: "apiserver-1", Namespace: "openshift-apiserver", CreationTimestamp: metav1.NewTime(time.Now().Add(-20 * time.Minute))},
					Status: corev1.PodStatus{
						Phase: corev1.PodRunning,
						Conditions: []corev1.PodCondition{
							{Type: corev1.PodReady, Status: corev1.ConditionFalse},
						},
						ContainerStatuses: []corev1.ContainerStatus{
							{Name: "apiserver", Ready: false, RestartCount: 8},
						},
					},
				},
			},
			validateOperatorStatus: func(actualStatus *operatorv1.OperatorStatus) error {
				expectedConditions := []operatorv1.OperatorCondition{
					{
						Type:    fmt.Sprintf("%sDeployment%s", defaultControllerName, operatorv1.OperatorStatusTypeAvailable),
						Status:  operatorv1.ConditionFalse,
						Reason:  "NoPod",
						Message: "no apiserver.openshift-apiserver pods available on any node",
					},
					{
						Type:   fmt.Sprintf("%sWorkloadDegraded", defaultControllerName),
						Status: operatorv1.ConditionFalse,
					},
					{
						Type:    fmt.Sprintf("%sDeploymentDegraded", defaultControllerName),
						Status:  operatorv1.ConditionTrue,
						Reason:  "UnavailablePod",
						Message: "3 of 3 requested instances are unavailable for apiserver.openshift-apiserver (container is crashlooping in apiserver-1 pod)",
					},
					{
						Type:   fmt.Sprintf("%sDeployment%s", defaultControllerName, operatorv1.OperatorStatusTypeProgressing),
						Status: operatorv1.ConditionFalse,
						Reason: "AsExpected",
					},
				}
				return areConditionsEqual(expectedConditions, actualStatus.Conditions)
			},
		},
		{
			name: "scenario: partially available workload with failing pod",
			workload: &appsv1.Deployment{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "apiserver",
					Namespace: "openshift-apiserver",
				},
				Spec: appsv1.DeploymentSpec{
					Replicas: ptr.To[int32](3),
					Selector: testSelector(),
				},
				Status: appsv1.DeploymentStatus{
					AvailableReplicas: 2,
					UpdatedReplicas:   3,
					Conditions: []appsv1.DeploymentCondition{
						{Type: appsv1.DeploymentProgressing, Status: corev1.ConditionTrue, LastUpdateTime: metav1.Now(), LastTransitionTime: metav1.Now(), Reason: "NewReplicaSetAvailable", Message: "has successfully progressed"},
					},
				},
			},
			pods: []*corev1.Pod{
				{
					ObjectMeta: metav1.ObjectMeta{Labels: testPodLabels(), Name: "apiserver-ready", Namespace: "openshift-apiserver", CreationTimestamp: metav1.NewTime(time.Now().Add(-20 * time.Minute))},
					Status: corev1.PodStatus{
						Phase: corev1.PodRunning,
						Conditions: []corev1.PodCondition{
							{Type: corev1.PodReady, Status: corev1.ConditionTrue},
						},
						ContainerStatuses: []corev1.ContainerStatus{
							{Name: "test", Ready: true},
						},
					},
				},
				{
					ObjectMeta: metav1.ObjectMeta{Labels: testPodLabels(), Name: "apiserver-crash", Namespace: "openshift-apiserver", CreationTimestamp: metav1.NewTime(time.Now().Add(-20 * time.Minute))},
					Status: corev1.PodStatus{
						Phase: corev1.PodRunning,
						Conditions: []corev1.PodCondition{
							{Type: corev1.PodReady, Status: corev1.ConditionFalse},
						},
						ContainerStatuses: []corev1.ContainerStatus{
							{Name: "test", Ready: false, RestartCount: 5},
						},
					},
				},
			},
			validateOperatorStatus: func(actualStatus *operatorv1.OperatorStatus) error {
				expectedConditions := []operatorv1.OperatorCondition{
					{
						Type:    fmt.Sprintf("%sDeployment%s", defaultControllerName, operatorv1.OperatorStatusTypeAvailable),
						Status:  operatorv1.ConditionTrue,
						Reason:  "AsExpected",
						Message: "",
					},
					{
						Type:   fmt.Sprintf("%sWorkloadDegraded", defaultControllerName),
						Status: operatorv1.ConditionFalse,
					},
					{
						Type:    fmt.Sprintf("%sDeploymentDegraded", defaultControllerName),
						Status:  operatorv1.ConditionTrue,
						Reason:  "UnavailablePod",
						Message: "1 of 3 requested instances are unavailable for apiserver.openshift-apiserver (container is crashlooping in apiserver-crash pod)",
					},
					{
						Type:    fmt.Sprintf("%sDeployment%s", defaultControllerName, operatorv1.OperatorStatusTypeProgressing),
						Status:  operatorv1.ConditionFalse,
						Reason:  "AsExpected",
						Message: "",
					},
				}
				return areConditionsEqual(expectedConditions, actualStatus.Conditions)
			},
		},
		{
			name: "scenario: workload scaling with generation mismatch",
			workload: &appsv1.Deployment{
				ObjectMeta: metav1.ObjectMeta{
					Name:       "apiserver",
					Namespace:  "openshift-apiserver",
					Generation: 100,
				},
				Spec: appsv1.DeploymentSpec{
					Replicas: ptr.To[int32](5),
					Selector: testSelector(),
				},
				Status: appsv1.DeploymentStatus{
					Replicas:           3,
					ReadyReplicas:      3,
					AvailableReplicas:  3,
					UpdatedReplicas:    3,
					ObservedGeneration: 99,
					Conditions: []appsv1.DeploymentCondition{
						{Type: appsv1.DeploymentProgressing, Status: corev1.ConditionTrue, LastUpdateTime: metav1.Now(), LastTransitionTime: metav1.Now(), Reason: "NewReplicaSetAvailable", Message: "has successfully progressed"},
					},
				},
			},
			validateOperatorStatus: func(actualStatus *operatorv1.OperatorStatus) error {
				expectedConditions := []operatorv1.OperatorCondition{
					{
						Type:    fmt.Sprintf("%sDeployment%s", defaultControllerName, operatorv1.OperatorStatusTypeAvailable),
						Status:  operatorv1.ConditionTrue,
						Reason:  "AsExpected",
						Message: "",
					},
					{
						Type:   fmt.Sprintf("%sWorkloadDegraded", defaultControllerName),
						Status: operatorv1.ConditionFalse,
					},
					{
						Type:    fmt.Sprintf("%sDeploymentDegraded", defaultControllerName),
						Status:  operatorv1.ConditionFalse,
						Reason:  "AsExpected",
						Message: "",
					},
					{
						Type:    fmt.Sprintf("%sDeployment%s", defaultControllerName, operatorv1.OperatorStatusTypeProgressing),
						Status:  operatorv1.ConditionFalse,
						Reason:  "AsExpected",
						Message: "",
					},
				}
				return areConditionsEqual(expectedConditions, actualStatus.Conditions)
			},
		},
		{
			name: "scenario: partially available during scale-up, pods starting",
			workload: &appsv1.Deployment{
				ObjectMeta: metav1.ObjectMeta{
					Name:       "apiserver",
					Namespace:  "openshift-apiserver",
					Generation: 100,
				},
				Spec: appsv1.DeploymentSpec{
					Replicas: ptr.To[int32](3),
					Selector: testSelector(),
				},
				Status: appsv1.DeploymentStatus{
					AvailableReplicas:  1,
					UpdatedReplicas:    1,
					ObservedGeneration: 99,
					Conditions: []appsv1.DeploymentCondition{
						{Type: appsv1.DeploymentProgressing, Status: corev1.ConditionTrue, Reason: "NewReplicaSetAvailable"},
					},
				},
			},
			pods: []*corev1.Pod{
				{
					ObjectMeta: metav1.ObjectMeta{Labels: testPodLabels(), Name: "apiserver-new-1", Namespace: "openshift-apiserver", CreationTimestamp: metav1.NewTime(time.Now().Add(-1 * time.Minute))},
					Status: corev1.PodStatus{
						Phase: corev1.PodPending,
						Conditions: []corev1.PodCondition{
							{Type: corev1.PodReady, Status: corev1.ConditionFalse},
						},
						ContainerStatuses: []corev1.ContainerStatus{
							{Name: "test", Ready: false, RestartCount: 0, State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "ContainerCreating"}}},
						},
					},
				},
				// Failing pods that must not be selected: one with non-matching labels,
				// one with matching labels in another namespace.
				{
					ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "other"}, Name: "other-crash", Namespace: "openshift-apiserver", CreationTimestamp: metav1.NewTime(time.Now().Add(-20 * time.Minute))},
					Status: corev1.PodStatus{
						Phase:      corev1.PodRunning,
						Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionFalse}},
					},
				},
				{
					ObjectMeta: metav1.ObjectMeta{Labels: testPodLabels(), Name: "apiserver-crash", Namespace: "other-namespace", CreationTimestamp: metav1.NewTime(time.Now().Add(-20 * time.Minute))},
					Status: corev1.PodStatus{
						Phase:      corev1.PodRunning,
						Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionFalse}},
					},
				},
			},
			validateOperatorStatus: func(actualStatus *operatorv1.OperatorStatus) error {
				expectedConditions := []operatorv1.OperatorCondition{
					{
						Type:   fmt.Sprintf("%sDeployment%s", defaultControllerName, operatorv1.OperatorStatusTypeAvailable),
						Status: operatorv1.ConditionTrue,
						Reason: "AsExpected",
					},
					{
						Type:   fmt.Sprintf("%sWorkloadDegraded", defaultControllerName),
						Status: operatorv1.ConditionFalse,
					},
					{
						Type:   fmt.Sprintf("%sDeploymentDegraded", defaultControllerName),
						Status: operatorv1.ConditionFalse,
						Reason: "AsExpected",
					},
					{
						Type:   fmt.Sprintf("%sDeployment%s", defaultControllerName, operatorv1.OperatorStatusTypeProgressing),
						Status: operatorv1.ConditionFalse,
						Reason: "AsExpected",
					},
				}
				return areConditionsEqual(expectedConditions, actualStatus.Conditions)
			},
		},
		{
			name: "scenario: zero available replicas, no pods exist",
			workload: &appsv1.Deployment{
				ObjectMeta: metav1.ObjectMeta{
					Name:       "apiserver",
					Namespace:  "openshift-apiserver",
					Generation: 5,
				},
				Spec: appsv1.DeploymentSpec{
					Replicas: ptr.To[int32](3),
					Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "apiserver"}},
					Template: corev1.PodTemplateSpec{
						ObjectMeta: metav1.ObjectMeta{
							Labels: map[string]string{"app": "apiserver"},
						},
					},
				},
				Status: appsv1.DeploymentStatus{
					AvailableReplicas:  0,
					UpdatedReplicas:    0,
					ObservedGeneration: 5,
					Conditions: []appsv1.DeploymentCondition{
						{Type: appsv1.DeploymentProgressing, Status: corev1.ConditionTrue, Reason: "NewReplicaSetAvailable"},
					},
				},
			},
			pods: []*corev1.Pod{},
			validateOperatorStatus: func(actualStatus *operatorv1.OperatorStatus) error {
				expectedConditions := []operatorv1.OperatorCondition{
					{
						Type:    fmt.Sprintf("%sDeployment%s", defaultControllerName, operatorv1.OperatorStatusTypeAvailable),
						Status:  operatorv1.ConditionFalse,
						Reason:  "NoPod",
						Message: "no apiserver.openshift-apiserver pods available on any node",
					},
					{
						Type:   fmt.Sprintf("%sWorkloadDegraded", defaultControllerName),
						Status: operatorv1.ConditionFalse,
					},
					{
						Type:    fmt.Sprintf("%sDeploymentDegraded", defaultControllerName),
						Status:  operatorv1.ConditionTrue,
						Reason:  "UnavailablePod",
						Message: `3 of 3 requested instances are unavailable for apiserver.openshift-apiserver (no active pods owned by this deployment)`,
					},
					{
						Type:   fmt.Sprintf("%sDeployment%s", defaultControllerName, operatorv1.OperatorStatusTypeProgressing),
						Status: operatorv1.ConditionFalse,
						Reason: "AsExpected",
					},
				}
				return areConditionsEqual(expectedConditions, actualStatus.Conditions)
			},
		},
		{
			name: "scenario: pod list error",
			workload: &appsv1.Deployment{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "apiserver",
					Namespace: "openshift-apiserver",
				},
				Spec: appsv1.DeploymentSpec{
					Replicas: ptr.To[int32](3),
					Selector: testSelector(),
				},
				Status: appsv1.DeploymentStatus{
					AvailableReplicas: 2,
					UpdatedReplicas:   3,
					Conditions: []appsv1.DeploymentCondition{
						{Type: appsv1.DeploymentProgressing, Status: corev1.ConditionTrue, Reason: "NewReplicaSetAvailable", Message: "has successfully progressed"},
					},
				},
			},
			podListErr: fmt.Errorf("fake list error"),
			validateOperatorStatus: func(actualStatus *operatorv1.OperatorStatus) error {
				expectedConditions := []operatorv1.OperatorCondition{
					{
						Type:   fmt.Sprintf("%sDeployment%s", defaultControllerName, operatorv1.OperatorStatusTypeAvailable),
						Status: operatorv1.ConditionTrue,
						Reason: "AsExpected",
					},
					{
						Type:    fmt.Sprintf("%sWorkloadDegraded", defaultControllerName),
						Status:  operatorv1.ConditionTrue,
						Reason:  "SyncError",
						Message: "fake list error",
					},
					{
						Type:   fmt.Sprintf("%sDeploymentDegraded", defaultControllerName),
						Status: operatorv1.ConditionFalse,
						Reason: "AsExpected",
					},
					{
						Type:   fmt.Sprintf("%sDeployment%s", defaultControllerName, operatorv1.OperatorStatusTypeProgressing),
						Status: operatorv1.ConditionFalse,
						Reason: "AsExpected",
					},
				}
				return areConditionsEqual(expectedConditions, actualStatus.Conditions)
			},
		},
		{
			name: "scenario: workload recovering from progress deadline exceeded",
			workload: &appsv1.Deployment{
				ObjectMeta: metav1.ObjectMeta{
					Name:       "apiserver",
					Namespace:  "openshift-apiserver",
					Generation: 3,
				},
				Spec: appsv1.DeploymentSpec{
					Replicas: ptr.To[int32](3),
					Selector: testSelector(),
				},
				Status: appsv1.DeploymentStatus{
					AvailableReplicas:  3,
					UpdatedReplicas:    3,
					ObservedGeneration: 3,
					Conditions: []appsv1.DeploymentCondition{
						{Type: appsv1.DeploymentProgressing, Status: corev1.ConditionTrue, LastUpdateTime: metav1.Now(), LastTransitionTime: metav1.Now(), Reason: "NewReplicaSetAvailable", Message: "has successfully progressed"},
					},
				},
			},
			previousConditions: []operatorv1.OperatorCondition{
				{
					Type:               fmt.Sprintf("%sDeployment%s", defaultControllerName, operatorv1.OperatorStatusTypeProgressing),
					Status:             operatorv1.ConditionFalse,
					Reason:             "ProgressDeadlineExceeded",
					Message:            "deployment has timed out",
					LastTransitionTime: metav1.NewTime(time.Now().Add(-5 * time.Minute)),
				},
				{
					Type:               fmt.Sprintf("%sDeploymentDegraded", defaultControllerName),
					Status:             operatorv1.ConditionTrue,
					Reason:             "ProgressDeadlineExceeded",
					LastTransitionTime: metav1.NewTime(time.Now().Add(-5 * time.Minute)),
				},
			},
			validateOperatorStatus: func(actualStatus *operatorv1.OperatorStatus) error {
				expectedConditions := []operatorv1.OperatorCondition{
					{
						Type:   fmt.Sprintf("%sDeployment%s", defaultControllerName, operatorv1.OperatorStatusTypeAvailable),
						Status: operatorv1.ConditionTrue,
						Reason: "AsExpected",
					},
					{
						Type:   fmt.Sprintf("%sWorkloadDegraded", defaultControllerName),
						Status: operatorv1.ConditionFalse,
					},
					{
						Type:   fmt.Sprintf("%sDeploymentDegraded", defaultControllerName),
						Status: operatorv1.ConditionFalse,
						Reason: "AsExpected",
					},
					{
						Type:   fmt.Sprintf("%sDeployment%s", defaultControllerName, operatorv1.OperatorStatusTypeProgressing),
						Status: operatorv1.ConditionFalse,
						Reason: "AsExpected",
					},
				}
				return areConditionsEqual(expectedConditions, actualStatus.Conditions)
			},
		},
	}

	for _, scenario := range scenarios {
		t.Run(scenario.name, func(t *testing.T) {
			// setup
			fakeOperatorClient := v1helpers.NewFakeOperatorClient(
				&operatorv1.OperatorSpec{
					ManagementState: operatorv1.Managed,
				},
				&operatorv1.OperatorStatus{
					Conditions: scenario.previousConditions,
				},
				nil,
			)
			targetNs := ""
			if scenario.workload != nil {
				targetNs = scenario.workload.Namespace
				scenario.workload.UID = "deployment"
			}

			delegate := &testDelegate{
				preconditionReady: !scenario.operatorPreconditionsNotReady,
				preconditionErr:   scenario.preconditionError,

				syncWorkload:            scenario.workload,
				syncIsAtHighestRevision: scenario.operatorConfigAtHighestRevision,
				syncErrrors:             scenario.errors,
			}

			// act
			target := &Controller{
				operatorClient:    fakeOperatorClient,
				targetNamespace:   targetNs,
				podsLister:        newFakePodLister(t, scenario.pods, scenario.podListErr),
				replicaSetsLister: newReplicaSetLister(t, testReplicaSet(targetNs)),
				delegate:          delegate,
			}

			syncCtx := factory.NewSyncContext("workloadcontroller_test", events.NewInMemoryRecorder("workloadcontroller_test", clocktesting.NewFakePassiveClock(time.Now())))
			defer syncCtx.Queue().ShutDown()
			err := target.sync(t.Context(), syncCtx)
			switch {
			case scenario.podListErr != nil:
				if !errors.Is(err, scenario.podListErr) {
					t.Fatalf("expected sync to return the pod list error %v, got %v", scenario.podListErr, err)
				}
			case err != nil && len(scenario.errors) == 0:
				t.Fatal(err)
			}

			// validate
			_, actualOperatorStatus, _, err := fakeOperatorClient.GetOperatorState()
			if err != nil {
				t.Fatal(err)
			}
			err = scenario.validateOperatorStatus(actualOperatorStatus)
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}

type failingStatusClient struct {
	v1helpers.OperatorClient
	err error
}

func (c failingStatusClient) ApplyOperatorStatus(context.Context, string, *applyoperatorv1.OperatorStatusApplyConfiguration) error {
	return c.err
}

func TestUpdateOperatorStatusApplyError(t *testing.T) {
	applyErr := errors.New("status apply failed")
	listErr := errors.New("pod list failed")
	workload := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: "apiserver", Namespace: "openshift-apiserver"},
		Spec:       appsv1.DeploymentSpec{Replicas: ptr.To[int32](2), Selector: testSelector()},
		Status: appsv1.DeploymentStatus{
			AvailableReplicas: 1,
			Conditions: []appsv1.DeploymentCondition{
				{Type: appsv1.DeploymentProgressing, Status: corev1.ConditionTrue, Reason: "NewReplicaSetAvailable"},
			},
		},
	}
	c := &Controller{operatorClient: failingStatusClient{err: applyErr}, replicaSetsLister: newReplicaSetLister(t)}
	syncCtx := factory.NewSyncContext("workload", events.NewInMemoryRecorder("workload", clocktesting.NewFakePassiveClock(time.Now())))
	defer syncCtx.Queue().ShutDown()

	c.podsLister = newFakePodLister(t, nil, nil)
	if err := c.updateOperatorStatus(t.Context(), syncCtx, workload, false, true, nil); err != applyErr {
		t.Fatalf("got %v, want the original apply error", err)
	}
	c.podsLister = newFakePodLister(t, nil, listErr)
	err := c.updateOperatorStatus(t.Context(), syncCtx, workload, false, true, nil)
	if !errors.Is(err, listErr) || !errors.Is(err, applyErr) {
		t.Fatalf("got %v, want both the pod list and apply errors", err)
	}
}

func testReplicaSet(ns string) *appsv1.ReplicaSet {
	return &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{
		Name: "apiserver-rs", Namespace: ns, UID: "rs", Labels: testPodLabels(),
		OwnerReferences: []metav1.OwnerReference{{Kind: "Deployment", APIVersion: "apps/v1", Name: "apiserver", UID: "deployment", Controller: ptr.To(true)}},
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

func testSelector() *metav1.LabelSelector {
	return &metav1.LabelSelector{MatchLabels: testPodLabels()}
}

func testPodLabels() map[string]string {
	return map[string]string{"app": "apiserver"}
}

// fakePodLister is backed by a real indexer, so that namespace and selector
// filtering behave like in production, and can be made to return an error.
type fakePodLister struct {
	corev1listers.PodLister
	err error
}

func newFakePodLister(t *testing.T, pods []*corev1.Pod, err error) *fakePodLister {
	indexer := cache.NewIndexer(cache.MetaNamespaceKeyFunc, cache.Indexers{cache.NamespaceIndex: cache.MetaNamespaceIndexFunc})
	for _, pod := range pods {
		pod = pod.DeepCopy()
		pod.UID = types.UID(pod.Namespace + "/" + pod.Name)
		pod.OwnerReferences = []metav1.OwnerReference{*metav1.NewControllerRef(testReplicaSet(pod.Namespace), appsv1.SchemeGroupVersion.WithKind("ReplicaSet"))}
		if addErr := indexer.Add(pod); addErr != nil {
			t.Fatal(addErr)
		}
	}
	return &fakePodLister{PodLister: corev1listers.NewPodLister(indexer), err: err}
}

func (f *fakePodLister) List(selector labels.Selector) ([]*corev1.Pod, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.PodLister.List(selector)
}

func (f *fakePodLister) Pods(namespace string) corev1listers.PodNamespaceLister {
	return &fakePodNamespaceLister{PodNamespaceLister: f.PodLister.Pods(namespace), err: f.err}
}

type fakePodNamespaceLister struct {
	corev1listers.PodNamespaceLister
	err error
}

func (f *fakePodNamespaceLister) List(selector labels.Selector) ([]*corev1.Pod, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.PodNamespaceLister.List(selector)
}

func areConditionsEqual(expectedConditions []operatorv1.OperatorCondition, actualConditions []operatorv1.OperatorCondition) error {
	if len(expectedConditions) != len(actualConditions) {
		return fmt.Errorf("expected %d conditions but got %d", len(expectedConditions), len(actualConditions))
	}
	for _, expectedCondition := range expectedConditions {
		actualConditionPtr := v1helpers.FindOperatorCondition(actualConditions, expectedCondition.Type)
		if actualConditionPtr == nil {
			return fmt.Errorf("%q condition hasn't been found", expectedCondition.Type)
		}
		// we don't care about the last transition time
		actualConditionPtr.LastTransitionTime = metav1.Time{}
		// so that we don't compare ref vs value types
		actualCondition := *actualConditionPtr
		if !equality.Semantic.DeepEqual(actualCondition, expectedCondition) {
			return fmt.Errorf("conditions mismatch, diff = %s", diff.Diff(actualCondition, expectedCondition))
		}
	}
	return nil
}

// The factory sets the queue key when it dispatches an item to sync.
type keyedSyncContext struct {
	factory.SyncContext
	key string
}

func (c keyedSyncContext) QueueKey() string { return c.key }

func TestPodDeadlineRequeuesWorkload(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const ns = "openshift-apiserver"
		workload := &appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{Name: "apiserver", Namespace: ns, UID: "deployment"},
			Spec:       appsv1.DeploymentSpec{Replicas: ptr.To[int32](2), Selector: testSelector(), ProgressDeadlineSeconds: ptr.To[int32](30)},
			Status: appsv1.DeploymentStatus{AvailableReplicas: 1, Conditions: []appsv1.DeploymentCondition{
				{Type: appsv1.DeploymentProgressing, Status: corev1.ConditionTrue, Reason: "NewReplicaSetAvailable"},
			}},
		}
		pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "starting", Namespace: ns, Labels: testPodLabels(), CreationTimestamp: metav1.Now()}}
		client := v1helpers.NewFakeOperatorClient(&operatorv1.OperatorSpec{ManagementState: operatorv1.Managed}, &operatorv1.OperatorStatus{}, nil)
		c := &Controller{
			operatorClient:    client,
			targetNamespace:   ns,
			replicaSetsLister: newReplicaSetLister(t, testReplicaSet(ns)),
			delegate:          &testDelegate{preconditionReady: true, syncWorkload: workload},
			podsLister:        newFakePodLister(t, []*corev1.Pod{pod}, nil),
		}
		recorder := events.NewInMemoryRecorder("deadline", clocktesting.NewFakePassiveClock(time.Now()))
		syncCtx := keyedSyncContext{SyncContext: factory.NewSyncContext("deadline", recorder), key: "workload-key"}
		queue := syncCtx.Queue()
		defer queue.ShutDown()
		syncAndCheck := func(want operatorv1.ConditionStatus) {
			t.Helper()
			if err := c.sync(t.Context(), syncCtx); err != nil {
				t.Fatal(err)
			}
			_, status, _, err := client.GetOperatorState()
			if err != nil {
				t.Fatal(err)
			}
			cond := v1helpers.FindOperatorCondition(status.Conditions, "DeploymentDegraded")
			if cond == nil || cond.Status != want {
				t.Fatalf("DeploymentDegraded = %#v, want %s", cond, want)
			}
		}
		syncAndCheck(operatorv1.ConditionFalse)
		time.Sleep(30 * time.Second)
		synctest.Wait()
		if queue.Len() != 0 {
			t.Fatal("queued before the deadline expired")
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if queue.Len() != 1 {
			t.Fatalf("expected a delayed reconcile, queue length = %d", queue.Len())
		}
		key, shutdown := queue.Get()
		defer queue.Done(key)
		if shutdown || key != syncCtx.QueueKey() {
			t.Fatalf("unexpected queued key %v, shutdown=%t", key, shutdown)
		}
		syncAndCheck(operatorv1.ConditionTrue)
	})
}
