package staticresourcecontroller

import (
	"errors"
	"fmt"
	"testing"
	"time"

	configv1 "github.com/openshift/api/config/v1"
	operatorv1 "github.com/openshift/api/operator/v1"
	"github.com/openshift/library-go/pkg/client/openshiftrestmapper"
	"github.com/openshift/library-go/pkg/controller/factory"
	"github.com/openshift/library-go/pkg/operator/events"
	"github.com/openshift/library-go/pkg/operator/events/eventstesting"
	"github.com/openshift/library-go/pkg/operator/resource/resourceapply"
	"github.com/openshift/library-go/pkg/operator/v1helpers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/restmapper"
	clienttesting "k8s.io/client-go/testing"
	clocktesting "k8s.io/utils/clock/testing"
)

func TestSyncUsesCreateDecisionForDefaultDeletion(t *testing.T) {
	ctx := t.Context()
	const manifest = `apiVersion: v1
kind: ServiceAccount
metadata:
  name: conditional
  namespace: test
`
	kubeClient := fake.NewSimpleClientset(&corev1.ServiceAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "conditional", Namespace: "test"},
	})
	operatorClient := v1helpers.NewFakeOperatorClient(
		&operatorv1.OperatorSpec{ManagementState: operatorv1.Managed},
		&operatorv1.OperatorStatus{},
		nil,
	)
	recorder := eventstesting.NewTestingEventRecorder(t)
	assets := func(string) ([]byte, error) { return []byte(manifest), nil }
	createCalls := 0
	controller := NewStaticResourceController("test", assets, nil, resourceapply.NewKubeClientHolder(kubeClient), operatorClient, recorder).
		WithConditionalResources(assets, []string{"serviceaccount.yaml"}, func() (bool, error) {
			createCalls++
			return createCalls > 1, nil
		}, nil)
	require.Zero(t, createCalls, "registration should defer callback evaluation")

	syncContext := factory.NewSyncContext("test", recorder)
	defer syncContext.Queue().ShutDown()
	require.NoError(t, controller.Sync(ctx, syncContext))
	assert.Equal(t, 1, createCalls)

	_, err := kubeClient.CoreV1().ServiceAccounts("test").Get(ctx, "conditional", metav1.GetOptions{})
	assert.True(t, apierrors.IsNotFound(err), "expected the service account to be deleted, got %v", err)
}

func TestSyncSkipsManifestGroupOnConditionalError(t *testing.T) {
	createErr := apierrors.NewNotFound(corev1.Resource("configmaps"), "required-config")
	deleteErr := errors.New("cannot observe operand readiness")
	tests := []struct {
		name         string
		shouldCreate resourceapply.ConditionalFunction
		shouldDelete resourceapply.ConditionalFunction
		wantErr      error
	}{
		{
			name:         "shouldCreateFn",
			shouldCreate: func() (bool, error) { return false, createErr },
			wantErr:      createErr,
		},
		{
			name:         "shouldDeleteFn",
			shouldCreate: func() (bool, error) { return true, nil },
			shouldDelete: func() (bool, error) { return false, deleteErr },
			wantErr:      deleteErr,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			kubeClient := fake.NewSimpleClientset(
				&corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "conditional", Namespace: "test"}},
				&corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "unrelated", Namespace: "test"}},
			)
			operatorClient := v1helpers.NewFakeOperatorClient(
				&operatorv1.OperatorSpec{ManagementState: operatorv1.Managed},
				&operatorv1.OperatorStatus{},
				nil,
			)
			recorder := eventstesting.NewTestingEventRecorder(t)
			assets := func(name string) ([]byte, error) {
				return fmt.Appendf(nil, `apiVersion: v1
kind: ServiceAccount
metadata:
  name: %s
  namespace: test
`, name), nil
			}
			controller := NewStaticResourceController("test", assets, nil, resourceapply.NewKubeClientHolder(kubeClient), operatorClient, recorder).
				WithIgnoreNotFoundOnCreate().
				WithConditionalResources(assets, []string{"conditional"}, tc.shouldCreate, tc.shouldDelete).
				WithConditionalResources(assets, []string{"unrelated"}, func() (bool, error) { return false, nil }, nil)

			syncContext := factory.NewSyncContext("test", recorder)
			defer syncContext.Queue().ShutDown()
			err := controller.Sync(t.Context(), syncContext)
			require.ErrorIs(t, err, tc.wantErr)
			assert.ErrorContains(t, err, tc.name)

			actions := kubeClient.Actions()
			require.Len(t, actions, 1, "only the unrelated group should reconcile")
			require.True(t, actions[0].Matches("delete", "serviceaccounts"))
			assert.Equal(t, "unrelated", actions[0].(clienttesting.DeleteAction).GetName())

			_, status, _, err := operatorClient.GetOperatorState()
			require.NoError(t, err)
			condition := v1helpers.FindOperatorCondition(status.Conditions, "testDegraded")
			require.NotNil(t, condition)
			assert.Equal(t, operatorv1.ConditionTrue, condition.Status)
			assert.Equal(t, "SyncError", condition.Reason)
			assert.Contains(t, condition.Message, tc.wantErr.Error())
		})
	}
}

func TestRelatedObjects(t *testing.T) {
	sa := `apiVersion: v1
kind: ServiceAccount
metadata:
  name: aws-ebs-csi-driver-operator
  namespace: openshift-cluster-csi-drivers
`

	secret := `apiVersion: v1
kind: Secret
metadata:
  name: aws-ebs-csi-driver-operator
  namespace: openshift-cluster-csi-drivers
`
	expected := []configv1.ObjectReference{
		{
			Group:     "",
			Resource:  "serviceaccounts",
			Namespace: "openshift-cluster-csi-drivers",
			Name:      "aws-ebs-csi-driver-operator",
		},
	}
	expander := restmapper.SimpleCategoryExpander{
		Expansions: map[string][]schema.GroupResource{
			"all": {
				{Group: "", Resource: "secrets"},
			},
		},
	}
	restMapper := openshiftrestmapper.NewOpenShiftHardcodedRESTMapper(nil)
	operatorClient := v1helpers.NewFakeOperatorClient(
		&operatorv1.OperatorSpec{},
		&operatorv1.OperatorStatus{},
		nil,
	)
	assets := map[string]string{"secret": secret, "sa": sa}
	readBytesFromString := func(filename string) ([]byte, error) {
		return []byte(assets[filename]), nil
	}

	src := NewStaticResourceController("", readBytesFromString, []string{"secret", "sa"}, nil, operatorClient, events.NewInMemoryRecorder("", clocktesting.NewFakePassiveClock(time.Now())))
	src = src.AddRESTMapper(restMapper).AddCategoryExpander(expander)
	res, _ := src.RelatedObjects()
	assert.ElementsMatch(t, expected, res)
}
