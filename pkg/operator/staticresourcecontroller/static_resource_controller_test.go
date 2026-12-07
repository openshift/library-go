package staticresourcecontroller

import (
	"errors"
	"fmt"
	"strings"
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
	clocktesting "k8s.io/utils/clock/testing"
)

func TestSyncConditionalResources(t *testing.T) {
	type decision struct {
		value bool
		err   error
	}
	yes, no := &decision{value: true}, &decision{}
	observeErr := errors.New("cannot observe operand readiness")
	notFound := apierrors.NewNotFound(corev1.Resource("configmaps"), "required-config")
	tests := []struct {
		name           string
		create, delete *decision
		wantCalls      string
		wantAction     string
		wantError      string
		wantCause      error
	}{
		{name: "both nil", wantAction: "apply"},
		{name: "default delete with create true", create: yes, wantCalls: "create", wantAction: "apply"},
		{name: "default delete with create false", create: no, wantCalls: "create", wantAction: "delete"},
		{name: "apply", create: yes, delete: no, wantCalls: "create delete", wantAction: "apply"},
		{name: "delete", create: no, delete: yes, wantCalls: "create delete", wantAction: "delete"},
		{name: "leave untouched", create: no, delete: no, wantCalls: "create delete"},
		{name: "conflict", create: yes, delete: yes, wantCalls: "create delete", wantError: "cannot create and delete"},
		{name: "default create conflicts with delete", delete: yes, wantCalls: "delete", wantError: "cannot create and delete"},
		{
			name: "create error skips delete", create: &decision{true, observeErr}, delete: yes,
			wantCalls: "create", wantError: "shouldCreateFn", wantCause: observeErr,
		},
		{
			name: "delete error skips apply", create: yes, delete: &decision{false, observeErr},
			wantCalls: "create delete", wantError: "shouldDeleteFn", wantCause: observeErr,
		},
		{
			name: "callback NotFound still degrades with WithIgnoreNotFoundOnCreate", create: &decision{false, notFound},
			wantCalls: "create", wantError: "shouldCreateFn", wantCause: notFound,
		},
	}

	assets := func(name string) ([]byte, error) {
		return fmt.Appendf(nil, `apiVersion: v1
kind: ServiceAccount
metadata:
  name: %s
  namespace: test
  labels:
    managed: "true"
`, name), nil
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var calls []string
			callback := func(name string, result *decision) resourceapply.ConditionalFunction {
				if result == nil {
					return nil
				}
				return func() (bool, error) {
					calls = append(calls, name)
					return result.value, result.err
				}
			}

			kubeClient := fake.NewSimpleClientset(&corev1.ServiceAccount{
				ObjectMeta: metav1.ObjectMeta{Name: "conditional", Namespace: "test"},
			})
			operatorClient := v1helpers.NewFakeOperatorClient(
				&operatorv1.OperatorSpec{ManagementState: operatorv1.Managed},
				&operatorv1.OperatorStatus{},
				nil,
			)
			recorder := eventstesting.NewTestingEventRecorder(t)
			controller := NewStaticResourceController("test", assets, nil, resourceapply.NewKubeClientHolder(kubeClient), operatorClient, recorder).
				WithIgnoreNotFoundOnCreate().
				WithConditionalResources(assets, []string{"conditional"}, callback("create", tc.create), callback("delete", tc.delete)).
				WithConditionalResources(assets, []string{"unrelated"}, nil, nil)
			require.Empty(t, calls, "registration should defer callback evaluation")

			ctx := t.Context()
			syncContext := factory.NewSyncContext("test", recorder)
			defer syncContext.Queue().ShutDown()
			syncErr := controller.Sync(ctx, syncContext)
			assert.Equal(t, tc.wantCalls, strings.Join(calls, " "))

			accounts := kubeClient.CoreV1().ServiceAccounts("test")
			account, err := accounts.Get(ctx, "conditional", metav1.GetOptions{})
			switch tc.wantAction {
			case "delete":
				assert.True(t, apierrors.IsNotFound(err), "expected deletion, got %v", err)
			case "apply":
				require.NoError(t, err)
				assert.Equal(t, "true", account.Labels["managed"])
			case "":
				require.NoError(t, err)
				assert.Empty(t, account.Labels)
			default:
				t.Fatalf("unknown wantAction %q", tc.wantAction)
			}
			_, err = accounts.Get(ctx, "unrelated", metav1.GetOptions{})
			require.NoError(t, err, "the next group should always be applied")

			_, status, _, err := operatorClient.GetOperatorState()
			require.NoError(t, err)
			condition := v1helpers.FindOperatorCondition(status.Conditions, "testDegraded")
			require.NotNil(t, condition)
			if tc.wantError == "" {
				require.NoError(t, syncErr)
				assert.Equal(t, operatorv1.ConditionFalse, condition.Status)
				assert.Equal(t, "AsExpected", condition.Reason)
				return
			}
			require.ErrorContains(t, syncErr, tc.wantError)
			if tc.wantCause != nil {
				assert.ErrorIs(t, syncErr, tc.wantCause)
			}
			assert.Equal(t, operatorv1.ConditionTrue, condition.Status)
			assert.Equal(t, "SyncError", condition.Reason)
			assert.Contains(t, condition.Message, syncErr.Error())
			assert.Contains(t, condition.Message, "conditional")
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
