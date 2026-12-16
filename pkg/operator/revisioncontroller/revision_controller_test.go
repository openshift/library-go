package revisioncontroller

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	clocktesting "k8s.io/utils/clock/testing"

	"github.com/openshift/library-go/pkg/controller/factory"
	"github.com/openshift/library-go/pkg/operator/v1helpers"
	"github.com/stretchr/testify/require"

	v1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes/fake"
	clienttesting "k8s.io/client-go/testing"
	"k8s.io/klog/v2"

	operatorv1 "github.com/openshift/api/operator/v1"
	"github.com/openshift/library-go/pkg/operator/events"
)

func filterCreateActions(actions []clienttesting.Action) []runtime.Object {
	var createdObjects []runtime.Object
	for _, a := range actions {
		createAction, isCreate := a.(clienttesting.CreateAction)
		if !isCreate {
			continue
		}
		// Filter out Update actions as both clienttesting.CreateAction
		// and clienttesting.UpdateAction implement the same interface
		if reflect.TypeOf(a) == reflect.TypeOf(clienttesting.UpdateActionImpl{}) {
			continue
		}
		_, isEvent := createAction.GetObject().(*v1.Event)
		if isEvent {
			continue
		}
		createdObjects = append(createdObjects, createAction.GetObject())
	}
	return createdObjects
}

func filterUpdateActions(actions []clienttesting.Action) []runtime.Object {
	var updatedObjects []runtime.Object
	for _, a := range actions {
		updateAction, isUpdate := a.(clienttesting.UpdateAction)
		if !isUpdate {
			continue
		}
		_, isEvent := updateAction.GetObject().(*v1.Event)
		if isEvent {
			continue
		}
		updatedObjects = append(updatedObjects, updateAction.GetObject())
	}
	return updatedObjects
}

const targetNamespace = "copy-resources"

func TestRevisionController(t *testing.T) {
	tests := []struct {
		testName                string
		targetNamespace         string
		testSecrets             []RevisionResource
		testConfigs             []RevisionResource
		startingObjects         []runtime.Object
		staticPodOperatorClient v1helpers.StaticPodOperatorClient
		validateActions         func(t *testing.T, actions []clienttesting.Action, kclient *fake.Clientset)
		validateStatus          func(t *testing.T, status *operatorv1.StaticPodOperatorStatus)
		expectSyncError         string
	}{
		{
			testName:        "update InProgress to Abandoned revisions when interrupted",
			targetNamespace: targetNamespace,
			staticPodOperatorClient: v1helpers.NewFakeStaticPodOperatorClient(
				&operatorv1.StaticPodOperatorSpec{
					OperatorSpec: operatorv1.OperatorSpec{
						ManagementState: operatorv1.Managed,
					},
				},
				&operatorv1.StaticPodOperatorStatus{
					OperatorStatus: operatorv1.OperatorStatus{
						LatestAvailableRevision: 1,
					},
					NodeStatuses: []operatorv1.NodeStatus{
						{
							NodeName:        "test-node-1",
							CurrentRevision: 1,
							TargetRevision:  2,
						},
					},
				},
				nil,
				nil,
			),
			testConfigs: []RevisionResource{{Name: "test-config"}},
			testSecrets: []RevisionResource{{Name: "test-secret"}},
			startingObjects: []runtime.Object{
				&v1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "test-secret", Namespace: targetNamespace}},
				&v1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "test-config", Namespace: targetNamespace}},
				&v1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "revision-status", Namespace: targetNamespace}},
				&v1.ConfigMap{
					ObjectMeta: metav1.ObjectMeta{Name: "revision-status-1", Namespace: targetNamespace},
					Data:       map[string]string{"revision": "1"},
				},
			},
			validateActions: func(t *testing.T, actions []clienttesting.Action, kclient *fake.Clientset) {
				updatedObjects := filterUpdateActions(actions)
				if len(updatedObjects) != 4 {
					t.Errorf("expected 4 updated objects, but got %v", len(updatedObjects))
				}
				_, err := kclient.CoreV1().ConfigMaps(targetNamespace).Get(context.TODO(), "revision-status-2", metav1.GetOptions{})
				if err != nil {
					t.Errorf("error getting revision-status-2 map")
					return
				}
			},
		},
		{
			testName:        "set-latest-revision-by-configmap",
			targetNamespace: targetNamespace,
			staticPodOperatorClient: v1helpers.NewFakeStaticPodOperatorClient(
				&operatorv1.StaticPodOperatorSpec{
					OperatorSpec: operatorv1.OperatorSpec{
						ManagementState: operatorv1.Managed,
					},
				},
				&operatorv1.StaticPodOperatorStatus{
					OperatorStatus: operatorv1.OperatorStatus{
						LatestAvailableRevision: 0,
					},
					NodeStatuses: []operatorv1.NodeStatus{
						{
							NodeName:        "test-node-1",
							CurrentRevision: 0,
							TargetRevision:  0,
						},
					},
				},
				nil,
				nil,
			),
			testConfigs: []RevisionResource{{Name: "test-config"}},
			testSecrets: []RevisionResource{{Name: "test-secret"}},
			startingObjects: []runtime.Object{
				&v1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "test-secret", Namespace: targetNamespace}},
				&v1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "test-config", Namespace: targetNamespace}},
				&v1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "revision-status", Namespace: targetNamespace}},
				&v1.ConfigMap{
					ObjectMeta: metav1.ObjectMeta{
						Name: "revision-status-1", Namespace: targetNamespace,
						Annotations: map[string]string{"operator.openshift.io/revision-ready": "true"},
					},
					Data: map[string]string{"revision": "1"},
				},
				&v1.ConfigMap{
					ObjectMeta: metav1.ObjectMeta{
						Name: "revision-status-2", Namespace: targetNamespace,
						Annotations: map[string]string{"operator.openshift.io/revision-ready": "true"},
					},
					Data: map[string]string{"revision": "2"},
				},
			},
			validateStatus: func(t *testing.T, status *operatorv1.StaticPodOperatorStatus) {
				if status.LatestAvailableRevision != 2 {
					t.Errorf("expected status LatestAvailableRevision to be 2, got %v", status.LatestAvailableRevision)
				}
			},
		},
		{
			testName:        "operator-unmanaged",
			targetNamespace: targetNamespace,
			staticPodOperatorClient: v1helpers.NewFakeStaticPodOperatorClient(
				&operatorv1.StaticPodOperatorSpec{
					OperatorSpec: operatorv1.OperatorSpec{
						ManagementState: operatorv1.Unmanaged,
					},
				},
				&operatorv1.StaticPodOperatorStatus{},
				nil,
				nil,
			),
			validateActions: func(t *testing.T, actions []clienttesting.Action, kclient *fake.Clientset) {
				createdObjects := filterCreateActions(actions)
				if createdObjectCount := len(createdObjects); createdObjectCount != 0 {
					t.Errorf("expected no objects to be created, got %d", createdObjectCount)
				}
			},
		},
		{
			testName:        "missing-source-resources",
			targetNamespace: targetNamespace,
			staticPodOperatorClient: v1helpers.NewFakeStaticPodOperatorClient(
				&operatorv1.StaticPodOperatorSpec{
					OperatorSpec: operatorv1.OperatorSpec{
						ManagementState: operatorv1.Managed,
					},
				},
				&operatorv1.StaticPodOperatorStatus{
					OperatorStatus: operatorv1.OperatorStatus{
						LatestAvailableRevision: 1,
					},
					NodeStatuses: []operatorv1.NodeStatus{
						{
							NodeName:        "test-node-1",
							CurrentRevision: 0,
							TargetRevision:  0,
						},
					},
				},
				nil,
				nil,
			),
			testConfigs:     []RevisionResource{{Name: "test-config"}},
			testSecrets:     []RevisionResource{{Name: "test-secret"}},
			expectSyncError: `configmaps "test-config" not found`,
			validateStatus: func(t *testing.T, status *operatorv1.StaticPodOperatorStatus) {
			},
			validateActions: func(t *testing.T, actions []clienttesting.Action, kclient *fake.Clientset) {
				createdObjects := filterCreateActions(actions)
				if createdObjectCount := len(createdObjects); createdObjectCount != 0 {
					t.Errorf("expected no objects to be created, got %d", createdObjectCount)
				}
			},
		},
		{
			testName:        "copy-resources",
			targetNamespace: targetNamespace,
			staticPodOperatorClient: v1helpers.NewFakeStaticPodOperatorClient(
				&operatorv1.StaticPodOperatorSpec{
					OperatorSpec: operatorv1.OperatorSpec{
						ManagementState: operatorv1.Managed,
					},
				},
				&operatorv1.StaticPodOperatorStatus{
					OperatorStatus: operatorv1.OperatorStatus{
						LatestAvailableRevision: 0,
					},
					NodeStatuses: []operatorv1.NodeStatus{
						{
							NodeName:        "test-node-1",
							CurrentRevision: 0,
							TargetRevision:  0,
						},
					},
				},
				nil,
				nil,
			),
			startingObjects: []runtime.Object{
				&v1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "test-secret", Namespace: targetNamespace}},
				&v1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "test-config", Namespace: targetNamespace}},
				&v1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "revision-status", Namespace: targetNamespace}},
			},
			testConfigs: []RevisionResource{{Name: "test-config"}},
			testSecrets: []RevisionResource{{Name: "test-secret"}},
			validateActions: func(t *testing.T, actions []clienttesting.Action, kclient *fake.Clientset) {
				createdObjects := filterCreateActions(actions)
				if createdObjectCount := len(createdObjects); createdObjectCount != 3 {
					t.Errorf("expected 3 objects to be created, got %d: %+v", createdObjectCount, createdObjects)
					return
				}
				revisionStatus, hasStatus := createdObjects[0].(*v1.ConfigMap)
				if !hasStatus {
					t.Errorf("expected config to be created")
					return
				}
				if revisionStatus.Name != "revision-status-1" {
					t.Errorf("expected config to have name 'revision-status-1', got %q", revisionStatus.Name)
				}
				config, hasConfig := createdObjects[1].(*v1.ConfigMap)
				if !hasConfig {
					t.Errorf("expected config to be created")
					return
				}
				if config.Name != "test-config-1" {
					t.Errorf("expected config to have name 'test-config-1', got %q", config.Name)
				}
				if len(config.OwnerReferences) != 1 {
					t.Errorf("expected config to have ownerreferences set, got %+v", config.OwnerReferences)
				}
				secret, hasSecret := createdObjects[2].(*v1.Secret)
				if !hasSecret {
					t.Errorf("expected secret to be created")
					return
				}
				if secret.Name != "test-secret-1" {
					t.Errorf("expected secret to have name 'test-secret-1', got %q", secret.Name)
				}
				if len(secret.OwnerReferences) != 1 {
					t.Errorf("expected secret to have ownerreferences set, got %+v", secret.OwnerReferences)
				}
			},
		},
		{
			testName:        "copy-resources-opt",
			targetNamespace: targetNamespace,
			staticPodOperatorClient: v1helpers.NewFakeStaticPodOperatorClient(
				&operatorv1.StaticPodOperatorSpec{
					OperatorSpec: operatorv1.OperatorSpec{
						ManagementState: operatorv1.Managed,
					},
				},
				&operatorv1.StaticPodOperatorStatus{
					OperatorStatus: operatorv1.OperatorStatus{
						LatestAvailableRevision: 0,
					},
					NodeStatuses: []operatorv1.NodeStatus{
						{
							NodeName:        "test-node-1",
							CurrentRevision: 0,
							TargetRevision:  0,
						},
					},
				},
				nil,
				nil,
			),
			startingObjects: []runtime.Object{
				&v1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "test-secret", Namespace: targetNamespace}},
				&v1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "test-secret-opt", Namespace: targetNamespace}},
				&v1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "test-config", Namespace: targetNamespace}},
				&v1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "test-config-opt", Namespace: targetNamespace}},
				&v1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "revision-status", Namespace: targetNamespace}},
			},
			testConfigs: []RevisionResource{{Name: "test-config"}, {Name: "test-config-opt", Optional: true}},
			testSecrets: []RevisionResource{{Name: "test-secret"}, {Name: "test-secret-opt", Optional: true}},
			validateActions: func(t *testing.T, actions []clienttesting.Action, kclient *fake.Clientset) {
				createdObjects := filterCreateActions(actions)
				if createdObjectCount := len(createdObjects); createdObjectCount != 5 {
					t.Errorf("expected 5 objects to be created, got %d: %+v", createdObjectCount, createdObjects)
					return
				}
				revisionStatus, hasStatus := createdObjects[0].(*v1.ConfigMap)
				if !hasStatus {
					t.Errorf("expected config to be created")
					return
				}
				if revisionStatus.Name != "revision-status-1" {
					t.Errorf("expected config to have name 'revision-status-1', got %q", revisionStatus.Name)
				}
				config, hasConfig := createdObjects[1].(*v1.ConfigMap)
				if !hasConfig {
					t.Errorf("expected config to be created")
					return
				}
				if config.Name != "test-config-1" {
					t.Errorf("expected config to have name 'test-config-1', got %q", config.Name)
				}
				config, hasConfig = createdObjects[2].(*v1.ConfigMap)
				if !hasConfig {
					t.Errorf("expected config to be created")
					return
				}
				if config.Name != "test-config-opt-1" {
					t.Errorf("expected config to have name 'test-config-opt-1', got %q", config.Name)
				}
				secret, hasSecret := createdObjects[3].(*v1.Secret)
				if !hasSecret {
					t.Errorf("expected secret to be created")
					return
				}
				if secret.Name != "test-secret-1" {
					t.Errorf("expected secret to have name 'test-secret-1', got %q", secret.Name)
				}
				secret, hasSecret = createdObjects[4].(*v1.Secret)
				if !hasSecret {
					t.Errorf("expected secret to be created")
					return
				}
				if secret.Name != "test-secret-opt-1" {
					t.Errorf("expected secret to have name 'test-secret-opt-1', got %q", secret.Name)
				}
			},
		},
		{
			testName:        "copy-resources-opt-missing",
			targetNamespace: targetNamespace,
			staticPodOperatorClient: v1helpers.NewFakeStaticPodOperatorClient(
				&operatorv1.StaticPodOperatorSpec{
					OperatorSpec: operatorv1.OperatorSpec{
						ManagementState: operatorv1.Managed,
					},
				},
				&operatorv1.StaticPodOperatorStatus{
					OperatorStatus: operatorv1.OperatorStatus{
						LatestAvailableRevision: 0,
					},
					NodeStatuses: []operatorv1.NodeStatus{
						{
							NodeName:        "test-node-1",
							CurrentRevision: 0,
							TargetRevision:  0,
						},
					},
				},
				nil,
				nil,
			),
			startingObjects: []runtime.Object{
				&v1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "test-secret", Namespace: targetNamespace}},
				&v1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "test-config", Namespace: targetNamespace}},
				&v1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "revision-status", Namespace: targetNamespace}},
			},
			testConfigs: []RevisionResource{{Name: "test-config"}, {Name: "test-config-opt", Optional: true}},
			testSecrets: []RevisionResource{{Name: "test-secret"}, {Name: "test-secret-opt", Optional: true}},
			validateActions: func(t *testing.T, actions []clienttesting.Action, kclient *fake.Clientset) {
				createdObjects := filterCreateActions(actions)
				if createdObjectCount := len(createdObjects); createdObjectCount != 3 {
					t.Errorf("expected 3 objects to be created, got %d: %+v", createdObjectCount, createdObjects)
					return
				}
				revisionStatus, hasStatus := createdObjects[0].(*v1.ConfigMap)
				if !hasStatus {
					t.Errorf("expected config to be created")
					return
				}
				if revisionStatus.Name != "revision-status-1" {
					t.Errorf("expected config to have name 'revision-status-1', got %q", revisionStatus.Name)
				}
				config, hasConfig := createdObjects[1].(*v1.ConfigMap)
				if !hasConfig {
					t.Errorf("expected config to be created")
					return
				}
				if config.Name != "test-config-1" {
					t.Errorf("expected config to have name 'test-config-1', got %q", config.Name)
				}
				secret, hasSecret := createdObjects[2].(*v1.Secret)
				if !hasSecret {
					t.Errorf("expected secret to be created")
					return
				}
				if secret.Name != "test-secret-1" {
					t.Errorf("expected secret to have name 'test-secret-1', got %q", secret.Name)
				}
			},
		},
		{
			testName:        "latest-revision-current",
			targetNamespace: targetNamespace,
			staticPodOperatorClient: v1helpers.NewFakeStaticPodOperatorClient(
				&operatorv1.StaticPodOperatorSpec{
					OperatorSpec: operatorv1.OperatorSpec{
						ManagementState: operatorv1.Managed,
					},
				},
				&operatorv1.StaticPodOperatorStatus{
					OperatorStatus: operatorv1.OperatorStatus{
						LatestAvailableRevision: 1,
					},
					NodeStatuses: []operatorv1.NodeStatus{
						{
							NodeName:        "test-node-1",
							CurrentRevision: 0,
							TargetRevision:  0,
						},
					},
				},
				nil,
				nil,
			),
			startingObjects: []runtime.Object{
				&v1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "test-secret", Namespace: targetNamespace}},
				&v1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "test-secret-1", Namespace: targetNamespace}},
				&v1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "test-config", Namespace: targetNamespace}},
				&v1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "test-config-1", Namespace: targetNamespace}},
				&v1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "revision-status-1", Namespace: targetNamespace}},
			},
			testConfigs: []RevisionResource{{Name: "test-config"}},
			testSecrets: []RevisionResource{{Name: "test-secret"}},
			validateActions: func(t *testing.T, actions []clienttesting.Action, kclient *fake.Clientset) {
				createdObjects := filterCreateActions(actions)
				if createdObjectCount := len(createdObjects); createdObjectCount != 0 {
					t.Errorf("expected no objects to be created, got %d", createdObjectCount)
				}
			},
		},
		{
			testName:        "latest-revision-current-optionals-missing",
			targetNamespace: targetNamespace,
			staticPodOperatorClient: v1helpers.NewFakeStaticPodOperatorClient(
				&operatorv1.StaticPodOperatorSpec{
					OperatorSpec: operatorv1.OperatorSpec{
						ManagementState: operatorv1.Managed,
					},
				},
				&operatorv1.StaticPodOperatorStatus{
					OperatorStatus: operatorv1.OperatorStatus{
						LatestAvailableRevision: 1,
					},
					NodeStatuses: []operatorv1.NodeStatus{
						{
							NodeName:        "test-node-1",
							CurrentRevision: 0,
							TargetRevision:  0,
						},
					},
				},
				nil,
				nil,
			),
			startingObjects: []runtime.Object{
				&v1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "test-secret", Namespace: targetNamespace}},
				&v1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "test-secret-1", Namespace: targetNamespace}},
				&v1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "test-config", Namespace: targetNamespace}},
				&v1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "test-config-1", Namespace: targetNamespace}},
				&v1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "revision-status-1", Namespace: targetNamespace}},
			},
			testConfigs: []RevisionResource{{Name: "test-config"}, {Name: "test-config-opt", Optional: true}},
			testSecrets: []RevisionResource{{Name: "test-secret"}, {Name: "test-secret-opt", Optional: true}},
			validateActions: func(t *testing.T, actions []clienttesting.Action, kclient *fake.Clientset) {
				createdObjects := filterCreateActions(actions)
				if createdObjectCount := len(createdObjects); createdObjectCount != 0 {
					t.Errorf("expected no objects to be created, got %d", createdObjectCount)
				}
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.testName, func(t *testing.T) {
			kubeClient := fake.NewSimpleClientset(tc.startingObjects...)
			eventRecorder := events.NewRecorder(kubeClient.CoreV1().Events("test"), "test-operator", &v1.ObjectReference{}, clocktesting.NewFakePassiveClock(time.Now()))

			c := NewRevisionController(
				"testing",
				tc.targetNamespace,
				tc.testConfigs,
				tc.testSecrets,
				informers.NewSharedInformerFactoryWithOptions(kubeClient, 1*time.Minute, informers.WithNamespace(tc.targetNamespace)),
				tc.staticPodOperatorClient,
				kubeClient.CoreV1(),
				kubeClient.CoreV1(),
				kubeClient.CoreV1(),
				kubeClient.CoreV1(),
				eventRecorder,
				nil,
				nil,
			)
			syncErr := c.Sync(context.TODO(), factory.NewSyncContext("RevisionController", eventRecorder))
			if tc.validateStatus != nil {
				_, status, _, _ := tc.staticPodOperatorClient.GetStaticPodOperatorState()
				tc.validateStatus(t, status)
			}
			if tc.validateActions != nil {
				tc.validateActions(t, kubeClient.Actions(), kubeClient)
			}
			if syncErr != nil {
				if !strings.Contains(syncErr.Error(), tc.expectSyncError) {
					t.Errorf("expected %q string in error %q", tc.expectSyncError, syncErr.Error())
				}
				return
			}
			if syncErr == nil && len(tc.expectSyncError) != 0 {
				t.Errorf("expected %v error, got none", tc.expectSyncError)
				return
			}
		})
	}
}

func TestRevisionControllerRevisionCreatedFailedStatusUpdate(t *testing.T) {
	startingObjects := []runtime.Object{
		&v1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "test-secret", Namespace: targetNamespace}},
		&v1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "test-secret-2", Namespace: targetNamespace}},
		&v1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "test-config", Namespace: targetNamespace}, Data: map[string]string{"key": "value", "key2": "value"}},
		&v1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "test-config-2", Namespace: targetNamespace}, Data: map[string]string{"key": "value"}},
		&v1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "revision-status-2", Namespace: targetNamespace, Annotations: map[string]string{"operator.openshift.io/revision-ready": "false"}}},
	}

	testConfigs := []RevisionResource{{Name: "test-config"}, {Name: "test-config-opt", Optional: true}}
	testSecrets := []RevisionResource{{Name: "test-secret"}, {Name: "test-secret-opt", Optional: true}}

	type errorContainer struct {
		err error
	}
	testErr := &errorContainer{}

	errFn := func(rv string, status *operatorv1.StaticPodOperatorStatus) error {
		return testErr.err
	}
	staticPodOperatorClient := v1helpers.NewFakeStaticPodOperatorClient(
		&operatorv1.StaticPodOperatorSpec{
			OperatorSpec: operatorv1.OperatorSpec{
				ManagementState: operatorv1.Managed,
			},
		},
		&operatorv1.StaticPodOperatorStatus{
			OperatorStatus: operatorv1.OperatorStatus{
				LatestAvailableRevision: 2,
			},
			NodeStatuses: []operatorv1.NodeStatus{
				{
					NodeName:        "test-node-1",
					CurrentRevision: 0,
					TargetRevision:  0,
				},
			},
		},
		errFn,
		nil,
	)

	kubeClient := fake.NewSimpleClientset(startingObjects...)
	eventRecorder := events.NewRecorder(kubeClient.CoreV1().Events("test"), "test-operator", &v1.ObjectReference{}, clocktesting.NewFakePassiveClock(time.Now()))

	c := NewRevisionController(
		"testing",
		targetNamespace,
		testConfigs,
		testSecrets,
		informers.NewSharedInformerFactoryWithOptions(kubeClient, 1*time.Minute, informers.WithNamespace(targetNamespace)),
		staticPodOperatorClient,
		kubeClient.CoreV1(),
		kubeClient.CoreV1(),
		kubeClient.CoreV1(),
		kubeClient.CoreV1(),
		eventRecorder,
		nil,
		nil,
	)

	klog.Infof("Running NewRevisionController.Sync with UpdateLatestRevisionOperatorStatus returning an error")
	// make the first UpdateLatestRevisionOperatorStatus call fail
	testErr.err = fmt.Errorf("applyStatusFailure")
	syncErr := c.Sync(context.TODO(), factory.NewSyncContext("RevisionController", eventRecorder))
	klog.Infof("Validating NewRevisionController.Sync returned an error: %v", syncErr)
	if syncErr == nil {
		t.Errorf("expected error after running NewRevisionController.Sync, got nil")
		return
	}
	_, status, _, statusErr := staticPodOperatorClient.GetStaticPodOperatorState()
	if statusErr != nil {
		t.Errorf("unexpected status err: %v", statusErr)
		return
	}
	klog.Infof("Validating status.LatestAvailableRevision (%v) has not changed", status.LatestAvailableRevision)
	if status.LatestAvailableRevision != 2 {
		t.Errorf("unexpected status.LatestAvailableRevision: %v, expected 2", status.LatestAvailableRevision)
		return
	}

	klog.Infof("Running NewRevisionController.Sync with UpdateLatestRevisionOperatorStatus succeeding")
	// make the second UpdateLatestRevisionOperatorStatus call to succeed
	testErr.err = nil
	syncErr = c.Sync(context.TODO(), factory.NewSyncContext("RevisionController", eventRecorder))
	if syncErr != nil && syncErr != factory.SyntheticRequeueError {
		t.Errorf("unexpected error after running NewRevisionController.Sync: %v", syncErr)
		return
	}
	_, status, _, statusErr = staticPodOperatorClient.GetStaticPodOperatorState()
	if statusErr != nil {
		t.Errorf("unexpected status err: %v", statusErr)
		return
	}
	klog.Infof("Validating status.LatestAvailableRevision (%v) changed", status.LatestAvailableRevision)
	if status.LatestAvailableRevision != 3 {
		t.Errorf("unexpected status.LatestAvailableRevision: %v, expected 3", status.LatestAvailableRevision)
		return
	}
}

func TestSyncWithRevisionPrecondition(t *testing.T) {
	tests := []struct {
		testName                          string
		targetNamespace                   string
		testConfigs                       []RevisionResource
		testSecrets                       []RevisionResource
		startingObjects                   []runtime.Object
		staticPodOperatorClient           v1helpers.StaticPodOperatorClient
		revisionPrecondition              PreconditionFunc
		expSyncErr                        error
		expUpdatedLatestAvailableRevision int32
	}{
		{
			// when revision precondition is nil, the default implementation is considered. In this case no error is expected to be
			// returned by sync and LatestAvailableRevision should be updated
			testName:        "revision precondition is not supplied",
			targetNamespace: targetNamespace,
			testConfigs:     []RevisionResource{{Name: "test-config"}},
			testSecrets:     []RevisionResource{{Name: "test-secret"}},
			startingObjects: []runtime.Object{
				&v1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "test-secret", Namespace: targetNamespace}},
				&v1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "test-config", Namespace: targetNamespace}},
				&v1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "revision-status", Namespace: targetNamespace}},
				&v1.ConfigMap{
					ObjectMeta: metav1.ObjectMeta{Name: "revision-status-1", Namespace: targetNamespace},
					Data:       map[string]string{"revision": "1"},
				},
			},
			staticPodOperatorClient: v1helpers.NewFakeStaticPodOperatorClient(
				&operatorv1.StaticPodOperatorSpec{
					OperatorSpec: operatorv1.OperatorSpec{
						ManagementState: operatorv1.Managed,
					},
				},
				&operatorv1.StaticPodOperatorStatus{
					OperatorStatus: operatorv1.OperatorStatus{
						LatestAvailableRevision: 1,
					},
					NodeStatuses: []operatorv1.NodeStatus{
						{
							NodeName:        "test-node-1",
							CurrentRevision: 1,
							TargetRevision:  0,
						},
					},
				},
				nil,
				nil,
			),
			revisionPrecondition:              nil,
			expSyncErr:                        nil,
			expUpdatedLatestAvailableRevision: 2,
		},
		{
			// when revision precondition is false, no error should be returned by sync but LatestAvailableRevision should not be updated
			testName:        "revision precondtion is false",
			targetNamespace: targetNamespace,
			testConfigs:     []RevisionResource{{Name: "test-config"}},
			testSecrets:     []RevisionResource{{Name: "test-secret"}},
			startingObjects: []runtime.Object{
				&v1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "test-secret", Namespace: targetNamespace}},
				&v1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "test-config", Namespace: targetNamespace}},
				&v1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "revision-status", Namespace: targetNamespace}},
				&v1.ConfigMap{
					ObjectMeta: metav1.ObjectMeta{Name: "revision-status-1", Namespace: targetNamespace},
					Data:       map[string]string{"revision": "1"},
				},
			},
			staticPodOperatorClient: v1helpers.NewFakeStaticPodOperatorClient(
				&operatorv1.StaticPodOperatorSpec{
					OperatorSpec: operatorv1.OperatorSpec{
						ManagementState: operatorv1.Managed,
					},
				},
				&operatorv1.StaticPodOperatorStatus{
					OperatorStatus: operatorv1.OperatorStatus{
						LatestAvailableRevision: 1,
					},
					NodeStatuses: []operatorv1.NodeStatus{
						{
							NodeName:        "test-node-1",
							CurrentRevision: 1,
							TargetRevision:  0,
						},
					},
				},
				nil,
				nil,
			),
			revisionPrecondition: func(ctx context.Context) (bool, error) {
				return false, nil
			},
			expSyncErr:                        nil,
			expUpdatedLatestAvailableRevision: 1,
		},
		{
			// when revision precondition check returns error, the same error should be returned by sync and LatestAvailableRevision should not be updated
			testName:        "revision precondition is true but precondition check returns error",
			targetNamespace: targetNamespace,
			testConfigs:     []RevisionResource{{Name: "test-config"}},
			testSecrets:     []RevisionResource{{Name: "test-secret"}},
			startingObjects: []runtime.Object{
				&v1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "test-secret", Namespace: targetNamespace}},
				&v1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "test-config", Namespace: targetNamespace}},
				&v1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "revision-status", Namespace: targetNamespace}},
				&v1.ConfigMap{
					ObjectMeta: metav1.ObjectMeta{Name: "revision-status-1", Namespace: targetNamespace},
					Data:       map[string]string{"revision": "1"},
				},
			},
			staticPodOperatorClient: v1helpers.NewFakeStaticPodOperatorClient(
				&operatorv1.StaticPodOperatorSpec{
					OperatorSpec: operatorv1.OperatorSpec{
						ManagementState: operatorv1.Managed,
					},
				},
				&operatorv1.StaticPodOperatorStatus{
					OperatorStatus: operatorv1.OperatorStatus{
						LatestAvailableRevision: 1,
					},
					NodeStatuses: []operatorv1.NodeStatus{
						{
							NodeName:        "test-node-1",
							CurrentRevision: 1,
							TargetRevision:  0,
						},
					},
				},
				nil,
				nil,
			),
			revisionPrecondition: func(ctx context.Context) (bool, error) {
				return true, fmt.Errorf("Error")
			},
			expSyncErr:                        fmt.Errorf("Error"),
			expUpdatedLatestAvailableRevision: 1,
		},
	}
	for _, tc := range tests {
		t.Run(tc.testName, func(t *testing.T) {
			kubeClient := fake.NewSimpleClientset(tc.startingObjects...)
			eventRecorder := events.NewRecorder(kubeClient.CoreV1().Events("test"), "test-operator", &v1.ObjectReference{}, clocktesting.NewFakePassiveClock(time.Now()))

			c := NewRevisionController(
				"testing",
				tc.targetNamespace,
				tc.testConfigs,
				tc.testSecrets,
				informers.NewSharedInformerFactoryWithOptions(kubeClient, 1*time.Minute, informers.WithNamespace(targetNamespace)),
				tc.staticPodOperatorClient,
				kubeClient.CoreV1(),
				kubeClient.CoreV1(),
				kubeClient.CoreV1(),
				kubeClient.CoreV1(),
				eventRecorder,
				tc.revisionPrecondition,
				nil,
			)
			syncErr := c.Sync(context.TODO(), factory.NewSyncContext("RevisionController", eventRecorder))
			require.Equal(t, syncErr, tc.expSyncErr)

			_, status, _, _ := tc.staticPodOperatorClient.GetStaticPodOperatorState()
			require.Equal(t, tc.expUpdatedLatestAvailableRevision, status.LatestAvailableRevision)

		})
	}
}

func TestSyncWithRevisionReadinessCheck(t *testing.T) {
	startingObjects := []runtime.Object{
		&v1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "test-secret", Namespace: targetNamespace}},
		&v1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "test-config", Namespace: targetNamespace}},
		&v1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "revision-status", Namespace: targetNamespace}},
		&v1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Name: "revision-status-1", Namespace: targetNamespace},
			Data:       map[string]string{"revision": "1"},
		},
	}
	newStaticPodOperatorClient := func() v1helpers.StaticPodOperatorClient {
		return v1helpers.NewFakeStaticPodOperatorClient(
			&operatorv1.StaticPodOperatorSpec{
				OperatorSpec: operatorv1.OperatorSpec{
					ManagementState: operatorv1.Managed,
				},
			},
			&operatorv1.StaticPodOperatorStatus{
				OperatorStatus: operatorv1.OperatorStatus{
					LatestAvailableRevision: 1,
				},
				NodeStatuses: []operatorv1.NodeStatus{
					{
						NodeName:        "test-node-1",
						CurrentRevision: 1,
						TargetRevision:  0,
					},
				},
			},
			nil,
			nil,
		)
	}

	tests := []struct {
		testName                          string
		revisionReadinessCheck            ReadinessCheckFunc
		expSyncErr                        error
		expUpdatedLatestAvailableRevision int32
		expRevisionReady                  string
	}{
		{
			// when readiness check is nil, the default implementation is considered. In this case no error is expected to be
			// returned by sync, LatestAvailableRevision should be updated, and the revision should be marked as ready
			testName:                          "readiness check is not supplied",
			revisionReadinessCheck:            nil,
			expSyncErr:                        nil,
			expUpdatedLatestAvailableRevision: 2,
			expRevisionReady:                  "true",
		},
		{
			// when readiness check passes, no error is expected to be returned by sync,
			// LatestAvailableRevision should be updated, and the revision should be marked as ready
			testName: "readiness check passes",
			revisionReadinessCheck: func(ctx context.Context, revision int32) (bool, error) {
				return true, nil
			},
			expSyncErr:                        nil,
			expUpdatedLatestAvailableRevision: 2,
			expRevisionReady:                  "true",
		},
		{
			// when readiness check fails, no error should be returned by sync, LatestAvailableRevision should not be updated,
			// and the revision should not be marked as ready even though resources were copied
			testName: "readiness check fails",
			revisionReadinessCheck: func(ctx context.Context, revision int32) (bool, error) {
				return false, nil
			},
			expSyncErr:                        nil,
			expUpdatedLatestAvailableRevision: 1,
			expRevisionReady:                  "false",
		},
		{
			// when readiness check returns error, a wrapped error should be returned by sync, LatestAvailableRevision
			// should not be updated, and the revision should not be marked as ready even though resources were copied
			testName: "readiness check returns error",
			revisionReadinessCheck: func(ctx context.Context, revision int32) (bool, error) {
				return true, fmt.Errorf("Error")
			},
			expSyncErr:                        fmt.Errorf("revision readiness check failed for revision 2: %w", fmt.Errorf("Error")),
			expUpdatedLatestAvailableRevision: 1,
			expRevisionReady:                  "false",
		},
	}
	for _, tc := range tests {
		t.Run(tc.testName, func(t *testing.T) {
			staticPodOperatorClient := newStaticPodOperatorClient()
			kubeClient := fake.NewClientset(startingObjects...)
			eventRecorder := events.NewRecorder(kubeClient.CoreV1().Events("test"), "test-operator", &v1.ObjectReference{}, clocktesting.NewFakePassiveClock(time.Now()))

			c := NewRevisionController(
				"testing",
				targetNamespace,
				[]RevisionResource{{Name: "test-config"}},
				[]RevisionResource{{Name: "test-secret"}},
				informers.NewSharedInformerFactoryWithOptions(kubeClient, 1*time.Minute, informers.WithNamespace(targetNamespace)),
				staticPodOperatorClient,
				kubeClient.CoreV1(),
				kubeClient.CoreV1(),
				kubeClient.CoreV1(),
				kubeClient.CoreV1(),
				eventRecorder,
				nil,
				tc.revisionReadinessCheck,
			)
			syncErr := c.Sync(context.TODO(), factory.NewSyncContext("RevisionController", eventRecorder))
			require.Equal(t, tc.expSyncErr, syncErr)

			_, status, _, _ := staticPodOperatorClient.GetStaticPodOperatorState()
			require.Equal(t, tc.expUpdatedLatestAvailableRevision, status.LatestAvailableRevision)

			revisionStatus, err := kubeClient.CoreV1().ConfigMaps(targetNamespace).Get(context.TODO(), "revision-status-2", metav1.GetOptions{})
			require.NoError(t, err, "revision-status-2 configmap should exist")
			require.Equal(t, tc.expRevisionReady, revisionStatus.Annotations["operator.openshift.io/revision-ready"])
		})
	}
}

// TestSyncAdvertisedRevisionNewerThanLatestReady covers the case where the operator status advertises a
// LatestAvailableRevision whose revision-status configmap is not marked as ready, e.g. because the write
// setting the ready annotation was lost when etcd was restored. The controller must never try to lower
// LatestAvailableRevision (the API rejects it) and must still be able to roll out new revisions.
func TestSyncAdvertisedRevisionNewerThanLatestReady(t *testing.T) {
	readyStatus := func(revision string, ready string) *v1.ConfigMap {
		return &v1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{
				Name:        "revision-status-" + revision,
				Namespace:   targetNamespace,
				Annotations: map[string]string{"operator.openshift.io/revision-ready": ready},
			},
			Data: map[string]string{"revision": revision},
		}
	}

	tests := []struct {
		name                            string
		startingObjects                 []runtime.Object
		expectedLatestAvailableRevision int32
		expectRevision8                 bool
	}{
		{
			name: "content of advertised revision is outdated, new revision is rolled out",
			startingObjects: []runtime.Object{
				&v1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "test-config", Namespace: targetNamespace}, Data: map[string]string{"key": "new"}},
				&v1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "test-config-6", Namespace: targetNamespace}, Data: map[string]string{"key": "old"}},
				// test-config-7 was lost with the restore
				readyStatus("6", "true"),
				readyStatus("7", "false"),
			},
			expectedLatestAvailableRevision: 8,
			expectRevision8:                 true,
		},
		{
			name: "content of advertised revision is current, nothing to do",
			startingObjects: []runtime.Object{
				&v1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "test-config", Namespace: targetNamespace}, Data: map[string]string{"key": "new"}},
				&v1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "test-config-6", Namespace: targetNamespace}, Data: map[string]string{"key": "old"}},
				&v1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "test-config-7", Namespace: targetNamespace}, Data: map[string]string{"key": "new"}},
				readyStatus("6", "true"),
				readyStatus("7", "false"),
			},
			expectedLatestAvailableRevision: 7,
			expectRevision8:                 false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// emulate the "self >= oldSelf" validation of LatestAvailableRevision
			accepted := int32(7)
			var attemptedDowngrades []int32
			validateStatus := func(_ string, status *operatorv1.StaticPodOperatorStatus) error {
				if status == nil {
					return nil
				}
				if status.LatestAvailableRevision < accepted {
					attemptedDowngrades = append(attemptedDowngrades, status.LatestAvailableRevision)
					return fmt.Errorf("latestAvailableRevision: must only increase")
				}
				accepted = status.LatestAvailableRevision
				return nil
			}

			operatorClient := v1helpers.NewFakeStaticPodOperatorClient(
				&operatorv1.StaticPodOperatorSpec{OperatorSpec: operatorv1.OperatorSpec{ManagementState: operatorv1.Managed}},
				&operatorv1.StaticPodOperatorStatus{OperatorStatus: operatorv1.OperatorStatus{LatestAvailableRevision: 7}},
				validateStatus,
				nil,
			)
			kubeClient := fake.NewSimpleClientset(tc.startingObjects...)
			eventRecorder := events.NewRecorder(kubeClient.CoreV1().Events("test"), "test-operator", &v1.ObjectReference{}, clocktesting.NewFakePassiveClock(time.Now()))

			c := NewRevisionController(
				"testing",
				targetNamespace,
				[]RevisionResource{{Name: "test-config"}},
				nil,
				informers.NewSharedInformerFactoryWithOptions(kubeClient, 1*time.Minute, informers.WithNamespace(targetNamespace)),
				operatorClient,
				kubeClient.CoreV1(),
				kubeClient.CoreV1(),
				kubeClient.CoreV1(),
				kubeClient.CoreV1(),
				eventRecorder,
				nil,
				nil,
			)

			// sync a few times to make sure the controller converges and doesn't get stuck
			for i := 0; i < 3; i++ {
				require.NoError(t, c.Sync(context.TODO(), factory.NewSyncContext("RevisionController", eventRecorder)), "sync %d", i)
			}

			require.Empty(t, attemptedDowngrades, "controller must never try to lower LatestAvailableRevision")

			emittedEvents, err := kubeClient.CoreV1().Events("test").List(context.TODO(), metav1.ListOptions{})
			require.NoError(t, err)
			var foundNotReadyEvent bool
			for _, e := range emittedEvents.Items {
				if e.Reason == "LatestAvailableRevisionNotReady" && e.Type == v1.EventTypeWarning {
					foundNotReadyEvent = true
				}
			}
			require.True(t, foundNotReadyEvent, "expected a LatestAvailableRevisionNotReady warning event")

			_, status, _, err := operatorClient.GetStaticPodOperatorState()
			require.NoError(t, err)
			require.Equal(t, tc.expectedLatestAvailableRevision, status.LatestAvailableRevision)

			revision8, err := kubeClient.CoreV1().ConfigMaps(targetNamespace).Get(context.TODO(), "revision-status-8", metav1.GetOptions{})
			if !tc.expectRevision8 {
				require.Error(t, err, "revision-status-8 must not be created")
				return
			}
			require.NoError(t, err)
			require.Equal(t, "true", revision8.Annotations["operator.openshift.io/revision-ready"])
			config8, err := kubeClient.CoreV1().ConfigMaps(targetNamespace).Get(context.TODO(), "test-config-8", metav1.GetOptions{})
			require.NoError(t, err)
			require.Equal(t, map[string]string{"key": "new"}, config8.Data)
		})
	}
}

// TestSyncDoesNotDecideOnStaleCache covers an informer cache that lags behind the API server, e.g. right after the
// controller created a revision. The cache must only be used to detect that there might be work to do, decisions
// must be made from live reads. Acting on the stale view used to create a new revision on top of a revision that
// just wasn't observed yet, over and over again, restarting the rollout on every node.
func TestSyncDoesNotDecideOnStaleCache(t *testing.T) {
	configMap := func(name, value string) *v1.ConfigMap {
		return &v1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: targetNamespace}, Data: map[string]string{"key": value}}
	}
	readyStatus := func(revision string) *v1.ConfigMap {
		return &v1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{
				Name:        "revision-status-" + revision,
				Namespace:   targetNamespace,
				Annotations: map[string]string{"operator.openshift.io/revision-ready": "true"},
			},
			Data: map[string]string{"revision": revision},
		}
	}

	tests := []struct {
		name                            string
		latestAvailableRevision         int32
		liveObjects                     []runtime.Object
		cachedObjects                   []runtime.Object
		expectedLatestAvailableRevision int32
		expectedRevisionContent         map[int32]string
		unexpectedRevisions             []int32
	}{
		{
			name:                    "cache has not observed the latest revision yet, no new revision is created",
			latestAvailableRevision: 2,
			liveObjects: []runtime.Object{
				configMap("test-config", "v2"),
				configMap("test-config-1", "v1"), readyStatus("1"),
				configMap("test-config-2", "v2"), readyStatus("2"),
			},
			cachedObjects: []runtime.Object{
				configMap("test-config", "v2"),
				configMap("test-config-1", "v1"), readyStatus("1"),
			},
			expectedLatestAvailableRevision: 2,
			unexpectedRevisions:             []int32{3},
		},
		{
			name:                    "cache has an outdated input, the new revision is created from the live input",
			latestAvailableRevision: 1,
			liveObjects: []runtime.Object{
				configMap("test-config", "v3"),
				configMap("test-config-1", "v1"), readyStatus("1"),
			},
			cachedObjects: []runtime.Object{
				configMap("test-config", "v2"),
				configMap("test-config-1", "v1"), readyStatus("1"),
			},
			expectedLatestAvailableRevision: 2,
			expectedRevisionContent:         map[int32]string{2: "v3"},
			unexpectedRevisions:             []int32{3},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			operatorClient := v1helpers.NewFakeStaticPodOperatorClient(
				&operatorv1.StaticPodOperatorSpec{OperatorSpec: operatorv1.OperatorSpec{ManagementState: operatorv1.Managed}},
				&operatorv1.StaticPodOperatorStatus{OperatorStatus: operatorv1.OperatorStatus{LatestAvailableRevision: tc.latestAvailableRevision}},
				nil,
				nil,
			)
			kubeClient := fake.NewSimpleClientset(tc.liveObjects...)
			eventRecorder := events.NewRecorder(kubeClient.CoreV1().Events("test"), "test-operator", &v1.ObjectReference{}, clocktesting.NewFakePassiveClock(time.Now()))

			// the informers are never started, their content is the stale view of the cluster
			kubeInformers := v1helpers.NewKubeInformersForNamespaces(kubeClient, targetNamespace)
			configMapIndexer := kubeInformers.InformersFor(targetNamespace).Core().V1().ConfigMaps().Informer().GetIndexer()
			for _, obj := range tc.cachedObjects {
				require.NoError(t, configMapIndexer.Add(obj))
			}
			kubeInformers.InformersFor(targetNamespace).Core().V1().Secrets().Informer()

			c := NewRevisionController(
				"testing",
				targetNamespace,
				[]RevisionResource{{Name: "test-config"}},
				nil,
				kubeInformers.InformersFor(targetNamespace),
				operatorClient,
				v1helpers.CachedConfigMapGetter(kubeClient.CoreV1(), kubeInformers),
				v1helpers.CachedSecretGetter(kubeClient.CoreV1(), kubeInformers),
				kubeClient.CoreV1(),
				kubeClient.CoreV1(),
				eventRecorder,
				nil,
				nil,
			)

			// the cache stays stale across several syncs
			for i := 0; i < 3; i++ {
				require.NoError(t, c.Sync(context.TODO(), factory.NewSyncContext("RevisionController", eventRecorder)), "sync %d", i)
			}

			_, status, _, err := operatorClient.GetStaticPodOperatorState()
			require.NoError(t, err)
			require.Equal(t, tc.expectedLatestAvailableRevision, status.LatestAvailableRevision)

			for revision, value := range tc.expectedRevisionContent {
				cm, err := kubeClient.CoreV1().ConfigMaps(targetNamespace).Get(context.TODO(), fmt.Sprintf("test-config-%d", revision), metav1.GetOptions{})
				require.NoError(t, err)
				require.Equal(t, map[string]string{"key": value}, cm.Data, "revision %d must be created from the live input", revision)
			}
			for _, revision := range tc.unexpectedRevisions {
				_, err := kubeClient.CoreV1().ConfigMaps(targetNamespace).Get(context.TODO(), fmt.Sprintf("revision-status-%d", revision), metav1.GetOptions{})
				require.True(t, apierrors.IsNotFound(err), "revision %d must not be created, got err=%v", revision, err)
			}

			emittedEvents, err := kubeClient.CoreV1().Events("test").List(context.TODO(), metav1.ListOptions{})
			require.NoError(t, err)
			for _, e := range emittedEvents.Items {
				require.NotEqual(t, "LatestAvailableRevisionNotReady", e.Reason, "a stale cache must not be reported as a rolled back revision: %s", e.Message)
			}
		})
	}
}

// TestSyncDoesNotCreateRevisionOnReadError covers live reads failing with an error other than NotFound. The typed
// clients return an empty object alongside the error, which must not be mistaken for empty data and roll out a
// revision without an actual change.
func TestSyncDoesNotCreateRevisionOnReadError(t *testing.T) {
	configMap := func(name, value string) *v1.ConfigMap {
		return &v1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: targetNamespace}, Data: map[string]string{"key": value}}
	}
	secret := func(name, value string) *v1.Secret {
		return &v1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: targetNamespace}, Data: map[string][]byte{"key": []byte(value)}}
	}
	readyStatus := &v1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:        "revision-status-1",
			Namespace:   targetNamespace,
			Annotations: map[string]string{"operator.openshift.io/revision-ready": "true"},
		},
		Data: map[string]string{"revision": "1"},
	}

	for _, tc := range []struct {
		resource, name string
	}{
		{resource: "configmaps", name: "test-config"},
		{resource: "configmaps", name: "test-config-1"},
		{resource: "secrets", name: "test-secret"},
		{resource: "secrets", name: "test-secret-1"},
	} {
		t.Run(fmt.Sprintf("get %s/%s fails", tc.resource, tc.name), func(t *testing.T) {
			operatorClient := v1helpers.NewFakeStaticPodOperatorClient(
				&operatorv1.StaticPodOperatorSpec{OperatorSpec: operatorv1.OperatorSpec{ManagementState: operatorv1.Managed}},
				&operatorv1.StaticPodOperatorStatus{OperatorStatus: operatorv1.OperatorStatus{LatestAvailableRevision: 1}},
				nil,
				nil,
			)
			// the live state matches revision 1, only the failing read could make it look changed
			kubeClient := fake.NewSimpleClientset(
				configMap("test-config", "v1"), configMap("test-config-1", "v1"),
				secret("test-secret", "v1"), secret("test-secret-1", "v1"),
				readyStatus,
			)
			kubeClient.PrependReactor("get", tc.resource, func(action clienttesting.Action) (bool, runtime.Object, error) {
				if action.(clienttesting.GetAction).GetName() == tc.name {
					return true, nil, apierrors.NewServiceUnavailable("etcd leader changed")
				}
				return false, nil, nil
			})
			eventRecorder := events.NewRecorder(kubeClient.CoreV1().Events("test"), "test-operator", &v1.ObjectReference{}, clocktesting.NewFakePassiveClock(time.Now()))

			// the cache reports a changed input, so the live path is taken
			kubeInformers := v1helpers.NewKubeInformersForNamespaces(kubeClient, targetNamespace)
			for _, obj := range []runtime.Object{configMap("test-config", "v2"), configMap("test-config-1", "v1"), readyStatus} {
				require.NoError(t, kubeInformers.InformersFor(targetNamespace).Core().V1().ConfigMaps().Informer().GetIndexer().Add(obj))
			}
			for _, obj := range []runtime.Object{secret("test-secret", "v1"), secret("test-secret-1", "v1")} {
				require.NoError(t, kubeInformers.InformersFor(targetNamespace).Core().V1().Secrets().Informer().GetIndexer().Add(obj))
			}

			c := NewRevisionController(
				"testing",
				targetNamespace,
				[]RevisionResource{{Name: "test-config"}},
				[]RevisionResource{{Name: "test-secret"}},
				kubeInformers.InformersFor(targetNamespace),
				operatorClient,
				v1helpers.CachedConfigMapGetter(kubeClient.CoreV1(), kubeInformers),
				v1helpers.CachedSecretGetter(kubeClient.CoreV1(), kubeInformers),
				kubeClient.CoreV1(),
				kubeClient.CoreV1(),
				eventRecorder,
				nil,
				nil,
			)

			syncErr := c.Sync(context.TODO(), factory.NewSyncContext("RevisionController", eventRecorder))
			require.True(t, apierrors.IsServiceUnavailable(syncErr), "expected the read error to be returned, got %v", syncErr)

			_, status, _, err := operatorClient.GetStaticPodOperatorState()
			require.NoError(t, err)
			require.Equal(t, int32(1), status.LatestAvailableRevision)
			_, err = kubeClient.CoreV1().ConfigMaps(targetNamespace).Get(context.TODO(), "revision-status-2", metav1.GetOptions{})
			require.True(t, apierrors.IsNotFound(err), "revision 2 must not be created, got err=%v", err)
		})
	}
}
