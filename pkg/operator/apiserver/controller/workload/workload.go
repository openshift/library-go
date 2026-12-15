package workload

import (
	"context"
	"errors"
	"fmt"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	kerrors "k8s.io/apimachinery/pkg/util/errors"
	"k8s.io/client-go/kubernetes"
	corev1listers "k8s.io/client-go/listers/core/v1"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/workqueue"
	"k8s.io/utils/ptr"

	operatorv1 "github.com/openshift/api/operator/v1"
	applyoperatorv1 "github.com/openshift/client-go/operator/applyconfigurations/operator/v1"
	"github.com/openshift/library-go/pkg/apps/deployment"
	"github.com/openshift/library-go/pkg/controller/factory"
	"github.com/openshift/library-go/pkg/operator/events"
	"github.com/openshift/library-go/pkg/operator/status"
	"github.com/openshift/library-go/pkg/operator/v1helpers"
)

const (
	workQueueKey = "key"
)

// Delegate captures a set of methods that hold a custom logic
type Delegate interface {
	// Sync a method that will be used for delegation. It should bring the desired workload into operation.
	Sync(ctx context.Context, controllerContext factory.SyncContext) (*appsv1.Deployment, bool, []error)

	// PreconditionFulfilled a method that indicates whether all prerequisites are met and we can Sync.
	//
	// missing preconditions will be reported in the operator's status
	// operator will be degraded, not available and not progressing
	// returned errors (if any) will be added to the Message field
	PreconditionFulfilled(ctx context.Context) (bool, error)

	// WorkloadDeleted indicates whether the delegate workload has been deleted or not. It returns a bool
	// flag to indicate this, a string representing the workload's name and an error. When true, this
	// controller will remove any fields from the operator status that the controller is managing, and
	// will also remove the version field.
	WorkloadDeleted(ctx context.Context) (bool, string, error)
}

// Controller is a generic workload controller that deals with Deployment resource.
// Callers must provide a sync function for delegation. It should bring the desired workload into operation.
// The returned state along with errors will be converted into conditions and persisted in the status field.
type Controller struct {
	controllerInstanceName string
	// conditionsPrefix an optional prefix that will be used as operator's condition type field for example APIServerDeploymentDegraded where APIServer indicates the prefix
	conditionsPrefix     string
	operatorNamespace    string
	targetNamespace      string
	targetOperandVersion string
	// operandNamePrefix is used to set the version for an operand via versionRecorder.SetVersion method
	operandNamePrefix string

	podsLister corev1listers.PodLister
	// podFailureTracker follows pods flapping between Ready and NotReady across syncs.
	podFailureTracker *deployment.PodFailureTracker

	operatorClient v1helpers.OperatorClient
	kubeClient     kubernetes.Interface

	delegate           Delegate
	queue              workqueue.RateLimitingInterface
	versionRecorder    status.VersionGetter
	preRunCachesSynced []cache.InformerSynced
}

// NewController creates a brand new Controller instance.
//
// the "instanceName" param will be used to set conditions in the status field. It will be suffixed with "WorkloadController",
// so it can end up in the condition in the form of "OAuthAPIWorkloadControllerDeploymentAvailable"
//
// the "operatorNamespace" is used to set "version-mapping" in the correct namespace
//
// the "targetNamespace" represent the namespace for the managed resource (DaemonSet)
func NewController(instanceName, operatorNamespace, targetNamespace, targetOperandVersion, operandNamePrefix, conditionsPrefix string,
	operatorClient v1helpers.OperatorClient,
	kubeClient kubernetes.Interface,
	podLister corev1listers.PodLister,
	informers []factory.Informer,
	tagetNamespaceInformers []factory.Informer,
	delegate Delegate,
	eventRecorder events.Recorder,
	versionRecorder status.VersionGetter,
) factory.Controller {
	controllerRef := &Controller{
		controllerInstanceName: factory.ControllerInstanceName(instanceName, "Workload"),
		operatorNamespace:      operatorNamespace,
		targetNamespace:        targetNamespace,
		targetOperandVersion:   targetOperandVersion,
		operandNamePrefix:      operandNamePrefix,
		conditionsPrefix:       conditionsPrefix,
		operatorClient:         operatorClient,
		kubeClient:             kubeClient,
		podsLister:             podLister,
		podFailureTracker:      deployment.NewPodFailureTracker(),
		delegate:               delegate,
		versionRecorder:        versionRecorder,
		queue:                  workqueue.NewNamedRateLimitingQueue(workqueue.DefaultControllerRateLimiter(), instanceName),
	}

	c := factory.New()
	for _, nsi := range tagetNamespaceInformers {
		c.WithNamespaceInformer(nsi, targetNamespace)
	}

	return c.WithSync(controllerRef.sync).
		WithControllerInstanceName(controllerRef.controllerInstanceName).
		WithInformers(informers...).
		ToController(
			fmt.Sprintf("%sWorkloadController", controllerRef.controllerInstanceName),
			eventRecorder,
		)
}

func (c *Controller) sync(ctx context.Context, controllerContext factory.SyncContext) error {
	operatorSpec, _, _, err := c.operatorClient.GetOperatorState()
	if err != nil {
		return err
	}

	if run, err := c.shouldSync(ctx, operatorSpec, controllerContext.Recorder()); !run {
		return err
	}

	if fulfilled, err := c.delegate.PreconditionFulfilled(ctx); err != nil {
		return c.updateOperatorStatus(ctx, controllerContext, nil, false, false, []error{err})
	} else if !fulfilled {
		return c.updateOperatorStatus(ctx, controllerContext, nil, false, false, nil)
	}

	if deleted, operandName, err := c.delegate.WorkloadDeleted(ctx); err != nil {
		return c.updateOperatorStatus(ctx, controllerContext, nil, false, false, []error{err})
	} else if deleted {
		// Server-Side-Apply with an empty operator status for the specific field manager will effectively
		// remove any conditions and generations owned by it, because the respective API fields have 'map'
		// as the list type where field managers can be list element-specific
		if err := c.operatorClient.ApplyOperatorStatus(ctx, c.controllerInstanceName, applyoperatorv1.OperatorStatus()); err != nil {
			return err
		}

		c.versionRecorder.UnsetVersion(c.constructOperandNameFor(operandName))
		return nil
	}

	workload, operatorConfigAtHighestGeneration, errs := c.delegate.Sync(ctx, controllerContext)

	return c.updateOperatorStatus(ctx, controllerContext, workload, operatorConfigAtHighestGeneration, true, errs)
}

// shouldSync checks ManagementState to determine if we can run this operator, probably set by a cluster administrator.
func (c *Controller) shouldSync(ctx context.Context, operatorSpec *operatorv1.OperatorSpec, eventsRecorder events.Recorder) (bool, error) {
	switch operatorSpec.ManagementState {
	case operatorv1.Managed:
		return true, nil
	case operatorv1.Unmanaged:
		return false, nil
	case operatorv1.Removed:
		if err := c.kubeClient.CoreV1().Namespaces().Delete(ctx, c.targetNamespace, metav1.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) {
			return false, err
		}
		return false, nil
	default:
		eventsRecorder.Warningf("ManagementStateUnknown", "Unrecognized operator management state %q", operatorSpec.ManagementState)
		return false, nil
	}
}

// updateOperatorStatus updates the status based on the actual workload and errors that might have occurred during synchronization.
func (c *Controller) updateOperatorStatus(ctx context.Context, syncCtx factory.SyncContext, workload *appsv1.Deployment, operatorConfigAtHighestGeneration bool, preconditionsReady bool, errs []error) (err error) {
	if errs == nil {
		errs = []error{}
	}

	deploymentAvailableCondition := applyoperatorv1.OperatorCondition().
		WithType(fmt.Sprintf("%sDeployment%s", c.conditionsPrefix, operatorv1.OperatorStatusTypeAvailable))

	workloadDegradedCondition := applyoperatorv1.OperatorCondition().
		WithType(fmt.Sprintf("%sWorkloadDegraded", c.conditionsPrefix))

	deploymentDegradedCondition := applyoperatorv1.OperatorCondition().
		WithType(fmt.Sprintf("%sDeploymentDegraded", c.conditionsPrefix))

	deploymentProgressingCondition := applyoperatorv1.OperatorCondition().
		WithType(fmt.Sprintf("%sDeployment%s", c.conditionsPrefix, operatorv1.OperatorStatusTypeProgressing))

	status := applyoperatorv1.OperatorStatus()
	if workload != nil {
		// The Hash field is not required since the LastGeneration field is enough to uniquely identify a Deployment's desired state
		status = status.WithGenerations(applyoperatorv1.GenerationStatus().
			WithGroup("apps").
			WithResource("deployments").
			WithNamespace(workload.Namespace).
			WithName(workload.Name).
			WithLastGeneration(workload.Generation),
		)
	}

	defer func() {
		status = status.WithConditions(
			deploymentAvailableCondition,
			deploymentDegradedCondition,
			deploymentProgressingCondition,
			workloadDegradedCondition,
		)

		if applyError := c.operatorClient.ApplyOperatorStatus(ctx, c.controllerInstanceName, status); applyError != nil {
			err = applyError
		}
	}()

	if !preconditionsReady {
		message := errMessage(errs)
		if len(message) == 0 {
			message = "the operator didn't specify what preconditions are missing"
		}

		// we are degraded, not available and we are not progressing

		deploymentDegradedCondition = deploymentDegradedCondition.
			WithStatus(operatorv1.ConditionTrue).
			WithReason("PreconditionNotFulfilled").
			WithMessage(message)

		deploymentAvailableCondition = deploymentAvailableCondition.
			WithStatus(operatorv1.ConditionFalse).
			WithReason("PreconditionNotFulfilled")

		deploymentProgressingCondition = deploymentProgressingCondition.
			WithStatus(operatorv1.ConditionFalse).
			WithReason("PreconditionNotFulfilled")

		workloadDegradedCondition = workloadDegradedCondition.
			WithStatus(operatorv1.ConditionTrue).
			WithReason("PreconditionNotFulfilled").
			WithMessage(message)

		return kerrors.NewAggregate(errs)
	}

	// Errors can be appended to errs while computing the conditions below,
	// so SyncError is evaluated on return, overriding the other WorkloadDegraded reasons.
	// Deferred calls run in LIFO order, so this runs before the status is applied above.
	defer func() {
		if len(errs) > 0 {
			workloadDegradedCondition = workloadDegradedCondition.
				WithStatus(operatorv1.ConditionTrue).
				WithReason("SyncError").
				WithMessage(errMessage(errs))
		}
	}()

	if workload == nil {
		message := fmt.Sprintf("deployment for namespace %s: could not be retrieved", c.targetNamespace)
		deploymentAvailableCondition = deploymentAvailableCondition.
			WithStatus(operatorv1.ConditionFalse).
			WithReason("NoDeployment").
			WithMessage(message)

		deploymentProgressingCondition = deploymentProgressingCondition.
			WithStatus(operatorv1.ConditionTrue).
			WithReason("NoDeployment").
			WithMessage(message)

		deploymentDegradedCondition = deploymentDegradedCondition.
			WithStatus(operatorv1.ConditionTrue).
			WithReason("NoDeployment").
			WithMessage(message)

		workloadDegradedCondition = workloadDegradedCondition.
			WithStatus(operatorv1.ConditionTrue).
			WithReason("NoDeployment").
			WithMessage(message)

		return kerrors.NewAggregate(errs)
	}

	workloadDegradedCondition = workloadDegradedCondition.WithStatus(operatorv1.ConditionFalse)

	if workload.Status.AvailableReplicas == 0 {
		deploymentAvailableCondition = deploymentAvailableCondition.
			WithStatus(operatorv1.ConditionFalse).
			WithReason("NoPod").
			WithMessage(fmt.Sprintf("no %s.%s pods available on any node", workload.Name, c.targetNamespace))
	} else {
		deploymentAvailableCondition = deploymentAvailableCondition.
			WithStatus(operatorv1.ConditionTrue).
			WithReason("AsExpected")
	}

	// DeploymentProgressingCondition does not account for terminating pods, which
	// don't appear in any of the other status fields but still can exist in a state
	// where they are accepting connections and would contribute to unexpected behavior
	// when we report Progressing=False. The case of too many pods might occur for
	// example if `TerminationGracePeriodSeconds` is set.
	//
	// The workload should ensure this does not happen by using for example EnsureAtMostOnePodPerNode
	// so that the old pods terminate before the new ones are started.
	progressingCond := deployment.DeploymentProgressingCondition(workload)
	deploymentProgressingCondition = deploymentProgressingCondition.
		WithStatus(progressingCond.Status).
		WithReason(progressingCond.Reason).
		WithMessage(progressingCond.Message)

	// Degraded is reported when the progress deadline has been exceeded, or when the workload
	// is not rolling out and is missing available replicas, with either none available
	// or some pods failing. Errors from inspecting the pods are surfaced via WorkloadDegraded (SyncError).
	degradedCond, recheckAfter, err := c.podFailureTracker.DegradedCondition(workload, c.podsLister, time.Now())
	if err != nil {
		errs = append(errs, err)
	}
	// A pod reaching its deadline does not necessarily trigger an informer event,
	// so make sure the condition is evaluated again by then.
	if recheckAfter > 0 {
		syncCtx.Queue().AddAfter(syncCtx.QueueKey(), recheckAfter)
	}
	deploymentDegradedCondition = deploymentDegradedCondition.
		WithStatus(degradedCond.Status).
		WithReason(degradedCond.Reason).
		WithMessage(degradedCond.Message)

	desiredReplicas := ptr.Deref(workload.Spec.Replicas, 1)
	// During a rollout the default maxSurge (25%) will allow the available
	// replicas to temporarily exceed the desired replica count.
	workloadHasAllPodsAvailable := workload.Status.AvailableReplicas >= desiredReplicas

	// if the deployment is all available and at the expected generation, then update the version to the latest
	// when we update, the image pull spec should immediately be different, which should immediately cause a deployment rollout
	// which should immediately result in a deployment generation diff, which should cause this block to be skipped until it is ready.
	workloadAtHighestGeneration := workload.ObjectMeta.Generation == workload.Status.ObservedGeneration
	workloadHasAllPodsUpdated := workload.Status.UpdatedReplicas == desiredReplicas
	if workloadAtHighestGeneration && workloadHasAllPodsAvailable && workloadHasAllPodsUpdated && operatorConfigAtHighestGeneration {
		c.versionRecorder.SetVersion(c.constructOperandNameFor(workload.Name), c.targetOperandVersion)
	}

	if len(errs) > 0 {
		return kerrors.NewAggregate(errs)
	}
	return nil
}

func (c *Controller) constructOperandNameFor(name string) string {
	if len(c.operandNamePrefix) > 0 {
		return fmt.Sprintf("%s-%s", c.operandNamePrefix, name)
	}

	return name
}

// errMessage joins error messages, one per line, skipping nil errors.
func errMessage(errs []error) string {
	if err := errors.Join(errs...); err != nil {
		return err.Error()
	}
	return ""
}

// EnsureAtMostOnePodPerNode updates the deployment spec to prevent more than
// one pod of a given replicaset from landing on a node. It accomplishes this
// by adding a label on the template and updates the pod anti-affinity term to include that label.
func EnsureAtMostOnePodPerNode(spec *appsv1.DeploymentSpec, component string) error {
	if len(component) == 0 {
		return errors.New("please specify the component name")
	}

	antiAffinityKey := fmt.Sprintf("%s-anti-affinity", component)
	antiAffinityValue := "true"

	// Label the pod template with the template hash
	spec.Template.Labels[antiAffinityKey] = antiAffinityValue

	// Ensure that match labels are defined
	if spec.Selector == nil {
		return fmt.Errorf("deployment is missing spec.selector")
	}
	if len(spec.Selector.MatchLabels) == 0 {
		return fmt.Errorf("deployment is missing spec.selector.matchLabels")
	}

	// Ensure anti-affinity selects on the uuid
	antiAffinityMatchLabels := map[string]string{
		antiAffinityKey: antiAffinityValue,
	}
	// Ensure anti-affinity selects on the same labels as the deployment
	for key, value := range spec.Selector.MatchLabels {
		antiAffinityMatchLabels[key] = value
	}

	// Add an anti-affinity rule to the pod template that precludes more than
	// one pod for a uuid from being scheduled to a node.
	spec.Template.Spec.Affinity = &corev1.Affinity{
		PodAntiAffinity: &corev1.PodAntiAffinity{
			RequiredDuringSchedulingIgnoredDuringExecution: []corev1.PodAffinityTerm{
				{
					TopologyKey: "kubernetes.io/hostname",
					LabelSelector: &metav1.LabelSelector{
						MatchLabels: antiAffinityMatchLabels,
					},
				},
			},
		},
	}

	return nil
}

// CountNodesFuncWrapper returns a function that returns the number of nodes that match the given
// selector. This supports determining the number of master nodes to
// allow setting the deployment replica count to match.
func CountNodesFuncWrapper(nodeLister corev1listers.NodeLister) func(nodeSelector map[string]string) (*int32, error) {
	return func(nodeSelector map[string]string) (*int32, error) {
		nodes, err := nodeLister.List(labels.SelectorFromSet(nodeSelector))
		if err != nil {
			return nil, err
		}
		replicas := int32(len(nodes))
		return &replicas, nil
	}
}
