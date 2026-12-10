package revisioncontroller

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	applyoperatorv1 "github.com/openshift/client-go/operator/applyconfigurations/operator/v1"
	"github.com/openshift/library-go/pkg/controller/factory"
	"github.com/openshift/library-go/pkg/operator/events"
	"github.com/openshift/library-go/pkg/operator/management"
	"github.com/openshift/library-go/pkg/operator/resource/resourceapply"
	"github.com/openshift/library-go/pkg/operator/v1helpers"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/client-go/informers"
	corev1client "k8s.io/client-go/kubernetes/typed/core/v1"
	corev1listers "k8s.io/client-go/listers/core/v1"
	"k8s.io/klog/v2"
)

// RevisionController monitors configmaps and secrets, comparing them against their revision snapshots.
// When these resources change, it increments the revision counter, updates the LatestAvailableRevision
// field in the operator config, and creates new revision-suffixed snapshots.
type RevisionController struct {
	controllerInstanceName string

	targetNamespace string
	// configMaps is the list of configmaps that are directly copied. A different actor/controller modifies these.
	// the first element should be the configmap that contains the static pod manifest
	configMaps []RevisionResource
	// secrets is a list of secrets that are directly copied for the current values. A different actor/controller modifies these.
	secrets []RevisionResource

	operatorClient  v1helpers.OperatorClient
	configMapClient corev1client.ConfigMapInterface
	secretClient    corev1client.SecretInterface
	configMapLister corev1listers.ConfigMapNamespaceLister
	secretLister    corev1listers.SecretNamespaceLister

	revisionPrecondition   PreconditionFunc
	revisionReadinessCheck ReadinessCheckFunc
}

type RevisionResource struct {
	Name     string
	Optional bool
}

// PreconditionFunc checks if revision precondition is met (is true) and then proceeeds with the creation of new revision
type PreconditionFunc func(ctx context.Context) (bool, error)

// ReadinessCheckFunc validates the assembled revision data after all resources have been copied but before the revision is marked as ready.
type ReadinessCheckFunc func(ctx context.Context, revision int32) (bool, error)

// NewRevisionController creates a revision controller using the supplied
// getters. It is retained for existing callers; new static pod code should use
// NewRevisionControllerWithClientsAndListers.
func NewRevisionController(
	instanceName string,
	targetNamespace string,
	configMaps []RevisionResource,
	secrets []RevisionResource,
	kubeInformersForTargetNamespace informers.SharedInformerFactory,
	operatorClient v1helpers.OperatorClient,
	configMapGetter corev1client.ConfigMapsGetter,
	secretGetter corev1client.SecretsGetter,
	eventRecorder events.Recorder,
	revisionPrecondition PreconditionFunc,
	revisionReadinessCheck ReadinessCheckFunc,
) factory.Controller {
	return newRevisionController(
		instanceName,
		targetNamespace,
		configMaps,
		secrets,
		kubeInformersForTargetNamespace,
		operatorClient,
		revisionResourceAccessors{
			configMapClient: configMapGetter.ConfigMaps(targetNamespace),
			secretClient:    secretGetter.Secrets(targetNamespace),
		},
		eventRecorder,
		revisionPrecondition,
		revisionReadinessCheck,
	)
}

// NewRevisionControllerWithClientsAndListers creates a revision controller
// whose cache reads and API requests are explicit. A cache miss is checked
// against the API only to detect an informer cache inconsistency; the live
// object is never used to continue reconciliation.
func NewRevisionControllerWithClientsAndListers(
	instanceName string,
	targetNamespace string,
	configMaps []RevisionResource,
	secrets []RevisionResource,
	kubeInformersForTargetNamespace informers.SharedInformerFactory,
	operatorClient v1helpers.OperatorClient,
	configMapClient corev1client.ConfigMapInterface,
	configMapLister corev1listers.ConfigMapNamespaceLister,
	secretClient corev1client.SecretInterface,
	secretLister corev1listers.SecretNamespaceLister,
	eventRecorder events.Recorder,
	revisionPrecondition PreconditionFunc,
	revisionReadinessCheck ReadinessCheckFunc,
) factory.Controller {
	return newRevisionController(
		instanceName,
		targetNamespace,
		configMaps,
		secrets,
		kubeInformersForTargetNamespace,
		operatorClient,
		revisionResourceAccessors{
			configMapClient: configMapClient,
			configMapLister: configMapLister,
			secretClient:    secretClient,
			secretLister:    secretLister,
		},
		eventRecorder,
		revisionPrecondition,
		revisionReadinessCheck,
	)
}

type revisionResourceAccessors struct {
	configMapClient corev1client.ConfigMapInterface
	configMapLister corev1listers.ConfigMapNamespaceLister
	secretClient    corev1client.SecretInterface
	secretLister    corev1listers.SecretNamespaceLister
}

func newRevisionController(
	instanceName string,
	targetNamespace string,
	configMaps []RevisionResource,
	secrets []RevisionResource,
	kubeInformersForTargetNamespace informers.SharedInformerFactory,
	operatorClient v1helpers.OperatorClient,
	accessors revisionResourceAccessors,
	eventRecorder events.Recorder,
	revisionPrecondition PreconditionFunc,
	revisionReadinessCheck ReadinessCheckFunc,
) factory.Controller {
	if revisionPrecondition == nil {
		revisionPrecondition = func(ctx context.Context) (bool, error) {
			return true, nil
		}
	}
	if revisionReadinessCheck == nil {
		revisionReadinessCheck = func(_ context.Context, _ int32) (bool, error) {
			return true, nil
		}
	}

	c := &RevisionController{
		controllerInstanceName: factory.ControllerInstanceName(instanceName, "RevisionController"),
		targetNamespace:        targetNamespace,
		configMaps:             configMaps,
		secrets:                secrets,

		operatorClient:         operatorClient,
		configMapClient:        accessors.configMapClient,
		secretClient:           accessors.secretClient,
		configMapLister:        accessors.configMapLister,
		secretLister:           accessors.secretLister,
		revisionPrecondition:   revisionPrecondition,
		revisionReadinessCheck: revisionReadinessCheck,
	}

	return factory.New().
		WithInformers(
			operatorClient.Informer(),
			kubeInformersForTargetNamespace.Core().V1().ConfigMaps().Informer(),
			kubeInformersForTargetNamespace.Core().V1().Secrets().Informer(),
		).
		WithSync(c.sync).
		WithSyncDegradedOnError(operatorClient).
		ResyncEvery(1*time.Minute).
		ToController(
			"RevisionController",
			eventRecorder,
		)
}

func (c RevisionController) getConfigMap(ctx context.Context, name string) (*corev1.ConfigMap, error) {
	if c.configMapLister == nil {
		return c.configMapClient.Get(ctx, name, metav1.GetOptions{})
	}

	configMap, err := c.configMapLister.Get(name)
	if !apierrors.IsNotFound(err) {
		return configMap, err
	}

	_, liveErr := c.configMapClient.Get(ctx, name, metav1.GetOptions{})
	switch {
	case liveErr == nil:
		return nil, fmt.Errorf("configmap %s/%s exists in the API but is missing from the informer cache", c.targetNamespace, name)
	case apierrors.IsNotFound(liveErr):
		return nil, err
	default:
		return nil, fmt.Errorf("unable to verify informer cache miss for configmap %s/%s: %w", c.targetNamespace, name, liveErr)
	}
}

func (c RevisionController) getSecret(ctx context.Context, name string) (*corev1.Secret, error) {
	if c.secretLister == nil {
		return c.secretClient.Get(ctx, name, metav1.GetOptions{})
	}

	secret, err := c.secretLister.Get(name)
	if !apierrors.IsNotFound(err) {
		return secret, err
	}

	_, liveErr := c.secretClient.Get(ctx, name, metav1.GetOptions{})
	switch {
	case liveErr == nil:
		return nil, fmt.Errorf("secret %s/%s exists in the API but is missing from the informer cache", c.targetNamespace, name)
	case apierrors.IsNotFound(liveErr):
		return nil, err
	default:
		return nil, fmt.Errorf("unable to verify informer cache miss for secret %s/%s: %w", c.targetNamespace, name, liveErr)
	}
}

func (c RevisionController) listConfigMaps(ctx context.Context) ([]*corev1.ConfigMap, error) {
	if c.configMapLister != nil {
		return c.configMapLister.List(labels.Everything())
	}

	list, err := c.configMapClient.List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	configMaps := make([]*corev1.ConfigMap, len(list.Items))
	for i := range list.Items {
		configMaps[i] = &list.Items[i]
	}
	return configMaps, nil
}

// resourceapply's sync helpers accept a namespace getter, while the revision
// controller deliberately stores clients already scoped to targetNamespace.
// These adapters expose only that bound client and contain no lister behavior.
type fixedConfigMapsGetter struct {
	client corev1client.ConfigMapInterface
}

func (g fixedConfigMapsGetter) ConfigMaps(string) corev1client.ConfigMapInterface {
	return g.client
}

type fixedSecretsGetter struct {
	client corev1client.SecretInterface
}

func (g fixedSecretsGetter) Secrets(string) corev1client.SecretInterface {
	return g.client
}

// createRevisionIfNeeded takes care of creating content for the static pods to use.
// returns whether or not requeue and if an error happened when updating status. Normally it updates status itself.
func (c RevisionController) createRevisionIfNeeded(ctx context.Context, recorder events.Recorder, currentLastAvailableRevision int32) error {
	isLatestRevisionCurrent, requiredIsNotFound, reason, err := c.isLatestRevisionCurrent(ctx, currentLastAvailableRevision)
	if err != nil {
		return err
	}

	// check to make sure that the latestRevision has the exact content we expect.  No mutation here, so we start creating the next Revision only when it is required
	if isLatestRevisionCurrent {
		klog.V(4).Infof("Returning early, %d triggered and up to date", currentLastAvailableRevision)
		return nil
	}

	nextRevision := currentLastAvailableRevision + 1
	var createdNewRevision bool
	// check to make sure no new revision is created when a required object is missing
	if requiredIsNotFound {
		err = fmt.Errorf("%v", reason)
	} else {
		recorder.Eventf("StartingNewRevision", "new revision %d triggered by %q", nextRevision, reason)
		createdNewRevision, err = c.createNewRevision(ctx, recorder, nextRevision, reason)
	}

	if err != nil {
		return err
	}

	if !createdNewRevision {
		klog.V(4).Infof("Revision %v not created", nextRevision)
		return nil
	}

	recorder.Eventf("RevisionTriggered", "new revision %d triggered by %q", nextRevision, reason)

	status := applyoperatorv1.OperatorStatus().
		WithLatestAvailableRevision(nextRevision)
	updateError := c.operatorClient.ApplyOperatorStatus(ctx, c.controllerInstanceName, status)
	if updateError != nil {
		return updateError
	}

	return nil
}

func nameFor(name string, revision int32) string {
	return fmt.Sprintf("%s-%d", name, revision)
}

// isLatestRevisionCurrent returns whether the latest revision is up to date and an optional reason.
// Read errors other than NotFound are returned to stop reconciliation rather than
// interpreting an incomplete cache as a change that needs a new revision.
func (c RevisionController) isLatestRevisionCurrent(ctx context.Context, revision int32) (bool, bool, string, error) {
	configChanges := []string{}
	for _, cm := range c.configMaps {
		requiredData := map[string]string{}
		existingData := map[string]string{}

		required, err := c.getConfigMap(ctx, cm.Name)
		if apierrors.IsNotFound(err) && !cm.Optional {
			return false, true, err.Error(), nil
		}
		if err != nil && !apierrors.IsNotFound(err) {
			return false, false, "", fmt.Errorf("failed to read configmap/%s: %w", cm.Name, err)
		}
		existing, err := c.getConfigMap(ctx, nameFor(cm.Name, revision))
		if apierrors.IsNotFound(err) && !cm.Optional {
			return false, false, err.Error(), nil
		}
		if err != nil && !apierrors.IsNotFound(err) {
			return false, false, "", fmt.Errorf("failed to read revision configmap/%s: %w", nameFor(cm.Name, revision), err)
		}
		if required != nil {
			requiredData = required.Data
		}
		if existing != nil {
			existingData = existing.Data
		}
		if !equality.Semantic.DeepEqual(existingData, requiredData) {
			if klog.V(4).Enabled() {
				klog.Infof("configmap %q changes for revision %d: %s", cm.Name, revision, resourceapply.JSONPatchNoError(existing, required))
			}
			// "configmap/foo has changed" when there is actual change in data
			// "configmap/foo has been created" when the existing configmap was empty (iow. the configmap is optional)
			verb := "changed"
			if len(existingData) == 0 {
				verb = "been created"
			}
			req := "required"
			if cm.Optional {
				req = "optional"
			}
			configChanges = append(configChanges, fmt.Sprintf("%s configmap/%s has %s", req, cm.Name, verb))
		}
	}

	secretChanges := []string{}
	for _, s := range c.secrets {
		requiredData := map[string][]byte{}
		existingData := map[string][]byte{}

		required, err := c.getSecret(ctx, s.Name)
		if apierrors.IsNotFound(err) && !s.Optional {
			return false, true, err.Error(), nil
		}
		if err != nil && !apierrors.IsNotFound(err) {
			return false, false, "", fmt.Errorf("failed to read secret/%s: %w", s.Name, err)
		}
		existing, err := c.getSecret(ctx, nameFor(s.Name, revision))
		if apierrors.IsNotFound(err) && !s.Optional {
			return false, false, err.Error(), nil
		}
		if err != nil && !apierrors.IsNotFound(err) {
			return false, false, "", fmt.Errorf("failed to read revision secret/%s: %w", nameFor(s.Name, revision), err)
		}
		if required != nil {
			requiredData = required.Data
		}
		if existing != nil {
			existingData = existing.Data
		}
		if !equality.Semantic.DeepEqual(existingData, requiredData) {
			if klog.V(4).Enabled() {
				klog.Infof("Secret %q changes for revision %d: %s", s.Name, revision, resourceapply.JSONPatchSecretNoError(existing, required))
			}
			// "configmap/foo has changed" when there is actual change in data
			// "configmap/foo has been created" when the existing configmap was empty (iow. the configmap is optional)
			verb := "changed"
			if len(existingData) == 0 {
				verb = "been created"
			}
			req := "required"
			if s.Optional {
				req = "optional"
			}
			secretChanges = append(secretChanges, fmt.Sprintf("%s secret/%s has %s", req, s.Name, verb))
		}
	}

	if len(secretChanges) > 0 || len(configChanges) > 0 {
		return false, false, strings.Join(append(secretChanges, configChanges...), ","), nil
	}

	return true, false, "", nil
}

// returns true if we created a revision
func (c RevisionController) createNewRevision(ctx context.Context, recorder events.Recorder, revision int32, reason string) (bool, error) {
	configMapsClient := fixedConfigMapsGetter{client: c.configMapClient}
	secretsClient := fixedSecretsGetter{client: c.secretClient}

	// Create a new InProgress status configmap
	desiredStatusConfigMap := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: c.targetNamespace,
			Name:      nameFor("revision-status", revision),
			Annotations: map[string]string{
				"operator.openshift.io/revision-ready": "false",
			},
			Labels: map[string]string{
				"operator.openshift.io/controller-instance-name": c.controllerInstanceName,
			},
		},
		Data: map[string]string{
			"revision": fmt.Sprintf("%d", revision),
			"reason":   reason,
		},
	}
	createdStatus, err := c.configMapClient.Create(ctx, desiredStatusConfigMap, metav1.CreateOptions{})
	switch {
	case apierrors.IsAlreadyExists(err):
		// Read the existing status directly from the API to check its annotation.
		createdStatus, err = c.configMapClient.Get(ctx, desiredStatusConfigMap.Name, metav1.GetOptions{})
		if err != nil {
			return false, err
		}
		if createdStatus.Annotations["operator.openshift.io/revision-ready"] == "true" {
			// no work to do because our cache is out of date and when we're updated, we will be able to see the result
			klog.Infof("down the branch indicating that our cache was out of date and we're trying to recreate a revision.")
			return false, nil
		}
		// update the sync and continue
	case err != nil:
		return false, err
	}

	ownerRefs := []metav1.OwnerReference{{
		APIVersion: "v1",
		Kind:       "ConfigMap",
		Name:       createdStatus.Name,
		UID:        createdStatus.UID,
	}}

	for _, cm := range c.configMaps {
		obj, _, err := resourceapply.SyncConfigMapWithLabels(
			ctx,
			configMapsClient,
			recorder,
			c.targetNamespace,
			cm.Name,
			c.targetNamespace,
			nameFor(cm.Name, revision),
			ownerRefs,
			map[string]string{"operator.openshift.io/controller-instance-name": c.controllerInstanceName},
		)
		if err != nil {
			return false, err
		}
		if obj == nil && !cm.Optional {
			return false, apierrors.NewNotFound(corev1.Resource("configmaps"), cm.Name)
		}
	}
	for _, s := range c.secrets {
		obj, _, err := resourceapply.SyncSecretWithLabels(
			ctx,
			secretsClient,
			recorder,
			c.targetNamespace,
			s.Name,
			c.targetNamespace,
			nameFor(s.Name, revision),
			ownerRefs,
			map[string]string{"operator.openshift.io/controller-instance-name": c.controllerInstanceName},
		)
		if err != nil {
			return false, err
		}
		if obj == nil && !s.Optional {
			return false, apierrors.NewNotFound(corev1.Resource("secrets"), s.Name)
		}
	}

	// We run the revision readiness check here because the revision-status ConfigMap is already
	// created, but it isn't marked as ready yet (it doesn't have the "revision-ready" annotation yet).
	// It is safe for this check to fail because without that annotation, getLatestAvailableRevision
	// will not include it, LatestAvailableRevision will not advance, and the installer controller will
	// never attempt to deploy it.
	// The platform converges by retrying: on the next sync loop, createNewRevision is called again for
	// the same revision number. The revision-status ConfigMap already exists, so the Create call falls
	// into the IsAlreadyExists branch, which detects the missing annotation and re-runs the readiness
	// check. This repeats until the check passes or the error is resolved.
	if ready, err := c.revisionReadinessCheck(ctx, revision); err != nil {
		return false, fmt.Errorf("revision readiness check failed for revision %d: %w", revision, err)
	} else if !ready {
		return false, nil
	}

	if createdStatus.Annotations == nil {
		createdStatus.Annotations = map[string]string{}
	}
	if createdStatus.Labels == nil {
		createdStatus.Labels = map[string]string{}
	}
	createdStatus.Annotations["operator.openshift.io/revision-ready"] = "true"
	createdStatus.Labels["operator.openshift.io/controller-instance-name"] = c.controllerInstanceName
	if _, err := c.configMapClient.Update(ctx, createdStatus, metav1.UpdateOptions{}); err != nil {
		return false, err
	}

	return true, nil
}

// getLatestAvailableRevision returns the latest known revision to the operator
// This is determined by checking revision status configmaps.
func (c RevisionController) getLatestAvailableRevision(ctx context.Context) (int32, error) {
	configMaps, err := c.listConfigMaps(ctx)
	if err != nil {
		return 0, err
	}
	var latestRevision int32
	for _, configMap := range configMaps {
		if !strings.HasPrefix(configMap.Name, "revision-status-") {
			// if it's not a revision status configmap, skip
			continue
		}
		if configMap.Annotations["operator.openshift.io/revision-ready"] != "true" {
			// we only want to include ready revisions.
			continue
		}
		if revision, ok := configMap.Data["revision"]; ok {
			revisionNumber, err := strconv.Atoi(revision)
			if err != nil {
				return 0, err
			}
			if int32(revisionNumber) > latestRevision {
				latestRevision = int32(revisionNumber)
			}
		}
	}
	// If there are no configmaps, then this should actually be revision 0
	return latestRevision, nil
}

func (c RevisionController) sync(ctx context.Context, syncCtx factory.SyncContext) error {
	operatorSpec, operatorStatus, _, err := c.operatorClient.GetOperatorState()
	if err != nil {
		return err
	}

	if !management.IsOperatorManaged(operatorSpec.ManagementState) {
		return nil
	}

	// If the operator status's latest available revision is not the same as the observed latest revision, update the operator.
	// This needs to be done even if the revision precondition is not met because it ensures our operator status is
	// correct for all consumers.
	// This ensures the operator status accurately reflects the latest revision.
	latestObservedRevision, err := c.getLatestAvailableRevision(ctx)
	if err != nil {
		return err
	}
	if latestObservedRevision > 0 && latestObservedRevision > operatorStatus.LatestAvailableRevision {
		// Then make sure that revision number is what's in the operator status
		status := applyoperatorv1.OperatorStatus().
			WithLatestAvailableRevision(latestObservedRevision)
		err := c.operatorClient.ApplyOperatorStatus(ctx, c.controllerInstanceName, status)
		if err != nil {
			return err
		}
		// we will be called again because the update will self-feed the informer
		return nil
	}
	if latestObservedRevision < operatorStatus.LatestAvailableRevision {
		// The operator status advertises a revision that is newer than the highest ready revision-status configmap.
		// This can happen transiently when our configmap view lags behind, or permanently when the backing storage
		// was rolled back (e.g. after an etcd restore) and the write marking the revision as ready was lost.
		// LatestAvailableRevision must only increase (enforced by API validation), so attempting to lower it would
		// fail on every sync and block any further revisions from being created.
		// Instead, continue with the advertised revision: if its content no longer matches the current inputs,
		// a new revision is rolled out on top of it, which brings the status and the ready revisions back in sync.
		// We deliberately do not re-assemble the advertised revision in place, as it may already be installed.
		syncCtx.Recorder().Warningf("LatestAvailableRevisionNotReady", "operator status latestAvailableRevision %d is newer than the latest ready revision %d, not lowering it",
			operatorStatus.LatestAvailableRevision, latestObservedRevision)
	}

	if shouldCreateNewRevision, err := c.revisionPrecondition(ctx); err != nil || !shouldCreateNewRevision {
		return err
	}

	syncErr := c.createRevisionIfNeeded(ctx, syncCtx.Recorder(), operatorStatus.LatestAvailableRevision)
	if syncErr != nil {
		return syncErr
	}

	return nil
}
