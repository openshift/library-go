package revisioncontroller

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	operatorv1 "github.com/openshift/api/operator/v1"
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
	"k8s.io/client-go/informers"
	corev1client "k8s.io/client-go/kubernetes/typed/core/v1"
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

	operatorClient v1helpers.OperatorClient
	// cachedConfigMapGetter and cachedSecretGetter read from the informer cache, they are only used to detect that
	// there might be work to do.
	cachedConfigMapGetter corev1client.ConfigMapsGetter
	cachedSecretGetter    corev1client.SecretsGetter
	// liveConfigMapGetter and liveSecretGetter read from the API server, they are used for every decision that leads to a write.
	liveConfigMapGetter corev1client.ConfigMapsGetter
	liveSecretGetter    corev1client.SecretsGetter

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

// NewRevisionController create a new revision controller.
func NewRevisionController(
	instanceName string,
	targetNamespace string,
	configMaps []RevisionResource,
	secrets []RevisionResource,
	kubeInformersForTargetNamespace informers.SharedInformerFactory,
	operatorClient v1helpers.OperatorClient,
	configMapGetter corev1client.ConfigMapsGetter,
	secretGetter corev1client.SecretsGetter,
	liveConfigMapGetter corev1client.ConfigMapsGetter,
	liveSecretGetter corev1client.SecretsGetter,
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
		cachedConfigMapGetter:  configMapGetter,
		cachedSecretGetter:     secretGetter,
		liveConfigMapGetter:    liveConfigMapGetter,
		liveSecretGetter:       liveSecretGetter,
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

// createRevisionIfNeeded takes care of creating content for the static pods to use.
// returns whether or not requeue and if an error happened when updating status. Normally it updates status itself.
func (c RevisionController) createRevisionIfNeeded(ctx context.Context, recorder events.Recorder, currentLastAvailableRevision int32) error {
	isLatestRevisionCurrent, requiredIsNotFound, reason, err := c.isLatestRevisionCurrent(ctx, c.liveConfigMapGetter, c.liveSecretGetter, currentLastAvailableRevision)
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
// Read errors other than NotFound are returned, as the empty object returned alongside them would look like a change.
func (c RevisionController) isLatestRevisionCurrent(ctx context.Context, configMapGetter corev1client.ConfigMapsGetter, secretGetter corev1client.SecretsGetter, revision int32) (bool, bool, string, error) {
	configChanges := []string{}
	for _, cm := range c.configMaps {
		requiredData := map[string]string{}
		existingData := map[string]string{}

		required, err := configMapGetter.ConfigMaps(c.targetNamespace).Get(ctx, cm.Name, metav1.GetOptions{})
		if apierrors.IsNotFound(err) && !cm.Optional {
			return false, true, err.Error(), nil
		}
		if err != nil && !apierrors.IsNotFound(err) {
			return false, false, "", err
		}
		existing, err := configMapGetter.ConfigMaps(c.targetNamespace).Get(ctx, nameFor(cm.Name, revision), metav1.GetOptions{})
		if apierrors.IsNotFound(err) && !cm.Optional {
			return false, false, err.Error(), nil
		}
		if err != nil && !apierrors.IsNotFound(err) {
			return false, false, "", err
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

		required, err := secretGetter.Secrets(c.targetNamespace).Get(ctx, s.Name, metav1.GetOptions{})
		if apierrors.IsNotFound(err) && !s.Optional {
			return false, true, err.Error(), nil
		}
		if err != nil && !apierrors.IsNotFound(err) {
			return false, false, "", err
		}
		existing, err := secretGetter.Secrets(c.targetNamespace).Get(ctx, nameFor(s.Name, revision), metav1.GetOptions{})
		if apierrors.IsNotFound(err) && !s.Optional {
			return false, false, err.Error(), nil
		}
		if err != nil && !apierrors.IsNotFound(err) {
			return false, false, "", err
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
	createdStatus, err := c.liveConfigMapGetter.ConfigMaps(desiredStatusConfigMap.Namespace).Create(ctx, desiredStatusConfigMap, metav1.CreateOptions{})
	switch {
	case apierrors.IsAlreadyExists(err):
		// take a live GET here to get current status to check the annotation
		createdStatus, err = c.liveConfigMapGetter.ConfigMaps(desiredStatusConfigMap.Namespace).Get(ctx, desiredStatusConfigMap.Name, metav1.GetOptions{})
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
			c.liveConfigMapGetter,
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
			c.liveSecretGetter,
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
	if _, err := c.liveConfigMapGetter.ConfigMaps(createdStatus.Namespace).Update(ctx, createdStatus, metav1.UpdateOptions{}); err != nil {
		return false, err
	}

	return true, nil
}

// getLatestAvailableRevision returns the highest revision whose revision-status configmap is marked as ready, or 0 if there is none.
func (c RevisionController) getLatestAvailableRevision(ctx context.Context, configMapGetter corev1client.ConfigMapsGetter) (int32, error) {
	configMaps, err := configMapGetter.ConfigMaps(c.targetNamespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return 0, err
	}
	var latestRevision int32
	for _, configMap := range configMaps.Items {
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
	// Cached state: only detects whether there might be work to do, nothing is decided or written here.
	// The caches can lag behind our own writes, e.g. not show a revision we just created. If they report
	// nothing to do while being behind, the informer event delivering the change triggers another sync.
	_, cachedOperatorStatus, _, err := c.operatorClient.GetOperatorState()
	if err != nil {
		return err
	}
	cachedLatestReadyRevision, err := c.getLatestAvailableRevision(ctx, c.cachedConfigMapGetter)
	if err != nil {
		return err
	}
	cachedIsLatestRevisionCurrent, _, _, err := c.isLatestRevisionCurrent(ctx, c.cachedConfigMapGetter, c.cachedSecretGetter, cachedOperatorStatus.LatestAvailableRevision)
	if err != nil {
		return err
	}
	if cachedIsLatestRevisionCurrent && cachedLatestReadyRevision == cachedOperatorStatus.LatestAvailableRevision {
		return nil
	}

	// Live state: every decision that leads to a write is based on a quorum read of the operator and live reads of
	// the configmaps and secrets.
	operatorSpec, operatorStatus, _, err := c.operatorClient.GetOperatorStateWithQuorum(ctx)
	if err != nil {
		return err
	}
	if !management.IsOperatorManaged(operatorSpec.ManagementState) {
		return nil
	}

	return c.reconcile(ctx, syncCtx, operatorStatus)
}

// reconcile must only be called with an operator status read with quorum, as it bases writes on it, see sync.
func (c RevisionController) reconcile(ctx context.Context, syncCtx factory.SyncContext, operatorStatus *operatorv1.OperatorStatus) error {
	// If the operator status's latest available revision is not the same as the observed latest revision, update the operator.
	// This needs to be done even if the revision precondition is not met because it ensures our operator status is
	// correct for all consumers.
	// This ensures the operator status accurately reflects the latest revision.
	latestObservedRevision, err := c.getLatestAvailableRevision(ctx, c.liveConfigMapGetter)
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
		// As both are read live, this happens when the backing storage was rolled back (e.g. after an etcd restore)
		// and the write marking the revision as ready was lost.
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
