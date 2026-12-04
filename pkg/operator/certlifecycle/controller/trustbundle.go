package controller

import (
	"context"
	"crypto/x509"
	"fmt"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	corev1listers "k8s.io/client-go/listers/core/v1"

	"github.com/openshift/library-go/pkg/controller/factory"
	"github.com/openshift/library-go/pkg/operator/certlifecycle"
)

// trustBundleController owns exactly one CA bundle ConfigMap.
type trustBundleController struct {
	spec certlifecycle.TrustBundle
	deps Dependencies

	configMaps corev1listers.ConfigMapNamespaceLister
	// sources holds one lister per entry of spec.Trusts, in order.
	sources []corev1listers.SecretNamespaceLister

	controller factory.Controller

	// mu guards lastProblem, the problem of the previous sync when it was
	// blocked, so TrustBundleBlocked is recorded once per change.
	mu          sync.Mutex
	lastProblem string
}

// NewTrustBundleController returns a controller that keeps the CA bundle in
// spec.ConfigMap current. It observes the owned ConfigMap and the Secret of
// every trusted certificate, plans with certlifecycle.PlanTrustBundle, and
// reports one <spec.Name>TrustBundleDegraded condition
// (TrustBundleConditionType) through deps.Reporter. It never writes an empty
// bundle or one missing a current source certificate.
func NewTrustBundleController(spec certlifecycle.TrustBundle, deps Dependencies) (factory.Controller, error) {
	c, err := newTrustBundleController(spec, deps)
	if err != nil {
		return nil, err
	}
	return c.controller, nil
}

func newTrustBundleController(spec certlifecycle.TrustBundle, deps Dependencies) (*trustBundleController, error) {
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	if err := deps.validate(); err != nil {
		return nil, fmt.Errorf("invalid dependencies for trust bundle %q: %w", spec.Name, err)
	}
	if !complete(spec.ConfigMap) {
		return nil, fmt.Errorf("trust bundle %q: configmap namespace and name are required", spec.Name)
	}
	namespaces := []string{spec.ConfigMap.Namespace}
	for i, src := range spec.Trusts {
		if !complete(src.Secret) {
			return nil, fmt.Errorf("trust bundle %q: trusts[%d] (%q): source secret namespace and name are required", spec.Name, i, src.Name)
		}
		namespaces = append(namespaces, src.Secret.Namespace)
	}
	if err := checkInformers(deps.Informers, namespaces); err != nil {
		return nil, fmt.Errorf("trust bundle %q: %w", spec.Name, err)
	}

	c := &trustBundleController{spec: spec, deps: deps}
	watched := newWatches(deps.Informers)
	c.configMaps = watched.configMaps(spec.ConfigMap.Namespace)
	for _, src := range spec.Trusts {
		c.sources = append(c.sources, watched.secrets(src.Secret.Namespace))
	}

	c.controller = factory.New().
		WithFilteredEventsInformers(bundleEventFilter(spec), watched.informers...).
		ResyncEvery(time.Minute).
		WithSync(c.sync).
		ToController(trustBundleControllerName(spec), deps.Recorder)
	return c, nil
}

// bundleEventFilter passes the owned ConfigMap and the source Secrets among
// ConfigMaps and Secrets. Objects of other types pass.
func bundleEventFilter(spec certlifecycle.TrustBundle) factory.EventFilterFunc {
	secrets := make([]certlifecycle.ObjectRef, 0, len(spec.Trusts))
	for _, src := range spec.Trusts {
		secrets = append(secrets, src.Secret)
	}
	return objectFilter(secrets, []certlifecycle.ObjectRef{spec.ConfigMap})
}

func (c *trustBundleController) sync(ctx context.Context, syncCtx factory.SyncContext) error {
	outcome, err := c.reconcile(ctx, syncCtx)
	return report(ctx, c.deps.Reporter, trustBundleControllerName(c.spec), outcome, err)
}

// reconcile observes, plans and applies once. A non-nil error requeues the
// sync; the Outcome is what to report.
func (c *trustBundleController) reconcile(ctx context.Context, syncCtx factory.SyncContext) (Outcome, error) {
	recorder := syncCtx.Recorder()
	obs, err := c.observe()
	if err != nil {
		err = fmt.Errorf("observing trust bundle %s: %w", c.configMapName(), err)
		return Outcome{Degraded: err}, err
	}
	now := c.deps.Clock.Now()
	plan := certlifecycle.PlanTrustBundle(c.spec, obs, now)
	// A recovery bundle that deferred a certificate to the routine
	// controller looks again when the deferral is due.
	requeueAt(syncCtx, plan.RecheckAt, now)

	problem := ""
	if plan.Action == certlifecycle.BundleBlocked {
		problem = plan.Problem.Error()
	}
	c.mu.Lock()
	problemChanged := problem != c.lastProblem
	c.lastProblem = problem
	c.mu.Unlock()

	switch plan.Action {
	case certlifecycle.BundleBlocked:
		if problemChanged {
			recorder.Warningf("TrustBundleBlocked", "Trust bundle %s cannot be planned: %v", c.configMapName(), plan.Problem)
		}
		// Retrying cannot help: a change to an input requeues the sync.
		return Outcome{Degraded: plan.Problem}, nil

	case certlifecycle.BundleWrite:
		desired := c.desired(obs.ConfigMap)
		desired.Data[certlifecycle.BundleDataKey] = plan.Data
		if c.spec.Mode == certlifecycle.RoutineBundle || obs.ConfigMap == nil {
			// A ConfigMap this write creates carries the full metadata in
			// every mode: Recovery protects only the metadata of an existing
			// object.
			labels, annos := certlifecycle.TrustBundleMetadata(c.spec)
			merge(&desired.Labels, labels)
			merge(&desired.Annotations, annos)
		}
		if outcome, err := c.write(ctx, obs.ConfigMap, desired); err != nil {
			return outcome, err
		}
		recorder.Eventf("TrustBundleUpdated", "Updated trust bundle %s: added [%s], removed [%s]",
			c.configMapName(), commonNames(plan.Added), commonNames(plan.Removed))
		if plan.Discarded > 0 {
			recorder.Warningf("TrustBundleDiscardedData", "Discarded %d PEM blocks of trust bundle %s that are not certificates or do not parse", plan.Discarded, c.configMapName())
		}
		return Outcome{}, nil

	default: // BundleKeep
		return c.reconcileMetadata(ctx, obs.ConfigMap)
	}
}

func (c *trustBundleController) observe() (certlifecycle.ObservedTrustBundle, error) {
	obs := certlifecycle.ObservedTrustBundle{Sources: map[certlifecycle.ObjectRef]*corev1.Secret{}}
	var err error
	if obs.ConfigMap, err = getOptional(c.configMaps.Get, c.spec.ConfigMap.Name); err != nil {
		return obs, err
	}
	for i, src := range c.spec.Trusts {
		secret, err := getOptional(c.sources[i].Get, src.Secret.Name)
		if err != nil {
			return obs, err
		}
		// A missing source is a nil entry; the planner blocks on it.
		obs.Sources[src.Secret] = secret
	}
	return obs, nil
}

// reconcileMetadata keeps the ownership metadata of an unchanged bundle
// current in RoutineBundle mode. It writes only when something differs, and
// never in RecoveryBundle mode.
func (c *trustBundleController) reconcileMetadata(ctx context.Context, existing *corev1.ConfigMap) (Outcome, error) {
	if c.spec.Mode != certlifecycle.RoutineBundle || existing == nil {
		return Outcome{}, nil
	}
	desired := c.desired(existing)
	labels, annos := certlifecycle.TrustBundleMetadata(c.spec)
	changed := merge(&desired.Labels, labels)
	changed = merge(&desired.Annotations, annos) || changed
	if !changed {
		return Outcome{}, nil
	}
	return c.write(ctx, existing, desired)
}

// desired returns the ConfigMap to write: a copy of existing, or a new
// ConfigMap, with non-nil Data.
func (c *trustBundleController) desired(existing *corev1.ConfigMap) *corev1.ConfigMap {
	var cm *corev1.ConfigMap
	if existing != nil {
		cm = existing.DeepCopy()
	} else {
		cm = &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: c.spec.ConfigMap.Namespace, Name: c.spec.ConfigMap.Name}}
	}
	if cm.Data == nil {
		cm.Data = map[string]string{}
	}
	return cm
}

// write applies desired: Create when existing is nil, Update with existing's
// resourceVersion otherwise. Conflicts requeue without degrading.
func (c *trustBundleController) write(ctx context.Context, existing, desired *corev1.ConfigMap) (Outcome, error) {
	client := c.deps.Client.CoreV1().ConfigMaps(c.spec.ConfigMap.Namespace)
	var err error
	if existing == nil {
		_, err = client.Create(ctx, desired, metav1.CreateOptions{})
	} else {
		_, err = client.Update(ctx, desired, metav1.UpdateOptions{})
	}
	return writeOutcome(err, "configmap "+c.configMapName())
}

func (c *trustBundleController) configMapName() string {
	return c.spec.ConfigMap.Namespace + "/" + c.spec.ConfigMap.Name
}

// commonNames joins the subject common names of certs.
func commonNames(certs []*x509.Certificate) string {
	names := make([]string, 0, len(certs))
	for _, c := range certs {
		names = append(names, fmt.Sprintf("%q", c.Subject.CommonName))
	}
	return strings.Join(names, ", ")
}
