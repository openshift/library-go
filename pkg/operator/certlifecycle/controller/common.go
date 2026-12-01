package controller

import (
	"context"
	"errors"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/sets"
	corev1listers "k8s.io/client-go/listers/core/v1"
	"k8s.io/client-go/tools/cache"

	"github.com/openshift/library-go/pkg/controller/factory"
	"github.com/openshift/library-go/pkg/operator/certlifecycle"
	"github.com/openshift/library-go/pkg/operator/v1helpers"
)

func complete(ref certlifecycle.ObjectRef) bool {
	return ref.Namespace != "" && ref.Name != ""
}

// checkInformers returns an error naming the first namespace that has no
// informers.
func checkInformers(informers v1helpers.KubeInformersForNamespaces, namespaces []string) error {
	for _, ns := range namespaces {
		if informers.InformersFor(ns) == nil {
			return fmt.Errorf("no informers for namespace %q", ns)
		}
	}
	return nil
}

// watches collects the informers a controller watches, one per namespace and
// kind, and hands out the matching namespace listers.
type watches struct {
	source    v1helpers.KubeInformersForNamespaces
	seen      sets.Set[string]
	informers []factory.Informer
}

func newWatches(source v1helpers.KubeInformersForNamespaces) *watches {
	return &watches{source: source, seen: sets.New[string]()}
}

func (w *watches) add(key string, informer factory.Informer) {
	if !w.seen.Has(key) {
		w.seen.Insert(key)
		w.informers = append(w.informers, informer)
	}
}

func (w *watches) secrets(ns string) corev1listers.SecretNamespaceLister {
	informer := w.source.InformersFor(ns).Core().V1().Secrets()
	w.add("secrets/"+ns, informer.Informer())
	return informer.Lister().Secrets(ns)
}

func (w *watches) configMaps(ns string) corev1listers.ConfigMapNamespaceLister {
	informer := w.source.InformersFor(ns).Core().V1().ConfigMaps()
	w.add("configmaps/"+ns, informer.Informer())
	return informer.Lister().ConfigMaps(ns)
}

// objectFilter passes the listed Secrets and ConfigMaps, unwrapping deletion
// tombstones, and rejects every other Secret and ConfigMap. Objects of other
// types pass.
func objectFilter(secrets, configMaps []certlifecycle.ObjectRef) factory.EventFilterFunc {
	in := func(meta metav1.Object, refs []certlifecycle.ObjectRef) bool {
		for _, ref := range refs {
			if meta.GetNamespace() == ref.Namespace && meta.GetName() == ref.Name {
				return true
			}
		}
		return false
	}
	var filter factory.EventFilterFunc
	filter = func(obj interface{}) bool {
		switch o := obj.(type) {
		case cache.DeletedFinalStateUnknown:
			return filter(o.Obj)
		case *corev1.Secret:
			return in(o, secrets)
		case *corev1.ConfigMap:
			return in(o, configMaps)
		default:
			return true
		}
	}
	return filter
}

// report records outcome for the object called name and returns the sync
// error: err, joined with any reporting failure.
//
// A requeue request (a write conflict) is returned without reporting: it
// says nothing about the object, so the condition of the last sync stands.
func report(ctx context.Context, reporter StatusReporter, name, kind string, outcome Outcome, err error) error {
	if errors.Is(err, factory.SyntheticRequeueError) {
		return err
	}
	reportErr := reporter.Report(ctx, name, outcome)
	if reportErr == nil {
		return err
	}
	reportErr = fmt.Errorf("reporting status of %s %q: %w", kind, name, reportErr)
	if err == nil {
		return reportErr
	}
	return errors.Join(err, reportErr)
}

// writeOutcome maps the result of writing what: conflicts and AlreadyExists
// requeue without degrading, other errors degrade.
func writeOutcome(err error, what string) (Outcome, error) {
	switch {
	case err == nil:
		return Outcome{}, nil
	case apierrors.IsConflict(err) || apierrors.IsAlreadyExists(err):
		return Outcome{}, factory.SyntheticRequeueError
	default:
		err = fmt.Errorf("writing %s: %w", what, err)
		return Outcome{Degraded: err}, err
	}
}

// getOptional reads name from a lister, returning nil when it doesn't exist.
func getOptional[T any](get func(string) (*T, error), name string) (*T, error) {
	obj, err := get(name)
	if apierrors.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return obj, nil
}

// contractLabel returns only the managed-certificate-type label of labels,
// the on-cluster contract label every created object carries.
func contractLabel(labels map[string]string) map[string]string {
	return map[string]string{certlifecycle.LabelManagedCertificateType: labels[certlifecycle.LabelManagedCertificateType]}
}

// merge sets every key of want in *dst and reports whether anything changed.
// Keys of *dst absent from want are kept.
func merge(dst *map[string]string, want map[string]string) bool {
	changed := false
	for k, v := range want {
		if cur, ok := (*dst)[k]; ok && cur == v {
			continue
		}
		if *dst == nil {
			*dst = map[string]string{}
		}
		(*dst)[k] = v
		changed = true
	}
	return changed
}
