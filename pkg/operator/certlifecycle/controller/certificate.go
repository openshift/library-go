package controller

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	corev1listers "k8s.io/client-go/listers/core/v1"

	"github.com/openshift/library-go/pkg/controller/factory"
	"github.com/openshift/library-go/pkg/operator/certlifecycle"
	"github.com/openshift/library-go/pkg/operator/events"
)

// certificateController owns exactly one TLS Secret.
type certificateController struct {
	spec   certlifecycle.Certificate
	deps   Dependencies
	refs   certlifecycle.IssuerRefs
	issued bool
	// issuer is the issuer's spec, when issued and the issuer has a key
	// source. Its keys tell the planner whether the issuer is about to be
	// reissued.
	issuer *certlifecycle.Certificate

	secrets    corev1listers.SecretNamespaceLister
	issuers    corev1listers.SecretNamespaceLister
	trustedVia corev1listers.ConfigMapNamespaceLister

	controller factory.Controller

	// mu guards lastWaiting and lastProblem, the joined waiting reasons and
	// the problem of the previous sync, so CertificateWaiting and
	// CertificateBlocked are recorded once per change.
	mu          sync.Mutex
	lastWaiting string
	lastProblem string
}

// NewCertificateController returns a controller that keeps the certificate
// in spec.Secret current. It observes the owned Secret, the issuer's Secret
// and trust bundle, and the inputs of the key sources (its own and its
// issuer's), template and gates; it plans with certlifecycle.PlanCertificate,
// issues with certlifecycle.Issue, and reports one
// <spec.Name>CertificateDegraded condition (CertificateConditionType) through
// deps.Reporter.
func NewCertificateController(spec certlifecycle.Certificate, deps Dependencies) (factory.Controller, error) {
	c, err := newCertificateController(spec, deps)
	if err != nil {
		return nil, err
	}
	return c.controller, nil
}

func newCertificateController(spec certlifecycle.Certificate, deps Dependencies) (*certificateController, error) {
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	if err := deps.validate(); err != nil {
		return nil, fmt.Errorf("invalid dependencies for certificate %q: %w", spec.Name, err)
	}
	if !complete(spec.Secret) {
		return nil, fmt.Errorf("certificate %q: secret namespace and name are required", spec.Name)
	}
	refs, issued := spec.IssuerRefs()
	if issued {
		if !complete(refs.Secret) {
			return nil, fmt.Errorf("certificate %q: issuer secret namespace and name are required", spec.Name)
		}
		if !complete(refs.TrustedVia) {
			return nil, fmt.Errorf("certificate %q: trustedVia configmap namespace and name are required", spec.Name)
		}
	}
	namespaces := []string{spec.Secret.Namespace}
	if issued {
		namespaces = append(namespaces, refs.Secret.Namespace, refs.TrustedVia.Namespace)
	}
	if err := checkInformers(deps.Informers, namespaces); err != nil {
		return nil, fmt.Errorf("certificate %q: %w", spec.Name, err)
	}

	c := &certificateController{spec: spec, deps: deps, refs: refs, issued: issued}
	if issuer, ok := spec.IssuerSpec(); issued && ok && issuer.Keys != nil {
		c.issuer = &issuer
	}

	watched := newWatches(deps.Informers)
	c.secrets = watched.secrets(spec.Secret.Namespace)
	if issued {
		c.issuers = watched.secrets(refs.Secret.Namespace)
		c.trustedVia = watched.configMaps(refs.TrustedVia.Namespace)
	}

	// The key source (the certificate's and its issuer's), template and gate
	// inputs are not filtered: their objects are not owned by this controller
	// and any change to them may change the plan.
	var inputs []factory.Informer
	inputs = append(inputs, spec.Keys.Inputs()...)
	if c.issuer != nil {
		inputs = append(inputs, c.issuer.Keys.Inputs()...)
	}
	inputs = append(inputs, spec.TemplateInputs()...)
	for _, g := range spec.Policy.Gates {
		if g != nil {
			inputs = append(inputs, g.Inputs()...)
		}
	}

	c.controller = factory.New().
		WithFilteredEventsInformers(eventFilter(spec), watched.informers...).
		WithInformers(inputs...).
		ResyncEvery(time.Minute).
		WithSync(c.sync).
		ToController(certificateControllerName(spec), deps.Recorder)
	return c, nil
}

// eventFilter passes the owned Secret, the issuer's Secret and the trustedVia
// ConfigMap among Secrets and ConfigMaps. Objects of other types pass.
func eventFilter(spec certlifecycle.Certificate) factory.EventFilterFunc {
	secrets := []certlifecycle.ObjectRef{spec.Secret}
	var configMaps []certlifecycle.ObjectRef
	if refs, issued := spec.IssuerRefs(); issued {
		secrets = append(secrets, refs.Secret)
		configMaps = append(configMaps, refs.TrustedVia)
	}
	return objectFilter(secrets, configMaps)
}

func (c *certificateController) sync(ctx context.Context, syncCtx factory.SyncContext) error {
	outcome, err := c.reconcile(ctx, syncCtx)
	return report(ctx, c.deps.Reporter, certificateControllerName(c.spec), outcome, err)
}

// reconcile observes, plans and applies once. A non-nil error requeues the
// sync; the Outcome is what to report.
func (c *certificateController) reconcile(ctx context.Context, syncCtx factory.SyncContext) (Outcome, error) {
	recorder := syncCtx.Recorder()

	obs, err := c.observe(ctx)
	if err != nil {
		return Outcome{Degraded: err}, err
	}
	// Read the clock after observing, so every object judged was observed at
	// or before now.
	now := c.deps.Clock.Now()
	plan := certlifecycle.PlanCertificate(c.spec, obs, now)

	waiting, problem := "", ""
	switch plan.Action {
	case certlifecycle.ActionWait:
		waiting = joinWaiting(plan.Waiting)
	case certlifecycle.ActionBlocked:
		problem = plan.Problem.Error()
	}
	c.mu.Lock()
	waitingChanged := waiting != c.lastWaiting
	c.lastWaiting = waiting
	problemChanged := problem != c.lastProblem
	c.lastProblem = problem
	c.mu.Unlock()

	switch plan.Action {
	case certlifecycle.ActionBlocked:
		if problemChanged {
			recorder.Warningf("CertificateBlocked", "Certificate %s cannot be planned: %v", c.secretName(), plan.Problem)
		}
		// Retrying cannot help: a change to an input requeues the sync.
		return Outcome{Degraded: plan.Problem}, nil

	case certlifecycle.ActionIssue:
		return c.issue(ctx, recorder, obs, plan, now)

	case certlifecycle.ActionWait:
		if waitingChanged {
			if len(plan.Reasons) == 0 {
				// Nothing asked for a reissue: the certificate is only waiting.
				recorder.Eventf("CertificateWaiting", "Certificate %s is waiting: %s", c.secretName(), waiting)
			} else {
				recorder.Eventf("CertificateWaiting", "Certificate %s should be reissued (%s) but is waiting: %s",
					c.secretName(), strings.Join(plan.Reasons, "; "), waiting)
			}
		}
		requeueAt(syncCtx, plan.RecheckAt, now)
		if outcome, err := c.reconcileMetadata(ctx, obs.Secret); err != nil {
			return outcome, err
		}
		return Outcome{Waiting: plan.Waiting}, nil

	default: // ActionKeep
		// Renew when a timed trigger fires rather than on the next resync.
		requeueAt(syncCtx, plan.RecheckAt, now)
		return c.reconcileMetadata(ctx, obs.Secret)
	}
}

// requeueAt syncs again at, measured from the sync's now. A zero at means
// wait for the next input change.
func requeueAt(syncCtx factory.SyncContext, at, now time.Time) {
	if !at.IsZero() {
		syncCtx.Queue().AddAfter(syncCtx.QueueKey(), at.Sub(now))
	}
}

func (c *certificateController) observe(ctx context.Context) (certlifecycle.ObservedCertificate, error) {
	var obs certlifecycle.ObservedCertificate
	var err error
	if obs.Secret, err = getOptional(c.secrets.Get, c.spec.Secret.Name); err != nil {
		return obs, err
	}
	if c.issued {
		if obs.IssuerSecret, err = getOptional(c.issuers.Get, c.refs.Secret.Name); err != nil {
			return obs, err
		}
		if obs.TrustedVia, err = getOptional(c.trustedVia.Get, c.refs.TrustedVia.Name); err != nil {
			return obs, err
		}
	}
	gen, keyErr := c.spec.Keys.Resolve(c.spec.CertificateType())
	obs.Keys = certlifecycle.KeyResolution{Generator: gen, Err: keyErr}
	if c.issuer != nil {
		gen, keyErr := c.issuer.Keys.Resolve(c.issuer.CertificateType())
		obs.IssuerKeys = certlifecycle.KeyResolution{Generator: gen, Err: keyErr}
	}
	obs.Hostnames = observeHostnames(c.spec.Template)
	obs.Gates = certlifecycle.ObserveGates(ctx, c.spec.Policy.Gates)
	return obs, nil
}

// observeHostnames reads the hostname source of a serving or peer template
// once. Other templates have no hostnames.
func observeHostnames(t certlifecycle.Template) certlifecycle.HostnameResolution {
	var src certlifecycle.HostnameSource
	switch t := t.(type) {
	case certlifecycle.ServingTemplate:
		src = t.Hostnames
	case certlifecycle.PeerTemplate:
		src = t.Hostnames
	default:
		return certlifecycle.HostnameResolution{}
	}
	if src.Get == nil {
		// Validate rejects this; report it rather than panic.
		return certlifecycle.HostnameResolution{Err: errors.New("the hostname source has no Get function")}
	}
	names, err := src.Get()
	return certlifecycle.HostnameResolution{Names: names, Err: err}
}

// issue issues a new certificate and writes it.
func (c *certificateController) issue(ctx context.Context, recorder events.Recorder, obs certlifecycle.ObservedCertificate, plan certlifecycle.CertificatePlan, now time.Time) (Outcome, error) {
	// The planner validated these same objects, so building the input from
	// them cannot race with a rotation of the issuer.
	in, err := certlifecycle.IssueInputFor(c.spec, obs, plan)
	if err != nil {
		err = fmt.Errorf("issuing certificate %s: %w", c.secretName(), err)
		return Outcome{Degraded: err}, err
	}

	issued, err := certlifecycle.Issue(c.spec, in, now)
	if err != nil {
		err = fmt.Errorf("issuing certificate %s: %w", c.secretName(), err)
		return Outcome{Degraded: err}, err
	}

	desired := c.desired(obs.Secret)
	desired.Data[corev1.TLSCertKey] = issued.CertPEM
	desired.Data[corev1.TLSPrivateKeyKey] = issued.KeyPEM
	labels, annos := certlifecycle.CertificateMetadata(c.spec, issued.Certs[0])
	if c.spec.Policy.Metadata == certlifecycle.Reconcile || creates(obs.Secret) {
		// A Secret this write creates carries the full metadata in every
		// mode: Preserve protects only the metadata of an existing object.
		merge(&desired.Labels, labels)
		merge(&desired.Annotations, annos)
	} else {
		merge(&desired.Annotations, timingAnnotations(annos))
	}

	if outcome, err := c.write(ctx, obs.Secret, desired); err != nil {
		return outcome, err
	}
	recorder.Eventf("CertificateIssued", "Issued certificate %s: %s", c.secretName(), strings.Join(plan.Reasons, "; "))
	if len(issued.SkippedBridges) > 0 {
		recorder.Warningf("CrossSigningSkipped", "Reissued CA %s without some cross-signing bridges (%s); clients that trust only an older CA may not validate certificates it issues",
			c.secretName(), strings.Join(issued.SkippedBridges, "; "))
	}
	return Outcome{}, nil
}

// reconcileMetadata keeps the ownership metadata of an unchanged certificate
// current, and fixes the Secret type, when the policy reconciles metadata. It
// writes only when something differs.
func (c *certificateController) reconcileMetadata(ctx context.Context, existing *corev1.Secret) (Outcome, error) {
	if c.spec.Policy.Metadata != certlifecycle.Reconcile || existing == nil {
		return Outcome{}, nil
	}
	chain, err := certlifecycle.ParseChain(existing.Data[corev1.TLSCertKey])
	if err != nil {
		// The planner keeps only parsable certificates; nothing to describe.
		return Outcome{}, nil
	}
	desired := c.desired(existing)
	labels, annos := certlifecycle.CertificateMetadata(c.spec, chain[0])
	changed := merge(&desired.Labels, labels)
	changed = merge(&desired.Annotations, annos) || changed
	if !changed && existing.Type == corev1.SecretTypeTLS {
		return Outcome{}, nil
	}
	return c.write(ctx, existing, desired)
}

// desired returns the Secret to write: a copy of existing, or a new Secret,
// with type kubernetes.io/tls and non-nil Data.
func (c *certificateController) desired(existing *corev1.Secret) *corev1.Secret {
	var s *corev1.Secret
	if existing != nil {
		s = existing.DeepCopy()
	} else {
		s = &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: c.spec.Secret.Namespace, Name: c.spec.Secret.Name}}
	}
	s.Type = corev1.SecretTypeTLS
	if s.Data == nil {
		s.Data = map[string][]byte{}
	}
	return s
}

// creates reports whether write creates a Secret in place of existing: when
// it is missing, or of the wrong type and so replaced.
func creates(existing *corev1.Secret) bool {
	return existing == nil || existing.Type != corev1.SecretTypeTLS
}

// write applies desired: Create when existing is nil, Update with existing's
// resourceVersion otherwise, and delete-then-create when existing's type is
// not kubernetes.io/tls (Secret type is immutable). Conflicts requeue
// without degrading.
func (c *certificateController) write(ctx context.Context, existing, desired *corev1.Secret) (Outcome, error) {
	client := c.deps.Client.CoreV1().Secrets(c.spec.Secret.Namespace)
	var err error
	switch {
	case existing == nil:
		_, err = client.Create(ctx, desired, metav1.CreateOptions{})
	case existing.Type != corev1.SecretTypeTLS:
		uid := existing.UID
		err = client.Delete(ctx, existing.Name, metav1.DeleteOptions{Preconditions: &metav1.Preconditions{UID: &uid}})
		if err == nil || apierrors.IsNotFound(err) {
			_, err = client.Create(ctx, forCreate(desired), metav1.CreateOptions{})
		}
	default:
		_, err = client.Update(ctx, desired, metav1.UpdateOptions{})
	}
	return writeOutcome(err, "secret "+c.secretName())
}

// forCreate strips the server-assigned fields of s so it can be created.
func forCreate(s *corev1.Secret) *corev1.Secret {
	out := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:       s.Namespace,
			Name:            s.Name,
			Labels:          s.Labels,
			Annotations:     s.Annotations,
			OwnerReferences: s.OwnerReferences,
		},
		Type: s.Type,
		Data: s.Data,
	}
	return out
}

func (c *certificateController) secretName() string {
	return c.spec.Secret.Namespace + "/" + c.spec.Secret.Name
}

// timingAnnotations returns the annotations that describe the issued
// certificate itself, the only ones a Preserve policy writes.
func timingAnnotations(annos map[string]string) map[string]string {
	out := map[string]string{}
	for _, k := range []string{
		certlifecycle.AnnotationNotBefore,
		certlifecycle.AnnotationNotAfter,
		certlifecycle.AnnotationIssuer,
		certlifecycle.AnnotationHostnames,
	} {
		if v, ok := annos[k]; ok {
			out[k] = v
		}
	}
	return out
}

func joinWaiting(waiting []certlifecycle.GateResult) string {
	parts := make([]string, 0, len(waiting))
	for _, w := range waiting {
		parts = append(parts, w.Gate+": "+w.Reason)
	}
	return strings.Join(parts, "; ")
}
