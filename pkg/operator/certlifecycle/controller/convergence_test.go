package controller

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/x509"
	"fmt"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/client-go/kubernetes/fake"
	clienttesting "k8s.io/client-go/testing"
	clocktesting "k8s.io/utils/clock/testing"

	configv1alpha1 "github.com/openshift/api/config/v1alpha1"
	operatorv1 "github.com/openshift/api/operator/v1"

	"github.com/openshift/library-go/pkg/controller/factory"
	"github.com/openshift/library-go/pkg/operator/certlifecycle"
	"github.com/openshift/library-go/pkg/operator/events"
	"github.com/openshift/library-go/pkg/operator/v1helpers"
	"github.com/openshift/library-go/pkg/pki"
)

// convergenceEnv runs a root, a bundle and two client leaves as independent
// controllers over one fake clientset. They share nothing but the API: each
// sync reads only its own informers' listers.
type convergenceEnv struct {
	client    *fake.Clientset
	clock     *clocktesting.FakePassiveClock
	informers v1helpers.KubeInformersForNamespaces
	recorder  events.InMemoryRecorder
	operator  v1helpers.OperatorClient

	// profile is the PKI profile every certificate's keys resolve from.
	// Assigning through it changes the profile for the next sync.
	profile *configv1alpha1.PKIProfile

	root   certlifecycle.Certificate
	bundle certlifecycle.TrustBundle
	leaves []certlifecycle.Certificate

	syncs []namedSync
}

type namedSync struct {
	name string
	sync func(ctx context.Context) error
}

func newConvergenceEnv(t *testing.T) *convergenceEnv {
	t.Helper()
	profile := pki.DefaultPKIProfile()
	keys := certlifecycle.ProfileKeys(pki.NewStaticPKIProfileProvider(&profile), "test")
	// The informers never see the profile: syncs read it directly.

	root := certlifecycle.Certificate{
		Name:     "ConvergenceRoot",
		Secret:   certlifecycle.Ref(signerNS, "root"),
		Template: certlifecycle.CATemplate{},
		Issuer:   certlifecycle.SelfSigned(),
		Lifetime: certlifecycle.Lifetime{
			Validity:   10 * time.Hour,
			RenewAfter: 5 * time.Hour,
		},
		Keys:      keys,
		Policy:    certlifecycle.Routine(),
		Ownership: certlifecycle.Ownership{Component: "test"},
	}
	bundle := certlifecycle.TrustBundle{
		Name:      "ConvergenceRootBundle",
		ConfigMap: certlifecycle.Ref(bundleNS, "root-bundle"),
		Trusts:    []certlifecycle.Certificate{root},
		Ownership: certlifecycle.Ownership{Component: "test"},
	}
	leaf := func(name, secret, user string) certlifecycle.Certificate {
		return certlifecycle.Certificate{
			Name:     name,
			Secret:   certlifecycle.Ref(targetNS, secret),
			Template: certlifecycle.ClientTemplate{Identity: &userInfo{name: user}},
			Issuer:   certlifecycle.IssuedBy(root, bundle),
			Lifetime: certlifecycle.Lifetime{
				Validity:   2 * time.Hour,
				RenewAfter: time.Hour,
			},
			Keys:      keys,
			Policy:    certlifecycle.Routine(),
			Ownership: certlifecycle.Ownership{Component: "test"},
		}
	}

	client := fake.NewSimpleClientset()
	clock := clocktesting.NewFakePassiveClock(epoch)
	operator := v1helpers.NewFakeOperatorClient(&operatorv1.OperatorSpec{}, &operatorv1.OperatorStatus{}, nil)
	recorder := events.NewInMemoryRecorder("test", clock)
	informers := v1helpers.NewKubeInformersForNamespaces(client, signerNS, bundleNS, targetNS)
	deps := Dependencies{
		Client:    client,
		Informers: informers,
		Clock:     clock,
		Recorder:  recorder,
		Reporter:  NewOperatorConditionReporter(operator),
	}

	env := &convergenceEnv{
		client:    client,
		clock:     clock,
		informers: informers,
		recorder:  recorder,
		operator:  operator,
		profile:   &profile,
		root:      root,
		bundle:    bundle,
		leaves: []certlifecycle.Certificate{
			leaf("ConvergenceClientA", "client-a", "system:client-a"),
			leaf("ConvergenceClientB", "client-b", "system:client-b"),
		},
	}
	// Sync order: root, bundle, leaves. The order does not matter for
	// convergence because each pass sees only the writes of earlier passes.
	certSync := func(spec certlifecycle.Certificate) namedSync {
		c, err := newCertificateController(spec, deps)
		if err != nil {
			t.Fatal(err)
		}
		syncCtx := &fakeSyncContext{recorder: recorder}
		return namedSync{name: spec.Name, sync: func(ctx context.Context) error { return c.sync(ctx, syncCtx) }}
	}
	env.syncs = append(env.syncs, certSync(root))
	b, err := newTrustBundleController(bundle, deps)
	if err != nil {
		t.Fatal(err)
	}
	bundleSyncCtx := &fakeSyncContext{recorder: recorder}
	env.syncs = append(env.syncs, namedSync{name: bundle.Name, sync: func(ctx context.Context) error { return b.sync(ctx, bundleSyncCtx) }})
	for _, spec := range env.leaves {
		env.syncs = append(env.syncs, certSync(spec))
	}

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	informers.Start(ctx.Done())
	informers.WaitForCacheSync(ctx.Done())
	return env
}

// userInfo is a minimal user.Info for client templates.
type userInfo struct {
	name string
}

func (u *userInfo) GetName() string               { return u.name }
func (u *userInfo) GetUID() string                { return "" }
func (u *userInfo) GetGroups() []string           { return nil }
func (u *userInfo) GetExtra() map[string][]string { return nil }

var _ user.Info = &userInfo{}

// converge syncs every controller in passes until a pass writes nothing,
// waiting after each pass for the informers to observe its writes. It
// returns the write actions of the whole loop.
func (e *convergenceEnv) converge(t *testing.T) []writeRecord {
	t.Helper()
	const maxPasses = 10
	ctx := context.Background()
	var all []writeRecord
	for pass := 0; pass < maxPasses; pass++ {
		before := len(e.client.Actions())
		for _, s := range e.syncs {
			if err := s.sync(ctx); err != nil && err != factory.SyntheticRequeueError {
				t.Fatalf("pass %d: sync %s: %v", pass, s.name, err)
			}
		}
		writes := writeActions(e.client.Actions()[before:])
		if len(writes) == 0 {
			return all
		}
		for _, a := range writes {
			all = append(all, writeRecord{verb: a.GetVerb(), resource: a.GetResource().Resource, namespace: a.GetNamespace(), name: objectName(a)})
		}
		e.waitForInformers(t)
	}
	t.Fatalf("controllers did not converge within %d passes; writes so far: %v", maxPasses, all)
	return nil
}

type writeRecord struct {
	verb      string
	resource  string
	namespace string
	name      string
}

func (w writeRecord) String() string {
	return fmt.Sprintf("%s %s %s/%s", w.verb, w.resource, w.namespace, w.name)
}

func objectName(a clienttesting.Action) string {
	switch a := a.(type) {
	case clienttesting.CreateAction:
		if m, ok := a.GetObject().(metav1.Object); ok {
			return m.GetName()
		}
	case clienttesting.UpdateAction:
		if m, ok := a.GetObject().(metav1.Object); ok {
			return m.GetName()
		}
	case clienttesting.DeleteAction:
		return a.GetName()
	case clienttesting.PatchAction:
		return a.GetName()
	}
	return ""
}

// writesTo returns the writes to the Secret ref.
func writesTo(writes []writeRecord, ref certlifecycle.ObjectRef) []writeRecord {
	var out []writeRecord
	for _, w := range writes {
		if w.resource == "secrets" && w.namespace == ref.Namespace && w.name == ref.Name {
			out = append(out, w)
		}
	}
	return out
}

// waitForInformers blocks until every managed object in the listers matches
// the clientset. It compares content because the fake clientset does not set
// metadata.resourceVersion.
func (e *convergenceEnv) waitForInformers(t *testing.T) {
	t.Helper()
	secretRefs := []certlifecycle.ObjectRef{e.root.Secret}
	for _, l := range e.leaves {
		secretRefs = append(secretRefs, l.Secret)
	}
	err := wait.PollUntilContextTimeout(context.Background(), time.Millisecond, 10*time.Second, true, func(ctx context.Context) (bool, error) {
		for _, ref := range secretRefs {
			want, err := e.client.CoreV1().Secrets(ref.Namespace).Get(ctx, ref.Name, metav1.GetOptions{})
			got, listerErr := e.informers.InformersFor(ref.Namespace).Core().V1().Secrets().Lister().Secrets(ref.Namespace).Get(ref.Name)
			if !sameObject(want, err, got, listerErr) {
				return false, nil
			}
		}
		ref := e.bundle.ConfigMap
		want, err := e.client.CoreV1().ConfigMaps(ref.Namespace).Get(ctx, ref.Name, metav1.GetOptions{})
		got, listerErr := e.informers.InformersFor(ref.Namespace).Core().V1().ConfigMaps().Lister().ConfigMaps(ref.Namespace).Get(ref.Name)
		return sameObject(want, err, got, listerErr), nil
	})
	if err != nil {
		t.Fatalf("informers did not catch up: %v", err)
	}
}

func (e *convergenceEnv) secret(t *testing.T, ref certlifecycle.ObjectRef) *corev1.Secret {
	t.Helper()
	s, err := e.client.CoreV1().Secrets(ref.Namespace).Get(context.Background(), ref.Name, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("secret %s/%s: %v", ref.Namespace, ref.Name, err)
	}
	return s
}

func (e *convergenceEnv) chain(t *testing.T, ref certlifecycle.ObjectRef) []*x509.Certificate {
	t.Helper()
	chain, err := certlifecycle.ParseChain(e.secret(t, ref).Data[corev1.TLSCertKey])
	if err != nil {
		t.Fatalf("secret %s/%s: %v", ref.Namespace, ref.Name, err)
	}
	return chain
}

func (e *convergenceEnv) bundleCerts(t *testing.T) []*x509.Certificate {
	t.Helper()
	ref := e.bundle.ConfigMap
	cm, err := e.client.CoreV1().ConfigMaps(ref.Namespace).Get(context.Background(), ref.Name, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("configmap %s/%s: %v", ref.Namespace, ref.Name, err)
	}
	certs, err := certlifecycle.ParseChain([]byte(cm.Data[certlifecycle.BundleDataKey]))
	if err != nil {
		t.Fatalf("configmap %s/%s: %v", ref.Namespace, ref.Name, err)
	}
	return certs
}

// verifyLeaves checks that every leaf chain verifies as a client certificate
// against the bundle and was signed by issuer.
func (e *convergenceEnv) verifyLeaves(t *testing.T, issuer *x509.Certificate) {
	t.Helper()
	roots := x509.NewCertPool()
	for _, c := range e.bundleCerts(t) {
		roots.AddCert(c)
	}
	for _, l := range e.leaves {
		chain := e.chain(t, l.Secret)
		intermediates := x509.NewCertPool()
		for _, c := range chain[1:] {
			intermediates.AddCert(c)
		}
		if _, err := chain[0].Verify(x509.VerifyOptions{
			Roots:         roots,
			Intermediates: intermediates,
			CurrentTime:   e.clock.Now(),
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}); err != nil {
			t.Errorf("leaf %s does not verify against the bundle: %v", l.Name, err)
		}
		if err := chain[0].CheckSignatureFrom(issuer); err != nil {
			t.Errorf("leaf %s was not signed by %q: %v", l.Name, issuer.Subject.CommonName, err)
		}
	}
}

// checkNotDegraded checks that every controller reports its Degraded
// condition False.
func (e *convergenceEnv) checkNotDegraded(t *testing.T) {
	t.Helper()
	_, status, _, err := e.operator.GetOperatorState()
	if err != nil {
		t.Fatal(err)
	}
	types := []string{CertificateConditionType(e.root), TrustBundleConditionType(e.bundle)}
	for _, l := range e.leaves {
		types = append(types, CertificateConditionType(l))
	}
	for _, typ := range types {
		c := v1helpers.FindOperatorCondition(status.Conditions, typ)
		if c == nil || c.Status != operatorv1.ConditionFalse {
			t.Errorf("condition %s = %+v, want False", typ, c)
		}
	}
}

func (e *convergenceEnv) countEvents(reason string) int {
	n := 0
	for _, ev := range e.recorder.Events() {
		if ev.Reason == reason {
			n++
		}
	}
	return n
}

func TestConvergence(t *testing.T) {
	env := newConvergenceEnv(t)

	// Initial convergence from an empty cluster.
	writes := env.converge(t)
	if got := writesTo(writes, env.root.Secret); len(got) != 1 {
		t.Fatalf("initial root writes = %v, want exactly one", got)
	}
	rootChain := env.chain(t, env.root.Secret)
	if len(rootChain) != 1 {
		t.Fatalf("initial root Secret holds %d certificates, want 1", len(rootChain))
	}
	oldRoot := rootChain[0]
	if certs := env.bundleCerts(t); len(certs) != 1 || !certs[0].Equal(oldRoot) {
		t.Fatalf("initial bundle holds %d certificates, want only the root", len(certs))
	}
	env.verifyLeaves(t, oldRoot)
	env.checkNotDegraded(t)

	// Keep the leaves valid while time passes: they renew every hour on the
	// same root, which is neither reissued nor bridged.
	for _, at := range []time.Duration{90 * time.Minute, 150 * time.Minute, 210 * time.Minute, 270 * time.Minute} {
		env.clock.SetTime(epoch.Add(at))
		writes := env.converge(t)
		if got := writesTo(writes, env.root.Secret); len(got) != 0 {
			t.Fatalf("at +%v: root writes = %v, want none before RenewAfter", at, got)
		}
		for _, l := range env.leaves {
			if got := writesTo(writes, l.Secret); len(got) != 1 {
				t.Fatalf("at +%v: leaf %s writes = %v, want exactly one renewal", at, l.Name, got)
			}
		}
		env.verifyLeaves(t, oldRoot)
	}

	// Past the root's RenewAfter, with the leaves issued 30 minutes ago and
	// not yet due: the root rotates with a bridge, the bundle gains the new
	// root, and the leaves move to it at once because the bridge gate is
	// open.
	waitingBefore := env.countEvents("CertificateWaiting")
	env.clock.SetTime(epoch.Add(5 * time.Hour))
	writes = env.converge(t)
	if got := writesTo(writes, env.root.Secret); len(got) != 1 {
		t.Fatalf("rotation root writes = %v, want exactly one", got)
	}
	rootChain = env.chain(t, env.root.Secret)
	if len(rootChain) != 2 {
		t.Fatalf("rotated root Secret holds %d certificates, want the new root and a bridge", len(rootChain))
	}
	newRoot, bridge := rootChain[0], rootChain[1]
	if newRoot.Equal(oldRoot) {
		t.Fatal("root was not reissued")
	}
	if !bytes.Equal(bridge.RawSubject, newRoot.RawSubject) || !bytes.Equal(bridge.RawSubjectPublicKeyInfo, newRoot.RawSubjectPublicKeyInfo) {
		t.Error("second certificate does not carry the new root's subject and key")
	}
	if err := bridge.CheckSignatureFrom(oldRoot); err != nil {
		t.Errorf("bridge is not signed by the previous root: %v", err)
	}
	certs := env.bundleCerts(t)
	if len(certs) != 2 || !certlifecycle.InBundle(oldRoot, certs) || !certlifecycle.InBundle(newRoot, certs) {
		t.Errorf("bundle holds %d certificates, want the previous and the new root", len(certs))
	}
	if certlifecycle.InBundle(bridge, certs) {
		t.Error("bridge entered the bundle")
	}
	for _, l := range env.leaves {
		if got := writesTo(writes, l.Secret); len(got) != 1 {
			t.Errorf("rotation leaf %s writes = %v, want exactly one reissue", l.Name, got)
		}
	}
	env.verifyLeaves(t, newRoot)
	if got := env.countEvents("CertificateWaiting") - waitingBefore; got != 0 {
		t.Errorf("CertificateWaiting events during rotation = %d, want 0 with a bridge", got)
	}
	env.checkNotDegraded(t)

	// A further loop at the same time is a no-op.
	if writes := env.converge(t); len(writes) != 0 {
		t.Errorf("writes after convergence = %v, want none", writes)
	}
}

func TestConvergencePKIProfileChangeIssuesLeavesOnce(t *testing.T) {
	env := newConvergenceEnv(t)
	env.converge(t)
	oldRoot := env.chain(t, env.root.Secret)[0]

	// Switch every certificate type from ECDSA to RSA while nothing is due.
	// The root drifts and rotates; the leaves drift too, but must wait for
	// the root instead of issuing once under it and again after it rotates.
	env.clock.SetTime(epoch.Add(30 * time.Minute))
	rsaKey := configv1alpha1.KeyConfig{
		Algorithm: configv1alpha1.KeyAlgorithmRSA,
		RSA:       configv1alpha1.RSAKeyConfig{KeySize: 2048},
	}
	*env.profile = configv1alpha1.PKIProfile{
		Defaults:           configv1alpha1.DefaultCertificateConfig{Key: rsaKey},
		SignerCertificates: configv1alpha1.CertificateConfig{Key: rsaKey},
	}

	// The leaves see the profile change before the root has rotated, as
	// they do on a cluster where every controller reacts to the same PKI
	// event: sync them first, then converge.
	before := len(env.client.Actions())
	waitingBefore := env.countEvents("CertificateWaiting")
	leafSyncs := map[string]bool{}
	for _, l := range env.leaves {
		leafSyncs[l.Name] = true
	}
	for _, s := range env.syncs {
		if !leafSyncs[s.name] {
			continue
		}
		if err := s.sync(context.Background()); err != nil && err != factory.SyntheticRequeueError {
			t.Fatalf("sync %s: %v", s.name, err)
		}
	}
	if got := env.countEvents("CertificateWaiting") - waitingBefore; got != len(env.leaves) {
		t.Errorf("CertificateWaiting events before the root rotates = %d, want one per leaf", got)
	}
	env.waitForInformers(t)
	env.converge(t)
	var writes []writeRecord
	for _, a := range writeActions(env.client.Actions()[before:]) {
		writes = append(writes, writeRecord{verb: a.GetVerb(), resource: a.GetResource().Resource, namespace: a.GetNamespace(), name: objectName(a)})
	}

	if got := writesTo(writes, env.root.Secret); len(got) != 1 {
		t.Fatalf("root writes = %v, want exactly one", got)
	}
	newRoot := env.chain(t, env.root.Secret)[0]
	if newRoot.Equal(oldRoot) {
		t.Fatal("root was not reissued")
	}
	if _, ok := newRoot.PublicKey.(*rsa.PublicKey); !ok {
		t.Errorf("new root key is %T, want RSA", newRoot.PublicKey)
	}
	for _, l := range env.leaves {
		if got := writesTo(writes, l.Secret); len(got) != 1 {
			t.Errorf("leaf %s writes = %v, want exactly one", l.Name, got)
		}
		if key := env.chain(t, l.Secret)[0].PublicKey; !isRSA(key) {
			t.Errorf("leaf %s key is %T, want RSA", l.Name, key)
		}
	}
	env.verifyLeaves(t, newRoot)
	env.checkNotDegraded(t)

	if writes := env.converge(t); len(writes) != 0 {
		t.Errorf("writes after convergence = %v, want none", writes)
	}
}

func isRSA(key any) bool {
	_, ok := key.(*rsa.PublicKey)
	return ok
}
