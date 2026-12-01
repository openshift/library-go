package trustgates

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes/fake"
	corev1listers "k8s.io/client-go/listers/core/v1"
	"k8s.io/client-go/tools/cache"

	operatorv1 "github.com/openshift/api/operator/v1"
	"github.com/openshift/library-go/pkg/crypto"
	"github.com/openshift/library-go/pkg/operator/certlifecycle"
	"github.com/openshift/library-go/pkg/operator/v1helpers"
)

func testRoot(t *testing.T, name string) *x509.Certificate {
	t.Helper()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	ca, err := crypto.NewSigningCertificate(name,
		crypto.ECDSAKeyPairGenerator{Curve: crypto.P256},
		crypto.WithLifetime(24*time.Hour),
		crypto.WithNow(func() time.Time { return now }),
	)
	if err != nil {
		t.Fatal(err)
	}
	return ca.Certs[0]
}

func pemOf(t *testing.T, certs ...*x509.Certificate) string {
	t.Helper()
	var out []byte
	for _, c := range certs {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	return string(out)
}

func TestEvaluateRolledOut(t *testing.T) {
	bundle := RevisionedBundle{Namespace: "openshift-kube-apiserver", Name: "kubelet-serving-ca", Key: "ca-bundle.crt"}
	oldRoot, newRoot := testRoot(t, "old"), testRoot(t, "new")

	testCases := []struct {
		name       string
		perNode    map[string]nodeBundle
		anchor     *x509.Certificate
		wantOpen   bool
		wantReason []string
	}{
		{
			name: "every node's revision trusts the new anchor",
			perNode: map[string]nodeBundle{
				"master-0": {revision: 8, certs: []*x509.Certificate{oldRoot, newRoot}},
				"master-1": {revision: 8, certs: []*x509.Certificate{oldRoot, newRoot}},
			},
			anchor:   newRoot,
			wantOpen: true,
		},
		{
			name: "one node still on a revision without the new anchor",
			perNode: map[string]nodeBundle{
				"master-0": {revision: 8, certs: []*x509.Certificate{oldRoot, newRoot}},
				"master-1": {revision: 7, certs: []*x509.Certificate{oldRoot}},
			},
			anchor:     newRoot,
			wantOpen:   false,
			wantReason: []string{"master-1 (revision 7)"},
		},
		{
			name: "node with no installed revision",
			perNode: map[string]nodeBundle{
				"master-0": {revision: 8, certs: []*x509.Certificate{oldRoot, newRoot}},
				"master-2": {},
			},
			anchor:     newRoot,
			wantOpen:   false,
			wantReason: []string{"master-2 (revision 0)"},
		},
		{
			name:       "no node statuses is closed",
			perNode:    map[string]nodeBundle{},
			anchor:     newRoot,
			wantOpen:   false,
			wantReason: []string{"no nodes reported"},
		},
		{
			name: "nil anchor is closed",
			perNode: map[string]nodeBundle{
				"master-0": {revision: 8, certs: []*x509.Certificate{oldRoot, newRoot}},
			},
			anchor:     nil,
			wantOpen:   false,
			wantReason: []string{"no trust anchor"},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			r := evaluateRolledOut(tc.perNode, bundle, certlifecycle.GateContext{Anchor: tc.anchor})
			if r.Open != tc.wantOpen {
				t.Errorf("Open = %v, want %v (reason: %s)", r.Open, tc.wantOpen, r.Reason)
			}
			for _, want := range tc.wantReason {
				if !strings.Contains(r.Reason, want) {
					t.Errorf("Reason %q does not contain %q", r.Reason, want)
				}
			}
		})
	}
}

func TestObserveRevisionedBundles(t *testing.T) {
	root7, root8 := testRoot(t, "root7"), testRoot(t, "root8")

	newLister := func(t *testing.T, key string, revisions map[int]*x509.Certificate) corev1listers.ConfigMapNamespaceLister {
		indexer := cache.NewIndexer(cache.MetaNamespaceKeyFunc, cache.Indexers{cache.NamespaceIndex: cache.MetaNamespaceIndexFunc})
		for rev, c := range revisions {
			name := fmt.Sprintf("kubelet-serving-ca-%d", rev)
			if err := indexer.Add(&corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{Namespace: "openshift-kube-apiserver", Name: name},
				Data:       map[string]string{key: pemOf(t, c)},
			}); err != nil {
				t.Fatal(err)
			}
		}
		return corev1listers.NewConfigMapLister(indexer).ConfigMaps("openshift-kube-apiserver")
	}

	testCases := []struct {
		name          string
		key           string
		bundleKey     string
		revisions     map[int]*x509.Certificate
		nodeStatuses  []operatorv1.NodeStatus
		wantErr       []string
		wantRevisions map[string]int32
		wantCerts     map[string]*x509.Certificate
	}{
		{
			name:      "two nodes on different revisions",
			key:       "ca-bundle.crt",
			bundleKey: "ca-bundle.crt",
			revisions: map[int]*x509.Certificate{7: root7, 8: root8},
			nodeStatuses: []operatorv1.NodeStatus{
				{NodeName: "master-0", CurrentRevision: 7},
				{NodeName: "master-1", CurrentRevision: 8},
			},
			wantRevisions: map[string]int32{"master-0": 7, "master-1": 8},
			wantCerts:     map[string]*x509.Certificate{"master-0": root7, "master-1": root8},
		},
		{
			name:      "missing revision copy",
			key:       "ca-bundle.crt",
			bundleKey: "ca-bundle.crt",
			revisions: map[int]*x509.Certificate{7: root7},
			nodeStatuses: []operatorv1.NodeStatus{
				{NodeName: "master-0", CurrentRevision: 7},
				{NodeName: "master-1", CurrentRevision: 8},
			},
			wantErr: []string{"master-1", "revision 8"},
		},
		{
			name:      "non-default key is honored",
			key:       "server-ca-bundle.crt",
			bundleKey: "server-ca-bundle.crt",
			revisions: map[int]*x509.Certificate{7: root7},
			nodeStatuses: []operatorv1.NodeStatus{
				{NodeName: "master-0", CurrentRevision: 7},
			},
			wantRevisions: map[string]int32{"master-0": 7},
			wantCerts:     map[string]*x509.Certificate{"master-0": root7},
		},
		{
			name:      "key absent from the copy is an error",
			key:       "ca-bundle.crt",
			bundleKey: "server-ca-bundle.crt",
			revisions: map[int]*x509.Certificate{7: root7},
			nodeStatuses: []operatorv1.NodeStatus{
				{NodeName: "master-0", CurrentRevision: 7},
			},
			wantErr: []string{"kubelet-serving-ca-7"},
		},
		{
			name:      "node without a revision has no certs",
			key:       "ca-bundle.crt",
			bundleKey: "ca-bundle.crt",
			revisions: map[int]*x509.Certificate{7: root7},
			nodeStatuses: []operatorv1.NodeStatus{
				{NodeName: "master-0", CurrentRevision: 7},
				{NodeName: "master-1"},
			},
			wantRevisions: map[string]int32{"master-0": 7, "master-1": 0},
			wantCerts:     map[string]*x509.Certificate{"master-0": root7, "master-1": nil},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			client := v1helpers.NewFakeStaticPodOperatorClient(
				&operatorv1.StaticPodOperatorSpec{},
				&operatorv1.StaticPodOperatorStatus{NodeStatuses: tc.nodeStatuses},
				nil, nil,
			)
			bundle := RevisionedBundle{Namespace: "openshift-kube-apiserver", Name: "kubelet-serving-ca", Key: tc.bundleKey}
			got, err := observeRevisionedBundles(client, newLister(t, tc.key, tc.revisions), bundle)
			if len(tc.wantErr) > 0 {
				if err == nil {
					t.Fatalf("expected error containing %v, got none", tc.wantErr)
				}
				for _, want := range tc.wantErr {
					if !strings.Contains(err.Error(), want) {
						t.Errorf("error %q does not contain %q", err, want)
					}
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != len(tc.wantRevisions) {
				t.Fatalf("got %d nodes, want %d", len(got), len(tc.wantRevisions))
			}
			for node, rev := range tc.wantRevisions {
				nb := got[node]
				if nb.revision != rev {
					t.Errorf("%s revision = %d, want %d", node, nb.revision, rev)
				}
				want := tc.wantCerts[node]
				if want == nil {
					if nb.certs != nil {
						t.Errorf("%s certs = %v, want nil", node, nb.certs)
					}
					continue
				}
				if len(nb.certs) != 1 || !certlifecycle.InBundle(want, nb.certs) {
					t.Errorf("%s certs do not hold the expected root", node)
				}
			}
		})
	}
}

func TestRevisionRolledOutDefaultsKey(t *testing.T) {
	anchor := testRoot(t, "anchor")
	client := fake.NewSimpleClientset(&corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Namespace: "openshift-kube-apiserver", Name: "kubelet-serving-ca-7"},
		Data:       map[string]string{"ca-bundle.crt": pemOf(t, anchor)},
	})
	factory := informers.NewSharedInformerFactoryWithOptions(client, 0, informers.WithNamespace("openshift-kube-apiserver"))
	configMaps := factory.Core().V1().ConfigMaps()
	configMaps.Informer() // register before starting
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	factory.Start(ctx.Done())
	factory.WaitForCacheSync(ctx.Done())

	operator := v1helpers.NewFakeStaticPodOperatorClient(
		&operatorv1.StaticPodOperatorSpec{},
		&operatorv1.StaticPodOperatorStatus{NodeStatuses: []operatorv1.NodeStatus{{NodeName: "master-0", CurrentRevision: 7}}},
		nil, nil,
	)
	// Key is left empty: it defaults to ca-bundle.crt.
	gate := RevisionRolledOut(operator, configMaps, RevisionedBundle{Namespace: "openshift-kube-apiserver", Name: "kubelet-serving-ca"})
	og := certlifecycle.ObserveGates(ctx, []certlifecycle.Gate{gate})[0]
	if og.Err != nil {
		t.Fatalf("Observe: %v", og.Err)
	}
	if r := og.Evaluate(certlifecycle.GateContext{Anchor: anchor}); !r.Open {
		t.Errorf("gate closed: %s", r.Reason)
	}
}
