package testing

import (
	"context"
	"net/http"
	"path/filepath"
	"testing"

	"github.com/openshift/library-go/pkg/manifestclient"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/utils/ptr"
)

func TestDeleteNamespacedConfigMap(t *testing.T) {
	roundTripper := manifestclient.NewRoundTripper(filepath.Join("test-data", "input-dir"))
	k8sClient, err := manifestclient.RecommendedKubernetesWithClient(&http.Client{Transport: roundTripper})
	if err != nil {
		t.Fatalf("failure creating kubernetes client: %v", err)
	}

	// typed clients send DeleteOptions in the request body (an option encoding parallel to
	// query parameters); deleting a namespaced object must not compare the request namespace
	// against the DeleteOptions body
	err = k8sClient.CoreV1().ConfigMaps("openshift-authentication").Delete(context.TODO(), "audit", metav1.DeleteOptions{
		GracePeriodSeconds: ptr.To[int64](0),
		PropagationPolicy:  ptr.To(metav1.DeletePropagationBackground),
	})
	if err != nil {
		t.Fatalf("failed to delete configmap: %v", err)
	}

	deleteRequests := roundTripper.GetMutations().RequestsForAction(manifestclient.ActionDelete)
	if len(deleteRequests) != 1 {
		t.Fatalf("expected exactly one tracked delete request, got %d", len(deleteRequests))
	}
	serializedRequest := deleteRequests[0].GetSerializedRequest()
	if serializedRequest.Namespace != "openshift-authentication" {
		t.Errorf("expected namespace %q, got %q", "openshift-authentication", serializedRequest.Namespace)
	}
	if serializedRequest.Name != "audit" {
		t.Errorf("expected name %q, got %q", "audit", serializedRequest.Name)
	}
	// DeleteOptions is an options payload parallel to query parameters, not the served
	// resource being deleted: KindType and Body stay empty while Options holds the canonical
	// DeleteOptions.
	if !serializedRequest.KindType.Empty() {
		t.Errorf("expected empty KindType, got %v", serializedRequest.KindType)
	}
	if len(serializedRequest.Body) != 0 {
		t.Errorf("expected empty Body, got %q", string(serializedRequest.Body))
	}
	if expectedOptions := "gracePeriodSeconds: 0\npropagationPolicy: Background\n"; string(serializedRequest.Options) != expectedOptions {
		t.Errorf("expected options\n%s\nbut got\n%s", expectedOptions, string(serializedRequest.Options))
	}
}

func TestDeleteViaDynamicClient(t *testing.T) {
	typedRoundTripper := manifestclient.NewRoundTripper(filepath.Join("test-data", "input-dir"))
	k8sClient, err := manifestclient.RecommendedKubernetesWithClient(&http.Client{Transport: typedRoundTripper})
	if err != nil {
		t.Fatalf("failure creating kubernetes client: %v", err)
	}

	dynamicRoundTripper := manifestclient.NewRoundTripper(filepath.Join("test-data", "input-dir"))
	dynamicClient, err := dynamic.NewForConfigAndClient(manifestclient.RecommendedRESTConfig(), &http.Client{Transport: dynamicRoundTripper})
	if err != nil {
		t.Fatalf("failure creating dynamic client: %v", err)
	}

	opts := metav1.DeleteOptions{
		GracePeriodSeconds: ptr.To[int64](0),
		PropagationPolicy:  ptr.To(metav1.DeletePropagationBackground),
	}
	if err := k8sClient.CoreV1().ConfigMaps("openshift-authentication").Delete(context.TODO(), "audit", opts); err != nil {
		t.Fatalf("typed client delete failed: %v", err)
	}
	configMapGVR := schema.GroupVersionResource{Group: "", Version: "v1", Resource: "configmaps"}
	if err := dynamicClient.Resource(configMapGVR).Namespace("openshift-authentication").Delete(context.TODO(), "audit", opts); err != nil {
		t.Fatalf("dynamic client delete failed: %v", err)
	}

	typedRequests := typedRoundTripper.GetMutations().AllRequests()
	dynamicRequests := dynamicRoundTripper.GetMutations().AllRequests()
	if !manifestclient.AreAllSerializedRequestsEquivalent(typedRequests, dynamicRequests) {
		t.Fatalf("typed and dynamic client deletes recorded different mutations:\ntyped:   %#v\ndynamic: %#v", typedRequests, dynamicRequests)
	}
}

func TestDeleteClusterScopedNamespace(t *testing.T) {
	// namespaces are the odd resource: requestinfo lists the namespace name in both the
	// namespace and the name slot, so a namespace delete could never pass a namespace
	// comparison against a DeleteOptions body
	roundTripper := manifestclient.NewRoundTripper(filepath.Join("test-data", "input-dir"))
	k8sClient, err := manifestclient.RecommendedKubernetesWithClient(&http.Client{Transport: roundTripper})
	if err != nil {
		t.Fatalf("failure creating kubernetes client: %v", err)
	}

	err = k8sClient.CoreV1().Namespaces().Delete(context.TODO(), "openshift-authentication", metav1.DeleteOptions{})
	if err != nil {
		t.Fatalf("failed to delete namespace: %v", err)
	}

	deleteRequests := roundTripper.GetMutations().RequestsForAction(manifestclient.ActionDelete)
	if len(deleteRequests) != 1 {
		t.Fatalf("expected exactly one tracked delete request, got %d", len(deleteRequests))
	}
	serializedRequest := deleteRequests[0].GetSerializedRequest()
	if serializedRequest.Namespace != "openshift-authentication" {
		t.Errorf("expected namespace %q, got %q", "openshift-authentication", serializedRequest.Namespace)
	}
	if serializedRequest.Name != "openshift-authentication" {
		t.Errorf("expected name %q, got %q", "openshift-authentication", serializedRequest.Name)
	}
	if !serializedRequest.KindType.Empty() {
		t.Errorf("expected empty KindType, got %v", serializedRequest.KindType)
	}
	if len(serializedRequest.Options) != 0 {
		t.Errorf("expected empty Options, got %q", string(serializedRequest.Options))
	}
	if len(serializedRequest.Body) != 0 {
		t.Errorf("expected empty Body, got %q", string(serializedRequest.Body))
	}
}
