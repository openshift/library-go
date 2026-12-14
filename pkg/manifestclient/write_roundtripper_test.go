package manifestclient

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/fstest"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
)

// newRawRequest builds an HTTP request shaped the way a REST client would send it.
// Content-Type is only set when non-empty so tests can exercise bodyless DELETE requests
// without a Content-Type header.
func newRawRequest(method, path, rawQuery, body, contentType string) (*http.Request, error) {
	var bodyReader io.Reader
	if len(body) > 0 {
		bodyReader = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, "http://localhost"+path, bodyReader)
	if err != nil {
		return nil, err
	}
	if len(contentType) > 0 {
		req.Header.Set("Content-Type", contentType)
	}
	req.URL.RawQuery = rawQuery
	return req, nil
}

func newTestWriteRoundTripper() *writeTrackingRoundTripper {
	// an empty source FS makes the discovery reader fall back to the embedded default discovery
	return newWriteRoundTripper(newDiscoveryReader(fstest.MapFS{}))
}

func readResponseBody(t *testing.T, resp *http.Response) string {
	t.Helper()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func TestDeleteBodiesAreRecordedAsOptions(t *testing.T) {
	tests := []struct {
		name            string
		query           string
		body            string
		contentType     string
		expectedOptions string
		expectedErr     string
	}{
		{
			name:            "typed client delete: DeleteOptions body with TypeMeta",
			body:            `{"apiVersion":"v1","kind":"DeleteOptions","gracePeriodSeconds":30,"propagationPolicy":"Foreground"}`,
			contentType:     runtime.ContentTypeJSON,
			expectedOptions: "gracePeriodSeconds: 30\npropagationPolicy: Foreground\n",
		},
		{
			// kube-apiserver defaults the GVK of DeleteOptions because clients are not
			// required to send apiVersion/kind in requests
			name:            "DeleteOptions body without kind or apiVersion",
			body:            `{"gracePeriodSeconds":30}`,
			contentType:     runtime.ContentTypeJSON,
			expectedOptions: "gracePeriodSeconds: 30\n",
		},
		{
			name:        "empty JSON DeleteOptions body",
			body:        `{}`,
			contentType: runtime.ContentTypeJSON,
		},
		{
			// bodyless DELETE requests without a Content-Type header are valid in Kubernetes
			// when options are encoded as query parameters (the parallel option encoding)
			name:            "options in query parameters only without Content-Type",
			query:           "gracePeriodSeconds=30&propagationPolicy=Background",
			expectedOptions: "gracePeriodSeconds: 30\npropagationPolicy: Background\n",
		},
		{
			name: "bodyless delete with no options and no Content-Type",
		},
		{
			// mirrors kube-apiserver (handlers/delete.go): when a DELETE body is present,
			// DeleteOptions are decoded from the body and query parameters are ignored
			name:            "body takes precedence over query parameters",
			query:           "gracePeriodSeconds=10",
			body:            `{"propagationPolicy":"Foreground"}`,
			contentType:     runtime.ContentTypeJSON,
			expectedOptions: "propagationPolicy: Foreground\n",
		},
		{
			name:        "delete with non-empty body and patch Content-Type is rejected",
			body:        `{}`,
			contentType: string(types.JSONPatchType),
			expectedErr: "incorrect Content-Type header",
		},
		{
			name:        "delete with non-empty body and missing Content-Type is rejected",
			body:        `{}`,
			expectedErr: "incorrect Content-Type header",
		},
		{
			name:        "non-DeleteOptions kind in body is rejected",
			body:        `{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"testname","namespace":"testnamespace"}}`,
			contentType: runtime.ContentTypeJSON,
			expectedErr: `unexpected kind "ConfigMap" in delete request body, expected DeleteOptions`,
		},
		{
			name:        "YAML body is rejected",
			body:        "gracePeriodSeconds: 30\n",
			contentType: runtime.ContentTypeJSON,
			expectedErr: "unable to decode delete options",
		},
		{
			name:        "unparseable body",
			body:        `not json`,
			contentType: runtime.ContentTypeJSON,
			expectedErr: "unable to decode delete options",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			roundTripper := newTestWriteRoundTripper()
			req, err := newRawRequest(http.MethodDelete, "/api/v1/namespaces/testnamespace/configmaps/testname", test.query, test.body, test.contentType)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := roundTripper.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			respBody := readResponseBody(t, resp)

			if len(test.expectedErr) > 0 {
				if resp.StatusCode == http.StatusOK {
					t.Fatalf("expected error containing %q, got success", test.expectedErr)
				}
				if !strings.Contains(respBody, test.expectedErr) {
					t.Fatalf("expected error containing %q, got %q", test.expectedErr, respBody)
				}
				return
			}
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("unexpected error: %q", respBody)
			}

			deleteRequests := roundTripper.GetMutations().RequestsForAction(ActionDelete)
			if len(deleteRequests) != 1 {
				t.Fatalf("expected exactly one tracked delete request, got %d", len(deleteRequests))
			}
			serializedRequest := deleteRequests[0].GetSerializedRequest()
			if serializedRequest.Action != ActionDelete {
				t.Errorf("expected action %q, got %q", ActionDelete, serializedRequest.Action)
			}
			if serializedRequest.Namespace != "testnamespace" {
				t.Errorf("expected namespace %q, got %q", "testnamespace", serializedRequest.Namespace)
			}
			if serializedRequest.Name != "testname" {
				t.Errorf("expected name %q, got %q", "testname", serializedRequest.Name)
			}
			// DeleteOptions is an option payload (parallel to query parameters), not the
			// served resource being deleted: neither KindType nor Body is populated
			if !serializedRequest.KindType.Empty() {
				t.Errorf("expected empty KindType, got %v", serializedRequest.KindType)
			}
			if len(serializedRequest.Body) != 0 {
				t.Errorf("expected empty Body, got %q", string(serializedRequest.Body))
			}
			if string(serializedRequest.Options) != test.expectedOptions {
				t.Errorf("expected options\n%s\nbut got\n%s", test.expectedOptions, string(serializedRequest.Options))
			}
		})
	}
}

func TestDeleteResponseGetKindFromDiscovery(t *testing.T) {
	roundTripper := newTestWriteRoundTripper()
	req, err := newRawRequest(http.MethodDelete, "/api/v1/namespaces/testnamespace/configmaps/testname", "", `{}`, runtime.ContentTypeJSON)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := roundTripper.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	respBody := readResponseBody(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("unexpected error: %q", respBody)
	}
	if !strings.Contains(respBody, `"kind":"ConfigMap"`) {
		t.Fatalf("expected the response kind to come from discovery, got %q", respBody)
	}
}

func TestDeleteMutationDirectoryRoundTrip(t *testing.T) {
	roundTripper := newTestWriteRoundTripper()

	// Record both a DELETE with empty options and a DELETE with populated options to verify
	// that WriteMutationDirectory -> ReadMutationDirectory round-trips both cleanly.
	reqs := []struct {
		path string
		body string
	}{
		{
			path: "/api/v1/namespaces/testnamespace/configmaps/empty-opts",
			body: `{}`,
		},
		{
			path: "/api/v1/namespaces/testnamespace/configmaps/with-opts",
			body: `{"apiVersion":"v1","kind":"DeleteOptions","propagationPolicy":"Foreground"}`,
		},
	}
	for _, r := range reqs {
		req, err := newRawRequest(http.MethodDelete, r.path, "", r.body, runtime.ContentTypeJSON)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := roundTripper.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("unexpected error for %s: %q", r.path, readResponseBody(t, resp))
		}
	}

	tracked := roundTripper.GetMutations().AllRequests()
	dir := t.TempDir()
	if err := WriteMutationDirectory(dir, tracked...); err != nil {
		t.Fatalf("WriteMutationDirectory failed: %v", err)
	}

	readBack, err := ReadMutationDirectory(dir)
	if err != nil {
		t.Fatalf("ReadMutationDirectory failed: %v", err)
	}
	if !AreAllSerializedRequestsEquivalent(tracked, readBack.AllRequests()) {
		t.Fatalf("round-tripped delete mutations differ:\ntracked:   %#v\nreadBack:  %#v", tracked, readBack.AllRequests())
	}
}

func TestWriteContentTypeAndEmptyBodyValidation(t *testing.T) {
	validConfigMapBody := `{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"testname","namespace":"testnamespace"}}`

	tests := []struct {
		name        string
		method      string
		path        string
		body        string
		contentType string
		expectedErr string
	}{
		{
			name:        "create with JSONPatch Content-Type is rejected",
			method:      http.MethodPost,
			path:        "/api/v1/namespaces/testnamespace/configmaps",
			body:        validConfigMapBody,
			contentType: string(types.JSONPatchType),
			expectedErr: "incorrect Content-Type header",
		},
		{
			name:        "create with empty body fails decode",
			method:      http.MethodPost,
			path:        "/api/v1/namespaces/testnamespace/configmaps",
			expectedErr: "unable to decode body",
		},
		{
			name:        "update with MergePatch Content-Type is rejected",
			method:      http.MethodPut,
			path:        "/api/v1/namespaces/testnamespace/configmaps/testname",
			body:        validConfigMapBody,
			contentType: string(types.MergePatchType),
			expectedErr: "incorrect Content-Type header",
		},
		{
			name:        "update with empty body fails decode",
			method:      http.MethodPut,
			path:        "/api/v1/namespaces/testnamespace/configmaps/testname",
			expectedErr: "unable to decode body",
		},
		{
			name:        "patch with application/json Content-Type is rejected",
			method:      http.MethodPatch,
			path:        "/api/v1/namespaces/testnamespace/configmaps/testname",
			body:        `{"data":{"a":"b"}}`,
			contentType: runtime.ContentTypeJSON,
			expectedErr: `verb patch (content-type "application/json") is not supported`,
		},
		{
			name:        "patch with empty Content-Type is rejected",
			method:      http.MethodPatch,
			path:        "/api/v1/namespaces/testnamespace/configmaps/testname",
			body:        `{"data":{"a":"b"}}`,
			expectedErr: `verb patch (content-type "") is not supported`,
		},
		{
			name:        "patch with MergePatch Content-Type succeeds",
			method:      http.MethodPatch,
			path:        "/api/v1/namespaces/testnamespace/configmaps/testname",
			body:        `{"data":{"a":"b"}}`,
			contentType: string(types.MergePatchType),
		},
		{
			name:        "patch with StrategicMergePatch Content-Type succeeds",
			method:      http.MethodPatch,
			path:        "/api/v1/namespaces/testnamespace/configmaps/testname",
			body:        `{"data":{"a":"b"}}`,
			contentType: string(types.StrategicMergePatchType),
		},
		{
			name:        "apply with empty body fails decode",
			method:      http.MethodPatch,
			path:        "/api/v1/namespaces/testnamespace/configmaps/testname",
			contentType: string(types.ApplyPatchType),
			expectedErr: "unable to decode body",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			roundTripper := newTestWriteRoundTripper()
			req, err := newRawRequest(test.method, test.path, "", test.body, test.contentType)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := roundTripper.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			respBody := readResponseBody(t, resp)

			if len(test.expectedErr) > 0 {
				if resp.StatusCode == http.StatusOK {
					t.Fatalf("expected error containing %q, got success", test.expectedErr)
				}
				if !strings.Contains(respBody, test.expectedErr) {
					t.Fatalf("expected error containing %q, got %q", test.expectedErr, respBody)
				}
				return
			}
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("unexpected error: %q", respBody)
			}
		})
	}
}

func TestCreateStillValidatesNamespaceAgainstBody(t *testing.T) {
	// guard: the namespace/name checks catch client mistakes on verbs whose body carries the
	// target resource object or apply configuration, so they must keep working for those verbs
	roundTripper := newTestWriteRoundTripper()
	req, err := newRawRequest(http.MethodPost, "/api/v1/namespaces/testnamespace/configmaps", "", `{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"testname","namespace":"othernamespace"}}`, runtime.ContentTypeJSON)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := roundTripper.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	respBody := readResponseBody(t, resp)
	if resp.StatusCode == http.StatusOK {
		t.Fatalf("expected a namespace mismatch error, got success")
	}
	if !strings.Contains(respBody, `request namespace "testnamespace" does not equal body namespace "othernamespace"`) {
		t.Fatalf("expected a namespace mismatch error, got %q", respBody)
	}
}
