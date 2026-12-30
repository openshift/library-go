package manifest

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"k8s.io/utils/ptr"

	"github.com/davecgh/go-spew/spew"
	"github.com/google/go-cmp/cmp"
	configv1 "github.com/openshift/api/config/v1"
	"github.com/stretchr/testify/assert"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/klog/v2"
)

func init() {
	klog.InitFlags(flag.CommandLine)
}

func TestParseManifests(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want []Manifest
	}{{
		name: "ingress",
		raw: `
apiVersion: extensions/v1beta1
kind: Ingress
metadata:
  name: test-ingress
  namespace: test-namespace
spec:
  rules:
  - http:
      paths:
      - path: /testpath
        backend:
          serviceName: test
          servicePort: 80
`,
		want: []Manifest{{
			id:  resourceId{Group: "extensions", Kind: "Ingress", Name: "test-ingress", Namespace: "test-namespace"},
			Raw: []byte(`{"apiVersion":"extensions/v1beta1","kind":"Ingress","metadata":{"name":"test-ingress","namespace":"test-namespace"},"spec":{"rules":[{"http":{"paths":[{"backend":{"serviceName":"test","servicePort":80},"path":"/testpath"}]}}]}}`),
			GVK: schema.GroupVersionKind{Group: "extensions", Version: "v1beta1", Kind: "Ingress"},
		}},
	}, {
		name: "configmap",
		raw: `
apiVersion: v1
kind: ConfigMap
metadata:
  name: a-config
  namespace: default
data:
  color: "red"
  multi-line: |
    hello world
    how are you?
`,
		want: []Manifest{{
			id:  resourceId{Group: "", Kind: "ConfigMap", Name: "a-config", Namespace: "default"},
			Raw: []byte(`{"apiVersion":"v1","data":{"color":"red","multi-line":"hello world\nhow are you?\n"},"kind":"ConfigMap","metadata":{"name":"a-config","namespace":"default"}}`),
			GVK: schema.GroupVersionKind{Group: "", Version: "v1", Kind: "ConfigMap"},
		}},
	}, {
		name: "two-resources",
		raw: `
apiVersion: extensions/v1beta1
kind: Ingress
metadata:
  name: test-ingress
  namespace: test-namespace
spec:
  rules:
  - http:
      paths:
      - path: /testpath
        backend:
          serviceName: test
          servicePort: 80
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: a-config
  namespace: default
data:
  color: "red"
  multi-line: |
    hello world
    how are you?
`,
		want: []Manifest{{
			id:  resourceId{Group: "extensions", Kind: "Ingress", Name: "test-ingress", Namespace: "test-namespace"},
			Raw: []byte(`{"apiVersion":"extensions/v1beta1","kind":"Ingress","metadata":{"name":"test-ingress","namespace":"test-namespace"},"spec":{"rules":[{"http":{"paths":[{"backend":{"serviceName":"test","servicePort":80},"path":"/testpath"}]}}]}}`),
			GVK: schema.GroupVersionKind{Group: "extensions", Version: "v1beta1", Kind: "Ingress"},
		}, {
			id:  resourceId{Group: "", Kind: "ConfigMap", Name: "a-config", Namespace: "default"},
			Raw: []byte(`{"apiVersion":"v1","data":{"color":"red","multi-line":"hello world\nhow are you?\n"},"kind":"ConfigMap","metadata":{"name":"a-config","namespace":"default"}}`),
			GVK: schema.GroupVersionKind{Group: "", Version: "v1", Kind: "ConfigMap"},
		}},
	}, {
		name: "two-resources-with-empty",
		raw: `
---
apiVersion: extensions/v1beta1
kind: Ingress
metadata:
  name: test-ingress
  namespace: test-namespace
spec:
  rules:
  - http:
      paths:
      - path: /testpath
        backend:
          serviceName: test
          servicePort: 80
---
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: a-config
  namespace: default
data:
  color: "red"
  multi-line: |
    hello world
    how are you?
---
`,
		want: []Manifest{{
			id:  resourceId{Group: "extensions", Kind: "Ingress", Name: "test-ingress", Namespace: "test-namespace"},
			Raw: []byte(`{"apiVersion":"extensions/v1beta1","kind":"Ingress","metadata":{"name":"test-ingress","namespace":"test-namespace"},"spec":{"rules":[{"http":{"paths":[{"backend":{"serviceName":"test","servicePort":80},"path":"/testpath"}]}}]}}`),
			GVK: schema.GroupVersionKind{Group: "extensions", Version: "v1beta1", Kind: "Ingress"},
		}, {
			id:  resourceId{Group: "", Kind: "ConfigMap", Name: "a-config", Namespace: "default"},
			Raw: []byte(`{"apiVersion":"v1","data":{"color":"red","multi-line":"hello world\nhow are you?\n"},"kind":"ConfigMap","metadata":{"name":"a-config","namespace":"default"}}`),
			GVK: schema.GroupVersionKind{Group: "", Version: "v1", Kind: "ConfigMap"},
		}},
	}}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := ParseManifests(strings.NewReader(test.raw))
			if err != nil {
				t.Fatalf("failed to parse manifest: %v", err)
			}

			for i := range got {
				got[i].Obj = nil
			}

			if !reflect.DeepEqual(got, test.want) {
				t.Fatalf("mismatch found")
			}
		})
	}

}

func TestParseManifestsDuplicates(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		wantErr string
	}{{
		name: "no-duplicate",
		raw: `
apiVersion: extensions/v1
kind: ConfigMap
metadata:
  name: a-config
  namespace: default
---
apiVersion: extensions/v1
kind: ConfigMap
metadata:
  name: b-config
  namespace: default
`,
		wantErr: "",
	}, {
		name: "resource-id-error",
		raw: `
apiVersion: extensions/v1
kind: Kind
metadata:
  name:
  namespace: default
`,
		wantErr: "must contain kubernetes required fields kind and name",
	}, {
		name: "duplicate",
		raw: `
apiVersion: extensions/v1
kind: ConfigMap
metadata:
  name: a-config
  namespace: default
---
apiVersion: extensions/v2
kind: ConfigMap
metadata:
  name: a-config
  namespace: default
`,
		wantErr: "duplicate resource: (Group: \"extensions\" Kind: \"ConfigMap\" Namespace: \"default\" Name: \"a-config\")",
	}}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := ParseManifests(strings.NewReader(test.raw))
			if err == nil {
				if len(test.wantErr) != 0 {
					t.Fatalf("Expected an error and got none")
				}
			} else if len(test.wantErr) == 0 {
				t.Fatalf("Got unexpected error: %v", err)
			} else if !strings.Contains(err.Error(), test.wantErr) {
				t.Fatalf("Got incorrect error. Wanted it to contain %s but got %s",
					test.wantErr, err.Error())
			}
		})
	}

}

func TestManifestsFromFiles(t *testing.T) {
	tests := []struct {
		name string
		fs   dir
		want []Manifest
	}{{
		name: "no-files",
		fs: dir{
			name: "a",
		},
		want: nil,
	}, {
		name: "all-files",
		fs: dir{
			name: "a",
			files: []file{{
				name: "f0",
				contents: `
apiVersion: extensions/v1beta1
kind: Ingress
metadata:
  name: test-ingress
  namespace: test-namespace
spec:
  rules:
  - http:
      paths:
      - path: /testpath
        backend:
          serviceName: test
          servicePort: 80
`,
			}, {
				name: "f1",
				contents: `
apiVersion: v1
kind: ConfigMap
metadata:
  name: a-config
  namespace: default
data:
  color: "red"
  multi-line: |
    hello world
    how are you?
`,
			}},
		},
		want: []Manifest{{
			OriginalFilename: "f0",
			id:               resourceId{Group: "extensions", Kind: "Ingress", Name: "test-ingress", Namespace: "test-namespace"},
			GVK:              schema.GroupVersionKind{Group: "extensions", Version: "v1beta1", Kind: "Ingress"},
		}, {
			OriginalFilename: "f1",
			id:               resourceId{Group: "", Kind: "ConfigMap", Name: "a-config", Namespace: "default"},
			GVK:              schema.GroupVersionKind{Group: "", Version: "v1", Kind: "ConfigMap"},
		}},
	}, {
		name: "files-with-multiple-manifests",
		fs: dir{
			name: "a",
			files: []file{{
				name: "f0",
				contents: `
apiVersion: extensions/v1beta1
kind: Ingress
metadata:
  name: test-ingress
  namespace: test-namespace
spec:
  rules:
  - http:
      paths:
      - path: /testpath
        backend:
          serviceName: test
          servicePort: 80
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: a-config
  namespace: default
data:
  color: "red"
  multi-line: |
    hello world
    how are you?
`,
			}, {
				name: "f1",
				contents: `
apiVersion: v1
kind: ConfigMap
metadata:
  name: b-config
  namespace: default
data:
  color: "red"
  multi-line: |
    hello world
    how are you?
`,
			}},
		},
		want: []Manifest{{
			OriginalFilename: "f0",
			id:               resourceId{Group: "extensions", Kind: "Ingress", Name: "test-ingress", Namespace: "test-namespace"},
			GVK:              schema.GroupVersionKind{Group: "extensions", Version: "v1beta1", Kind: "Ingress"},
		}, {
			OriginalFilename: "f0",
			id:               resourceId{Group: "", Kind: "ConfigMap", Name: "a-config", Namespace: "default"},
			GVK:              schema.GroupVersionKind{Group: "", Version: "v1", Kind: "ConfigMap"},
		}, {
			OriginalFilename: "f1",
			id:               resourceId{Group: "", Kind: "ConfigMap", Name: "b-config", Namespace: "default"},
			GVK:              schema.GroupVersionKind{Group: "", Version: "v1", Kind: "ConfigMap"},
		}},
	}}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			tmpdir, cleanup := setupTestFS(t, test.fs)
			defer func() {
				if err := cleanup(); err != nil {
					t.Logf("error cleaning %q", tmpdir)
				}
			}()

			files := []string{}
			for _, f := range test.fs.files {
				files = append(files, filepath.Join(tmpdir, test.fs.name, f.name))
			}
			got, err := ManifestsFromFiles(files)
			if err != nil {
				t.Fatal(err)
			}
			for i := range got {
				t.Logf("loaded %s", &got[i])
				got[i].Raw = nil
				got[i].Obj = nil
			}
			if !reflect.DeepEqual(got, test.want) {
				t.Fatalf("mismatch \ngot: %s \nwant: %s", spew.Sdump(got), spew.Sdump(test.want))
			}
		})
	}
}

func TestManifestsFromFilesDuplicates(t *testing.T) {
	tests := []struct {
		name    string
		fs      dir
		want    []string
		wantNum int
	}{{
		name: "no-duplicates",
		fs: dir{
			name: "a",
			files: []file{{
				name: "f0",
				contents: `
apiVersion: extensions/v1beta1
kind: Ingress
metadata:
  name: test-ingress
  namespace: test-namespace
`,
			}, {
				name: "f1",
				contents: `
apiVersion: v1
kind: Ingress
metadata:
  name: test-ingress
  namespace: default
`,
			}},
		},
	}, {
		name: "duplicate",
		fs: dir{
			name: "a",
			files: []file{{
				name: "f0",
				contents: `
apiVersion: extensions/v1beta1
kind: Ingress
metadata:
  name: test-ingress
  namespace: test-namespace
`,
			}, {
				name: "f1",
				contents: `
apiVersion: extensions/v1
kind: Ingress
metadata:
  name: test-ingress
  namespace: test-namespace
`,
			}},
		},
		want:    []string{"(Group: \"extensions\" Kind: \"Ingress\" Namespace: \"test-namespace\" Name: \"test-ingress\")"},
		wantNum: 1,
	}, {
		name: "many-duplicates",
		fs: dir{
			name: "a",
			files: []file{{
				name: "f0",
				contents: `
apiVersion: v1beta1
kind: ConfigMap
metadata:
  name: cm1
  namespace: test1
---
apiVersion: v1beta1
kind: ConfigMap
metadata:
  name: cm1
  namespace: test1
`,
			}, {
				name: "f1",
				contents: `
apiVersion: extensions/v1
kind: Ingress
metadata:
  name: test-ingress
  namespace: test-namespace
---
apiVersion: v1beta1
kind: ConfigMap
metadata:
  name: cm1
  namespace: test1
---
apiVersion: v1beta1
kind: ConfigMap
metadata:
  name: cm2
  namespace: test1
---
apiVersion: v1beta1
kind: ConfigMap
metadata:
  name: cm3
  namespace: test1
---
apiVersion: v1beta1
kind: ConfigMap
metadata:
  name: cm4
  namespace: test1
`,
			}, {
				name: "f2",
				contents: `
apiVersion: extensions/v1
kind: Ingress
metadata:
  name: test-ingress
  namespace: test-namespace
---
apiVersion: v1beta1
kind: ConfigMap
metadata:
  name: cm4
  namespace: test1
`,
			}, {
				name: "fs",
				contents: `
apiVersion: v1beta1
kind: ConfigMap
metadata:
  name: cm2
  namespace: test1
---
apiVersion: v1beta1
kind: ConfigMap
metadata:
  name: cm4
  namespace: test1
`,
			}},
		},
		want: []string{
			"(Group: \"extensions\" Kind: \"Ingress\" Namespace: \"test-namespace\" Name: \"test-ingress\")",
			"(Group: \"\" Kind: \"ConfigMap\" Namespace: \"test1\" Name: \"cm1\")",
			"(Group: \"\" Kind: \"ConfigMap\" Namespace: \"test1\" Name: \"cm2\")",
			"(Group: \"\" Kind: \"ConfigMap\" Namespace: \"test1\" Name: \"cm4\")",
		},
		wantNum: 5,
	}}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			tmpdir, cleanup := setupTestFS(t, test.fs)
			defer func() {
				if err := cleanup(); err != nil {
					t.Logf("error cleaning %q", tmpdir)
				}
			}()

			files := []string{}
			for _, f := range test.fs.files {
				files = append(files, filepath.Join(tmpdir, test.fs.name, f.name))
			}
			_, dupErrs := ManifestsFromFiles(files)
			if dupErrs == nil {
				if len(test.want) != 0 {
					t.Fatalf("Expected duplicate errors and got none")
				}
			} else {
				dupCount := strings.Count(dupErrs.Error(), "Group:")
				if test.wantNum != dupCount {
					t.Fatalf("Expected %d duplicates but got %d. Duplicates error:\n%s",
						test.wantNum, dupCount, dupErrs.Error())
				}
				for _, s := range test.want {
					if !strings.Contains(dupErrs.Error(), s) ||
						!strings.Contains(dupErrs.Error(), "duplicate resource:") {
						t.Fatalf("Missing error for duplicate resource: %s", s)
					}
				}
			}
		})
	}
}

type file struct {
	name     string
	contents string
}

type dir struct {
	name  string
	files []file
}

// setupTestFS returns path of the tmp d created and cleanup function.
func setupTestFS(t *testing.T, d dir) (string, func() error) {
	root, err := os.MkdirTemp("", "test")
	if err != nil {
		t.Fatal(err)
	}
	dpath := filepath.Join(root, d.name)
	if err := os.MkdirAll(dpath, 0755); err != nil {
		t.Fatal(err)
	}
	for _, file := range d.files {
		path := filepath.Join(dpath, file.name)
		os.WriteFile(path, []byte(file.contents), 0755)
	}
	cleanup := func() error {
		return os.RemoveAll(root)
	}
	return root, cleanup
}

func Test_include(t *testing.T) {
	identifier := "identifier"
	defaultClusterProfile := "self-managed-high-availability"
	singleNodeProfile := "single-node"

	tests := []struct {
		name                string
		exclude             *string
		requiredFeatureSet  *string
		profile             *string
		annotations         map[string]interface{}
		caps                *configv1.ClusterVersionCapabilitiesStatus
		overrides           []configv1.ComponentOverride
		enabledFeatureGates sets.Set[string]

		expected error
	}{
		{
			name:    "exclusion identifier set",
			exclude: &identifier,
			profile: &defaultClusterProfile,
			annotations: map[string]interface{}{
				"exclude.release.openshift.io/identifier":                     "true",
				"include.release.openshift.io/self-managed-high-availability": "true"},
			expected: fmt.Errorf("exclude.release.openshift.io/identifier=true"),
		},
		{
			name:    "exclusion identifier set with no capability",
			exclude: &identifier,
			profile: &defaultClusterProfile,
			annotations: map[string]interface{}{
				"exclude.release.openshift.io/identifier":                     "true",
				"include.release.openshift.io/self-managed-high-availability": "true"},
			caps:     &configv1.ClusterVersionCapabilitiesStatus{},
			expected: fmt.Errorf("exclude.release.openshift.io/identifier=true"),
		},
		{
			name:        "profile selection works",
			profile:     &singleNodeProfile,
			annotations: map[string]interface{}{"include.release.openshift.io/self-managed-high-availability": "true"},
			expected:    fmt.Errorf("include.release.openshift.io/single-node unset"),
		},
		{
			name:        "No profile",
			profile:     nil,
			annotations: map[string]interface{}{"include.release.openshift.io/self-managed-high-availability": "true"},
			expected:    nil,
		},
		{
			name:        "profile selection works included",
			profile:     &defaultClusterProfile,
			annotations: map[string]interface{}{"include.release.openshift.io/self-managed-high-availability": "true"},
		},
		{
			name:               "unspecified manifest included if techpreview off",
			requiredFeatureSet: ptr.To(""),
			profile:            &defaultClusterProfile,
			annotations: map[string]interface{}{
				"include.release.openshift.io/self-managed-high-availability": "true",
			},
		},
		{
			name:               "unspecified manifest included if techpreview on",
			requiredFeatureSet: ptr.To("TechPreviewNoUpgrade"),
			profile:            &defaultClusterProfile,
			annotations: map[string]interface{}{
				"include.release.openshift.io/self-managed-high-availability": "true",
			},
		},
		{
			name:               "correct techpreview value is excluded if techpreview off using feature-set",
			requiredFeatureSet: ptr.To(""),
			profile:            &defaultClusterProfile,
			annotations: map[string]interface{}{
				"include.release.openshift.io/self-managed-high-availability": "true",
				"release.openshift.io/feature-set":                            "TechPreviewNoUpgrade",
			},
			expected: fmt.Errorf("\"Default\" is required, and release.openshift.io/feature-set=TechPreviewNoUpgrade"),
		},
		{
			name:               "correct techpreview value is included if techpreview on using feature-set",
			requiredFeatureSet: ptr.To("TechPreviewNoUpgrade"),
			profile:            &defaultClusterProfile,
			annotations: map[string]interface{}{
				"include.release.openshift.io/self-managed-high-availability": "true",
				"release.openshift.io/feature-set":                            "TechPreviewNoUpgrade",
			},
		},
		{
			name:               "incorrect techpreview value is not excluded if techpreview off using feature-set",
			requiredFeatureSet: ptr.To(""),
			profile:            &defaultClusterProfile,
			annotations: map[string]interface{}{
				"include.release.openshift.io/self-managed-high-availability": "true",
				"release.openshift.io/feature-set":                            "Other",
			},
			expected: fmt.Errorf("unrecognized value \"Other\" in release.openshift.io/feature-set=Other; known values are: CustomNoUpgrade,Default,DevPreviewNoUpgrade,OKD,TechPreviewNoUpgrade"),
		},
		{
			name:               "incorrect techpreview value is not excluded if techpreview on using feature-set",
			requiredFeatureSet: ptr.To("TechPreviewNoUpgrade"),
			profile:            &defaultClusterProfile,
			annotations: map[string]interface{}{
				"include.release.openshift.io/self-managed-high-availability": "true",
				"release.openshift.io/feature-set":                            "Other",
			},
			expected: fmt.Errorf("unrecognized value \"Other\" in release.openshift.io/feature-set=Other; known values are: CustomNoUpgrade,Default,DevPreviewNoUpgrade,OKD,TechPreviewNoUpgrade"),
		},
		{
			name:        "default profile selection excludes without annotation",
			profile:     &defaultClusterProfile,
			annotations: map[string]interface{}{},
			expected:    fmt.Errorf("include.release.openshift.io/self-managed-high-availability unset"),
		},
		{
			name:        "default profile selection excludes with no annotation",
			profile:     &defaultClusterProfile,
			annotations: nil,
			expected:    fmt.Errorf("no annotations"),
		},
		{
			name: "unrecognized capability annotaton",
			annotations: map[string]interface{}{
				"include.release.openshift.io/self-managed-high-availability": "true",
				CapabilityAnnotation: "cap1"},
			expected: nil,
		},
		{
			name: "disabled capability",
			annotations: map[string]interface{}{
				"include.release.openshift.io/self-managed-high-availability": "true",
				CapabilityAnnotation: "cap1"},
			caps: &configv1.ClusterVersionCapabilitiesStatus{
				KnownCapabilities: []configv1.ClusterVersionCapability{"cap1"},
			},
			expected: fmt.Errorf("disabled capabilities: cap1"),
		},
		{
			name: "enabled capability",
			annotations: map[string]interface{}{
				"include.release.openshift.io/self-managed-high-availability": "true",
				CapabilityAnnotation: "cap1"},
			caps: &configv1.ClusterVersionCapabilitiesStatus{
				KnownCapabilities:   []configv1.ClusterVersionCapability{"cap1"},
				EnabledCapabilities: []configv1.ClusterVersionCapability{"cap1"},
			},
		},
		{
			name: "multiple capabilities, 1 unknown",
			annotations: map[string]interface{}{
				"include.release.openshift.io/self-managed-high-availability": "true",
				CapabilityAnnotation: "cap1+cap2"},
			caps: &configv1.ClusterVersionCapabilitiesStatus{
				KnownCapabilities:   []configv1.ClusterVersionCapability{"cap1", "cap3"},
				EnabledCapabilities: []configv1.ClusterVersionCapability{"cap1", "cap3"},
			},
			expected: fmt.Errorf("unrecognized capability names: cap2"),
		},
		{
			name: "multiple capabilities, 1 disabled",
			annotations: map[string]interface{}{
				"include.release.openshift.io/self-managed-high-availability": "true",
				CapabilityAnnotation: "cap1+cap2"},
			caps: &configv1.ClusterVersionCapabilitiesStatus{
				KnownCapabilities:   []configv1.ClusterVersionCapability{"cap1", "cap2", "cap3"},
				EnabledCapabilities: []configv1.ClusterVersionCapability{"cap1", "cap3"},
			},
			expected: fmt.Errorf("disabled capabilities: cap2"),
		},
		{
			name: "multiple capabilities, all enabled",
			annotations: map[string]interface{}{
				"include.release.openshift.io/self-managed-high-availability": "true",
				CapabilityAnnotation: "cap1+cap2+cap3"},
			caps: &configv1.ClusterVersionCapabilitiesStatus{
				KnownCapabilities:   []configv1.ClusterVersionCapability{"cap1", "cap2", "cap3"},
				EnabledCapabilities: []configv1.ClusterVersionCapability{"cap1", "cap2", "cap3"},
			},
		},
		{
			name:        "unrelated override",
			annotations: map[string]interface{}{},
			overrides: []configv1.ComponentOverride{
				{
					Kind:      "Pod",
					Name:      "my-pod",
					Namespace: "my-namespace",
					Unmanaged: true,
				},
			},
		},
		{
			name:        "override, but managed",
			annotations: map[string]interface{}{},
			overrides: []configv1.ComponentOverride{
				{
					Group:     "apps",
					Kind:      "Deployment",
					Name:      "my-deployment",
					Namespace: "my-namespace",
				},
			},
		},
		{
			name:        "unmanaged override",
			annotations: map[string]interface{}{},
			overrides: []configv1.ComponentOverride{
				{
					Group:     "apps",
					Kind:      "Deployment",
					Name:      "my-deployment",
					Namespace: "my-namespace",
					Unmanaged: true,
				},
			},
			expected: fmt.Errorf("overridden"),
		},
		{
			name:                "feature gate required but not enabled",
			enabledFeatureGates: sets.New("FeatureGate1"),
			annotations: map[string]interface{}{
				"release.openshift.io/feature-gate": "FeatureGate2",
			},
			expected: fmt.Errorf("feature gate FeatureGate2 is required but not enabled"),
		},
		{
			name:                "feature gate enabled but manifest requires it to be disabled",
			enabledFeatureGates: sets.New("FeatureGate1"),
			annotations: map[string]interface{}{
				"release.openshift.io/feature-gate": "-FeatureGate1",
			},
			expected: fmt.Errorf("feature gate FeatureGate1 is enabled but manifest requires it to be disabled"),
		},
		{
			name:                "feature gate required and is enabled",
			enabledFeatureGates: sets.New("FeatureGate1"),
			annotations: map[string]interface{}{
				"release.openshift.io/feature-gate": "FeatureGate1",
			},
		},
		{
			name:                "feature set required and feature gate specified",
			requiredFeatureSet:  ptr.To("FeatureSet1"),
			enabledFeatureGates: sets.New("FeatureGate1"),
			annotations: map[string]interface{}{
				"release.openshift.io/feature-set":  "FeatureSet1",
				"release.openshift.io/feature-gate": "FeatureGate1",
			},
			expected: fmt.Errorf("both feature set and feature gate annotations are present: manifests may specify either a feature set or a feature gate, but not both"),
		},
		{
			name:        "all nil",
			profile:     nil,
			annotations: nil,
			expected:    fmt.Errorf("no annotations"),
		},
	}

	for _, tt := range tests {
		metadata := map[string]interface{}{
			"name":      "my-deployment",
			"namespace": "my-namespace",
		}
		t.Run(tt.name, func(t *testing.T) {
			if tt.annotations != nil {
				metadata["annotations"] = tt.annotations
			}
			m := Manifest{
				Obj: &unstructured.Unstructured{
					Object: map[string]interface{}{
						"apiVersion": "apps/v1",
						"kind":       "Deployment",
						"metadata":   metadata,
					},
				},
			}
			err := m.populateFromObj()
			assert.Equal(t, nil, err)

			err = m.Include(tt.exclude, tt.requiredFeatureSet, tt.profile, tt.caps, tt.overrides, tt.enabledFeatureGates, nil)
			assert.Equal(t, tt.expected, err)
		})
	}
}

func TestIncludeAllowUnknownCapabilities(t *testing.T) {

	tests := []struct {
		name                string
		exclude             *string
		requiredFeatureSet  *string
		profile             *string
		annotations         map[string]interface{}
		caps                *configv1.ClusterVersionCapabilitiesStatus
		overrides           []configv1.ComponentOverride
		enabledFeatureGates sets.Set[string]
		allowUnknown        bool

		expected error
	}{
		{
			name: "multiple capabilities, 1 unknown",
			annotations: map[string]interface{}{
				"include.release.openshift.io/self-managed-high-availability": "true",
				CapabilityAnnotation: "cap1+cap2"},
			caps: &configv1.ClusterVersionCapabilitiesStatus{
				KnownCapabilities:   []configv1.ClusterVersionCapability{"cap1", "cap3"},
				EnabledCapabilities: []configv1.ClusterVersionCapability{"cap1", "cap3"},
			},
			allowUnknown: false,
			expected:     fmt.Errorf("unrecognized capability names: cap2"),
		},
		{
			name: "unknown allowed",
			annotations: map[string]interface{}{
				"include.release.openshift.io/self-managed-high-availability": "true",
				CapabilityAnnotation: "cap1+cap2"},
			caps: &configv1.ClusterVersionCapabilitiesStatus{
				KnownCapabilities:   []configv1.ClusterVersionCapability{"cap1", "cap3"},
				EnabledCapabilities: []configv1.ClusterVersionCapability{"cap1", "cap3"},
			},
			allowUnknown: true,
			expected:     fmt.Errorf("disabled capabilities: cap2"),
		},
	}

	for _, tt := range tests {
		metadata := map[string]interface{}{}
		t.Run(tt.name, func(t *testing.T) {
			if tt.annotations != nil {
				metadata["annotations"] = tt.annotations
			}
			m := Manifest{
				Obj: &unstructured.Unstructured{
					Object: map[string]interface{}{
						"metadata": metadata,
					},
				},
			}
			err := m.IncludeAllowUnknownCapabilities(tt.exclude, tt.requiredFeatureSet, tt.profile, tt.caps, tt.overrides, tt.enabledFeatureGates, nil, tt.allowUnknown)
			assert.Equal(t, tt.expected, err)
		})
	}
}

func TestGetManifestCapabilities(t *testing.T) {
	tests := []struct {
		name        string
		annotations map[string]interface{}
		want        []configv1.ClusterVersionCapability
	}{
		{
			name: "no annotations",
		},
		{
			name: "no capability annotation",
			annotations: map[string]interface{}{
				"include.release.openshift.io/self-managed-high-availability": "true",
			},
		},
		{
			name: "empty capabilities annotation",
			annotations: map[string]interface{}{
				"include.release.openshift.io/self-managed-high-availability": "true",
				CapabilityAnnotation: ""},
		},
		{
			name: "capabilities",
			annotations: map[string]interface{}{
				"include.release.openshift.io/self-managed-high-availability": "true",
				CapabilityAnnotation: "cap1+cap2"},
			want: []configv1.ClusterVersionCapability{
				configv1.ClusterVersionCapability("cap1"),
				configv1.ClusterVersionCapability("cap2"),
			},
		},
	}
	for _, tt := range tests {
		metadata := map[string]interface{}{}
		t.Run(tt.name, func(t *testing.T) {
			if tt.annotations != nil {
				metadata["annotations"] = tt.annotations
			}
			m := Manifest{
				Obj: &unstructured.Unstructured{
					Object: map[string]interface{}{
						"metadata": metadata,
					},
				},
			}
			caps := m.GetManifestCapabilities()
			assert.Equal(t, tt.want, caps)
		})
	}
}

func TestSameResourceID(t *testing.T) {
	tests := []struct {
		name    string
		id      resourceId
		otherId resourceId
		want    bool
	}{
		{
			name:    "same id",
			id:      resourceId{Group: "extensions", Kind: "Ingress", Name: "test-ingress", Namespace: "test-namespace"},
			otherId: resourceId{Group: "extensions", Kind: "Ingress", Name: "test-ingress", Namespace: "test-namespace"},
			want:    true,
		},
		{
			name: "default id",
			id:   resourceId{Group: "extensions", Kind: "Ingress", Name: "test-ingress", Namespace: "test-namespace"},
			want: false,
		},
		{
			name:    "different Group",
			id:      resourceId{Group: "extensionsA", Kind: "Ingress", Name: "test-ingress", Namespace: "test-namespace"},
			otherId: resourceId{Group: "extensions", Kind: "Ingress", Name: "test-ingress", Namespace: "test-namespace"},
			want:    false,
		},
		{
			name:    "different Kind",
			id:      resourceId{Group: "extensions", Kind: "IngressA", Name: "test-ingress", Namespace: "test-namespace"},
			otherId: resourceId{Group: "extensions", Kind: "Ingress", Name: "test-ingress", Namespace: "test-namespace"},
			want:    false,
		},
		{
			name:    "different Name",
			id:      resourceId{Group: "extensions", Kind: "Ingress", Name: "test-ingressA", Namespace: "test-namespace"},
			otherId: resourceId{Group: "extensions", Kind: "Ingress", Name: "test-ingress", Namespace: "test-namespace"},
			want:    false,
		},
		{
			name:    "different Namespace",
			id:      resourceId{Group: "extensions", Kind: "Ingress", Name: "test-ingress", Namespace: "test-namespaceA"},
			otherId: resourceId{Group: "extensions", Kind: "Ingress", Name: "test-ingress", Namespace: "test-namespace"},
			want:    false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			man := Manifest{
				id: tt.id,
			}
			otherMan := Manifest{
				id: tt.otherId,
			}
			assert.Equal(t, tt.want, man.SameResourceID(otherMan))
		})
	}
}

func TestCheckFeatureGates(t *testing.T) {
	tests := []struct {
		name         string
		enabledGates sets.Set[string]
		annotations  map[string]string
		expectedErr  string
	}{
		{
			name:         "no feature gate annotation",
			enabledGates: sets.New("gate1", "gate2"),
			annotations:  map[string]string{},
			expectedErr:  "",
		},
		{
			name:         "empty feature gate annotation",
			enabledGates: sets.New("gate1", "gate2"),
			annotations:  map[string]string{featureGateAnnotation: ""},
			expectedErr:  "",
		},
		{
			name:         "required gate is enabled - should include",
			enabledGates: sets.New("TechPreviewFeatureGate", "gate2"),
			annotations:  map[string]string{featureGateAnnotation: "TechPreviewFeatureGate"},
			expectedErr:  "",
		},
		{
			name:         "required gate is not enabled - should exclude",
			enabledGates: sets.New("gate1", "gate2"),
			annotations:  map[string]string{featureGateAnnotation: "TechPreviewFeatureGate"},
			expectedErr:  "feature gate TechPreviewFeatureGate is required but not enabled",
		},
		{
			name:         "excluded gate is not enabled - should include",
			enabledGates: sets.New("gate1", "gate2"),
			annotations:  map[string]string{featureGateAnnotation: "-TechPreviewFeatureGate"},
			expectedErr:  "",
		},
		{
			name:         "excluded gate is enabled - should exclude",
			enabledGates: sets.New("TechPreviewFeatureGate", "gate2"),
			annotations:  map[string]string{featureGateAnnotation: "-TechPreviewFeatureGate"},
			expectedErr:  "feature gate TechPreviewFeatureGate is enabled but manifest requires it to be disabled",
		},
		{
			name:         "multiple requirements - all satisfied",
			enabledGates: sets.New("gate1", "gate2"),
			annotations:  map[string]string{featureGateAnnotation: "gate1,gate2,-gate3"},
			expectedErr:  "",
		},
		{
			name:         "multiple requirements - inclusion not satisfied",
			enabledGates: sets.New("gate1"),
			annotations:  map[string]string{featureGateAnnotation: "gate1,gate2,-gate3"},
			expectedErr:  "feature gate gate2 is required but not enabled",
		},
		{
			name:         "multiple requirements - exclusion not satisfied",
			enabledGates: sets.New("gate1", "gate2", "gate3"),
			annotations:  map[string]string{featureGateAnnotation: "gate1,gate2,-gate3"},
			expectedErr:  "feature gate gate3 is enabled but manifest requires it to be disabled",
		},
		{
			name:         "whitespace handling",
			enabledGates: sets.New("gate1", "gate2"),
			annotations:  map[string]string{featureGateAnnotation: " gate1 , gate2 , -gate3 "},
			expectedErr:  "",
		},
		{
			name:         "empty requirements in list",
			enabledGates: sets.New("gate1"),
			annotations:  map[string]string{featureGateAnnotation: "gate1,,"},
			expectedErr:  "",
		},
		{
			name:         "complex scenario - OR logic for inclusion",
			enabledGates: sets.New("NewStorageFeature"),
			annotations:  map[string]string{featureGateAnnotation: "NewStorageFeature,AlternativeStorageFeature"},
			expectedErr:  "feature gate AlternativeStorageFeature is required but not enabled",
		},
		{
			name:         "complex scenario - AND logic for mixed requirements",
			enabledGates: sets.New("FeatureA"),
			annotations:  map[string]string{featureGateAnnotation: "FeatureA,-FeatureB"},
			expectedErr:  "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := checkFeatureGates(tt.enabledGates, tt.annotations)
			if tt.expectedErr == "" {
				if err != nil {
					t.Errorf("checkFeatureGates() expected no error, got %v", err)
				}
			} else {
				if err == nil {
					t.Errorf("checkFeatureGates() expected error %q, got nil", tt.expectedErr)
				} else if err.Error() != tt.expectedErr {
					t.Errorf("checkFeatureGates() expected error %q, got %q", tt.expectedErr, err.Error())
				}
			}
		})
	}
}

func TestManifestIncludeWithFeatureGates(t *testing.T) {
	// Test just the feature gate functionality by testing manifest with no other filtering requirements
	tests := []struct {
		name         string
		enabledGates sets.Set[string]
		annotations  map[string]interface{}
		expectedErr  string
	}{
		{
			name:         "manifest included when feature gate enabled",
			enabledGates: sets.New("TechPreviewFeatureGate"),
			annotations: map[string]interface{}{
				featureGateAnnotation: "TechPreviewFeatureGate",
			},
			expectedErr: "",
		},
		{
			name:         "manifest excluded when feature gate disabled",
			enabledGates: sets.New("SomeOtherGate"),
			annotations: map[string]interface{}{
				featureGateAnnotation: "TechPreviewFeatureGate",
			},
			expectedErr: "feature gate TechPreviewFeatureGate is required but not enabled",
		},
	}

	for _, tt := range tests {
		metadata := map[string]interface{}{
			"name":      "test",
			"namespace": "test",
		}

		t.Run(tt.name, func(t *testing.T) {
			if tt.annotations != nil {
				metadata["annotations"] = tt.annotations
			}
			manifest := Manifest{
				Obj: &unstructured.Unstructured{
					Object: map[string]interface{}{
						"metadata": metadata,
					},
				},
			}

			// Test only feature gates, set all other filters to nil
			err := manifest.Include(nil, nil, nil, nil, nil, tt.enabledGates, nil)
			if tt.expectedErr == "" {
				if err != nil {
					t.Errorf("manifest.Include() expected no error, got %v", err)
				}
			} else {
				if err == nil {
					t.Errorf("manifest.Include() expected error containing %q, got nil", tt.expectedErr)
				} else if !strings.Contains(err.Error(), tt.expectedErr) {
					t.Errorf("manifest.Include() expected error containing %q, got %q", tt.expectedErr, err.Error())
				}
			}
		})
	}
}

// TestMajorVersionFiltering tests the major version filtering functionality in manifest.Include
func TestMajorVersionFiltering(t *testing.T) {
	tests := []struct {
		name                  string
		annotations           map[string]string
		clusterMajorVersion   *uint64
		expectIncluded        bool
		expectedErrorContains string
	}{
		{
			name:                "no major version annotation should include",
			annotations:         map[string]string{},
			clusterMajorVersion: ptr.To(uint64(4)),
			expectIncluded:      true,
		},
		{
			name:                "nil major version should include all",
			annotations:         map[string]string{"release.openshift.io/major-version": "4"},
			clusterMajorVersion: nil,
			expectIncluded:      true,
		},
		{
			name:                "single inclusion - matching version",
			annotations:         map[string]string{"release.openshift.io/major-version": "4"},
			clusterMajorVersion: ptr.To(uint64(4)),
			expectIncluded:      true,
		},
		{
			name:                  "single inclusion - non-matching version",
			annotations:           map[string]string{"release.openshift.io/major-version": "5"},
			clusterMajorVersion:   ptr.To(uint64(4)),
			expectIncluded:        false,
			expectedErrorContains: "major version 4 does not match any required versions",
		},
		{
			name:                "multiple inclusions - first matches",
			annotations:         map[string]string{"release.openshift.io/major-version": "4,5,6"},
			clusterMajorVersion: ptr.To(uint64(4)),
			expectIncluded:      true,
		},
		{
			name:                "multiple inclusions - middle matches",
			annotations:         map[string]string{"release.openshift.io/major-version": "3,4,5"},
			clusterMajorVersion: ptr.To(uint64(4)),
			expectIncluded:      true,
		},
		{
			name:                "multiple inclusions - last matches",
			annotations:         map[string]string{"release.openshift.io/major-version": "5,6,4"},
			clusterMajorVersion: ptr.To(uint64(4)),
			expectIncluded:      true,
		},
		{
			name:                  "multiple inclusions - none match",
			annotations:           map[string]string{"release.openshift.io/major-version": "5,6,7"},
			clusterMajorVersion:   ptr.To(uint64(4)),
			expectIncluded:        false,
			expectedErrorContains: "major version 4 does not match any required versions",
		},
		{
			name:                  "single exclusion - matching version (should exclude)",
			annotations:           map[string]string{"release.openshift.io/major-version": "-4"},
			clusterMajorVersion:   ptr.To(uint64(4)),
			expectIncluded:        false,
			expectedErrorContains: "major version 4 matches excluded version 4",
		},
		{
			name:                "single exclusion - non-matching version (should include)",
			annotations:         map[string]string{"release.openshift.io/major-version": "-5"},
			clusterMajorVersion: ptr.To(uint64(4)),
			expectIncluded:      true,
		},
		{
			name:                  "multiple exclusions - first matches (should exclude)",
			annotations:           map[string]string{"release.openshift.io/major-version": "-4,-5,-6"},
			clusterMajorVersion:   ptr.To(uint64(4)),
			expectIncluded:        false,
			expectedErrorContains: "major version 4 matches excluded version 4",
		},
		{
			name:                "multiple exclusions - none match (should include)",
			annotations:         map[string]string{"release.openshift.io/major-version": "-5,-6,-7"},
			clusterMajorVersion: ptr.To(uint64(4)),
			expectIncluded:      true,
		},
		{
			name:                "mixed inclusion and exclusion - inclusion matches, exclusion doesn't",
			annotations:         map[string]string{"release.openshift.io/major-version": "4,-5"},
			clusterMajorVersion: ptr.To(uint64(4)),
			expectIncluded:      true,
		},
		{
			name:                  "mixed inclusion and exclusion - exclusion matches",
			annotations:           map[string]string{"release.openshift.io/major-version": "4,-4"},
			clusterMajorVersion:   ptr.To(uint64(4)),
			expectIncluded:        false,
			expectedErrorContains: "inclusion and exclusion requirements overlap: [4]",
		},
		{
			name:                  "mixed inclusion and exclusion - inclusion doesn't match",
			annotations:           map[string]string{"release.openshift.io/major-version": "5,-6"},
			clusterMajorVersion:   ptr.To(uint64(4)),
			expectIncluded:        false,
			expectedErrorContains: "major version 4 does not match any required versions",
		},
		{
			name:                "whitespace handling",
			annotations:         map[string]string{"release.openshift.io/major-version": " 4 , 5 , -6 "},
			clusterMajorVersion: ptr.To(uint64(4)),
			expectIncluded:      true,
		},
		{
			name:                "empty requirement should be ignored",
			annotations:         map[string]string{"release.openshift.io/major-version": "4,,5"},
			clusterMajorVersion: ptr.To(uint64(4)),
			expectIncluded:      true,
		},
		{
			name:                  "invalid inclusion version format",
			annotations:           map[string]string{"release.openshift.io/major-version": "abc"},
			clusterMajorVersion:   ptr.To(uint64(4)),
			expectIncluded:        false,
			expectedErrorContains: "invalid included major version \"abc\" in annotation: strconv.ParseUint: parsing \"abc\": invalid syntax",
		},
		{
			name:                  "invalid exclusion version format",
			annotations:           map[string]string{"release.openshift.io/major-version": "-abc"},
			clusterMajorVersion:   ptr.To(uint64(4)),
			expectIncluded:        false,
			expectedErrorContains: "invalid excluded major version \"abc\" in annotation: strconv.ParseUint: parsing \"abc\": invalid syntax",
		},
		{
			name:                "zero version",
			annotations:         map[string]string{"release.openshift.io/major-version": "0"},
			clusterMajorVersion: ptr.To(uint64(0)),
			expectIncluded:      true,
		},
		{
			name:                "large version number",
			annotations:         map[string]string{"release.openshift.io/major-version": "999"},
			clusterMajorVersion: ptr.To(uint64(999)),
			expectIncluded:      true,
		},
		{
			name:                "complex real-world scenario",
			annotations:         map[string]string{"release.openshift.io/major-version": "4,5,-3"},
			clusterMajorVersion: ptr.To(uint64(4)),
			expectIncluded:      true,
		},
		{
			name:                  "complex real-world scenario - excluded version",
			annotations:           map[string]string{"release.openshift.io/major-version": "4,5,-3"},
			clusterMajorVersion:   ptr.To(uint64(3)),
			expectIncluded:        false,
			expectedErrorContains: "major version 3 matches excluded version 3",
		},
		{
			name:                  "future-proofing scenario",
			annotations:           map[string]string{"release.openshift.io/major-version": "5,6,7,8,9,10"},
			clusterMajorVersion:   ptr.To(uint64(4)),
			expectIncluded:        false,
			expectedErrorContains: "major version 4 does not match any required versions",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			manifest := createTestManifest(tt.annotations)
			manifest.GVK = schema.GroupVersionKind{Group: "config.openshift.io", Kind: "FeatureGate"}

			// Test through the Include method which calls checkMajorVersion
			err := manifest.Include(nil, nil, nil, nil, nil, nil, tt.clusterMajorVersion)

			if tt.expectIncluded {
				if err != nil {
					t.Errorf("Expected manifest to be included, but got error: %v", err)
				}
			} else {
				if err == nil {
					t.Errorf("Expected manifest to be excluded, but it was included")
				} else if tt.expectedErrorContains != "" {
					if !strings.Contains(err.Error(), tt.expectedErrorContains) {
						t.Errorf("Expected error to contain %q, but got: %v", tt.expectedErrorContains, err)
					}
				}
			}
		})
	}
}

// TestMajorVersionFilteringInteractionWithOtherFilters tests that major version filtering works alongside other filters
func TestMajorVersionFilteringInteractionWithOtherFilters(t *testing.T) {
	tests := []struct {
		name                  string
		annotations           map[string]string
		clusterMajorVersion   *uint64
		requiredFeatureSet    *string
		enabledFeatureGates   sets.Set[string]
		expectIncluded        bool
		expectedErrorContains string
	}{
		{
			name: "major version passes but feature gate fails",
			annotations: map[string]string{
				"release.openshift.io/major-version": "4",
				"release.openshift.io/feature-gate":  "RequiredFeature",
			},
			clusterMajorVersion:   ptr.To(uint64(4)),
			enabledFeatureGates:   sets.New[string](), // Empty set - feature gate not enabled
			expectIncluded:        false,
			expectedErrorContains: "feature gate RequiredFeature is required but not enabled",
		},
		{
			name: "feature gate passes but major version fails",
			annotations: map[string]string{
				"release.openshift.io/major-version": "5",
				"release.openshift.io/feature-gate":  "RequiredFeature",
			},
			clusterMajorVersion:   ptr.To(uint64(4)),
			enabledFeatureGates:   sets.New("RequiredFeature"),
			expectIncluded:        false,
			expectedErrorContains: "major version 4 does not match any required versions",
		},
		{
			name: "both major version and feature gate pass",
			annotations: map[string]string{
				"release.openshift.io/major-version": "4",
				"release.openshift.io/feature-gate":  "RequiredFeature",
			},
			clusterMajorVersion: ptr.To(uint64(4)),
			enabledFeatureGates: sets.New("RequiredFeature"),
			expectIncluded:      true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			manifest := createTestManifest(tt.annotations)
			manifest.GVK = schema.GroupVersionKind{Group: "config.openshift.io", Kind: "FeatureGate"}

			err := manifest.Include(nil, tt.requiredFeatureSet, nil, nil, nil, tt.enabledFeatureGates, tt.clusterMajorVersion)

			if tt.expectIncluded {
				if err != nil {
					t.Errorf("Expected manifest to be included, but got error: %v", err)
				}
			} else {
				if err == nil {
					t.Errorf("Expected manifest to be excluded, but it was included")
				} else if tt.expectedErrorContains != "" {
					if !strings.Contains(err.Error(), tt.expectedErrorContains) {
						t.Errorf("Expected error to contain %q, but got: %v", tt.expectedErrorContains, err)
					}
				}
			}
		})
	}
}

// Helper functions
func createTestManifest(annotations map[string]string) Manifest {
	obj := &unstructured.Unstructured{}
	obj.SetAPIVersion("v1")
	obj.SetKind("ConfigMap")
	obj.SetName("test-manifest")
	obj.SetNamespace("test-namespace")
	obj.SetAnnotations(annotations)

	// Add the required annotation that manifest.Include expects
	if annotations == nil {
		annotations = make(map[string]string)
	}
	// Add a minimal required annotation to pass the basic validation
	allAnnotations := make(map[string]string)
	for k, v := range annotations {
		allAnnotations[k] = v
	}
	if len(allAnnotations) == 0 {
		allAnnotations["test"] = "test"
	}
	obj.SetAnnotations(allAnnotations)

	raw := `apiVersion: v1
kind: ConfigMap
metadata:
  name: test-manifest
  namespace: test-namespace
  annotations:`
	for k, v := range allAnnotations {
		raw += "\n    " + k + ": " + v
	}

	return Manifest{
		Raw: []byte(raw),
		GVK: obj.GroupVersionKind(),
		Obj: obj,
	}
}

// getManifest returns a manifest for the given resource, belonging to the given capabilities.
// caps is the value of the capability annotation, so several capabilities are joined with "+".
func getManifest(kind, name, caps string) Manifest {
	return getManifestWithAnnotations(kind, name, map[string]string{CapabilityAnnotation: caps})
}

// getManifestWithAnnotations returns a manifest for the given resource, carrying the given
// annotations. An empty map produces a manifest with no annotations at all, which every
// inclusion filter rejects.
func getManifestWithAnnotations(kind, name string, annotations map[string]string) Manifest {
	metadata := map[string]interface{}{
		"name":      name,
		"namespace": "ns1",
	}
	if len(annotations) > 0 {
		asInterface := make(map[string]interface{}, len(annotations))
		for key, value := range annotations {
			asInterface[key] = value
		}
		metadata["annotations"] = asInterface
	}
	return Manifest{
		id: resourceId{Kind: kind, Name: name, Namespace: "ns1"},
		Obj: &unstructured.Unstructured{
			Object: map[string]interface{}{"metadata": metadata},
		},
	}
}

func TestGetImplicitlyEnabledCapabilities(t *testing.T) {
	tests := []struct {
		name string

		currentPayloadManifests  []Manifest
		updatePayloadManifests   []Manifest
		status                   *configv1.ClusterVersionCapabilitiesStatus
		updateConfig             *InclusionConfiguration
		currentConfig            *InclusionConfiguration
		currentImplicitlyEnabled sets.Set[configv1.ClusterVersionCapability]
		expected                 sets.Set[configv1.ClusterVersionCapability]
	}{
		{
			name:                    "basic",
			currentPayloadManifests: []Manifest{getManifest("Test", "name1", "cap1")},
			updatePayloadManifests:  []Manifest{getManifest("Test", "name1", "cap2")},
			status: &configv1.ClusterVersionCapabilitiesStatus{
				KnownCapabilities:   []configv1.ClusterVersionCapability{"cap1", "cap2"},
				EnabledCapabilities: []configv1.ClusterVersionCapability{"cap1"},
			},
			expected: sets.New[configv1.ClusterVersionCapability]("cap2"),
		},
		{
			name:                    "basic with unknown cap",
			currentPayloadManifests: []Manifest{getManifest("Test", "name1", "cap1")},
			updatePayloadManifests:  []Manifest{getManifest("Test", "name1", "cap2")},
			status: &configv1.ClusterVersionCapabilitiesStatus{
				KnownCapabilities:   []configv1.ClusterVersionCapability{"cap1"},
				EnabledCapabilities: []configv1.ClusterVersionCapability{"cap1"},
			},
			expected: sets.New[configv1.ClusterVersionCapability]("cap2"),
		},
		{
			name:                    "different manifest",
			currentPayloadManifests: []Manifest{getManifest("Test", "name1", "cap1")},
			updatePayloadManifests:  []Manifest{getManifest("Diff", "name1", "cap2")},
			status: &configv1.ClusterVersionCapabilitiesStatus{
				KnownCapabilities:   []configv1.ClusterVersionCapability{"cap1", "cap2"},
				EnabledCapabilities: []configv1.ClusterVersionCapability{"cap1"},
			},
			expected: sets.New[configv1.ClusterVersionCapability](),
		},
		{
			name:                    "current manifest not enabled",
			currentPayloadManifests: []Manifest{getManifest("Test", "name1", "cap1")},
			updatePayloadManifests:  []Manifest{getManifest("Test", "name1", "cap2")},
			status: &configv1.ClusterVersionCapabilitiesStatus{
				KnownCapabilities:   []configv1.ClusterVersionCapability{"cap1", "cap2"},
				EnabledCapabilities: []configv1.ClusterVersionCapability{},
			},
			expected: sets.New[configv1.ClusterVersionCapability](),
		},
		{
			name:                    "new cap already enabled",
			currentPayloadManifests: []Manifest{getManifest("Test", "name1", "cap1")},
			updatePayloadManifests:  []Manifest{getManifest("Test", "name1", "cap2")},
			status: &configv1.ClusterVersionCapabilitiesStatus{
				KnownCapabilities:   []configv1.ClusterVersionCapability{"cap1", "cap2"},
				EnabledCapabilities: []configv1.ClusterVersionCapability{"cap1", "cap2"},
			},
			expected: sets.New[configv1.ClusterVersionCapability](),
		},
		{
			name:                    "already implicitly enabled",
			currentPayloadManifests: []Manifest{getManifest("Test", "name1", "cap1")},
			updatePayloadManifests:  []Manifest{getManifest("Test", "name1", "cap2")},
			status: &configv1.ClusterVersionCapabilitiesStatus{
				KnownCapabilities:   []configv1.ClusterVersionCapability{"cap1", "cap2"},
				EnabledCapabilities: []configv1.ClusterVersionCapability{"cap1"},
			},
			currentImplicitlyEnabled: sets.New[configv1.ClusterVersionCapability]("cap2"),
			expected:                 sets.New[configv1.ClusterVersionCapability]("cap2"),
		},
		{
			name: "only add cap once",
			currentPayloadManifests: []Manifest{getManifest("Test", "name1", "cap1"),
				getManifest("Test", "name2", "cap1")},
			updatePayloadManifests: []Manifest{getManifest("Test", "name1", "cap2"),
				getManifest("Test", "name2", "cap2")},
			status: &configv1.ClusterVersionCapabilitiesStatus{
				KnownCapabilities:   []configv1.ClusterVersionCapability{"cap1", "cap2"},
				EnabledCapabilities: []configv1.ClusterVersionCapability{"cap1"},
			},
			expected: sets.New[configv1.ClusterVersionCapability]("cap2"),
		},
		{
			name: "complex",
			currentPayloadManifests: []Manifest{
				getManifest("Test", "name1", "cap1+cap3+cap5+cap7"),
				getManifest("Test", "name2", "cap1+cap2+cap4+cap6+cap8"),
				getManifest("Test", "name3", "cap2+cap9+cap11+cap13+cap15"),
				getManifest("Test", "name4", "cap10+cap12+cap14+cap16"),
				getManifest("Test", "name5", "cap17+cap19+cap21+cap23"),
				getManifest("Test", "name6", "cap18+cap20+cap22+cap24"),
			},
			updatePayloadManifests: []Manifest{
				getManifest("Test", "name1", "cap111+cap113+cap115+cap117"),
				getManifest("Test", "name2", "cap111+cap112+cap114+cap116+cap118"),
				getManifest("Test", "name3", "cap112+cap119+cap1111+cap1113+cap1115"),
				getManifest("Test", "name4", "cap1110+cap1112+cap1114+cap1116"),
				getManifest("Test", "name5", "cap17+cap19+cap21+cap23"),
				getManifest("Test", "name6", "cap18+cap20+cap22+cap24"),
			},
			status: &configv1.ClusterVersionCapabilitiesStatus{
				KnownCapabilities: []configv1.ClusterVersionCapability{
					"cap1", "cap2", "cap3", "cap4", "cap5", "cap6",
					"cap7", "cap8", "cap9", "cap10", "cap11", "cap12",
					"cap13", "cap14", "cap15", "cap16", "cap17", "cap18",
					"cap19", "cap20", "cap21", "cap22", "cap23", "cap24",
					"cap111", "cap112", "cap113", "cap114", "cap115", "cap116",
					"cap117", "cap118", "cap119", "cap1111", "cap1113", "cap1115",
					"cap1110", "cap1112", "cap1114", "cap1116"},
				EnabledCapabilities: []configv1.ClusterVersionCapability{
					"cap1", "cap2", "cap3", "cap4", "cap5", "cap6",
					"cap7", "cap8", "cap9", "cap10", "cap11", "cap12",
					"cap13", "cap14", "cap15", "cap16", "cap17", "cap18",
					"cap19", "cap20", "cap21", "cap22", "cap23", "cap24"},
			},
			currentImplicitlyEnabled: sets.New[configv1.ClusterVersionCapability](
				"cap000", "cap111", "cap112", "cap113", "cap114"),
			expected: sets.New[configv1.ClusterVersionCapability](
				"cap000", "cap111", "cap112", "cap113", "cap114",
				"cap115", "cap116", "cap117", "cap118", "cap119",
				"cap1110", "cap1111", "cap1112", "cap1113", "cap1114",
				"cap1115", "cap1116"),
		},
		{
			name:                    "no update manifests",
			currentPayloadManifests: []Manifest{getManifest("Test", "name1", "cap1")},
			status: &configv1.ClusterVersionCapabilitiesStatus{
				KnownCapabilities:   []configv1.ClusterVersionCapability{"cap1"},
				EnabledCapabilities: []configv1.ClusterVersionCapability{"cap1"},
			},
			currentImplicitlyEnabled: sets.New[configv1.ClusterVersionCapability]("cap1"),
			expected:                 sets.New[configv1.ClusterVersionCapability]("cap1"),
		},
		{
			name:                   "no current manifests",
			updatePayloadManifests: []Manifest{getManifest("Test", "name1", "cap2")},
			status: &configv1.ClusterVersionCapabilitiesStatus{
				KnownCapabilities:   []configv1.ClusterVersionCapability{"cap1"},
				EnabledCapabilities: []configv1.ClusterVersionCapability{"cap1"},
			},
			currentImplicitlyEnabled: sets.New[configv1.ClusterVersionCapability]("cap1"),
			expected:                 sets.New[configv1.ClusterVersionCapability]("cap1"),
		},
		{
			name:                    "duplicate manifests",
			currentPayloadManifests: []Manifest{getManifest("Test", "name1", "cap1")},
			updatePayloadManifests: []Manifest{getManifest("Test", "name1", "cap2"),
				getManifest("Test", "name1", "cap2")},
			status: &configv1.ClusterVersionCapabilitiesStatus{
				KnownCapabilities:   []configv1.ClusterVersionCapability{"cap1", "cap2"},
				EnabledCapabilities: []configv1.ClusterVersionCapability{"cap1"},
			},
			expected: sets.New[configv1.ClusterVersionCapability]("cap2"),
		},
		{
			// Each release is filtered with its own configuration. Here the current manifest
			// requires a feature gate that the update release no longer enables; filtering it
			// with the update configuration would wrongly read it as not reconciled.
			name: "a feature gate enabled only in the current release",
			currentPayloadManifests: []Manifest{getManifestWithAnnotations("Test", "name1", map[string]string{
				CapabilityAnnotation:  "cap1",
				featureGateAnnotation: "FeatureA",
			})},
			updatePayloadManifests: []Manifest{getManifest("Test", "name1", "cap2")},
			updateConfig: &InclusionConfiguration{
				EnabledFeatureGates: sets.New[string]("FeatureB"),
				Capabilities: &configv1.ClusterVersionCapabilitiesStatus{
					KnownCapabilities:   []configv1.ClusterVersionCapability{"cap1", "cap2"},
					EnabledCapabilities: []configv1.ClusterVersionCapability{"cap1"},
				},
			},
			currentConfig: &InclusionConfiguration{
				EnabledFeatureGates: sets.New[string]("FeatureA"),
				Capabilities: &configv1.ClusterVersionCapabilitiesStatus{
					KnownCapabilities:   []configv1.ClusterVersionCapability{"cap1", "cap2"},
					EnabledCapabilities: []configv1.ClusterVersionCapability{"cap1"},
				},
			},
			expected: sets.New[configv1.ClusterVersionCapability]("cap2"),
		},
		{
			// Whether a capability counts as already enabled is decided by the current
			// configuration, since that is the one describing the cluster as it is now.
			name:                    "the current configuration decides which capabilities are already enabled",
			currentPayloadManifests: []Manifest{getManifest("Test", "name1", "cap1")},
			updatePayloadManifests:  []Manifest{getManifest("Test", "name1", "cap2")},
			updateConfig: &InclusionConfiguration{Capabilities: &configv1.ClusterVersionCapabilitiesStatus{
				KnownCapabilities:   []configv1.ClusterVersionCapability{"cap1", "cap2"},
				EnabledCapabilities: []configv1.ClusterVersionCapability{"cap1"},
			}},
			currentConfig: &InclusionConfiguration{Capabilities: &configv1.ClusterVersionCapabilitiesStatus{
				KnownCapabilities:   []configv1.ClusterVersionCapability{"cap1", "cap2"},
				EnabledCapabilities: []configv1.ClusterVersionCapability{"cap1", "cap2"},
			}},
			expected: sets.New[configv1.ClusterVersionCapability](),
		},
		{
			// Capabilities is documented as optional, so a nil one must not panic. The
			// current configuration is the one whose enabled capabilities are subtracted.
			name:                    "no capabilities in the current inclusion configuration",
			currentPayloadManifests: []Manifest{getManifest("Test", "name1", "cap1")},
			updatePayloadManifests:  []Manifest{getManifest("Test", "name1", "cap2")},
			updateConfig: &InclusionConfiguration{Capabilities: &configv1.ClusterVersionCapabilitiesStatus{
				KnownCapabilities:   []configv1.ClusterVersionCapability{"cap1", "cap2"},
				EnabledCapabilities: []configv1.ClusterVersionCapability{"cap1"},
			}},
			currentConfig: &InclusionConfiguration{},
			expected:      sets.New[configv1.ClusterVersionCapability]("cap2"),
		},
		{
			// The update manifest is excluded by a feature gate, not by a capability.
			// Enabling cap2 would leave it just as excluded, so it enables nothing.
			name:                    "the update manifest is excluded on non-capability grounds",
			currentPayloadManifests: []Manifest{getManifest("Test", "name1", "cap1")},
			updatePayloadManifests: []Manifest{getManifestWithAnnotations("Test", "name1", map[string]string{
				CapabilityAnnotation:  "cap2",
				featureGateAnnotation: "FeatureX",
			})},
			updateConfig: &InclusionConfiguration{
				EnabledFeatureGates: sets.New[string](),
				Capabilities: &configv1.ClusterVersionCapabilitiesStatus{
					KnownCapabilities:   []configv1.ClusterVersionCapability{"cap1", "cap2"},
					EnabledCapabilities: []configv1.ClusterVersionCapability{"cap1"},
				},
			},
			currentConfig: &InclusionConfiguration{
				EnabledFeatureGates: sets.New[string](),
				Capabilities: &configv1.ClusterVersionCapabilitiesStatus{
					KnownCapabilities:   []configv1.ClusterVersionCapability{"cap1", "cap2"},
					EnabledCapabilities: []configv1.ClusterVersionCapability{"cap1"},
				},
			},
			expected: sets.New[configv1.ClusterVersionCapability](),
		},
		{
			// A manifest with no annotations is rejected by every filter, so nothing about
			// its capabilities can be concluded.
			name:                    "the update manifest has no annotations",
			currentPayloadManifests: []Manifest{getManifest("Test", "name1", "cap1")},
			updatePayloadManifests:  []Manifest{getManifestWithAnnotations("Test", "name1", nil)},
			updateConfig:            &InclusionConfiguration{},
			currentConfig:           &InclusionConfiguration{},
			expected:                sets.New[configv1.ClusterVersionCapability](),
		},
		{
			// cap1 is enabled only implicitly, so the ClusterVersion does not request it and
			// a caller may leave it out of the enabled capabilities. The cluster reconciles
			// the current manifest all the same, and the update joins it to cap2.
			name:                    "the current manifest is reconciled only through an implicit capability",
			currentPayloadManifests: []Manifest{getManifest("Test", "name1", "cap1")},
			updatePayloadManifests:  []Manifest{getManifest("Test", "name1", "cap1+cap2")},
			status: &configv1.ClusterVersionCapabilitiesStatus{
				KnownCapabilities:   []configv1.ClusterVersionCapability{"cap1", "cap2"},
				EnabledCapabilities: []configv1.ClusterVersionCapability{},
			},
			currentImplicitlyEnabled: sets.New[configv1.ClusterVersionCapability]("cap1"),
			expected:                 sets.New[configv1.ClusterVersionCapability]("cap1", "cap2"),
		},
		{
			// Overrides are the only filter applied after capabilities, so an overridden
			// manifest that also has a disabled capability is reported by the first pass as
			// a capability exclusion. It is excluded either way, and the second pass is what
			// says so.
			name:                    "the update manifest is overridden as well as capability-disabled",
			currentPayloadManifests: []Manifest{getManifest("Test", "name1", "cap1")},
			updatePayloadManifests:  []Manifest{getManifest("Test", "name1", "cap2")},
			updateConfig: &InclusionConfiguration{
				Capabilities: &configv1.ClusterVersionCapabilitiesStatus{
					KnownCapabilities:   []configv1.ClusterVersionCapability{"cap1", "cap2"},
					EnabledCapabilities: []configv1.ClusterVersionCapability{"cap1"},
				},
				Overrides: []configv1.ComponentOverride{
					{Kind: "Test", Name: "name1", Namespace: "ns1", Unmanaged: true},
				},
			},
			currentConfig: &InclusionConfiguration{Capabilities: &configv1.ClusterVersionCapabilitiesStatus{
				KnownCapabilities:   []configv1.ClusterVersionCapability{"cap1", "cap2"},
				EnabledCapabilities: []configv1.ClusterVersionCapability{"cap1"},
			}},
			expected: sets.New[configv1.ClusterVersionCapability](),
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			updateConfig := InclusionConfiguration{Capabilities: test.status}
			if test.updateConfig != nil {
				updateConfig = *test.updateConfig
			}
			currentConfig := InclusionConfiguration{Capabilities: test.status}
			if test.currentConfig != nil {
				currentConfig = *test.currentConfig
			}
			actual := GetImplicitlyEnabledCapabilities(test.updatePayloadManifests, test.currentPayloadManifests,
				updateConfig, currentConfig, test.currentImplicitlyEnabled)
			if diff := cmp.Diff(test.expected, actual); diff != "" {
				t.Errorf("actual differs from expected:\n%s", diff)
			}
		})
	}
}
