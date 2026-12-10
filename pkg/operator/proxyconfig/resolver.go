package proxyconfig

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"golang.org/x/net/http/httpproxy"

	"k8s.io/apimachinery/pkg/types"
	corev1listers "k8s.io/client-go/listers/core/v1"

	"github.com/openshift/library-go/pkg/network/httptransport"
)

const trustedCAKey = "ca-bundle.crt"

// ResolvedProxy holds the effective proxy configuration of a component.
type ResolvedProxy struct {
	HTTPProxy  string
	HTTPSProxy string
	// NoProxy is the list of NO_PROXY entries.
	NoProxy []string
	// TrustedCA identifies the ConfigMap holding the proxy trusted CA bundle under the "ca-bundle.crt" key.
	// An empty name means there is no trusted CA, otherwise the namespace must be set as well.
	// The proxy config controller reads the ConfigMap from its informers, so the namespace must be one
	// of the namespaces of the KubeInformersForNamespaces passed to NewProxyConfigController.
	TrustedCA types.NamespacedName
}

// IsProxyConfigured returns true when either HTTP or HTTPS proxy is set.
func (p ResolvedProxy) IsProxyConfigured() bool {
	return len(p.HTTPProxy) != 0 || len(p.HTTPSProxy) != 0
}

// ProxyFunc returns a function that resolves the proxy URL for a given request URL.
// A nil URL is returned from the function when the request should not be proxied.
func (p ResolvedProxy) ProxyFunc() func(*url.URL) (*url.URL, error) {
	c := httpproxy.Config{
		HTTPProxy:  p.HTTPProxy,
		HTTPSProxy: p.HTTPSProxy,
		NoProxy:    strings.Join(p.NoProxy, ","),
	}
	return c.ProxyFunc()
}

// ProxyResolver resolves the effective proxy configuration.
type ProxyResolver interface {
	// ResolveProxy resolves proxy configuration.
	ResolveProxy() (ResolvedProxy, error)
}

// NewTransport builds a round tripper for the given resolved proxy. The proxy trusted CA is loaded
// from the ConfigMap the proxy names, and the proxy function is set when a proxy is configured.
// A malformed proxy URL is an error, as it would otherwise be ignored and the requests would bypass the proxy.
// The caller-supplied opts are applied last so they can override the resolved proxy configuration
// (e.g. httptransport.WithProxyFunc(nil) disables the proxy).
func NewTransport(
	proxy ResolvedProxy,
	cmLister corev1listers.ConfigMapLister,
	opts ...httptransport.Option,
) (http.RoundTripper, error) {
	proxyCA, err := loadProxyTrustedCA(cmLister, proxy)
	if err != nil {
		return nil, err
	}
	return newTransportWithCA(proxy, proxyCA, opts...)
}

// newTransportWithCA is NewTransport with the proxy trusted CA bundle already loaded (nil when the proxy has none),
// so that callers that also need the bundle, e.g. to hash it, use the very same bytes.
func newTransportWithCA(proxy ResolvedProxy, proxyCA []byte, opts ...httptransport.Option) (http.RoundTripper, error) {
	if err := validateProxyURLs(proxy); err != nil {
		return nil, err
	}
	var all []httptransport.Option
	if proxyCA != nil {
		all = append(all, httptransport.WithCAData(fmt.Sprintf("proxy trustedCA %q", proxy.TrustedCA), proxyCA))
	}
	if proxy.IsProxyConfigured() {
		proxyFunc := proxy.ProxyFunc()
		all = append(all, httptransport.WithProxyFunc(func(req *http.Request) (*url.URL, error) { return proxyFunc(req.URL) }))
	}
	all = append(all, opts...)
	return httptransport.NewRoundTripper(all...)
}

// validateProxyURLs returns an error when a configured proxy is not a valid URL. httpproxy ignores
// such a proxy and connects directly, so requests would silently bypass the proxy.
// The values are not included in the error, as proxy URLs can contain credentials.
func validateProxyURLs(proxy ResolvedProxy) error {
	proxyFunc := ResolvedProxy{HTTPProxy: proxy.HTTPProxy, HTTPSProxy: proxy.HTTPSProxy}.ProxyFunc()
	for _, c := range []struct{ scheme, name, value string }{
		{scheme: "http", name: "HTTP_PROXY", value: proxy.HTTPProxy},
		{scheme: "https", name: "HTTPS_PROXY", value: proxy.HTTPSProxy},
	} {
		if len(c.value) == 0 {
			continue
		}
		if proxyURL, err := proxyFunc(&url.URL{Scheme: c.scheme, Host: "proxy-validation.invalid"}); err != nil || proxyURL == nil {
			return fmt.Errorf("%s is not a valid proxy URL", c.name)
		}
	}
	return nil
}

// loadProxyTrustedCA returns the proxy trusted CA bundle, or nil when the proxy has none.
func loadProxyTrustedCA(cmLister corev1listers.ConfigMapLister, proxy ResolvedProxy) ([]byte, error) {
	if len(proxy.TrustedCA.Name) == 0 {
		return nil, nil
	}
	if len(proxy.TrustedCA.Namespace) == 0 {
		return nil, fmt.Errorf("proxy trusted CA %q has no namespace", proxy.TrustedCA.Name)
	}
	return loadCAData(cmLister, proxy.TrustedCA.Namespace, proxy.TrustedCA.Name, trustedCAKey)
}

// loadCAData reads CA bundle bytes from a ConfigMap. It checks Data first and falls back to BinaryData.
func loadCAData(cmLister corev1listers.ConfigMapLister, namespace, name, key string) ([]byte, error) {
	cm, err := cmLister.ConfigMaps(namespace).Get(name)
	if err != nil {
		return nil, fmt.Errorf("unable to get configmap \"%s/%s\": %w", namespace, name, err)
	}

	caData := []byte(cm.Data[key])
	if len(caData) == 0 {
		caData = cm.BinaryData[key]
	}
	if len(caData) == 0 {
		return nil, fmt.Errorf("configmap \"%s/%s\" has no CA data at key %q", namespace, name, key)
	}
	return caData, nil
}
