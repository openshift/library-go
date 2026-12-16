package tokenrequest

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"golang.org/x/oauth2"

	restclient "k8s.io/client-go/rest"

	"github.com/openshift/library-go/pkg/oauth/oauthdiscovery"
	"github.com/openshift/library-go/pkg/oauth/tokenrequest/challengehandlers"
)

type testPasswordPrompter struct{}

func (*testPasswordPrompter) PromptForPassword(r io.Reader, w io.Writer, format string, a ...interface{}) string {
	fmt.Fprintf(w, format, a...)
	var result string
	fmt.Fscan(r, &result)
	return result
}

func TestRequestToken(t *testing.T) {
	type req struct {
		authorization string
		method        string
		path          string
	}
	type resp struct {
		status          int
		location        string
		wwwAuthenticate []string
	}

	type requestResponse struct {
		expectedRequest req
		serverResponse  resp
	}

	var verifyReleased func(test string, handler challengehandlers.ChallengeHandler)
	verifyReleased = func(test string, handler challengehandlers.ChallengeHandler) {
		switch handler := handler.(type) {
		case *challengehandlers.MultiHandler:
			for _, subhandler := range handler.Handlers() {
				verifyReleased(test, subhandler)
			}
		case *challengehandlers.BasicChallengeHandler:
			// we don't care
		default:
			t.Errorf("%s: unrecognized handler: %#v", test, handler)
		}
	}

	initialRequest := req{}

	initialHead := req{"", http.MethodHead, "/"}
	initialHeadResp := resp{http.StatusInternalServerError, "", nil} // value of status is ignored

	basicChallenge1 := resp{401, "", []string{"Basic realm=foo"}}
	basicRequest1 := req{"Basic bXl1c2VyOm15cGFzc3dvcmQ=", "", ""} // base64("myuser:mypassword")
	basicRequestOnlyUsername := req{"Basic bXl1c2VyOg==", "", ""}  // base64("myuser:")
	basicChallenge2 := resp{401, "", []string{"Basic realm=seriously...foo"}}

	negotiateChallenge1 := resp{401, "", []string{"Negotiate"}}

	doubleChallenge := resp{401, "", []string{"Negotiate", "Basic realm=foo"}}

	successfulToken := "12345"
	successfulLocation := fmt.Sprintf("/#access_token=%s", successfulToken)
	success := resp{302, successfulLocation, nil}
	// successWithNegotiate := resp{302, successfulLocation, []string{"Negotiate Y2hhbGxlbmdlMg=="}}

	testcases := map[string]struct {
		Handler       challengehandlers.ChallengeHandler
		Requests      []requestResponse
		ExpectedToken string
		ExpectedError string
	}{
		// Defaulting basic handler
		"defaulted basic handler, no challenge, success": {
			Handler: &challengehandlers.BasicChallengeHandler{Username: "myuser", Password: "mypassword"},
			Requests: []requestResponse{
				{initialHead, initialHeadResp},
				{initialRequest, success},
			},
			ExpectedToken: successfulToken,
		},
		"defaulted basic handler, basic challenge, success": {
			Handler: &challengehandlers.BasicChallengeHandler{Username: "myuser", Password: "mypassword"},
			Requests: []requestResponse{
				{initialHead, initialHeadResp},
				{initialRequest, basicChallenge1},
				{basicRequest1, success},
			},
			ExpectedToken: successfulToken,
		},
		"defaulted basic handler, basic+negotiate challenge, success": {
			Handler: &challengehandlers.BasicChallengeHandler{Username: "myuser", Password: "mypassword"},
			Requests: []requestResponse{
				{initialHead, initialHeadResp},
				{initialRequest, doubleChallenge},
				{basicRequest1, success},
			},
			ExpectedToken: successfulToken,
		},
		"defaulted basic handler, basic challenge, failure": {
			Handler: &challengehandlers.BasicChallengeHandler{Username: "myuser", Password: "mypassword"},
			Requests: []requestResponse{
				{initialHead, initialHeadResp},
				{initialRequest, basicChallenge1},
				{basicRequest1, basicChallenge2},
			},
			ExpectedError: "challenger chose not to retry the request",
		},
		"defaulted basic handler, negotiate challenge, failure": {
			Handler: &challengehandlers.BasicChallengeHandler{Username: "myuser", Password: "mypassword"},
			Requests: []requestResponse{
				{initialHead, initialHeadResp},
				{initialRequest, negotiateChallenge1},
			},
			ExpectedError: "unhandled challenge",
		},
		"no username, basic challenge, failure": {
			Handler: &challengehandlers.BasicChallengeHandler{},
			Requests: []requestResponse{
				{initialHead, initialHeadResp},
				{initialRequest, basicChallenge1},
			},
			ExpectedError: BasicAuthNoUsernameMessage,
		},
		"failing basic handler, basic challenge, failure": {
			Handler: &challengehandlers.BasicChallengeHandler{Username: "myuser"},
			Requests: []requestResponse{
				{initialHead, initialHeadResp},
				{initialRequest, basicChallenge1},
				{basicRequestOnlyUsername, basicChallenge1},
			},
			ExpectedError: "challenger chose not to retry the request",
		},

		// Prompting basic handler
		"prompting basic handler, no challenge, success": {
			Handler: challengehandlers.NewBasicChallengeHandler("", "", bytes.NewBufferString("mypassword\n"), nil, &testPasswordPrompter{}, "myuser", ""),
			Requests: []requestResponse{
				{initialHead, initialHeadResp},
				{initialRequest, success},
			},
			ExpectedToken: successfulToken,
		},
		"prompting basic handler, basic challenge, success": {
			Handler: challengehandlers.NewBasicChallengeHandler("", "", bytes.NewBufferString("mypassword\n"), nil, &testPasswordPrompter{}, "myuser", ""),
			Requests: []requestResponse{
				{initialHead, initialHeadResp},
				{initialRequest, basicChallenge1},
				{basicRequest1, success},
			},
			ExpectedToken: successfulToken,
		},
		"prompting basic handler, basic+negotiate challenge, success": {
			Handler: challengehandlers.NewBasicChallengeHandler("", "", bytes.NewBufferString("mypassword\n"), nil, &testPasswordPrompter{}, "myuser", ""),
			Requests: []requestResponse{
				{initialHead, initialHeadResp},
				{initialRequest, doubleChallenge},
				{basicRequest1, success},
			},
			ExpectedToken: successfulToken,
		},
		"prompting basic handler, basic challenge, failure": {
			Handler: challengehandlers.NewBasicChallengeHandler("", "", nil, nil, &testPasswordPrompter{}, "myuser", ""),
			Requests: []requestResponse{
				{initialHead, initialHeadResp},
				{initialRequest, basicChallenge1},
				{basicRequestOnlyUsername, basicChallenge2},
			},
			ExpectedError: "challenger chose not to retry the request",
		},
		"prompting basic handler, negotiate challenge, failure": {
			Handler: challengehandlers.NewBasicChallengeHandler("", "", bytes.NewBufferString("myuser\nmypassword\n"), nil, &testPasswordPrompter{}, "myuser", ""),
			Requests: []requestResponse{
				{initialHead, initialHeadResp},
				{initialRequest, negotiateChallenge1},
			},
			ExpectedError: "unhandled challenge",
		},
	}

	for k, tc := range testcases {
		t.Run(k, func(t *testing.T) {
			i := 0
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				defer func() {
					if err := recover(); err != nil {
						t.Errorf("test %s panicked: %v", k, err)
					}
				}()

				if i >= len(tc.Requests) {
					t.Errorf("%s: %d: more requests received than expected: %#v", k, i, req)
					return
				}
				rr := tc.Requests[i]
				i++

				method := rr.expectedRequest.method
				if len(method) == 0 {
					method = http.MethodGet
				}
				if req.Method != method {
					t.Errorf("%s: %d: Expected %s, got %s", k, i, method, req.Method)
					return
				}

				path := rr.expectedRequest.path
				if len(path) == 0 {
					path = "/oauth/authorize"
				}
				if req.URL.Path != path {
					t.Errorf("%s: %d: Expected %s, got %s", k, i, path, req.URL.Path)
					return
				}

				if e, a := rr.expectedRequest.authorization, req.Header.Get("Authorization"); e != a {
					t.Errorf("%s: %d: expected 'Authorization: %s', got 'Authorization: %s'", k, i, e, a)
					return
				}

				if len(rr.serverResponse.location) > 0 {
					w.Header().Add("Location", rr.serverResponse.location)
				}
				for _, v := range rr.serverResponse.wwwAuthenticate {
					w.Header().Add("WWW-Authenticate", v)
				}
				w.WriteHeader(rr.serverResponse.status)
			}))
			defer s.Close()

			opts := &RequestTokenOptions{
				ClientConfig: &restclient.Config{
					Host: s.URL,
					TLSClientConfig: restclient.TLSClientConfig{
						CAData: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}),
					},
				},
				Handler: tc.Handler,
				OAuthConfig: &oauth2.Config{
					ClientID: openShiftCLIClientID,
					Endpoint: oauth2.Endpoint{
						AuthURL:  oauthdiscovery.OpenShiftOAuthAuthorizeURL(s.URL),
						TokenURL: oauthdiscovery.OpenShiftOAuthTokenURL(s.URL),
					},
					RedirectURL: oauthdiscovery.OpenShiftOAuthTokenImplicitURL(s.URL),
				},
				Issuer:    s.URL,
				TokenFlow: true,
			}
			token, err := opts.requestTokenWithChallengeHandlers()
			if token != tc.ExpectedToken {
				t.Errorf("%s: expected token '%s', got '%s'", k, tc.ExpectedToken, token)
			}
			errStr := ""
			if err != nil {
				errStr = err.Error()
			}
			if errStr != tc.ExpectedError {
				t.Errorf("%s: expected error '%s', got '%s'", k, tc.ExpectedError, errStr)
			}
			if i != len(tc.Requests) {
				t.Errorf("%s: expected %d requests, saw %d", k, len(tc.Requests), i)
			}
			verifyReleased(k, tc.Handler)
		})
	}
}

func TestRequestToken_ImplicitFlow(t *testing.T) {
	// The implicit ("token") flow is not natively supported by
	// golang.org/x/oauth2 (AuthCodeURL hardcodes response_type=code), so
	// authorizeURL overrides it explicitly. Exercise the migrated flow end to
	// end: assert the authorization URL carries response_type=token and that the
	// access token returned in the redirect fragment is accepted.
	const expectedToken = "implicit-access-token"

	sawAuthorize := false
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method == http.MethodHead {
			// transportWithSystemRoots probes the issuer with a HEAD request
			return
		}
		if req.URL.Path != "/oauth/authorize" {
			t.Errorf("expected authorize request, got %s %s", req.Method, req.URL.Path)
			return
		}
		sawAuthorize = true
		if got := req.URL.Query().Get("response_type"); got != tokenResponseType {
			t.Errorf("expected response_type=%q, got %q", tokenResponseType, got)
		}
		w.Header().Set("Location", fmt.Sprintf("/#access_token=%s", expectedToken))
		w.WriteHeader(http.StatusFound)
	}))
	defer s.Close()

	opts := &RequestTokenOptions{
		ClientConfig: &restclient.Config{
			Host: s.URL,
			TLSClientConfig: restclient.TLSClientConfig{
				CAData: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}),
			},
		},
		Handler: &challengehandlers.BasicChallengeHandler{Username: "myuser", Password: "mypassword"},
		OAuthConfig: &oauth2.Config{
			ClientID: openShiftCLIClientID,
			Endpoint: oauth2.Endpoint{
				AuthURL:  oauthdiscovery.OpenShiftOAuthAuthorizeURL(s.URL),
				TokenURL: oauthdiscovery.OpenShiftOAuthTokenURL(s.URL),
			},
			RedirectURL: oauthdiscovery.OpenShiftOAuthTokenImplicitURL(s.URL),
		},
		Issuer:    s.URL,
		TokenFlow: true,
	}

	token, err := opts.requestTokenWithChallengeHandlers()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if token != expectedToken {
		t.Errorf("expected token %q, got %q", expectedToken, token)
	}
	if !sawAuthorize {
		t.Error("authorize endpoint was never called")
	}
}

func TestRequestToken_ChallengeHandlerCodeFlow(t *testing.T) {
	// The ordinary (non-browser) "oc login" path runs the OAuth code flow through
	// requestTokenWithChallengeHandlers with TokenFlow=false. The existing
	// challenge tests use TokenFlow=true and the browser test exercises a
	// different callback path, so exercise this one end to end: the authorization
	// GET must carry the PKCE S256 challenge derived from the verifier, and the
	// token-exchange POST must carry the verifier plus an "Accept: application/json"
	// header. Also assert a JSON token response is accepted even when the server
	// labels it "text/plain" (both behaviors osincli provided and x/oauth2 does
	// not by default).
	const (
		codeVerifier = "code-challenge-plain"
		authCode     = "secret-auth-code"
		accessToken  = "secret"
	)
	jsonBody := fmt.Sprintf(`{"token_type":"Bearer","access_token":%q}`, accessToken)
	formBody := fmt.Sprintf("token_type=Bearer&access_token=%s", accessToken)

	for _, tc := range []struct {
		name             string
		tokenContentType string
		tokenBody        string
	}{
		{name: "json token response", tokenContentType: "application/json", tokenBody: jsonBody},
		{name: "json token response labeled text/plain", tokenContentType: "text/plain", tokenBody: jsonBody},
		// osincli decoded the token response as JSON regardless of Content-Type, so a
		// JSON body mislabeled as a form media type must still be accepted; x/oauth2
		// would otherwise parse it as a form and report a missing access_token.
		{name: "json token response labeled application/x-www-form-urlencoded", tokenContentType: "application/x-www-form-urlencoded", tokenBody: jsonBody},
		// a genuine form response under text/plain must still be parsed natively by
		// x/oauth2 (i.e. not wrongly relabeled as JSON), proving the discriminator.
		{name: "form token response labeled text/plain", tokenContentType: "text/plain", tokenBody: formBody},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sawAuthorize, sawToken := false, false
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodHead:
					// transportWithSystemRoots probes the issuer with a HEAD request
					return
				case r.URL.Path == "/oauth/authorize":
					sawAuthorize = true
					q := r.URL.Query()
					if got := q.Get("response_type"); got != "code" {
						t.Errorf("expected response_type=code, got %q", got)
					}
					if got := q.Get("code_challenge_method"); got != pkce_s256 {
						t.Errorf("expected code_challenge_method=%q, got %q", pkce_s256, got)
					}
					if got, want := q.Get("code_challenge"), oauth2.S256ChallengeFromVerifier(codeVerifier); got != want {
						t.Errorf("expected code_challenge %q, got %q", want, got)
					}
					w.Header().Set("Location", fmt.Sprintf("/callback?code=%s", authCode))
					w.WriteHeader(http.StatusFound)
				case r.URL.Path == "/oauth/token":
					sawToken = true
					if got := r.Header.Get("Accept"); got != "application/json" {
						t.Errorf("expected token request Accept: application/json, got %q", got)
					}
					if err := r.ParseForm(); err != nil {
						t.Errorf("failed to parse token request form: %v", err)
						return
					}
					if got := r.Form.Get("grant_type"); got != "authorization_code" {
						t.Errorf("expected grant_type=authorization_code, got %q", got)
					}
					if got := r.Form.Get("code"); got != authCode {
						t.Errorf("expected code=%q, got %q", authCode, got)
					}
					if got := r.Form.Get("code_verifier"); got != codeVerifier {
						t.Errorf("expected code_verifier=%q, got %q", codeVerifier, got)
					}
					// AuthStyleInHeader: the client id is sent via HTTP Basic auth
					// (with an empty secret), not as a client_id body parameter,
					// matching the historical osincli behavior.
					if user, pass, ok := r.BasicAuth(); !ok || user != openShiftCLIClientID || pass != "" {
						t.Errorf("expected Basic auth with client id %q and empty secret, got user=%q pass=%q ok=%v", openShiftCLIClientID, user, pass, ok)
					}
					if got := r.Form.Get("client_id"); got != "" {
						t.Errorf("expected no client_id body parameter with AuthStyleInHeader, got %q", got)
					}
					w.Header().Set("Content-Type", tc.tokenContentType)
					fmt.Fprint(w, tc.tokenBody)
				default:
					t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
				}
			}))
			defer s.Close()

			o := &RequestTokenOptions{
				ClientConfig: &restclient.Config{
					Host: s.URL,
					TLSClientConfig: restclient.TLSClientConfig{
						CAData: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}),
					},
				},
				Handler: &challengehandlers.BasicChallengeHandler{Username: "myuser", Password: "mypassword"},
				OAuthConfig: &oauth2.Config{
					ClientID: openShiftCLIClientID,
					Endpoint: oauth2.Endpoint{
						AuthURL:   oauthdiscovery.OpenShiftOAuthAuthorizeURL(s.URL),
						TokenURL:  oauthdiscovery.OpenShiftOAuthTokenURL(s.URL),
						AuthStyle: oauth2.AuthStyleInHeader,
					},
					RedirectURL: oauthdiscovery.OpenShiftOAuthTokenImplicitURL(s.URL),
				},
				Issuer:       s.URL,
				TokenFlow:    false,
				codeVerifier: codeVerifier,
			}

			token, err := o.requestTokenWithChallengeHandlers()
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if token != accessToken {
				t.Errorf("expected token %q, got %q", accessToken, token)
			}
			if !sawAuthorize {
				t.Error("authorize endpoint was never called")
			}
			if !sawToken {
				t.Error("token endpoint was never called")
			}
		})
	}
}

func TestOAuthCodeFlow_UnparseableRedirectIsIgnored(t *testing.T) {
	// oauthCodeFlow handles arbitrary redirects (e.g. from an authenticating
	// proxy) that may not be part of the OAuth flow. A redirect whose query cannot
	// be parsed must be treated as "not the OAuth redirect" so the caller keeps
	// following redirects, rather than failing login. This matches the
	// pre-migration behavior, which ignored the ParseForm error.
	o := &RequestTokenOptions{}
	token, err := o.oauthCodeFlow(context.Background(), "https://proxy.example.com/redirect?broken=%zz")
	if err != nil {
		t.Fatalf("expected unparseable redirect to be ignored, got error: %v", err)
	}
	if token != "" {
		t.Errorf("expected no token from a non-OAuth redirect, got %q", token)
	}
}

func TestSetDefaultOAuthConfig(t *testing.T) {
	noHostChange := func(host string) string { return host }
	loopbackRedirectUrl := "http://127.0.0.1:12345/callback"
	for _, tc := range []struct {
		name        string
		metadata    *oauthdiscovery.OauthAuthorizationServerMetadata
		hostWrapper func(host string) (newHost string)
		tokenFlow   bool
		clientName  string
		redirectUrl *string

		expectPKCE     bool
		expectedConfig *oauth2.Config
	}{
		{
			name: "code with PKCE support from server",
			metadata: &oauthdiscovery.OauthAuthorizationServerMetadata{
				Issuer:                        "a",
				AuthorizationEndpoint:         "b",
				TokenEndpoint:                 "c",
				CodeChallengeMethodsSupported: []string{pkce_s256},
			},
			hostWrapper: noHostChange,
			tokenFlow:   false,
			clientName:  openShiftCLIClientID,

			expectPKCE: true,
			expectedConfig: &oauth2.Config{
				ClientID:    openShiftCLIClientID,
				Endpoint:    oauth2.Endpoint{AuthURL: "b", TokenURL: "c"},
				RedirectURL: "a/oauth/token/implicit",
			},
		},
		{
			name: "code without PKCE support from server",
			metadata: &oauthdiscovery.OauthAuthorizationServerMetadata{
				Issuer:                        "a",
				AuthorizationEndpoint:         "b",
				TokenEndpoint:                 "c",
				CodeChallengeMethodsSupported: []string{"someotherstuff"},
			},
			hostWrapper: noHostChange,
			tokenFlow:   false,
			clientName:  openShiftCLIClientID,

			expectPKCE: false,
			expectedConfig: &oauth2.Config{
				ClientID:    openShiftCLIClientID,
				Endpoint:    oauth2.Endpoint{AuthURL: "b", TokenURL: "c"},
				RedirectURL: "a/oauth/token/implicit",
			},
		},
		{
			name: "token with PKCE support from server",
			metadata: &oauthdiscovery.OauthAuthorizationServerMetadata{
				Issuer:                        "a",
				AuthorizationEndpoint:         "b",
				TokenEndpoint:                 "c",
				CodeChallengeMethodsSupported: []string{pkce_s256},
			},
			hostWrapper: noHostChange,
			tokenFlow:   true,
			clientName:  openShiftCLIClientID,

			expectPKCE: false,
			expectedConfig: &oauth2.Config{
				ClientID:    openShiftCLIClientID,
				Endpoint:    oauth2.Endpoint{AuthURL: "b", TokenURL: "c"},
				RedirectURL: "a/oauth/token/implicit",
			},
		},
		{
			name: "code with PKCE support from server, but wrong case",
			metadata: &oauthdiscovery.OauthAuthorizationServerMetadata{
				Issuer:                        "a",
				AuthorizationEndpoint:         "b",
				TokenEndpoint:                 "c",
				CodeChallengeMethodsSupported: []string{"s256"}, // we are case sensitive so this is not valid
			},
			hostWrapper: noHostChange,
			tokenFlow:   false,
			clientName:  openShiftCLIClientID,

			expectPKCE: false,
			expectedConfig: &oauth2.Config{
				ClientID:    openShiftCLIClientID,
				Endpoint:    oauth2.Endpoint{AuthURL: "b", TokenURL: "c"},
				RedirectURL: "a/oauth/token/implicit",
			},
		},
		{
			name: "token without PKCE support from server",
			metadata: &oauthdiscovery.OauthAuthorizationServerMetadata{
				Issuer:                        "a",
				AuthorizationEndpoint:         "b",
				TokenEndpoint:                 "c",
				CodeChallengeMethodsSupported: []string{"random"},
			},
			hostWrapper: noHostChange,
			tokenFlow:   true,
			clientName:  openShiftCLIClientID,

			expectPKCE: false,
			expectedConfig: &oauth2.Config{
				ClientID:    openShiftCLIClientID,
				Endpoint:    oauth2.Endpoint{AuthURL: "b", TokenURL: "c"},
				RedirectURL: "a/oauth/token/implicit",
			},
		},
		{
			name: "host with extra slashes",
			metadata: &oauthdiscovery.OauthAuthorizationServerMetadata{
				Issuer:                        "a",
				AuthorizationEndpoint:         "b",
				TokenEndpoint:                 "c",
				CodeChallengeMethodsSupported: []string{pkce_s256},
			},
			hostWrapper: func(host string) string { return host + "/////" },
			tokenFlow:   false,
			clientName:  openShiftCLIClientID,

			expectPKCE: true,
			expectedConfig: &oauth2.Config{
				ClientID:    openShiftCLIClientID,
				Endpoint:    oauth2.Endpoint{AuthURL: "b", TokenURL: "c"},
				RedirectURL: "a/oauth/token/implicit",
			},
		},
		{
			name: "issuer with extra slashes",
			metadata: &oauthdiscovery.OauthAuthorizationServerMetadata{
				Issuer:                        "a/////",
				AuthorizationEndpoint:         "b",
				TokenEndpoint:                 "c",
				CodeChallengeMethodsSupported: []string{pkce_s256},
			},
			hostWrapper: noHostChange,
			tokenFlow:   false,
			clientName:  openShiftCLIClientID,

			expectPKCE: true,
			expectedConfig: &oauth2.Config{
				ClientID:    openShiftCLIClientID,
				Endpoint:    oauth2.Endpoint{AuthURL: "b", TokenURL: "c"},
				RedirectURL: "a/oauth/token/implicit",
			},
		},
		{
			name: "code with PKCE support from server, more complex JSON",
			metadata: &oauthdiscovery.OauthAuthorizationServerMetadata{
				Issuer:                        "arandomissuerthatisfun123!!!///",
				AuthorizationEndpoint:         "44authzisanawesomeendpoint",
				TokenEndpoint:                 "&&buttokenendpointisprettygoodtoo",
				CodeChallengeMethodsSupported: []string{pkce_s256},
			},
			hostWrapper: noHostChange,
			tokenFlow:   false,
			clientName:  openShiftCLIClientID,

			expectPKCE: true,
			expectedConfig: &oauth2.Config{
				ClientID:    openShiftCLIClientID,
				Endpoint:    oauth2.Endpoint{AuthURL: "44authzisanawesomeendpoint", TokenURL: "&&buttokenendpointisprettygoodtoo"},
				RedirectURL: "arandomissuerthatisfun123!!!/oauth/token/implicit",
			},
		},
		{
			name: "code with PKCE support from server, client with loopback redirect URL",
			metadata: &oauthdiscovery.OauthAuthorizationServerMetadata{
				Issuer:                        "a",
				AuthorizationEndpoint:         "b",
				TokenEndpoint:                 "c",
				CodeChallengeMethodsSupported: []string{pkce_s256},
			},
			hostWrapper: noHostChange,
			tokenFlow:   false,
			clientName:  openShiftCLIBrowserClientID,
			redirectUrl: &loopbackRedirectUrl,

			expectPKCE: true,
			expectedConfig: &oauth2.Config{
				ClientID:    openShiftCLIBrowserClientID,
				Endpoint:    oauth2.Endpoint{AuthURL: "b", TokenURL: "c"},
				RedirectURL: loopbackRedirectUrl,
			},
		},
	} {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if req.Method != "GET" {
				t.Errorf("%s: Expected GET, got %s", tc.name, req.Method)
				return
			}
			if req.URL.Path != oauthMetadataEndpoint {
				t.Errorf("%s: Expected metadata endpoint, got %s", tc.name, req.URL.Path)
				return
			}
			data, err := json.Marshal(tc.metadata)
			if err != nil {
				t.Errorf("%s: unexpected json error: %v", tc.name, err)
				return
			}
			w.Write(data)
		}))
		defer s.Close()

		opts := &RequestTokenOptions{
			ClientConfig: &restclient.Config{Host: tc.hostWrapper(s.URL)},
			TokenFlow:    tc.tokenFlow,
		}
		if err := opts.SetDefaultOAuthConfig(tc.clientName, tc.redirectUrl); err != nil {
			t.Errorf("%s: unexpected SetDefaultOAuthConfig error: %v", tc.name, err)
			continue
		}

		// check PKCE data; PKCE is tracked via the code verifier, the challenge is
		// derived from it and added per-request at authorization/exchange time.
		if tc.expectPKCE {
			if len(opts.codeVerifier) == 0 {
				t.Errorf("%s: did not set PKCE", tc.name)
				continue
			}
		} else {
			if len(opts.codeVerifier) != 0 {
				t.Errorf("%s: incorrectly set PKCE", tc.name)
				continue
			}
		}

		// compare the configs to see if they match; oauth2.Config carries an
		// unexported auth-style cache so compare the relevant fields directly.
		got := opts.OAuthConfig
		if got.ClientID != tc.expectedConfig.ClientID ||
			got.Endpoint.AuthURL != tc.expectedConfig.Endpoint.AuthURL ||
			got.Endpoint.TokenURL != tc.expectedConfig.Endpoint.TokenURL ||
			got.RedirectURL != tc.expectedConfig.RedirectURL {
			t.Errorf("%s: expected oauth config %+v, got clientID=%q authURL=%q tokenURL=%q redirectURL=%q",
				tc.name, tc.expectedConfig, got.ClientID, got.Endpoint.AuthURL, got.Endpoint.TokenURL, got.RedirectURL)
		}
	}
}

func TestRequestToken_BrowserFlow(t *testing.T) {
	type expectedRequest struct {
		method     string
		path       string
		response   string
		parameters map[string][]string
	}

	for _, tc := range []struct {
		name               string
		requests           []expectedRequest
		expectedToken      string
		codeVerifier       string
		expectError        string
		callbackParameters url.Values
	}{
		{
			name: "successful token retrieval",
			requests: []expectedRequest{
				{
					method: http.MethodHead, path: "/",
				},
				{
					method: http.MethodGet,
					path:   "/oauth/authorize",
					parameters: map[string][]string{
						"client_id":             {openShiftCLIBrowserClientID},
						"code_challenge":        {oauth2.S256ChallengeFromVerifier("code-challenge-plain")},
						"code_challenge_method": {pkce_s256},
						"response_type":         {"code"},
					},
				},
				{
					method:   http.MethodPost,
					path:     "/oauth/token",
					response: `{"token_type": "access", "access_token": "secret"}`,
					parameters: map[string][]string{
						"code":          {"secret-auth-code"},
						"grant_type":    {"authorization_code"},
						"code_verifier": {"code-challenge-plain"},
					},
				},
			},
			codeVerifier:       "code-challenge-plain",
			callbackParameters: url.Values{"code": []string{"secret-auth-code"}},
		},
		{
			name: "no code in callback",
			requests: []expectedRequest{
				{
					method: http.MethodHead, path: "/",
				},
				{
					method: http.MethodGet,
					path:   "/oauth/authorize",
					parameters: map[string][]string{
						"client_id":             {openShiftCLIBrowserClientID},
						"code_challenge":        {oauth2.S256ChallengeFromVerifier("code-challenge-plain")},
						"code_challenge_method": {pkce_s256},
						"response_type":         {"code"},
					},
				},
			},
			codeVerifier: "code-challenge-plain",
			expectError:  "Requested parameter not sent",
		},
		{
			name: "no token after exchanging code",
			requests: []expectedRequest{
				{
					method: http.MethodHead, path: "/",
				},
				{
					method: http.MethodGet,
					path:   "/oauth/authorize",
					parameters: map[string][]string{
						"client_id":             {openShiftCLIBrowserClientID},
						"code_challenge":        {oauth2.S256ChallengeFromVerifier("code-challenge-plain")},
						"code_challenge_method": {pkce_s256},
						"response_type":         {"code"},
					},
				},
				{
					method:   http.MethodPost,
					path:     "/oauth/token",
					response: "{}",
					parameters: map[string][]string{
						"code":          {"secret-auth-code"},
						"grant_type":    {"authorization_code"},
						"code_verifier": {"code-challenge-plain"},
					},
				},
			},
			codeVerifier:       "code-challenge-plain",
			expectError:        "server response missing access_token",
			callbackParameters: url.Values{"code": []string{"secret-auth-code"}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			i := 0
			oauthServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				defer func() {
					if err := recover(); err != nil {
						t.Fatalf("test %s panicked: %v", tc.name, err)
					}
				}()

				if i >= len(tc.requests) {
					t.Fatalf("%s: %d: more requests received than expected: %#v", tc.name, i, r)
				}

				rr := tc.requests[i]
				i++

				method := rr.method
				if len(method) == 0 {
					method = http.MethodGet
				}
				if r.Method != method {
					t.Fatalf("%s: %d: Expected %s, got %s", tc.name, i, method, r.Method)
				}

				path := rr.path
				if r.URL.Path != path {
					t.Fatalf("%s: %d: Expected %s, got %s", tc.name, i, path, r.URL.Path)
				}

				switch r.Method {
				case http.MethodPost:
					err := r.ParseForm()
					if err != nil {
						t.Errorf("failed to parse request parameters: %v", err)
						return
					}
					if pDiff := parameterDiff(r.Form, rr.parameters); pDiff != "" {
						t.Errorf("unexpected POST parameters %s", pDiff)
					}
				case http.MethodGet:
					if pDiff := parameterDiff(r.URL.Query(), rr.parameters); pDiff != "" {
						t.Errorf("unexpected GET parameters %s", pDiff)
					}
				case http.MethodHead:
					return
				default:
					t.Fatalf("unknown method: %s", r.Method)
				}
				if rr.response != "" {
					// golang.org/x/oauth2 selects its response parser based on the
					// Content-Type header, so the token endpoint must advertise JSON.
					w.Header().Set("Content-Type", "application/json")
					w.Write([]byte(rr.response))
				}
			}))
			defer oauthServer.Close()

			o := RequestTokenOptions{
				ClientConfig: &restclient.Config{
					Host: oauthServer.URL,
					TLSClientConfig: restclient.TLSClientConfig{
						CAData: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: oauthServer.Certificate().Raw}),
					},
				},

				OAuthConfig: &oauth2.Config{
					ClientID: openShiftCLIBrowserClientID,
					Endpoint: oauth2.Endpoint{
						AuthURL:   oauthdiscovery.OpenShiftOAuthAuthorizeURL(oauthServer.URL),
						TokenURL:  oauthdiscovery.OpenShiftOAuthTokenURL(oauthServer.URL),
						AuthStyle: oauth2.AuthStyleInHeader,
					},
				},
				Issuer: oauthServer.URL,
			}

			authzUrlHandler := func(tokenRequestURL *url.URL) error {
				client := oauthServer.Client()
				// get the redirect_uri from the parameters
				redirectURL := tokenRequestURL.Query().Get("redirect_uri")

				// proxy the call to the oauth server
				client.Timeout = 1 * time.Second
				_, err := client.Get(tokenRequestURL.String())
				if err != nil {
					return err
				}

				// make a request to the callback server
				http.DefaultClient.Timeout = 1 * time.Second
				_, err = http.PostForm(redirectURL, tc.callbackParameters)
				return err
			}

			_, err := o.WithLocalCallback(authzUrlHandler, 0)
			if err != nil {
				t.Errorf("%s: unexpected SetDefaultOAuthConfig error: %v", tc.name, err)
				return
			}
			o.OAuthConfig.RedirectURL = fmt.Sprintf("http://%s/callback", o.LocalCallbackServer.listenAddr)
			o.codeVerifier = tc.codeVerifier

			token, err := o.requestTokenWithLocalCallback()
			if tc.expectError == "" {
				if err != nil {
					t.Errorf("failed to get token: %v", err)
					return
				}
				if token != "secret" {
					t.Errorf("access token is incorrect. Expected: %s Actual: %s", "secret", token)
				}
			}
			if tc.expectError != "" {
				if err == nil {
					t.Errorf("expected error instead got token %s", token)
					return
				}
				if !strings.Contains(err.Error(), tc.expectError) {
					t.Errorf(`expected error "%s", got error "%s"`, tc.expectError, err.Error())
					return
				}
			}
		})
	}
}

func TestConvertErrorIfUnknownX509(t *testing.T) {
	x509Err := errors.New("x509: certificate signed by unknown authority")
	otherErr := errors.New("some other error")

	for _, tc := range []struct {
		name string
		goos string
		err  error
		// wrapExpected is true when the error is expected to be wrapped in an
		// unknownX509VerificationError; otherwise the original error must be
		// returned unchanged.
		wrapExpected bool
	}{
		{
			name:         "nil error stays nil on darwin",
			goos:         "darwin",
			err:          nil,
			wrapExpected: false,
		},
		{
			name:         "x509-prefixed error is wrapped on darwin",
			goos:         "darwin",
			err:          x509Err,
			wrapExpected: true,
		},
		{
			name:         "non-x509 error is returned unchanged on darwin",
			goos:         "darwin",
			err:          otherErr,
			wrapExpected: false,
		},
		{
			name:         "x509-prefixed error is left unchanged on linux",
			goos:         "linux",
			err:          x509Err,
			wrapExpected: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := convertErrorIfUnknownX509(tc.goos, tc.err)

			if tc.wrapExpected {
				wrapped, ok := got.(unknownX509VerificationError)
				if !ok {
					t.Fatalf("expected unknownX509VerificationError, got %T: %v", got, got)
				}
				if !errors.Is(wrapped, tc.err) {
					t.Fatalf("expected the original error to be unwrappable, got %v", errors.Unwrap(wrapped))
				}
				return
			}

			// nil passes through as nil; on non-darwin (or non-x509 errors)
			// the original error is returned unchanged.
			if got != tc.err {
				t.Fatalf("expected the original error %v to be returned unchanged, got %T: %v", tc.err, got, got)
			}
		})
	}
}

func TestTransportWithRoots(t *testing.T) {
	// the probe request as the issuer saw it, reset by every subtest that
	// reaches a server
	var probeMethod, probePath, probeHost string
	recordProbe := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		probeMethod, probePath, probeHost = r.Method, r.URL.Path, r.Host
	})

	// serves TLS with a self-signed certificate, i.e. one that is never part of
	// the system trust bundle, so the probe falls back to the kubeconfig CA
	tlsServer := httptest.NewTLSServer(recordProbe)
	defer tlsServer.Close()
	tlsServerURL, err := url.Parse(tlsServer.URL)
	if err != nil {
		t.Fatalf("unexpected error parsing the test server URL: %v", err)
	}

	// closed up front so that connecting to it is refused
	deadServer := httptest.NewTLSServer(recordProbe)
	deadServerURL := deadServer.URL
	deadServer.Close()

	caData := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsServer.Certificate().Raw})
	missingCAFile := "/this/path/does/not/exist/ca.crt"

	// trusts the test server, standing in for the system trust bundle in the
	// cases that exercise successful validation of the serving certificate
	trustingRoots := x509.NewCertPool()
	trustingRoots.AddCert(tlsServer.Certificate())

	for _, tc := range []struct {
		name   string
		issuer string
		// roots stands in for the system trust bundle; nil means the real one,
		// which never trusts the self-signed test certificates.
		roots        *x509.CertPool
		clientConfig *restclient.Config
		expectError  string
		// expectProbePath and expectProbeHost, when set, are asserted against
		// the probe request as the issuer received it.
		expectProbePath string
		expectProbeHost string
		// target, when set, is requested with the returned transport to assert
		// which trust bundle the transport ended up with.
		target            string
		expectTargetError string
	}{
		{
			name:         "malformed issuer URL",
			issuer:       "https://exa\nmple.com",
			clientConfig: &restclient.Config{},
			expectError:  "invalid control character in URL",
		},
		{
			name:         "unreachable issuer",
			issuer:       deadServerURL,
			clientConfig: &restclient.Config{TLSClientConfig: restclient.TLSClientConfig{CAData: caData}},
			expectError:  "connection refused",
		},
		// The three cases below pin which port the issuer is probed on, by way
		// of the address the failed dial reports. Note that they document the
		// behaviour rather than cover the port block in transportWithRoots:
		// the port an issuer is reached on is worked out by net/http from the
		// scheme, so these would keep passing if that block were deleted.
		//
		// They all use the IPv6 loopback so that the probe is refused
		// immediately, rather than waiting out a DNS lookup or a connect timeout.
		{
			name:         "https issuer without a port is probed on 443",
			issuer:       "https://[::1]/oauth/token",
			clientConfig: &restclient.Config{},
			expectError:  "dial tcp [::1]:443",
		},
		{
			// a plain HTTP issuer must not be probed on 443
			name:         "http issuer without a port is probed on 80",
			issuer:       "http://[::1]/oauth/token",
			clientConfig: &restclient.Config{},
			expectError:  "dial tcp [::1]:80",
		},
		{
			name:         "issuer with a port is probed on it",
			issuer:       "https://[::1]:8443/oauth/token",
			clientConfig: &restclient.Config{},
			expectError:  "dial tcp [::1]:8443",
		},
		{
			// the issuer already spells out a port, so the Host header it is
			// reached with must be unchanged
			name:            "issuer path and authority are preserved",
			issuer:          tlsServer.URL + "/oauth/token",
			clientConfig:    &restclient.Config{TLSClientConfig: restclient.TLSClientConfig{CAData: caData}},
			expectProbePath: "/oauth/token",
			expectProbeHost: tlsServerURL.Host,
		},
		{
			name:         "self-signed issuer falls back to the kubeconfig CA",
			issuer:       tlsServer.URL,
			clientConfig: &restclient.Config{TLSClientConfig: restclient.TLSClientConfig{CAData: caData}},
			target:       tlsServer.URL,
		},
		{
			name:   "self-signed issuer without a usable kubeconfig CA surfaces the error",
			issuer: tlsServer.URL,
			// the fallback transport cannot be built, which must be reported
			clientConfig: &restclient.Config{TLSClientConfig: restclient.TLSClientConfig{CAFile: missingCAFile}},
			expectError:  missingCAFile,
		},
		{
			name:   "self-signed issuer with an empty kubeconfig CA keeps the system roots",
			issuer: tlsServer.URL,
			// nothing to fall back to, so the resulting transport does not trust
			// the issuer either - the assertion must not paper over that
			clientConfig:      &restclient.Config{},
			target:            tlsServer.URL,
			expectTargetError: "x509:",
		},
		{
			// same client config as the fallback case above, but the issuer now
			// validates against the roots, so the kubeconfig CA must be dropped:
			// the returned transport is left with roots that do not trust the
			// test server, hence the expected failure
			name:              "issuer trusted by the roots drops the kubeconfig CA",
			issuer:            tlsServer.URL,
			roots:             trustingRoots,
			clientConfig:      &restclient.Config{TLSClientConfig: restclient.TLSClientConfig{CAData: caData}},
			target:            tlsServer.URL,
			expectTargetError: "x509:",
		},
		{
			// only the CA is unset when the system roots work, so the rest of the
			// kubeconfig TLS config still has to produce a usable transport
			name:   "issuer trusted by the roots surfaces client certificate errors",
			issuer: tlsServer.URL,
			roots:  trustingRoots,
			clientConfig: &restclient.Config{TLSClientConfig: restclient.TLSClientConfig{
				CAData:   caData,
				CertFile: "/this/path/does/not/exist/client.crt",
				KeyFile:  "/this/path/does/not/exist/client.key",
			}},
			expectError: "client.crt",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			probeMethod, probePath, probeHost = "", "", ""

			rt, err := transportWithRoots(tc.issuer, tc.clientConfig, tc.roots)

			if tc.expectError != "" {
				if err == nil {
					t.Fatalf("expected error containing %q, got transport %v", tc.expectError, rt)
				}
				if !strings.Contains(err.Error(), tc.expectError) {
					t.Fatalf("expected error containing %q, got %q", tc.expectError, err.Error())
				}
				return
			}

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if rt == nil {
				t.Fatal("expected a transport, got nil")
			}

			if tc.expectProbePath != "" {
				if probeMethod != http.MethodHead {
					t.Errorf("expected the issuer to be probed with %s, got %s", http.MethodHead, probeMethod)
				}
				if probePath != tc.expectProbePath {
					t.Errorf("expected the issuer to be probed at %q, got %q", tc.expectProbePath, probePath)
				}
				if probeHost != tc.expectProbeHost {
					t.Errorf("expected the issuer to be probed with Host %q, got %q", tc.expectProbeHost, probeHost)
				}
			}

			if tc.target == "" {
				return
			}

			req, err := http.NewRequest(http.MethodGet, tc.target, nil)
			if err != nil {
				t.Fatalf("unexpected error building the request: %v", err)
			}
			resp, err := rt.RoundTrip(req)
			if tc.expectTargetError != "" {
				if err == nil {
					resp.Body.Close()
					t.Fatalf("expected error containing %q, got status %s", tc.expectTargetError, resp.Status)
				}
				if !strings.Contains(err.Error(), tc.expectTargetError) {
					t.Fatalf("expected error containing %q, got %q", tc.expectTargetError, err.Error())
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error from the returned transport: %v", err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("expected %d from the returned transport, got %s", http.StatusOK, resp.Status)
			}
		})
	}
}

// TestTransportWithSystemRoots covers the wrapper production code actually
// calls. It passes a nil root pool down to transportWithRoots, meaning the real
// system trust bundle, which never trusts a self-signed test certificate, so
// the probe has to fall back to the CA from the kubeconfig.
func TestTransportWithSystemRoots(t *testing.T) {
	tlsServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer tlsServer.Close()

	caData := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsServer.Certificate().Raw})

	rt, err := transportWithSystemRoots(tlsServer.URL, &restclient.Config{
		TLSClientConfig: restclient.TLSClientConfig{CAData: caData},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if rt == nil {
		t.Fatal("expected a transport, got nil")
	}

	// the transport is only usable against the test server if it kept the
	// kubeconfig CA, which is what the fallback is supposed to do
	req, err := http.NewRequest(http.MethodGet, tlsServer.URL, nil)
	if err != nil {
		t.Fatalf("unexpected error building the request: %v", err)
	}
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("unexpected error from the returned transport: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected %d from the returned transport, got %s", http.StatusOK, resp.Status)
	}
}

func TestVerifyServerCertChain(t *testing.T) {
	tlsServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer tlsServer.Close()

	chain := []*x509.Certificate{tlsServer.Certificate()}

	trustingRoots := x509.NewCertPool()
	trustingRoots.AddCert(tlsServer.Certificate())

	t.Run("empty chain", func(t *testing.T) {
		_, err := verifyServerCertChain("127.0.0.1", nil, trustingRoots)
		if err == nil {
			t.Fatal("expected an error for an empty certificate chain")
		}
		if !strings.Contains(err.Error(), "empty certificate chain") {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("chain trusted by the given roots verifies", func(t *testing.T) {
		verified, err := verifyServerCertChain("127.0.0.1", chain, trustingRoots)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(verified) == 0 {
			t.Fatal("expected at least one verified chain")
		}
	})

	t.Run("hostname outside the certificate SANs is rejected", func(t *testing.T) {
		_, err := verifyServerCertChain("not-in-the-cert.example.org", chain, trustingRoots)
		if err == nil {
			t.Fatal("expected a hostname mismatch error")
		}
		var hostnameErr x509.HostnameError
		if !errors.As(err, &hostnameErr) {
			t.Fatalf("expected an x509.HostnameError, got %T: %v", err, err)
		}
	})

	t.Run("self-signed chain is not trusted by the system roots", func(t *testing.T) {
		if _, err := verifyServerCertChain("127.0.0.1", chain, nil); err == nil {
			t.Fatal("expected the self-signed certificate to fail verification")
		}
	})
}

func parameterDiff(input, expected map[string][]string) string {
	var diffs []string
	for key, values := range expected {
		inputValues := input[key]
		sortValues := cmp.Transformer("", func(i []string) []string { sort.Strings(i); return i })
		parameterDiff := cmp.Diff(values, inputValues, sortValues)
		if parameterDiff != "" {
			diffs = append(diffs, parameterDiff)
		}
	}
	return strings.Join(diffs, "\n")
}
