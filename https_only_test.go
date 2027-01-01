package axiam

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestDiscoveryEndpointMustBeHTTPS(t *testing.T) {
	client, err := NewClient("https://iam.example.test", "acme", WithOidcClientID("app"), WithOidcClientSecret("s"))
	if err != nil {
		t.Fatal(err)
	}
	configuration := &OidcConfiguration{
		Issuer:                "https://iam.example.test",
		AuthorizationEndpoint: "http://iam.example.test/oauth2/authorize",
		TokenEndpoint:         "http://iam.example.test/oauth2/token",
		EndSessionEndpoint:    "http://iam.example.test/oauth2/end_session",
		JwksURI:               "http://iam.example.test/oauth2/jwks",
	}
	calls := map[string]func() error{
		"token_endpoint": func() error {
			_, err := client.LoginClientCredentials(context.Background(), LoginClientCredentialsParams{
				TenantID: "11111111-1111-1111-1111-111111111111", Configuration: configuration,
			})
			return err
		},
		"authorization_endpoint": func() error {
			_, err := client.OidcBegin(*configuration, OidcBeginParams{RedirectURI: "https://app.example.test/cb"})
			return err
		},
		"jwks_uri": func() error {
			_, err := client.VerifyLogoutToken(context.Background(), "a.b.c", configuration)
			return err
		},
	}
	for member, call := range calls {
		if err := call(); err == nil || !strings.Contains(err.Error(), member) {
			t.Errorf("%s: got %v, want a refusal naming it", member, err)
		}
	}
}

func TestOidcIssuerOption(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(OidcConfiguration{Issuer: "https://public.example.test"})
	}))
	defer server.Close()
	discover := func(opts ...Option) error {
		client, err := NewClient(server.URL, "acme", opts...)
		if err != nil {
			t.Fatal(err)
		}
		_, err = client.OidcDiscover(context.Background())
		return err
	}
	// Never compared with the base URL (§12.3 rule 6).
	if err := discover(); err != nil {
		t.Errorf("unconfigured: %v", err)
	}
	if err := discover(WithOidcIssuer("https://public.example.test")); err != nil {
		t.Errorf("the configured issuer: %v", err)
	}
	var auth *AuthError
	if err := discover(WithOidcIssuer("https://iam.example.test")); !errors.As(err, &auth) {
		t.Errorf("another issuer: got %v, want an *AuthError", err)
	}
}

func TestCustomCAAddsToTheSystemRootsAndNoCallerDialerReplacesTLS(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(OidcConfiguration{Issuer: "x"})
	}))
	defer server.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	var dialled atomic.Bool
	transport := &http.Transport{DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
		dialled.Store(true)
		return nil, errors.New("the caller's dialer")
	}}
	client, err := NewClient(server.URL, "acme", WithCustomCA(ca), WithHTTPClient(&http.Client{Transport: transport}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.OidcDiscover(context.Background()); err != nil || dialled.Load() {
		t.Fatalf("err = %v, caller's dialer used = %v", err, dialled.Load())
	}
	alone := x509.NewCertPool()
	alone.AppendCertsFromPEM(ca)
	roots := client.httpc.Transport.(*http.Transport).TLSClientConfig.RootCAs
	if system, err := x509.SystemCertPool(); err == nil && !system.Equal(x509.NewCertPool()) && roots.Equal(alone) {
		t.Fatal("the custom CA replaced the system roots")
	}
}

func TestSessionStateDoesNotFollowASchemeDowngrade(t *testing.T) {
	client, err := NewClient("https://iam.example.test", "acme")
	if err != nil {
		t.Fatal(err)
	}
	client.session.csrfToken = "csrf-value"
	req, err := http.NewRequest(http.MethodPost, "http://iam.example.test/x", nil)
	if err != nil {
		t.Fatal(err)
	}
	client.decorateRequest(req)
	if req.Header.Get("X-CSRF-Token") != "" {
		t.Fatal("the CSRF token was sent over http")
	}
}
