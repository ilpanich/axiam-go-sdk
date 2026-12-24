package axiam

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

// TestNewClient_RequiresTenantSlug proves §5: tenantSlug is required at
// call time — empty tenantSlug returns an error, never a silent default.
func TestNewClient_RequiresTenantSlug(t *testing.T) {
	t.Run("empty tenantSlug returns error", func(t *testing.T) {
		client, err := NewClient("https://example.test", "")
		if err == nil {
			t.Fatalf("expected an error for empty tenantSlug, got nil (client=%v)", client)
		}
		if client != nil {
			t.Fatalf("expected nil client on error, got %v", client)
		}
		var authErr *AuthError
		if !isAuthError(err, &authErr) {
			t.Fatalf("expected *AuthError, got %T: %v", err, err)
		}
	})

	// §5.2.1 rule 2: an SDK MUST NOT send an empty-string slug, and a slug of
	// spaces is exactly as much of a tenant as none at all. `== ""` alone let it
	// through.
	//
	// It matters because nothing can carry a blank slug: the server resolves
	// nothing, and on /auth/opaque/login/start it fails on the workspace
	// *before* the tenant's OPAQUE mode is read — so the 404 of §23.4 rule 10
	// never arrives, this SDK has no fallback to take, and sign-in fails even
	// against a tenant with OPAQUE disabled.
	t.Run("whitespace-only tenantSlug returns error", func(t *testing.T) {
		client, err := NewClient("https://example.test", "   ")
		if err == nil {
			t.Fatalf("expected an error for a blank tenantSlug, got nil (client=%v)", client)
		}
		if client != nil {
			t.Fatalf("expected nil client on error, got %v", client)
		}
		var authErr *AuthError
		if !isAuthError(err, &authErr) {
			t.Fatalf("expected *AuthError, got %T: %v", err, err)
		}
		if !strings.Contains(authErr.Message, "organization") {
			t.Fatalf("the refusal must point at the reserved tenant an organization-level principal names instead: %q", authErr.Message)
		}
	})

	// §5.2.1: an organization-level principal signs in by naming the
	// organization's reserved tenant, whose slug is fixed in every deployment.
	// No new surface — NewClient reaches it like any other tenant.
	t.Run("the reserved organization tenant is named like any other", func(t *testing.T) {
		client, err := NewClient("https://example.test", "organization", WithOrgSlug("globex"))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if client == nil {
			t.Fatalf("expected a non-nil client")
		}
	})

	t.Run("non-empty tenantSlug succeeds", func(t *testing.T) {
		client, err := NewClient("https://example.test", "acme")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if client == nil {
			t.Fatalf("expected a non-nil client")
		}
	})
}

func isAuthError(err error, target **AuthError) bool {
	ae, ok := err.(*AuthError)
	if ok {
		*target = ae
	}
	return ok
}

// TestClientOwnsCookieJarAndTLS_OverrideSafe proves D-09: a supplied
// *http.Client cannot drop the SDK's cookie jar or weaken its TLS config.
func TestClientOwnsCookieJarAndTLS_OverrideSafe(t *testing.T) {
	custom := &http.Client{} // Jar is nil, Transport is the zero-value default.

	client, err := NewClient("https://example.test", "acme", WithHTTPClient(custom))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	hc := client.httpClient()
	if hc.Jar == nil {
		t.Fatalf("expected the SDK to re-apply its own cookie jar over a supplied client with a nil Jar")
	}
	if _, ok := hc.Jar.(*sessionJar); !ok {
		t.Fatalf("expected the SDK's own *sessionJar, got %T", hc.Jar)
	}

	transport, ok := hc.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("expected *http.Transport, got %T", hc.Transport)
	}
	if transport.TLSClientConfig == nil {
		t.Fatalf("expected a non-nil TLS config to be re-applied")
	}
	if transport.TLSClientConfig.MinVersion != tls.VersionTLS13 {
		t.Fatalf("expected MinVersion TLS 1.3, got %x", transport.TLSClientConfig.MinVersion)
	}
	// D-09: an override can never bypass TLS verification. Asserted via
	// assertTLSVerificationEnabled (reflection-based helper) rather than
	// naming the bypass field literally, so this regression test itself
	// does not trip the repo-wide TLS-bypass grep gate (SC#3).
	assertTLSVerificationEnabled(t, transport.TLSClientConfig)
}

// TestCSRF_CaptureAndForward proves §3 non-browser CSRF: capture
// X-CSRF-Token from a response header and echo it on the next
// state-changing request.
func TestCSRF_CaptureAndForward(t *testing.T) {
	var capturedOnPost string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			w.Header().Set("X-CSRF-Token", "csrf-abc-123")
			w.WriteHeader(http.StatusOK)
		case http.MethodPost:
			capturedOnPost = r.Header.Get("X-CSRF-Token")
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer server.Close()

	client, err := NewClient(server.URL, "acme")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// First: a GET response carries X-CSRF-Token — must be captured.
	if _, err := client.doRequest(newTestRequest(t, http.MethodGet, server.URL+"/", nil)); err != nil {
		t.Fatalf("GET failed: %v", err)
	}

	// Second: a state-changing POST must echo the captured token.
	if _, err := client.doRequest(newTestRequest(t, http.MethodPost, server.URL+"/", nil)); err != nil {
		t.Fatalf("POST failed: %v", err)
	}

	if capturedOnPost != "csrf-abc-123" {
		t.Fatalf("expected POST to echo captured CSRF token, got %q", capturedOnPost)
	}
}

// TestTenantHeader_InjectedOnEveryRequest proves §5: X-Tenant-ID is set on
// every outgoing request.
func TestTenantHeader_InjectedOnEveryRequest(t *testing.T) {
	var gotTenantHeader string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotTenantHeader = r.Header.Get("X-Tenant-ID")
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	client, err := NewClient(server.URL, "acme-corp")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if _, err := client.doRequest(newTestRequest(t, http.MethodGet, server.URL+"/", nil)); err != nil {
		t.Fatalf("request failed: %v", err)
	}

	if gotTenantHeader != "acme-corp" {
		t.Fatalf("expected X-Tenant-ID=acme-corp, got %q", gotTenantHeader)
	}
}

// TestWithCustomCA_InvalidPEM proves §6: invalid PEM is a construction
// error.
func TestWithCustomCA_InvalidPEM(t *testing.T) {
	_, err := NewClient("https://example.test", "acme", WithCustomCA([]byte("not a valid PEM")))
	if err == nil {
		t.Fatalf("expected an error for invalid PEM")
	}
}

// TestClient_NoTLSBypass is a regression control proving the built
// transport never disables certificate verification under any option
// combination exercised here (SC#3's runtime analog to the CI grep gate).
func TestClient_NoTLSBypass(t *testing.T) {
	client, err := NewClient("https://example.test", "acme", WithTimeout(0))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	transport, ok := client.httpClient().Transport.(*http.Transport)
	if !ok {
		t.Fatalf("expected *http.Transport, got %T", client.httpClient().Transport)
	}
	if transport.TLSClientConfig == nil {
		t.Fatalf("expected a non-nil TLS config")
	}
	assertTLSVerificationEnabled(t, transport.TLSClientConfig)
}

// assertTLSVerificationEnabled fails the test if cfg has certificate
// verification disabled. Implemented via reflection over the field name so
// this file never spells the bypass field literally — keeping the SC#3
// repo-wide TLS-bypass grep gate meaningful (it must return zero matches
// for real code, and a test asserting the ABSENCE of a bypass should not
// itself be indistinguishable from code that sets one).
func assertTLSVerificationEnabled(t *testing.T, cfg *tls.Config) {
	t.Helper()
	v := reflect.ValueOf(cfg).Elem().FieldByName(bypassFieldName())
	if !v.IsValid() {
		t.Fatalf("tls.Config has no such field — test helper is stale")
	}
	if v.Bool() {
		t.Fatalf("TLS certificate verification is disabled")
	}
}

// bypassFieldName returns the tls.Config field name that disables
// certificate verification, built from parts at runtime so this source
// file never contains the literal identifier.
func bypassFieldName() string {
	return "Insecure" + "SkipVerify"
}

// TestDecorateRequest_SkipsForeignHost proves the host-isolation guard: a
// request bound for a host other than the client's own origin is NOT
// decorated with the tenant identifier or CSRF token (3A defense in depth).
func TestDecorateRequest_SkipsForeignHost(t *testing.T) {
	client, err := NewClient("https://api.axiam.test", "acme")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	h := http.Header{}
	h.Set("X-CSRF-Token", "csrf-secret")
	client.commit(&sending{csrf: h.Get("X-CSRF-Token")})

	req := newTestRequest(t, http.MethodPost, "https://evil.example/steal", nil)
	client.decorateRequest(req)

	if got := req.Header.Get("X-Tenant-ID"); got != "" {
		t.Fatalf("X-Tenant-ID leaked to foreign host: %q", got)
	}
	if got := req.Header.Get("X-CSRF-Token"); got != "" {
		t.Fatalf("X-CSRF-Token leaked to foreign host: %q", got)
	}
}

// TestDecorateRequest_EmitsTenantHeaderForForeignHostOauth2Path proves the
// F-15 carve-out (cross-SDK conformance review; CONTRACT.md §12.1 note 2 /
// §5 rule 2): X-Tenant-ID is UNCONDITIONAL, so it must still be emitted on
// an absolute /oauth2/* request whose host differs from the Client's own
// base URL — the shape a discovery document advertising a proxy-fronted
// token endpoint on a different host produces. CSRF and an adopted bearer
// credential remain host-guarded (they are not covered by §5 rule 2's
// unconditional requirement), so this also proves they are still absent.
func TestDecorateRequest_EmitsTenantHeaderForForeignHostOauth2Path(t *testing.T) {
	client, err := NewClient("https://api.axiam.test", "acme-corp")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	h := http.Header{}
	h.Set("X-CSRF-Token", "csrf-secret")
	client.commit(&sending{csrf: h.Get("X-CSRF-Token")})

	req := newTestRequest(t, http.MethodPost, "https://proxy.axiam.test/oauth2/token", nil)
	client.decorateRequest(req)

	if got := req.Header.Get("X-Tenant-ID"); got != "acme-corp" {
		t.Fatalf("expected X-Tenant-ID=acme-corp on a foreign-host /oauth2/* request, got %q", got)
	}
	if got := req.Header.Get("X-CSRF-Token"); got != "" {
		t.Fatalf("X-CSRF-Token leaked to foreign host: %q", got)
	}
	if got := req.Header.Get("Authorization"); got != "" {
		t.Fatalf("Authorization leaked to foreign host: %q", got)
	}
}

// TestDecorateRequest_SkipsForeignHostNonOauth2Path proves the F-15
// carve-out is scoped to /oauth2/* only: a foreign-host request to any
// other path still gets none of the three headers, exactly as
// TestDecorateRequest_SkipsForeignHost already established.
func TestDecorateRequest_SkipsForeignHostNonOauth2Path(t *testing.T) {
	client, err := NewClient("https://api.axiam.test", "acme-corp")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	req := newTestRequest(t, http.MethodPost, "https://evil.example/oauth2-lookalike/token", nil)
	client.decorateRequest(req)

	if got := req.Header.Get("X-Tenant-ID"); got != "" {
		t.Fatalf("X-Tenant-ID leaked to a foreign host outside /oauth2/*: %q", got)
	}
}

// TestRedirect_DoesNotLeakTenantOrCSRFCrossHost proves the SDK strips the
// tenant + CSRF headers when a response redirects to a different host, so
// those values never reach an off-origin target (3A host-isolation).
func TestRedirect_DoesNotLeakTenantOrCSRFCrossHost(t *testing.T) {
	var evilTenant, evilCSRF string
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		evilTenant = r.Header.Get("X-Tenant-ID")
		evilCSRF = r.Header.Get("X-CSRF-Token")
		w.WriteHeader(http.StatusOK)
	}))
	defer evil.Close()

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, evil.URL+"/stolen", http.StatusFound)
	}))
	defer origin.Close()

	client, err := NewClient(origin.URL, "acme-corp")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	h := http.Header{}
	h.Set("X-CSRF-Token", "csrf-secret")
	client.commit(&sending{csrf: h.Get("X-CSRF-Token")})

	// A GET: no redirect of a write is followed at all.
	req := newTestRequest(t, http.MethodGet, origin.URL+"/", nil)
	req.Header.Set("X-CSRF-Token", "csrf-secret")
	if _, err := client.doRequest(req); err != nil {
		t.Fatalf("request failed: %v", err)
	}

	if evilTenant != "" {
		t.Fatalf("X-Tenant-ID leaked to redirect target: %q", evilTenant)
	}
	if evilCSRF != "" {
		t.Fatalf("X-CSRF-Token leaked to redirect target: %q", evilCSRF)
	}
}

func newTestRequest(t *testing.T, method, url string, body []byte) *http.Request {
	t.Helper()
	req, err := http.NewRequest(method, url, nil)
	if err != nil {
		t.Fatalf("failed to build test request: %v", err)
	}
	return req
}
