package middleware

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	axiam "github.com/ilpanich/axiam-go-sdk"
)

// fakeOidcLoginClient is a minimal, in-memory OidcLoginClient double so
// these tests never need a live AXIAM server.
type fakeOidcLoginClient struct {
	discoverErr error
	beginErr    error
	exchangeErr error
	tokens      axiam.OidcTokenSet

	beginParams   axiam.OidcBeginParams
	exchangeCalls int

	exchangeParams axiam.OidcExchangeParams
}

func (f *fakeOidcLoginClient) OidcDiscover(ctx context.Context) (axiam.OidcConfiguration, error) {
	if f.discoverErr != nil {
		return axiam.OidcConfiguration{}, f.discoverErr
	}
	return axiam.OidcConfiguration{AuthorizationEndpoint: "https://idp.test/oauth2/authorize"}, nil
}

func (f *fakeOidcLoginClient) OidcBegin(configuration axiam.OidcConfiguration, params axiam.OidcBeginParams) (axiam.AuthorizationRequest, error) {
	f.beginParams = params
	if f.beginErr != nil {
		return axiam.AuthorizationRequest{}, f.beginErr
	}
	return axiam.AuthorizationRequest{
		URL:          "https://idp.test/oauth2/authorize?state=abc",
		State:        "state-value",
		Nonce:        "nonce-value",
		CodeVerifier: axiam.Sensitive("verifier-value"),
	}, nil
}

func (f *fakeOidcLoginClient) OidcExchange(ctx context.Context, params axiam.OidcExchangeParams) (axiam.OidcTokenSet, error) {
	f.exchangeCalls++
	f.exchangeParams = params
	if f.exchangeErr != nil {
		return axiam.OidcTokenSet{}, f.exchangeErr
	}
	return f.tokens, nil
}

var _ OidcLoginClient = (*fakeOidcLoginClient)(nil)

// testBindingValue is the binding-cookie value the tests present; the
// digest of it is what a stored entry carries (CONTRACT.md §12.8 rule 1).
const testBindingValue = "binding-cookie-value-for-tests-0123456789"

func testDigest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

// saveBound stores entry with the digest of testBindingValue, as the login
// route would have, and returns the cookie the same browser then presents.
func saveBound(t *testing.T, store axiam.OidcStateStore, entry axiam.OidcStateEntry) *http.Cookie {
	t.Helper()
	entry.BindingDigest = testDigest(testBindingValue)
	if err := store.Save(entry); err != nil {
		t.Fatalf("save: %v", err)
	}
	return &http.Cookie{Name: "__Host-axiam_oidc_bind", Value: testBindingValue}
}

// clearsBindingCookie reports whether the response carries a Set-Cookie
// clearing name with the attributes of §12.8 rule 1d.
func clearsBindingCookie(rec *httptest.ResponseRecorder, name string) bool {
	for _, c := range rec.Result().Cookies() {
		if c.Name == name && c.Value == "" && c.MaxAge < 0 && c.Path == "/" && c.HttpOnly {
			return true
		}
	}
	return false
}

// TestOidcLoginHandler_RedirectsAndSavesState proves step 1: the handler
// redirects to the authorization URL and parks state/nonce/code_verifier in
// the store, capturing ?return_to=.
func TestOidcLoginHandler_RedirectsAndSavesState(t *testing.T) {
	client := &fakeOidcLoginClient{}
	store := axiam.NewMemoryOidcStateStore(0)

	handler := OidcLoginHandler(OidcLoginOptions{
		Client:      client,
		Store:       store,
		RedirectURI: "https://app.test/callback",
		Scope:       "profile",
	})

	req := httptest.NewRequest(http.MethodGet, "/login?return_to=/dashboard", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusFound)
	}
	loc := rec.Header().Get("Location")
	if loc != "https://idp.test/oauth2/authorize?state=abc" {
		t.Fatalf("Location = %q", loc)
	}
	if client.beginParams.RedirectURI != "https://app.test/callback" || client.beginParams.Scope != "profile" {
		t.Fatalf("unexpected OidcBegin params: %+v", client.beginParams)
	}

	entry, ok := store.Consume("state-value")
	if !ok {
		t.Fatal("expected the state to have been saved")
	}
	if entry.Nonce != "nonce-value" || entry.CodeVerifier.String() != "[SENSITIVE]" {
		t.Fatalf("unexpected entry: %+v", entry)
	}
	if entry.ReturnTo != "/dashboard" {
		t.Fatalf("ReturnTo = %q, want /dashboard", entry.ReturnTo)
	}
}

// TestOidcLoginHandler_DiscoveryFailureIs503 proves a network-level failure
// to start the flow surfaces as 503 oidc_unavailable.
func TestOidcLoginHandler_DiscoveryFailureIs503(t *testing.T) {
	client := &fakeOidcLoginClient{discoverErr: &axiam.NetworkError{Message: "unreachable"}}
	handler := OidcLoginHandler(OidcLoginOptions{Client: client, Store: axiam.NewMemoryOidcStateStore(0), RedirectURI: "https://app.test/callback"})

	req := httptest.NewRequest(http.MethodGet, "/login", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusServiceUnavailable)
	}
	var body errorBody
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if body.Error != "oidc_unavailable" {
		t.Fatalf("error code = %q, want oidc_unavailable", body.Error)
	}
}

// TestOidcCallbackHandler_HappyPathRedirectsToReturnTo proves step 2: a
// valid callback exchanges the code and redirects to the ReturnTo captured
// at login time.
func TestOidcCallbackHandler_HappyPathRedirectsToReturnTo(t *testing.T) {
	store := axiam.NewMemoryOidcStateStore(0)
	cookie := saveBound(t, store, axiam.OidcStateEntry{
		State: "state-value", Nonce: "nonce-value",
		CodeVerifier: axiam.Sensitive("verifier"), RedirectURI: "https://app.test/callback",
		ReturnTo: "/dashboard",
	})
	client := &fakeOidcLoginClient{tokens: axiam.OidcTokenSet{AccessToken: axiam.Sensitive("access-tok"), ExpiresIn: 900}}

	var onSuccessCalled bool
	handler := OidcCallbackHandler(OidcLoginOptions{
		Client: client, Store: store, RedirectURI: "https://app.test/callback",
		OnSuccess: func(w http.ResponseWriter, r *http.Request, tokens axiam.OidcTokenSet, entry axiam.OidcStateEntry) {
			onSuccessCalled = true
			if entry.ReturnTo != "/dashboard" {
				t.Fatalf("OnSuccess entry.ReturnTo = %q", entry.ReturnTo)
			}
		},
	})

	req := httptest.NewRequest(http.MethodGet, "/callback?state=state-value&code=auth-code", nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want %d, body=%s", rec.Code, http.StatusFound, rec.Body.String())
	}
	if rec.Header().Get("Location") != "/dashboard" {
		t.Fatalf("Location = %q", rec.Header().Get("Location"))
	}
	if !onSuccessCalled {
		t.Fatal("expected OnSuccess to be called")
	}

	// Single-use: replaying the same callback must now fail.
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, req)
	if rec2.Code != http.StatusUnauthorized {
		t.Fatalf("replayed callback status = %d, want 401", rec2.Code)
	}
}

// TestOidcCallbackHandler_NoRedirectConfiguredReturnsJSON proves the
// no-destination fallback: a 200 JSON summary with no token material.
func TestOidcCallbackHandler_NoRedirectConfiguredReturnsJSON(t *testing.T) {
	store := axiam.NewMemoryOidcStateStore(0)
	cookie := saveBound(t, store, axiam.OidcStateEntry{State: "s", Nonce: "n", RedirectURI: "https://app.test/callback"})
	claims := &axiam.IDTokenClaims{Sub: "user-42"}
	client := &fakeOidcLoginClient{tokens: axiam.OidcTokenSet{AccessToken: axiam.Sensitive("tok"), ExpiresIn: 900, IDClaims: claims}}

	handler := OidcCallbackHandler(OidcLoginOptions{Client: client, Store: store, RedirectURI: "https://app.test/callback"})
	req := httptest.NewRequest(http.MethodGet, "/callback?state=s&code=c", nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200, body=%s", rec.Code, rec.Body.String())
	}
	var body map[string]any
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if body["authenticated"] != true {
		t.Fatalf("expected authenticated=true, got %v", body)
	}
	if body["sub"] != "user-42" {
		t.Fatalf("expected sub=user-42, got %v", body)
	}
	if _, hasAccessToken := body["access_token"]; hasAccessToken {
		t.Fatalf("response body must not carry token material: %s", rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "tok\"") {
		t.Fatalf("response body appears to leak the raw access token value: %s", rec.Body.String())
	}
}

// TestOidcCallbackHandler_IdpError proves an `error=` query parameter from
// the IdP maps to 401 authentication_failed without ever consuming state.
func TestOidcCallbackHandler_IdpError(t *testing.T) {
	client := &fakeOidcLoginClient{}
	store := axiam.NewMemoryOidcStateStore(0)
	handler := OidcCallbackHandler(OidcLoginOptions{Client: client, Store: store, RedirectURI: "https://app.test/callback"})

	req := httptest.NewRequest(http.MethodGet, "/callback?"+url.Values{
		"error":             {"access_denied"},
		"error_description": {"user cancelled"},
	}.Encode(), nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
}

// TestOidcCallbackHandler_MissingStateOrCodeIs400 proves a malformed
// callback (missing state or code) is 400 invalid_request.
func TestOidcCallbackHandler_MissingStateOrCodeIs400(t *testing.T) {
	client := &fakeOidcLoginClient{}
	store := axiam.NewMemoryOidcStateStore(0)
	handler := OidcCallbackHandler(OidcLoginOptions{Client: client, Store: store, RedirectURI: "https://app.test/callback"})

	req := httptest.NewRequest(http.MethodGet, "/callback?code=only-code", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
}

// TestOidcCallbackHandler_UnknownStateIs401 proves an unknown/expired/
// already-used state maps to 401, indistinguishable from other causes.
func TestOidcCallbackHandler_UnknownStateIs401(t *testing.T) {
	client := &fakeOidcLoginClient{}
	store := axiam.NewMemoryOidcStateStore(0)
	handler := OidcCallbackHandler(OidcLoginOptions{Client: client, Store: store, RedirectURI: "https://app.test/callback"})

	req := httptest.NewRequest(http.MethodGet, "/callback?state=never-saved&code=c", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
}

// TestOidcCallbackHandler_ExchangeNetworkErrorIs503 proves a NetworkError
// from OidcExchange maps to 503 oidc_unavailable rather than 401.
func TestOidcCallbackHandler_ExchangeNetworkErrorIs503(t *testing.T) {
	store := axiam.NewMemoryOidcStateStore(0)
	cookie := saveBound(t, store, axiam.OidcStateEntry{State: "s", Nonce: "n", RedirectURI: "https://app.test/callback"})
	client := &fakeOidcLoginClient{exchangeErr: &axiam.NetworkError{Message: "token endpoint unreachable"}}
	handler := OidcCallbackHandler(OidcLoginOptions{Client: client, Store: store, RedirectURI: "https://app.test/callback"})

	req := httptest.NewRequest(http.MethodGet, "/callback?state=s&code=c", nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
}

// TestOidcCallbackHandler_ExchangeAuthErrorIs401 proves an *AuthError
// (including an ID-token failure reason) from OidcExchange maps to 401.
func TestOidcCallbackHandler_ExchangeAuthErrorIs401(t *testing.T) {
	store := axiam.NewMemoryOidcStateStore(0)
	cookie := saveBound(t, store, axiam.OidcStateEntry{State: "s", Nonce: "n", RedirectURI: "https://app.test/callback"})
	client := &fakeOidcLoginClient{exchangeErr: &axiam.AuthError{Message: "id_token validation failed (nonce_mismatch): ...", Reason: "nonce_mismatch"}}
	handler := OidcCallbackHandler(OidcLoginOptions{Client: client, Store: store, RedirectURI: "https://app.test/callback"})

	req := httptest.NewRequest(http.MethodGet, "/callback?state=s&code=c", nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
	var body errorBody
	_ = json.NewDecoder(rec.Body).Decode(&body)
	if body.Error != "authentication_failed" {
		t.Fatalf("error code = %q", body.Error)
	}
}

// TestOidcCallbackHandler_SuccessRedirectOverridesReturnTo proves an
// explicitly configured SuccessRedirect wins over the captured ReturnTo.
func TestOidcCallbackHandler_SuccessRedirectOverridesReturnTo(t *testing.T) {
	store := axiam.NewMemoryOidcStateStore(0)
	cookie := saveBound(t, store, axiam.OidcStateEntry{State: "s", Nonce: "n", RedirectURI: "https://app.test/callback", ReturnTo: "/from-login"})
	client := &fakeOidcLoginClient{tokens: axiam.OidcTokenSet{AccessToken: axiam.Sensitive("tok"), ExpiresIn: 900}}
	handler := OidcCallbackHandler(OidcLoginOptions{
		Client: client, Store: store, RedirectURI: "https://app.test/callback",
		SuccessRedirect: "/fixed-destination",
	})

	req := httptest.NewRequest(http.MethodGet, "/callback?state=s&code=c", nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Header().Get("Location") != "/fixed-destination" {
		t.Fatalf("Location = %q, want the configured SuccessRedirect", rec.Header().Get("Location"))
	}
}

// failingOidcStateStore always fails Save, to exercise OidcLoginHandler's
// store-failure branch.
type failingOidcStateStore struct{}

func (failingOidcStateStore) Save(axiam.OidcStateEntry) error { return errors.New("store unavailable") }
func (failingOidcStateStore) Consume(string) (axiam.OidcStateEntry, bool) {
	return axiam.OidcStateEntry{}, false
}

var _ axiam.OidcStateStore = failingOidcStateStore{}

// TestOidcLoginHandler_BeginFailureIs503 proves an OidcBegin failure (e.g.
// a caller-supplied ExtraParams programming error surfacing here) is also
// mapped to 503 oidc_unavailable, with a logger attached to exercise the
// logged-warning path too.
func TestOidcLoginHandler_BeginFailureIs503(t *testing.T) {
	client := &fakeOidcLoginClient{beginErr: errors.New("boom")}
	logger := slog.New(slog.NewTextHandler(discardWriter{}, nil))
	handler := OidcLoginHandler(OidcLoginOptions{Client: client, Store: axiam.NewMemoryOidcStateStore(0), RedirectURI: "https://app.test/callback", Logger: logger})

	req := httptest.NewRequest(http.MethodGet, "/login", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
}

// TestOidcLoginHandler_StoreSaveFailureIs503 proves a state-store Save
// failure is mapped to 503 oidc_unavailable.
func TestOidcLoginHandler_StoreSaveFailureIs503(t *testing.T) {
	client := &fakeOidcLoginClient{}
	handler := OidcLoginHandler(OidcLoginOptions{Client: client, Store: failingOidcStateStore{}, RedirectURI: "https://app.test/callback"})

	req := httptest.NewRequest(http.MethodGet, "/login", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
}

// TestOidcCallbackHandler_LoggerReceivesDebugEvents exercises the
// logger-non-nil branch of logOidcDebug/writeOidcError through a realistic
// failure (IdP error callback).
func TestOidcCallbackHandler_LoggerReceivesDebugEvents(t *testing.T) {
	client := &fakeOidcLoginClient{}
	store := axiam.NewMemoryOidcStateStore(0)
	logger := slog.New(slog.NewTextHandler(discardWriter{}, &slog.HandlerOptions{Level: slog.LevelDebug}))
	handler := OidcCallbackHandler(OidcLoginOptions{Client: client, Store: store, RedirectURI: "https://app.test/callback", Logger: logger})

	req := httptest.NewRequest(http.MethodGet, "/callback?error=access_denied&error_description=nope", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
}

// discardWriter is an io.Writer that discards everything written to it —
// used to give slog a real handler without printing test noise.
type discardWriter struct{}

func (discardWriter) Write(p []byte) (int, error) { return len(p), nil }

// ---- CONTRACT.md §12.8 rule 1 / rule 4: browser binding (C4) ----------------

type bindingHarness struct {
	client  *fakeOidcLoginClient
	store   *axiam.MemoryOidcStateStore
	handler http.Handler
	success int
	gotReq  *http.Request
}

func newBindingHarness(redirectURI string) *bindingHarness {
	h := &bindingHarness{
		client: &fakeOidcLoginClient{tokens: axiam.OidcTokenSet{AccessToken: axiam.Sensitive("tok"), ExpiresIn: 900}},
		store:  axiam.NewMemoryOidcStateStore(0),
	}
	h.handler = OidcCallbackHandler(OidcLoginOptions{
		Client: h.client, Store: h.store, RedirectURI: redirectURI,
		OnSuccess: func(w http.ResponseWriter, r *http.Request, _ axiam.OidcTokenSet, _ axiam.OidcStateEntry) {
			h.success++
			h.gotReq = r
		},
	})
	return h
}

func (h *bindingHarness) callback(cookie *http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/callback?state=state-value&code=c", nil)
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	h.handler.ServeHTTP(rec, req)
	return rec
}

func (h *bindingHarness) assertRefused(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401, body=%s", rec.Code, rec.Body.String())
	}
	if h.client.exchangeCalls != 0 {
		t.Fatalf("exchange calls = %d, want 0", h.client.exchangeCalls)
	}
	if h.success != 0 {
		t.Fatal("OnSuccess must not run on a refused callback")
	}
	if !clearsBindingCookie(rec, "__Host-axiam_oidc_bind") {
		t.Fatalf("401 must clear the binding cookie, Set-Cookie=%v", rec.Header().Values("Set-Cookie"))
	}
}

func TestOidcCallback_NoBindingCookieIs401(t *testing.T) {
	h := newBindingHarness("https://app.test/callback")
	saveBound(t, h.store, axiam.OidcStateEntry{State: "state-value", Nonce: "n", RedirectURI: "https://app.test/callback"})
	h.assertRefused(t, h.callback(nil))
}

func TestOidcCallback_WrongBindingCookieIs401(t *testing.T) {
	h := newBindingHarness("https://app.test/callback")
	saveBound(t, h.store, axiam.OidcStateEntry{State: "state-value", Nonce: "n", RedirectURI: "https://app.test/callback"})
	h.assertRefused(t, h.callback(&http.Cookie{Name: "__Host-axiam_oidc_bind", Value: "another-logins-value"}))
}

func TestOidcCallback_FallbackNameIgnoredOnHTTPS(t *testing.T) {
	h := newBindingHarness("https://app.test/callback")
	saveBound(t, h.store, axiam.OidcStateEntry{State: "state-value", Nonce: "n", RedirectURI: "https://app.test/callback"})
	h.assertRefused(t, h.callback(&http.Cookie{Name: "axiam_oidc_bind", Value: testBindingValue}))
}

func TestOidcCallback_EntryWithoutDigestIs401(t *testing.T) {
	h := newBindingHarness("https://app.test/callback")
	_ = h.store.Save(axiam.OidcStateEntry{State: "state-value", Nonce: "n", RedirectURI: "https://app.test/callback"})
	h.assertRefused(t, h.callback(&http.Cookie{Name: "__Host-axiam_oidc_bind", Value: testBindingValue}))
}

func TestOidcCallback_RefusalConsumesTheEntry(t *testing.T) {
	h := newBindingHarness("https://app.test/callback")
	cookie := saveBound(t, h.store, axiam.OidcStateEntry{State: "state-value", Nonce: "n", RedirectURI: "https://app.test/callback"})
	h.assertRefused(t, h.callback(nil))
	// The state is spent: the right browser cannot now finish the login.
	rec := h.callback(cookie)
	if rec.Code != http.StatusUnauthorized || h.client.exchangeCalls != 0 || h.success != 0 {
		t.Fatalf("second callback: status=%d exchanges=%d success=%d", rec.Code, h.client.exchangeCalls, h.success)
	}
}

func TestOidcCallback_RefusalBodyIsUniform(t *testing.T) {
	h := newBindingHarness("https://app.test/callback")
	saveBound(t, h.store, axiam.OidcStateEntry{State: "state-value", Nonce: "n", RedirectURI: "https://app.test/callback"})
	bound := h.callback(nil)
	unknown := httptest.NewRecorder()
	h.handler.ServeHTTP(unknown, httptest.NewRequest(http.MethodGet, "/callback?state=never-saved&code=c", nil))
	if bound.Code != unknown.Code || bound.Body.String() != unknown.Body.String() {
		t.Fatalf("binding refusal %d %q differs from unknown-state refusal %d %q",
			bound.Code, bound.Body.String(), unknown.Code, unknown.Body.String())
	}
}

func TestOidcCallback_SameBrowserSucceedsAndClearsCookie(t *testing.T) {
	h := newBindingHarness("https://app.test/callback")
	cookie := saveBound(t, h.store, axiam.OidcStateEntry{State: "state-value", Nonce: "n", RedirectURI: "https://app.test/callback"})
	rec := h.callback(cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200, body=%s", rec.Code, rec.Body.String())
	}
	if h.client.exchangeCalls != 1 || h.success != 1 || h.gotReq == nil {
		t.Fatalf("exchanges=%d success=%d req=%v", h.client.exchangeCalls, h.success, h.gotReq)
	}
	if !clearsBindingCookie(rec, "__Host-axiam_oidc_bind") {
		t.Fatalf("success must clear the binding cookie, Set-Cookie=%v", rec.Header().Values("Set-Cookie"))
	}
}

func TestOidcCallback_LoopbackUsesFallbackName(t *testing.T) {
	const redirect = "http://localhost:8081/auth/callback"
	h := newBindingHarness(redirect)
	saveBound(t, h.store, axiam.OidcStateEntry{State: "state-value", Nonce: "n", RedirectURI: redirect})
	// The __Host- name is not read on a loopback redirect_uri.
	rec := h.callback(&http.Cookie{Name: "__Host-axiam_oidc_bind", Value: testBindingValue})
	if rec.Code != http.StatusUnauthorized || h.client.exchangeCalls != 0 {
		t.Fatalf("status=%d exchanges=%d", rec.Code, h.client.exchangeCalls)
	}
	h2 := newBindingHarness(redirect)
	saveBound(t, h2.store, axiam.OidcStateEntry{State: "state-value", Nonce: "n", RedirectURI: redirect})
	rec = h2.callback(&http.Cookie{Name: "axiam_oidc_bind", Value: testBindingValue})
	if rec.Code != http.StatusOK || h2.success != 1 {
		t.Fatalf("status=%d success=%d", rec.Code, h2.success)
	}
	if !clearsBindingCookie(rec, "axiam_oidc_bind") {
		t.Fatalf("loopback success must clear axiam_oidc_bind, Set-Cookie=%v", rec.Header().Values("Set-Cookie"))
	}
}

func TestOidcLoginHandler_SetsBindingCookieAndDigest(t *testing.T) {
	login := func(redirect string) (*httptest.ResponseRecorder, axiam.OidcStateEntry) {
		store := axiam.NewMemoryOidcStateStore(0)
		h := OidcLoginHandler(OidcLoginOptions{Client: &fakeOidcLoginClient{}, Store: store, RedirectURI: redirect})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/login", nil))
		entry, _ := store.Consume("state-value")
		return rec, entry
	}

	rec, entry := login("https://app.test/callback")
	var c *http.Cookie
	for _, got := range rec.Result().Cookies() {
		if got.Name == "__Host-axiam_oidc_bind" {
			c = got
		}
	}
	if c == nil {
		t.Fatalf("login did not set __Host-axiam_oidc_bind, Set-Cookie=%v", rec.Header().Values("Set-Cookie"))
	}
	if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode || c.Path != "/" || c.Domain != "" {
		t.Fatalf("unexpected cookie attributes: %+v", c)
	}
	if c.MaxAge <= 0 || c.MaxAge > 600 {
		t.Fatalf("Max-Age = %d, want 1..600", c.MaxAge)
	}
	if len(c.Value) != 43 {
		t.Fatalf("cookie value length = %d, want 43 (32 bytes base64url, no padding)", len(c.Value))
	}
	if entry.BindingDigest != testDigest(c.Value) {
		t.Fatalf("entry digest %q does not match SHA-256 of the cookie value", entry.BindingDigest)
	}

	rec2, _ := login("https://app.test/callback")
	for _, got := range rec2.Result().Cookies() {
		if got.Name == "__Host-axiam_oidc_bind" && got.Value == c.Value {
			t.Fatal("a new login must draw a new cookie value")
		}
	}

	for _, redirect := range []string{"http://localhost:8081/cb", "http://127.0.0.1:8081/cb", "http://[::1]:8081/cb"} {
		rec3, entry3 := login(redirect)
		var lc *http.Cookie
		for _, got := range rec3.Result().Cookies() {
			if got.Name == "axiam_oidc_bind" {
				lc = got
			}
		}
		if lc == nil || lc.Secure || !lc.HttpOnly || lc.SameSite != http.SameSiteLaxMode || lc.Path != "/" {
			t.Fatalf("%s: unexpected loopback cookie %+v", redirect, lc)
		}
		if entry3.BindingDigest != testDigest(lc.Value) {
			t.Fatalf("%s: digest mismatch", redirect)
		}
	}

	// Plain HTTP to a non-loopback host never selects the fallback name.
	rec4, _ := login("http://app.test/cb")
	for _, got := range rec4.Result().Cookies() {
		if got.Name == "axiam_oidc_bind" {
			t.Fatal("fallback name selected off loopback")
		}
	}
}

// ---- CONTRACT.md §12.8 rule 3: return_to (C5) -------------------------------

// returnToLogin runs the login route with the given return_to and reports
// what the entry stored.
func returnToLogin(t *testing.T, opts OidcLoginOptions, returnTo string) string {
	t.Helper()
	store := axiam.NewMemoryOidcStateStore(0)
	opts.Client, opts.Store, opts.RedirectURI = &fakeOidcLoginClient{}, store, "https://app.test/callback"
	rec := httptest.NewRecorder()
	OidcLoginHandler(opts).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/login?return_to="+url.QueryEscape(returnTo), nil))
	if rec.Code != http.StatusFound {
		t.Fatalf("login status = %d", rec.Code)
	}
	entry, ok := store.Consume("state-value")
	if !ok {
		t.Fatal("entry not stored")
	}
	return entry.ReturnTo
}

// returnToCallback stores returnTo directly on a bound entry (as a custom
// store or older glue might have) and runs the callback.
func returnToCallback(t *testing.T, opts OidcLoginOptions, returnTo string) *httptest.ResponseRecorder {
	t.Helper()
	store := axiam.NewMemoryOidcStateStore(0)
	cookie := saveBound(t, store, axiam.OidcStateEntry{
		State: "s", Nonce: "n", RedirectURI: "https://app.test/callback", ReturnTo: returnTo,
	})
	opts.Client = &fakeOidcLoginClient{tokens: axiam.OidcTokenSet{AccessToken: axiam.Sensitive("tok"), ExpiresIn: 900}}
	opts.Store, opts.RedirectURI = store, "https://app.test/callback"
	req := httptest.NewRequest(http.MethodGet, "/callback?state=s&code=c", nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	OidcCallbackHandler(opts).ServeHTTP(rec, req)
	return rec
}

var refusedReturnTo = []string{
	"https://evil.example/x",
	"//evil.example/x",
	"/\\evil.example",
	"/a\\b",
	"/a\rb",
	"/a\nb",
	"/a\x00b",
	"/a\x7fb",
	"relative/path",
	"javascript:alert(1)",
}

func TestOidcLoginHandler_DropsUnsafeReturnTo(t *testing.T) {
	for _, v := range refusedReturnTo {
		if got := returnToLogin(t, OidcLoginOptions{}, v); got != "" {
			t.Errorf("return_to %q stored as %q, want it dropped", v, got)
		}
	}
	if got := returnToLogin(t, OidcLoginOptions{}, "/dashboard?x=1"); got != "/dashboard?x=1" {
		t.Errorf("safe return_to stored as %q", got)
	}
}

func TestOidcCallbackHandler_DoesNotFollowUnsafeStoredReturnTo(t *testing.T) {
	for _, v := range refusedReturnTo {
		rec := returnToCallback(t, OidcLoginOptions{}, v)
		if rec.Code != http.StatusOK || rec.Header().Get("Location") != "" {
			t.Errorf("return_to %q: status=%d Location=%q, want the default 200 response", v, rec.Code, rec.Header().Get("Location"))
		}
		rec = returnToCallback(t, OidcLoginOptions{SuccessRedirect: "/home"}, v)
		if rec.Header().Get("Location") != "/home" {
			t.Errorf("return_to %q with SuccessRedirect: Location=%q, want /home", v, rec.Header().Get("Location"))
		}
	}
	rec := returnToCallback(t, OidcLoginOptions{}, "/dashboard?x=1")
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/dashboard?x=1" {
		t.Errorf("safe return_to: status=%d Location=%q", rec.Code, rec.Header().Get("Location"))
	}
}

func TestOidcReturnToAllowed_WidensOnlyRefusedValues(t *testing.T) {
	var asked []string
	allow := func(v string) bool {
		asked = append(asked, v)
		return v == "https://app.example/x"
	}
	opts := OidcLoginOptions{ReturnToAllowed: allow}

	if got := returnToLogin(t, opts, "https://app.example/x"); got != "https://app.example/x" {
		t.Errorf("allowed absolute stored as %q", got)
	}
	if got := returnToLogin(t, opts, "https://evil.example/x"); got != "" {
		t.Errorf("unlisted absolute stored as %q", got)
	}
	rec := returnToCallback(t, opts, "https://app.example/x")
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "https://app.example/x" {
		t.Errorf("allowed: status=%d Location=%q", rec.Code, rec.Header().Get("Location"))
	}
	rec = returnToCallback(t, opts, "https://evil.example/x")
	if rec.Header().Get("Location") != "" {
		t.Errorf("unlisted followed: Location=%q", rec.Header().Get("Location"))
	}

	// The predicate is consulted only for values the default rule refuses.
	asked = nil
	returnToLogin(t, opts, "/dashboard")
	returnToCallback(t, opts, "/dashboard")
	if len(asked) != 0 {
		t.Errorf("predicate consulted for a safe path: %v", asked)
	}

	// A predicate that panics accepts nothing.
	boom := OidcLoginOptions{ReturnToAllowed: func(string) bool { panic("boom") }}
	if got := returnToLogin(t, boom, "https://app.example/x"); got != "" {
		t.Errorf("panicking predicate accepted %q", got)
	}
}

// ---- review follow-ups: Max-Age, Cache-Control, predicate panic log ---------

func TestOidcLoginHandler_BindingMaxAgeAndNoStore(t *testing.T) {
	cases := []struct {
		name string
		in   time.Duration
		want int
	}{
		{"zero is default", 0, 600},
		{"shorter store ttl", 60 * time.Second, 60},
		{"above 600 clamps", 3600 * time.Second, 600},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := OidcLoginHandler(OidcLoginOptions{
				Client: &fakeOidcLoginClient{}, Store: axiam.NewMemoryOidcStateStore(0),
				RedirectURI: "https://app.test/callback", BindingMaxAge: tc.in,
			})
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/login", nil))
			var got *http.Cookie
			for _, c := range rec.Result().Cookies() {
				if c.Name == "__Host-axiam_oidc_bind" {
					got = c
				}
			}
			if got == nil || got.MaxAge != tc.want {
				t.Fatalf("cookie = %+v, want Max-Age %d", got, tc.want)
			}
			if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
				t.Fatalf("login Cache-Control = %q, want no-store", cc)
			}
		})
	}
}

func TestOidcCallbackHandler_AlwaysNoStore(t *testing.T) {
	h := newBindingHarness("https://app.test/callback")
	for name, rec := range map[string]*httptest.ResponseRecorder{
		"refused": h.callback(nil),
		"bad": func() *httptest.ResponseRecorder {
			rec := httptest.NewRecorder()
			h.handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/callback", nil))
			return rec
		}(),
	} {
		if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
			t.Errorf("%s: Cache-Control = %q, want no-store", name, cc)
		}
	}
	rec := returnToCallback(t, OidcLoginOptions{}, "/dashboard")
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("success redirect: Cache-Control = %q, want no-store", cc)
	}
}

func TestOidcReturnTo_PredicatePanicIsLoggedWithoutValue(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	got := returnToIfAllowed(logger, "https://secret.example/x", func(string) bool { panic("boom") })
	if got != "" {
		t.Fatalf("panicking predicate accepted %q", got)
	}
	if !strings.Contains(buf.String(), "predicate panicked") || strings.Contains(buf.String(), "secret.example") {
		t.Fatalf("log = %q", buf.String())
	}
}
