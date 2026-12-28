package middleware

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	axiam "github.com/ilpanich/axiam-go-sdk"
)

const loginTenantID = "3f2504e0-4f89-11d3-9a0c-0305e82c3301"

// The callback handler states opts.TenantID on the code exchange.
func TestOidcCallbackHandlerSendsTheConfiguredTenant(t *testing.T) {
	fake := &fakeOidcLoginClient{}
	store := axiam.NewMemoryOidcStateStore(0)
	cookie := saveBound(t, store, axiam.OidcStateEntry{State: "s", Nonce: "n", CodeVerifier: "v", RedirectURI: "https://app.test/cb"})
	handler := OidcCallbackHandler(OidcLoginOptions{Client: fake, Store: store, RedirectURI: "https://app.test/cb", TenantID: loginTenantID})

	r := httptest.NewRequest(http.MethodGet, "/cb?state=s&code=c", nil)
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)

	if w.Code != http.StatusOK || fake.exchangeParams.TenantID != loginTenantID {
		t.Fatalf("status %d, exchange tenant %q", w.Code, fake.exchangeParams.TenantID)
	}
}

// A client that never signed in and no TenantID: a named configuration error on both routes,
// with no request to AXIAM.
func TestOidcLoginHandlersWithoutATenantReportTheConfiguration(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	client, err := axiam.NewClient(srv.URL, "acme", axiam.WithOidcClientID("app"))
	if err != nil {
		t.Fatal(err)
	}
	for name, tenant := range map[string]string{"absent": "", "a slug": "acme"} {
		opts := OidcLoginOptions{Client: client, Store: axiam.NewMemoryOidcStateStore(0), RedirectURI: "https://app.test/cb", TenantID: tenant}
		for route, handler := range map[string]http.Handler{"login": OidcLoginHandler(opts), "callback": OidcCallbackHandler(opts)} {
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/x?state=s&code=c", nil))
			if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "OidcLoginOptions.TenantID") {
				t.Errorf("%s, tenant %s: %d %s", route, name, w.Code, w.Body.String())
			}
		}
	}
	if requests.Load() != 0 {
		t.Errorf("made %d requests", requests.Load())
	}
}
