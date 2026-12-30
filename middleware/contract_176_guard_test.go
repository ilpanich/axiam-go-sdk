package middleware

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	axiam "github.com/ilpanich/axiam-go-sdk"

	"github.com/google/uuid"
)

// H-077: what a refusal says goes to the operator's log, not to the caller.

func TestGuardTracesUnavailableKeysWithoutTellingTheCaller(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	broken := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(broken.Close)

	var logged bytes.Buffer
	tenant := uuid.NewString()
	guard := Middleware(newTestVerifier(t, broken), tenant, WithAcceptAnyTenantAudience(),
		WithLogger(slog.New(slog.NewTextHandler(&logged, nil))))
	handler := guard(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("the handler must not run")
	}))

	token := signTestToken(t, private, "k1", testClaims{Subject: uuid.NewString(), TenantID: tenant})
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "invalid or expired token") {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "JWKS") || strings.Contains(rec.Body.String(), "500") {
		t.Fatal("the response says why the keys are unavailable")
	}
	if !strings.Contains(logged.String(), "signing keys unavailable") {
		t.Fatalf("no trace of the unavailable keys: %s", logged.String())
	}
	if strings.Contains(logged.String(), token) || strings.Contains(logged.String(), strings.Split(token, ".")[1]) {
		t.Fatal("the log holds token content")
	}
}

func TestOidcCallbackDoesNotTellTheCallerWhyTheTokenWasRefused(t *testing.T) {
	store := axiam.NewMemoryOidcStateStore(0)
	cookie := saveBound(t, store, axiam.OidcStateEntry{State: "s", Nonce: "n", RedirectURI: "https://app.test/callback"})
	reason := "id_token validation failed: " + uuid.NewString()
	var logged bytes.Buffer
	handler := OidcCallbackHandler(OidcLoginOptions{
		Client: &fakeOidcLoginClient{exchangeErr: &axiam.AuthError{Message: reason}},
		Store:  store, RedirectURI: "https://app.test/callback",
		Logger: slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelDebug})),
	})
	req := httptest.NewRequest(http.MethodGet, "/callback?state=s&code=c", nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized || strings.Contains(rec.Body.String(), reason) {
		t.Fatalf("status = %d; the reason must not reach the caller", rec.Code)
	}
	if !strings.Contains(logged.String(), reason) {
		t.Fatal("the reason must stay in the application's log")
	}
}

func TestGuardTracesTheKindOfARefusal(t *testing.T) {
	private, public := generateTestKey(t, "k1")
	keys := newTestJWKSServer(t, public)
	var logged bytes.Buffer
	tenant, other := uuid.NewString(), uuid.NewString()
	subject := uuid.NewString()
	handler := Middleware(newTestVerifier(t, keys), tenant, WithAcceptAnyTenantAudience(),
		WithLogger(slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelDebug}))),
	)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("the handler must not run") }))

	token := signTestToken(t, private, "k1", testClaims{Subject: subject, TenantID: other})
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	handler.ServeHTTP(httptest.NewRecorder(), req)

	if !strings.Contains(logged.String(), "kind=tenant") {
		t.Fatalf("no trace of the kind of refusal: %s", logged.String())
	}
	for _, secret := range []string{token, strings.Split(token, ".")[1], subject, other} {
		if strings.Contains(logged.String(), secret) {
			t.Fatal("the log holds token content")
		}
	}
}
