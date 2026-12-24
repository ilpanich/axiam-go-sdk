package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestSignIn covers the REST half of main(): the service account's token ends
// up where the gRPC interceptor reads it, and a refused sign-in is an error, on
// which main() stops.
func TestSignIn(t *testing.T) {
	refuse := false
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                 srv.URL,
				"authorization_endpoint": srv.URL + "/oauth2/authorize",
				"token_endpoint":         srv.URL + "/oauth2/token",
				"jwks_uri":               srv.URL + "/oauth2/jwks",
			})
		case "/oauth2/token":
			if refuse {
				w.WriteHeader(http.StatusUnauthorized)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": "invalid_client"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "sa-token", "token_type": "Bearer", "expires_in": 900})
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
		}
	}))
	defer srv.Close()
	t.Setenv("AXIAM_SERVICE_CLIENT_ID", "fleet")
	t.Setenv("AXIAM_SERVICE_CLIENT_SECRET", "secret")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	const tenant = "11111111-1111-1111-1111-111111111111"

	cache := newTokenCache()
	if err := signIn(ctx, srv.URL, "acme", tenant, cache); err != nil {
		t.Fatalf("sign-in: %v", err)
	}
	if token, ok := cache.get(); !ok || token != "sa-token" {
		t.Fatalf("cache = %q, %v", token, ok)
	}

	refuse = true
	if err := signIn(ctx, srv.URL, "acme", tenant, newTokenCache()); err == nil {
		t.Fatal("a refused sign-in must be an error")
	}
}
