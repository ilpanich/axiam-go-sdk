package axiam

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
)

// CONTRACT.md §20.2 rule 1: on a signed-in client the PAT is still the only
// credential of a Protection API call, and a 401 refreshes nothing.
func TestThePATIsTheOnlyCredentialOfTheProtectionAPI(t *testing.T) {
	var seen []http.Header
	var paths []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == loginPath {
			http.SetCookie(w, &http.Cookie{Name: accessCookie, Value: managementAccessToken(t), Path: "/"})
			http.SetCookie(w, &http.Cookie{Name: refreshCookie, Value: "refresh", Path: "/"})
			w.Header().Set("X-CSRF-Token", "csrf")
			_, _ = w.Write([]byte(`{"expires_in":900}`))
			return
		}
		paths, seen = append(paths, r.URL.Path), append(seen, r.Header.Clone())
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer server.Close()
	client, err := NewClient(server.URL, "acme")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := client.Login(ctx, "admin@example.test", uuid.NewString()); err != nil {
		t.Fatal(err)
	}
	if _, err := client.UmaRequestTicket(ctx, "the-pat", []RequestedPermission{{ResourceID: uuid.NewString()}}); err == nil {
		t.Fatal("a 401 must surface")
	}
	if _, err := client.UmaListResources(ctx, "the-pat"); err == nil {
		t.Fatal("a 401 must surface")
	}
	if len(paths) != 2 {
		t.Fatalf("requests = %v, want the two calls alone (no refresh)", paths)
	}
	for _, header := range seen {
		if header.Get("Authorization") != "Bearer the-pat" || header.Get("Cookie") != "" || header.Get("X-CSRF-Token") != "" {
			t.Errorf("headers = %v", header)
		}
	}
}
