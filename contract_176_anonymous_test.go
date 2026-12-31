package axiam

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/google/uuid"
)

// CONTRACT.md §27.4 rule 1: the three operations the registry marks
// unauthenticated need no session.
func TestThreeOperationsNeedNoSession(t *testing.T) {
	var mu sync.Mutex
	var seen []*http.Request
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		seen = append(seen, r)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	ctx := context.Background()
	calls := map[string]func(c *Client) error{
		"/health": func(c *Client) error { _, err := c.Platform().Health(ctx); return err },
		"/ready":  func(c *Client) error { _, err := c.Platform().Ready(ctx); return err },
		"/api/v1/auth/account/delete/cancel": func(c *Client) error {
			return c.Privacy().CancelDelete(ctx, uuid.NewString())
		},
	}
	newClient := func() *Client {
		c, err := NewClient(srv.URL, "acme", WithRetryDisabled())
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	for _, code := range []int{http.StatusOK, http.StatusUnauthorized} {
		for path, call := range calls {
			mu.Lock()
			seen, status = nil, code
			mu.Unlock()
			err := call(newClient())
			var auth *AuthError
			if code == http.StatusOK && err != nil || code != http.StatusOK && !errors.As(err, &auth) {
				t.Errorf("%s, %d: %v", path, code, err)
			}
			mu.Lock()
			if len(seen) != 1 || seen[0].URL.Path != path {
				t.Errorf("%s, %d: %d requests", path, code, len(seen))
			} else if seen[0].Header.Get("Authorization") != "" || len(seen[0].Cookies()) != 0 {
				t.Errorf("%s: a credential was sent", path)
			}
			mu.Unlock()
		}
	}

	mu.Lock()
	seen = nil
	mu.Unlock()
	var auth *AuthError
	if _, err := newClient().Privacy().ListConsents(ctx); !errors.As(err, &auth) || len(seen) != 0 {
		t.Errorf("another operation: %T, %d requests", err, len(seen))
	}
	closed := newClient()
	_ = closed.Close()
	if err := calls["/health"](closed); err == nil || len(seen) != 0 {
		t.Errorf("a closed client: %d requests", len(seen))
	}
}

// After a logout they are sent too.
func TestAnonymousOperationsAfterLogout(t *testing.T) {
	srv, c := managementServer(t)
	srv.mount(http.MethodPost, "/api/v1/auth/logout", http.StatusNoContent, "")
	route := srv.mount(http.MethodGet, "/health", http.StatusOK, `{}`)
	if err := c.Logout(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Platform().Health(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(route.requests) != 1 || route.requests[0].header.Get("Authorization") != "" ||
		route.requests[0].header.Get("Cookie") != "" {
		t.Fatalf("%d requests, or one with a credential", len(route.requests))
	}
}
