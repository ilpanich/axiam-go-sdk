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

// CONTRACT.md §27.18 (f) and (g): a string path value is one path segment,
// encoded once, and one that would name another route is refused before
// anything is sent.

// pathRecorder is a client against a server that records every escaped path
// after the login.
func pathRecorder(t *testing.T) (*Client, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == loginPath {
			http.SetCookie(w, &http.Cookie{Name: accessCookie, Value: managementAccessToken(t), Path: "/"})
			_, _ = w.Write([]byte(`{"expires_in":900}`))
			return
		}
		mu.Lock()
		paths = append(paths, r.URL.EscapedPath())
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)
	c, err := NewClient(srv.URL, "acme")
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if _, err := c.Login(context.Background(), "admin@example.test", uuid.NewString()); err != nil {
		t.Fatalf("Login: %v", err)
	}
	return c, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), paths...)
	}
}

func TestStringPathValueIsOneSegmentEncodedOnce(t *testing.T) {
	c, paths := pathRecorder(t)
	ctx := context.Background()
	if err := c.EmailTemplates().DeleteOrg(ctx, "a/../b?c#d%e"); err != nil {
		t.Fatalf("delete_org: %v", err)
	}
	// A UMA resource set id is a UUID (§27.4 rule 2, contract 1.77).
	setID := uuid.NewString()
	if err := c.UmaDeleteResource(ctx, Sensitive(uuid.NewString()), setID); err != nil {
		t.Fatalf("uma delete: %v", err)
	}
	want := []string{
		"/api/v1/organizations/" + orgID.String() + "/email-templates/a%2F..%2Fb%3Fc%23d%25e",
		umaRregPath + "/" + setID,
	}
	got := paths()
	if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("paths = %q, want %q", got, want)
	}
}

func TestPathValueThatNamesAnotherRouteIsRefused(t *testing.T) {
	c, paths := pathRecorder(t)
	ctx := context.Background()
	for _, value := range []string{"", ".", ".."} {
		calls := map[string]error{
			"email_templates.delete_tenant": c.EmailTemplates().DeleteTenant(ctx, tenantID, value),
		}
		var network *NetworkError
		if err := c.UmaDeleteResource(ctx, Sensitive(uuid.NewString()), value); !errors.As(err, &network) {
			t.Errorf("uma delete(%q) = %v, want a *NetworkError", value, err)
		}
		receiver, err := NewSsfReceiver(c, SsfReceiverConfig{Issuer: "https://issuer.example", Audience: "rp",
			JWKSURI:             "https://issuer.example/oauth2/jwks",
			AccessTokenProvider: func(context.Context) (Sensitive, error) { return Sensitive(uuid.NewString()), nil }})
		if err != nil {
			t.Fatalf("SsfReceiver: %v", err)
		}
		_, calls["ssf.poll"] = receiver.Poll(ctx, value, SsfPollOptions{})
		_, calls["email_templates.get_org"] = c.EmailTemplates().GetOrg(ctx, value)
		for name, err := range calls {
			var invalid *ValidationError
			if !errors.As(err, &invalid) {
				t.Errorf("%s(%q) = %v, want a *ValidationError", name, value, err)
			}
		}
	}
	if got := paths(); len(got) != 0 {
		t.Fatalf("a refused value reached the server: %q", got)
	}
}
