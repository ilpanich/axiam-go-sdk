package axiam

// The server gives axiam_access a Max-Age equal to the token's lifetime, so
// the cookie jar drops it while axiam_refresh lives on. Refresh must still work
// then: the tenant and organization are kept with the session. The lifetime
// here is one second, and the tests wait for the jar to drop the cookie.

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
)

const expiryTenant = "22222222-2222-2222-2222-222222222222"

func newExpiryServer(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	access := makeAccessTokenWithOrgID(t, raceOrg)
	refreshes := &atomic.Int32{}
	session := func(w http.ResponseWriter, maxAge int) {
		http.SetCookie(w, &http.Cookie{Name: accessCookie, Value: access, Path: "/", MaxAge: maxAge})
		http.SetCookie(w, &http.Cookie{Name: refreshCookie, Value: "r", Path: refreshPath, MaxAge: 3600})
		w.Header().Set("X-CSRF-Token", "csrf")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"user":       map[string]any{"id": "11111111-1111-1111-1111-111111111111", "username": "a", "email": "a@example.test"},
			"session_id": "33333333-3333-3333-3333-333333333333",
			"expires_in": maxAge,
		})
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case loginPath, mfaVerifyPath:
			session(w, 1)
		case refreshPath:
			refreshes.Add(1)
			body, _ := io.ReadAll(r.Body)
			if _, err := r.Cookie(refreshCookie); err != nil || !strings.Contains(string(body), expiryTenant) || !strings.Contains(string(body), raceOrg) {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			session(w, 3600)
		case deviceAuthPath:
			_, _ = w.Write([]byte(`{"access_token":"device-token","token_type":"Bearer","expires_in":900}`))
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	t.Cleanup(server.Close)
	return server, refreshes
}

func waitForAccessCookieToExpire(t *testing.T, c *Client) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for c.cookieValue(accessCookie) != "" {
		if time.Now().After(deadline) {
			t.Fatal("the access cookie did not expire")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestRefreshAfterTheAccessCookieExpired(t *testing.T) {
	signIns := map[string]func(*Client) error{
		"login": func(c *Client) error {
			_, err := c.Login(context.Background(), "a@example.test", "pw")
			return err
		},
		"verify_mfa": func(c *Client) error {
			_, err := c.VerifyMfa(context.Background(), Sensitive("mfa"), "123456")
			return err
		},
	}
	for name, signIn := range signIns {
		t.Run(name, func(t *testing.T) {
			server, refreshes := newExpiryServer(t)
			c, err := NewClient(server.URL, "acme")
			if err != nil {
				t.Fatal(err)
			}
			if err := signIn(c); err != nil {
				t.Fatal(err)
			}
			waitForAccessCookieToExpire(t, c)

			if id, ok := c.ResolvedTenantID(); !ok || id != uuid.MustParse(expiryTenant) {
				t.Fatalf("ResolvedTenantID() = %v, %v after the cookie expired", id, ok)
			}
			if err := c.Refresh(context.Background()); err != nil {
				t.Fatalf("Refresh after the access cookie expired: %v", err)
			}
			if refreshes.Load() != 1 || c.cookieValue(accessCookie) == "" {
				t.Fatalf("refreshes = %d, cookie = %q", refreshes.Load(), c.cookieValue(accessCookie))
			}
		})
	}
}

func TestSessionIdentifiersAreGoneAfterLogoutAndClose(t *testing.T) {
	ends := map[string]func(*Client){
		"logout": func(c *Client) { _ = c.Logout(context.Background()) },
		"close":  func(c *Client) { _ = c.Close() },
	}
	for name, end := range ends {
		t.Run(name, func(t *testing.T) {
			server, refreshes := newExpiryServer(t)
			c, err := NewClient(server.URL, "acme")
			if err != nil {
				t.Fatal(err)
			}
			mustLogin(t, c)
			waitForAccessCookieToExpire(t, c)
			end(c)

			if id, ok := c.ResolvedTenantID(); ok {
				t.Fatalf("tenant %v kept", id)
			}
			if id, ok := c.ResolvedOrgID(); ok {
				t.Fatalf("organization %v kept", id)
			}
			if err := c.Refresh(context.Background()); err == nil {
				t.Fatal("Refresh succeeded")
			}
			// A logout of an expired session refreshes once, privately (§9
			// rule 9); close reaches no server, and nothing follows either.
			want := map[string]int32{"logout": 1, "close": 0}[name]
			if refreshes.Load() != want {
				t.Fatalf("%d refresh calls, want %d", refreshes.Load(), want)
			}
		})
	}
}

// A device credential replaces the session: what was kept of the earlier one
// must not revive it once its access cookie has expired.
func TestADeviceSignInForgetsTheKeptSession(t *testing.T) {
	server, refreshes := newExpiryServer(t)
	certPEM, keyPEM := selfSignedClientCert(t)
	c, err := NewClient(server.URL, "acme", WithClientCertificate(certPEM, keyPEM))
	if err != nil {
		t.Fatal(err)
	}
	mustLogin(t, c)
	waitForAccessCookieToExpire(t, c)
	if _, err := c.AuthenticateDevice(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := c.Refresh(context.Background()); err == nil {
		t.Fatal("Refresh revived the earlier session")
	}
	if refreshes.Load() != 0 {
		t.Fatalf("%d refresh calls", refreshes.Load())
	}
}
