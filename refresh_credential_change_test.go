package axiam

// CONTRACT.md §9 rule 8: a refresh still on the wire when a login, a logout or
// a close happens restores nothing, and its callers get *AuthError. The server
// holds the refresh response until the newer operation has finished; nothing
// here sleeps.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

const (
	raceOrg      = "44444444-4444-4444-4444-444444444444"
	raceResource = "55555555-5555-5555-5555-555555555555"
)

type heldServer struct {
	*httptest.Server
	arrived chan struct{}
	release chan struct{}
	mu      sync.Mutex
	logins  []string // the access token each login hands out, in order
	cookies []string // Cookie header of every authz check
	checks  int
	status  int // status of the held refresh
}

func newHeldServer(t *testing.T, status int) (*heldServer, string, string, string) {
	t.Helper()
	first := makeAccessTokenWithOrgID(t, raceOrg)
	second := first + "B"
	late := first + "LATE"
	s := &heldServer{arrived: make(chan struct{}, 4), release: make(chan struct{}), logins: []string{first, second}, status: status}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case loginPath:
			s.mu.Lock()
			token := s.logins[0]
			s.logins = s.logins[1:]
			s.mu.Unlock()
			http.SetCookie(w, &http.Cookie{Name: accessCookie, Value: token, Path: "/"})
			http.SetCookie(w, &http.Cookie{Name: refreshCookie, Value: "r-" + token, Path: "/"})
			w.Header().Set("X-CSRF-Token", "csrf-"+token)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"user":       map[string]any{"id": "11111111-1111-1111-1111-111111111111", "username": "a", "email": "a@example.test"},
				"session_id": "33333333-3333-3333-3333-333333333333",
				"expires_in": 900,
			})
		case refreshPath:
			s.arrived <- struct{}{}
			<-s.release
			http.SetCookie(w, &http.Cookie{Name: accessCookie, Value: late, Path: "/"})
			http.SetCookie(w, &http.Cookie{Name: refreshCookie, Value: "r-late", Path: "/"})
			w.Header().Set("X-CSRF-Token", "csrf-late")
			w.WriteHeader(s.status)
			_, _ = w.Write([]byte(`{"expires_in":900}`))
		case logoutPath:
			w.WriteHeader(http.StatusNoContent)
		default:
			s.mu.Lock()
			s.checks++
			s.cookies = append(s.cookies, r.Header.Get("Cookie")+" "+r.Header.Get("X-CSRF-Token"))
			s.mu.Unlock()
			_, _ = w.Write([]byte(`{"allowed":true}`))
		}
	}))
	t.Cleanup(s.Close)
	return s, first, second, late
}

func raceClient(t *testing.T, s *heldServer) *Client {
	t.Helper()
	c, err := NewClient(s.URL, "acme", WithOrgID(uuid.MustParse(raceOrg)))
	if err != nil {
		t.Fatal(err)
	}
	mustLogin(t, c)
	return c
}

func mustLogin(t *testing.T, c *Client) {
	t.Helper()
	if _, err := c.Login(context.Background(), "a@example.test", "pw"); err != nil {
		t.Fatal(err)
	}
}

func startRefresh(s *heldServer, c *Client) <-chan error {
	done := make(chan error, 1)
	go func() { done <- c.Refresh(context.Background()) }()
	<-s.arrived
	return done
}

func wantAuthError(t *testing.T, err error) {
	t.Helper()
	var authErr *AuthError
	if !errors.As(err, &authErr) {
		t.Fatalf("want *AuthError, got %v", err)
	}
}

func TestLateRefreshRestoresNothing(t *testing.T) {
	for _, status := range []int{200, 401, 500} {
		t.Run(http.StatusText(status)+"/login", func(t *testing.T) {
			s, _, second, late := newHeldServer(t, status)
			c := raceClient(t, s)
			done := startRefresh(s, c)
			mustLogin(t, c)
			close(s.release)
			wantAuthError(t, <-done)

			if got := c.cookieValue(accessCookie); got != second {
				t.Fatalf("jar holds the wrong access token (late=%v)", got == late)
			}
			if got := c.getCSRFToken(); got != "csrf-"+second {
				t.Fatalf("csrf token = %q", got)
			}
			if _, _, err := c.CheckAccess(context.Background(), "read", raceResource); err != nil {
				t.Fatal(err)
			}
			if sent := s.cookies[len(s.cookies)-1]; strings.Contains(sent, "LATE") || strings.Contains(sent, "late") || !strings.Contains(sent, second) {
				t.Fatalf("next request sent %q", sent)
			}
		})

		t.Run(http.StatusText(status)+"/logout", func(t *testing.T) {
			s, _, _, _ := newHeldServer(t, status)
			c := raceClient(t, s)
			done := startRefresh(s, c)
			// Logout waits for the refresh on the wire (§9 rule 9), so it
			// runs beside the release, which follows its local clearing.
			generation := c.SessionGeneration()
			ended := make(chan error, 1)
			go func() { ended <- c.Logout(context.Background()) }()
			waitFor(t, func() bool { return c.SessionGeneration() != generation })
			close(s.release)
			if err := <-ended; err != nil {
				t.Fatal(err)
			}
			wantAuthError(t, <-done)
			assertSignedOut(t, s, c)
		})

		t.Run(http.StatusText(status)+"/close", func(t *testing.T) {
			s, _, _, _ := newHeldServer(t, status)
			c := raceClient(t, s)
			done := startRefresh(s, c)
			if err := c.Close(); err != nil {
				t.Fatal(err)
			}
			close(s.release)
			wantAuthError(t, <-done)
			if c.cookieValue(accessCookie) != "" || c.cookieValue(refreshCookie) != "" {
				t.Fatal("a closed client still holds session cookies")
			}
		})
	}
}

func assertSignedOut(t *testing.T, s *heldServer, c *Client) {
	t.Helper()
	if c.cookieValue(accessCookie) != "" || c.cookieValue(refreshCookie) != "" {
		t.Fatal("session cookies remain after logout")
	}
	before := s.checks
	_, _, err := c.CheckAccess(context.Background(), "read", raceResource)
	wantAuthError(t, err)
	_, err = c.Users().List(context.Background(), PageRequest{})
	wantAuthError(t, err)
	if s.checks != before {
		t.Fatalf("%d calls reached the wire after logout", s.checks-before)
	}
	// Signing in again ends the refusal.
	s.mu.Lock()
	s.logins = []string{makeAccessTokenWithOrgID(t, raceOrg)}
	s.mu.Unlock()
	mustLogin(t, c)
	if _, _, err := c.CheckAccess(context.Background(), "read", raceResource); err != nil {
		t.Fatal(err)
	}
}

// Logout clears the client's credentials whatever the server answers
// (CONTRACT.md §9 rule 9), also with nothing left to send.
func TestLogoutClearsWhateverTheServerAnswers(t *testing.T) {
	for _, mode := range []string{"204", "500", "timeout", "access cookie gone"} {
		t.Run(mode, func(t *testing.T) {
			release := make(chan struct{})
			var checks int
			token := makeAccessTokenWithOrgID(t, raceOrg)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case loginPath:
					http.SetCookie(w, &http.Cookie{Name: accessCookie, Value: token, Path: "/"})
					http.SetCookie(w, &http.Cookie{Name: refreshCookie, Value: "r", Path: refreshPath})
					w.Header().Set("X-CSRF-Token", "csrf")
					_, _ = w.Write([]byte(`{"user":{"id":"11111111-1111-1111-1111-111111111111","username":"a","email":"a@example.test"},"session_id":"33333333-3333-3333-3333-333333333333","expires_in":900}`))
				case logoutPath:
					switch mode {
					case "500":
						w.WriteHeader(http.StatusInternalServerError)
					case "timeout":
						<-release
					default:
						w.WriteHeader(http.StatusNoContent)
					}
				case refreshPath:
					// The private refresh of a logout whose access cookie is
					// gone (§9 rule 9): the session is already over.
					w.WriteHeader(http.StatusUnauthorized)
				default:
					checks++
					_, _ = w.Write([]byte(`{"allowed":true}`))
				}
			}))
			defer srv.Close()
			defer close(release)
			c, err := NewClient(srv.URL, "acme", WithOrgID(uuid.MustParse(raceOrg)), WithTimeout(300*time.Millisecond))
			if err != nil {
				t.Fatal(err)
			}
			mustLogin(t, c)
			if mode == "access cookie gone" {
				c.httpc.Jar.SetCookies(c.baseURL, []*http.Cookie{{Name: accessCookie, Path: "/", MaxAge: -1}})
			}
			_ = c.Logout(context.Background())

			u := *c.baseURL
			u.Path = refreshPath
			if left := c.httpc.Jar.Cookies(&u); len(left) != 0 {
				t.Fatalf("%d cookies remain", len(left))
			}
			if c.getCSRFToken() != "" {
				t.Fatal("csrf token remains")
			}
			_, _, err = c.CheckAccess(context.Background(), "read", raceResource)
			wantAuthError(t, err)
			if checks != 0 {
				t.Fatalf("%d calls reached the wire", checks)
			}
		})
	}
}

// A request belongs to the session it was sent under: a §16 retry does not
// repeat it under another one.
func TestRetryIsNotRepeatedUnderAnotherSession(t *testing.T) {
	s, _, _, _ := newHeldServer(t, 200)
	held, arrived := make(chan struct{}), make(chan struct{}, 4)
	var sent int
	inner := s.Config.Handler
	s.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != checkPath {
			inner.ServeHTTP(w, r)
			return
		}
		sent++
		arrived <- struct{}{}
		<-held
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	c := raceClient(t, s)
	done := make(chan error, 1)
	go func() {
		_, _, err := c.CheckAccess(context.Background(), "read", raceResource)
		done <- err
	}()
	<-arrived
	mustLogin(t, c)
	close(held)
	wantAuthError(t, <-done)
	if sent != 1 {
		t.Fatalf("the request was sent %d times", sent)
	}
}
