package axiam

import (
	"encoding/json"
	"net/http"
	"testing"
)

// Adopting a bearer credential is a login (CONTRACT.md §9 rule 10): nothing of
// the session held before goes with it.
func TestAdoptingABearerIsALogin(t *testing.T) {
	cert, key := selfSignedClientCert(t)
	for _, kind := range bearerSignIns {
		t.Run(kind.name, func(t *testing.T) {
			s := newMatrixServer(t)
			c := s.client(WithClientCertificate(cert, key), WithOidcClientID("app"), WithOidcClientSecret("s"))
			mustDo(t, login(c, "a"))
			mustDo(t, kind.run(s, c))

			mustDo(t, check(c))
			sent := s.last(checkPath)
			if sent.cookie != "" || sent.csrf != "" {
				t.Fatalf("the earlier session went with the adopted token: cookie %q csrf %q", sent.cookie, sent.csrf)
			}
			if sent.auth != "Bearer cc-token" && sent.auth != "Bearer device-token" {
				t.Fatalf("authorization %q", sent.auth)
			}
			c.session.principalTenantMu.Lock()
			principal := c.session.principalTenant
			c.session.principalTenantMu.Unlock()
			if _, kept := c.keptTenantID(); kept || principal != nil {
				t.Fatal("identifiers of the earlier session are still held")
			}
		})
	}
}

// answerSession signs in as who, whatever the order the requests are answered in.
func answerSession(who string) answerFunc {
	return func(w http.ResponseWriter, _ seenRequest) {
		setSession(w, who, 1, 0)
		_ = json.NewEncoder(w).Encode(signInBody(who))
	}
}

// Sign-ins are ordered by their start: one that completes after a later-started
// one was adopted is not adopted.
func TestSignInsAreOrderedByTheirStart(t *testing.T) {
	cert, key := selfSignedClientCert(t)
	for _, kind := range append(append([]signInKind{}, cookieSignIns...), bearerSignIns...) {
		t.Run(kind.name+" overtaken by a later login", func(t *testing.T) {
			s := newMatrixServer(t)
			c := s.client(WithClientCertificate(cert, key), WithOidcClientID("app"), WithOidcClientSecret("s"))
			held := s.hold(kind.path)
			done := inBackground(func() error { return kind.run(s, c) })
			held.wait()
			// loginOpaque logs in on the same path; the hold took its request.
			s.on(loginPath, answerSession("z"))
			mustDo(t, login(c, "z"))
			held.release(nil)
			authError(t, result(t, done))
			s.assertHolds(c, "z", 1)
			if c.deviceCredential() != "" || c.adoptedOidcCredential() != "" {
				t.Fatal("the overtaken sign-in left a credential")
			}
		})
	}
	t.Run("a later start that fails does not block", func(t *testing.T) {
		s := newMatrixServer(t)
		c := s.client()
		held := s.hold(loginPath)
		done := inBackground(func() error { return login(c, "x") })
		held.wait()
		s.on(loginPath, status(http.StatusUnauthorized))
		authError(t, login(c, "y"))
		held.release(answerSession("x"))
		mustDo(t, result(t, done))
		s.assertHolds(c, "x", 1)
	})
	t.Run("in order of start, both are adopted", func(t *testing.T) {
		s := newMatrixServer(t)
		c := s.client()
		first, second := s.hold(loginPath), s.hold(loginPath)
		x := inBackground(func() error { return login(c, "x") })
		first.wait()
		y := inBackground(func() error { return login(c, "y") })
		second.wait()
		first.release(answerSession("x"))
		mustDo(t, result(t, x))
		second.release(answerSession("y"))
		mustDo(t, result(t, y))
		s.assertHolds(c, "y", 1)
	})
}

// A logout after a second login ends that login's session, also while a refresh
// of the first one is still unanswered.
func TestLogoutAfterASecondLoginIgnoresTheFirstSessionsRefresh(t *testing.T) {
	s := newMatrixServer(t)
	c := s.signedIn()
	held := s.hold(refreshPath)
	refreshed := inBackground(func() error { return c.Refresh(bg) })
	held.wait()
	mustDo(t, login(c, "b"))
	generation := c.SessionGeneration()
	out := inBackground(func() error { return c.Logout(bg) })
	waitFor(t, func() bool { return c.SessionGeneration() != generation })
	held.release(nil)
	mustDo(t, result(t, out))
	_ = result(t, refreshed)
	if got := holder(cookieOf(s.last(logoutPath).cookie, accessCookie)); got != "b-1" {
		t.Fatalf("logged out %q, want b-1", got)
	}
}
