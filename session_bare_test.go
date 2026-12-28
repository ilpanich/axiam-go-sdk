package axiam

// §9 rule 10: a sign-in carries nothing of the session before it (the federation binding cookie is
// not part of a session and is still sent), and a challenge answered after a logout or a later
// sign-in is refused.

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestASignInSendsNothingOfThePreviousSession(t *testing.T) {
	for _, kind := range cookieSignIns {
		t.Run(kind.name, func(t *testing.T) {
			s := newMatrixServer(t)
			s.users = []string{"a", "b"}
			c := s.signedIn()
			at, err := url.Parse(s.URL + "/")
			mustDo(t, err)
			c.httpc.Jar.SetCookies(at, []*http.Cookie{
				{Name: "axiam_csrf", Value: "previous", Path: "/"},
				{Name: "axiam_fed_bind", Value: "binding", Path: "/"},
			})
			before := s.total()
			mustDo(t, kind.run(s, c))

			s.mu.Lock()
			defer s.mu.Unlock()
			for _, r := range s.seen[before:] {
				if r.path != kind.path && r.path != opaqueLoginStartPath {
					continue
				}
				if strings.Contains(r.cookie, accessCookie) || strings.Contains(r.cookie, "axiam_csrf") ||
					r.csrf != "" || r.auth != "" {
					t.Errorf("%s carried the previous session: cookie %v csrf %v bearer %v", r.path,
						r.cookie != "axiam_fed_bind=binding", r.csrf != "", r.auth != "")
				}
				// §24.1: the setup-token calls carry no cookie at all.
				if r.path != webauthnSetupRegisterFinishPath && !strings.Contains(r.cookie, "axiam_fed_bind=binding") {
					t.Errorf("%s lost the binding cookie", r.path)
				}
			}
		})
	}
}

func TestALateChallengeIsRefused(t *testing.T) {
	answers := map[string]answerFunc{
		"MFA challenge": reply(202, map[string]any{"mfa_required": true, "challenge_token": "c"}),
		"MFA setup":     reply(403, map[string]any{"mfa_setup_required": true, "setup_token": "s"}),
	}
	overtakers := map[string]func(*Client) error{
		"logout":      func(c *Client) error { return c.Logout(bg) },
		"later login": func(c *Client) error { return login(c, "b") },
	}
	for answerName, answer := range answers {
		for how, overtake := range overtakers {
			t.Run(answerName+"/"+how, func(t *testing.T) {
				s := newMatrixServer(t)
				c := s.signedIn()
				held := s.hold(loginPath)
				done := inBackground(func() error { return login(c, "x") })
				held.wait()
				mustDo(t, overtake(c))
				held.release(answer)
				authError(t, result(t, done))
			})
		}
	}
}

// §23.2: LoginOpaque returns the same 200/202/403 union as Login.
func TestLoginOpaqueSurfacesTheMfaSetupBranch(t *testing.T) {
	s := newMatrixServer(t)
	c := s.client()
	s.opaque.enrol(t, c, "pw")
	s.on(opaqueLoginFinishPath, reply(403, map[string]any{"mfa_setup_required": true, "setup_token": "s"}))
	result, err := c.LoginOpaque(bg, "b@example.test", "pw")
	mustDo(t, err)
	if !result.MFASetupRequired || result.SetupToken.expose() != "s" {
		t.Fatal("want the pending MFA setup")
	}
}
