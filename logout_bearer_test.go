package axiam

import (
	"encoding/json"
	"net/http"
	"testing"
)

// Logout sends an adopted native sign-in token, which has a session of its own.
// A CIBA token names the session of the device that approved, and the other
// kinds name none: they are discarded, nothing is sent and logout succeeds
// (§6.1 rule 11).
func TestLogoutWithAnAdoptedBearer(t *testing.T) {
	cert, key := selfSignedClientCert(t)
	for _, kind := range bearerSignIns {
		t.Run(kind.name, func(t *testing.T) {
			s := newMatrixServer(t)
			c := s.client(WithClientCertificate(cert, key), WithOidcClientID("app"), WithOidcClientSecret("s"))
			mustDo(t, login(c, "a"))
			userToken := kind.name == "nativeSignIn"
			if userToken || kind.name == "ciba" {
				answer, _ := json.Marshal(map[string]any{
					"access_token": tokenFor("u", 1, 0), "token_type": "Bearer", "expires_in": 900,
				})
				s.on("/oauth2/token", func(w http.ResponseWriter, _ seenRequest) { _, _ = w.Write(answer) })
			}
			mustDo(t, kind.run(s, c))

			mustDo(t, c.Logout(bg))
			if userToken {
				sent := s.last(logoutPath)
				if s.count(logoutPath) != 1 || sent.auth != "Bearer "+tokenFor("u", 1, 0) || sent.cookie != "" {
					t.Fatalf("%d logouts, authorization %q, cookie %q", s.count(logoutPath), sent.auth, sent.cookie)
				}
			} else if s.count(logoutPath) != 0 {
				t.Fatalf("a %s token was sent to logout", kind.name)
			}
			before := s.count(checkPath)
			if err := check(c); err == nil || s.count(checkPath) != before {
				t.Fatal("the adopted token is still in use")
			}
		})
	}
}
