package axiam

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// No redirect is followed for a request other than GET or HEAD.
func TestNoRedirectIsFollowedForAWrite(t *testing.T) {
	var elsewhere atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		elsewhere.Add(1)
		setSession(w, "x", 1, 0)
		_ = json.NewEncoder(w).Encode(signInBody("x"))
	}))
	defer other.Close()
	away := func(code int) answerFunc {
		return func(w http.ResponseWriter, _ seenRequest) {
			w.Header().Set("Location", other.URL+"/elsewhere")
			w.WriteHeader(code)
		}
	}
	for _, code := range []int{301, 302, 303, 307, 308} {
		s := newMatrixServer(t)
		c := s.client()
		s.on(loginPath, away(code))
		if err := login(c, "a"); err == nil {
			t.Fatalf("%d: the redirected login succeeded", code)
		}
		mustDo(t, login(c, "a"))
		s.on(mfaEnrollPath, away(code))
		if _, err := c.MfaEnroll(bg); err == nil {
			t.Fatalf("%d: the redirected write succeeded", code)
		}
		s.on(refreshPath, away(code))
		if err := c.Refresh(bg); err == nil {
			t.Fatalf("%d: the redirected refresh succeeded", code)
		}
		s.on(logoutPath, away(code))
		if err := c.Logout(bg); err == nil {
			t.Fatalf("%d: the redirected logout succeeded", code)
		}
	}
	if n := elsewhere.Load(); n != 0 {
		t.Fatalf("%d requests followed a redirect", n)
	}
}
