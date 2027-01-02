package axiam

// The session test matrix, rows 1 to 18, 24 and 25 (CONTRACT.md §9, §17.1): what a
// client's session holds when answers, sign-ins, logouts and closes arrive in
// every order. A real local server, so cookies travel as they do in
// production; answers are held by hand.
//
// An in-place tenant switch does not exist (ActingTenant returns another
// Client). Device login and client-credentials adoption hold no refresh token,
// so rows 13 and 17 have no case for them. The gRPC clients take an
// application's token function and are not tied to this session's
// credentials; their refresh and replay go through Client.Refresh, covered
// here and in grpc/replay_test.go.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

// -- the server ----------------------------------------------------------------

type seenRequest struct {
	path, cookie, csrf, auth, body string
}

type answerFunc func(w http.ResponseWriter, r seenRequest)

type heldRequest struct {
	arrived chan struct{}
	answer  chan answerFunc
	s       *matrixServer
}

type matrixServer struct {
	*httptest.Server
	t      *testing.T
	mu     sync.Mutex
	seen   []seenRequest
	script map[string][]any // answerFunc or *heldRequest, for the next requests
	users  []string         // whom the next sign-ins sign in
	maxAge int              // of the access cookie, when a test lets it expire
	opaque *opaqueMockServer
	stop   chan struct{}
}

func idFor(kind, who string) string {
	return uuid.NewSHA1(uuid.Nil, []byte(kind+who)).String()
}

func tokenFor(who string, n, maxAge int) string {
	exp := time.Now().Add(15 * time.Minute)
	if maxAge > 0 {
		exp = time.Now().Add(time.Duration(maxAge) * time.Second)
	}
	claims, _ := json.Marshal(map[string]any{
		"sub": idFor("user", who), "tenant_id": idFor("tenant", who), "org_id": idFor("org", who),
		"jti": idFor("session", who+strconv.Itoa(n)), "exp": exp.Unix(), "who": who, "n": n,
	})
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"EdDSA"}`)) + "." + enc(claims) + ".sig"
}

// holder names whose access token a cookie or string carries, as "who-n".
func holder(token string) string {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return ""
	}
	raw, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var claims struct {
		Who string `json:"who"`
		N   int    `json:"n"`
	}
	_ = json.Unmarshal(raw, &claims)
	return claims.Who + "-" + strconv.Itoa(claims.N)
}

func setSession(w http.ResponseWriter, who string, n, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: accessCookie, Value: tokenFor(who, n, maxAge), Path: "/", MaxAge: maxAge})
	http.SetCookie(w, &http.Cookie{Name: refreshCookie, Value: "r-" + who + "-" + strconv.Itoa(n), Path: refreshPath})
	w.Header().Set("X-CSRF-Token", "csrf-"+who+"-"+strconv.Itoa(n))
}

func signInBody(who string) map[string]any {
	return map[string]any{
		"user":       map[string]any{"id": idFor("user", who), "username": who, "email": who + "@example.test", "tenant_id": idFor("tenant", who), "org_id": idFor("org", who)},
		"user_id":    idFor("user", who),
		"session_id": idFor("session", who),
		"expires_in": 900, "access_token": "a", "refresh_token": "r", "redirect_uri": "https://app.example.test/",
		"token_type": "Bearer",
	}
}

func status(code int) answerFunc {
	return func(w http.ResponseWriter, _ seenRequest) { w.WriteHeader(code) }
}

func reply(code int, body any) answerFunc {
	return func(w http.ResponseWriter, _ seenRequest) {
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(body)
	}
}

// stamped sets another session's cookies and CSRF token: what a late answer
// must not do.
func stamped(code int, body any) answerFunc {
	return func(w http.ResponseWriter, r seenRequest) {
		setSession(w, "stale", 9, 0)
		reply(code, body)(w, r)
	}
}

// drop ends the connection without an answer: a transport failure.
func drop(w http.ResponseWriter, _ seenRequest) {
	conn, _, err := w.(http.Hijacker).Hijack()
	if err == nil {
		_ = conn.Close()
	}
}

var signInPaths = []string{
	loginPath, mfaVerifyPath, opaqueLoginFinishPath, webauthnAuthFinishPath, webauthnDiscoverableFinishPath,
	webauthnSetupRegisterFinishPath, mfaSetupConfirmPath, ssoCompletePath, ssoOAuth2CompletePath, ssoHandoffPath,
}

func (s *matrixServer) signInAs(w http.ResponseWriter, _ seenRequest) {
	s.mu.Lock()
	who := "b"
	if len(s.users) > 0 {
		who, s.users = s.users[0], s.users[1:]
	}
	maxAge := s.maxAge
	s.mu.Unlock()
	setSession(w, who, 1, maxAge)
	_ = json.NewEncoder(w).Encode(signInBody(who))
}

func (s *matrixServer) refreshOK(w http.ResponseWriter, r seenRequest) {
	who, n := "?", 0
	for _, part := range strings.Split(r.cookie, "; ") {
		if value, ok := strings.CutPrefix(part, refreshCookie+"=r-"); ok {
			name, number, _ := strings.Cut(value, "-")
			who = name
			n, _ = strconv.Atoi(number)
		}
	}
	setSession(w, who, n+1, 0)
	_, _ = w.Write([]byte(`{"expires_in":900}`))
}

func (s *matrixServer) byDefault(w http.ResponseWriter, r seenRequest) {
	switch {
	case r.path == refreshPath:
		s.refreshOK(w, r)
	case r.path == logoutPath:
		w.WriteHeader(http.StatusNoContent)
	case strings.HasPrefix(r.path, checkPath):
		_, _ = w.Write([]byte(`{"allowed":true,"results":[{"allowed":true}]}`))
	case r.path == "/oauth2/token":
		_, _ = w.Write([]byte(`{"access_token":"cc-token","token_type":"Bearer","expires_in":900}`))
	case r.path == "/oauth2/device_authorization":
		_, _ = w.Write([]byte(`{"device_code":"d","user_code":"u","verification_uri":"https://v.test","expires_in":60,"interval":1}`))
	case r.path == deviceAuthPath:
		_, _ = w.Write([]byte(`{"access_token":"device-token","token_type":"Bearer","expires_in":900}`))
	default:
		for _, p := range signInPaths {
			if r.path == p {
				s.signInAs(w, r)
				return
			}
		}
		_, _ = w.Write([]byte(`{"items":[],"total":0,"offset":0,"limit":50,"challenge":{},"state_token":"s"}`))
	}
}

func newMatrixServer(t *testing.T) *matrixServer {
	t.Helper()
	s := &matrixServer{t: t, script: map[string][]any{}, users: []string{"a", "b", "c"}, stop: make(chan struct{})}
	s.opaque = newOpaqueMockServer(t)
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == opaqueRegisterStartPath {
			s.opaque.registerStart(w, r)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		request := seenRequest{r.URL.Path, r.Header.Get("Cookie"), r.Header.Get("X-CSRF-Token"), r.Header.Get("Authorization"), string(raw)}
		s.mu.Lock()
		s.seen = append(s.seen, request)
		var next any
		if queue := s.script[request.path]; len(queue) > 0 {
			next, s.script[request.path] = queue[0], queue[1:]
		}
		s.mu.Unlock()
		switch answer := next.(type) {
		case *heldRequest:
			close(answer.arrived)
			select {
			case f := <-answer.answer:
				if f == nil {
					f = s.byDefault
				}
				f(w, request)
			case <-s.stop:
			}
		case answerFunc:
			answer(w, request)
		default:
			if request.path == opaqueLoginStartPath {
				r.Body = io.NopCloser(strings.NewReader(request.body))
				s.opaque.loginStart(w, r)
				return
			}
			s.byDefault(w, request)
		}
	}))
	t.Cleanup(func() {
		close(s.stop)
		s.CloseClientConnections()
		s.Close()
	})
	return s
}

func (s *matrixServer) on(path string, answers ...answerFunc) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, a := range answers {
		s.script[path] = append(s.script[path], a)
	}
}

func (s *matrixServer) hold(path string) *heldRequest {
	h := &heldRequest{arrived: make(chan struct{}), answer: make(chan answerFunc, 1), s: s}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.script[path] = append(s.script[path], h)
	return h
}

func (h *heldRequest) wait() {
	h.s.t.Helper()
	select {
	case <-h.arrived:
	case <-time.After(5 * time.Second):
		h.s.t.Fatal("the expected request did not arrive")
	}
}

// release answers the held request; nil is the server's ordinary answer.
func (h *heldRequest) release(f answerFunc) { h.answer <- f }

func (s *matrixServer) count(path string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, r := range s.seen {
		if r.path == path {
			n++
		}
	}
	return n
}

func (s *matrixServer) total() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.seen)
}

func (s *matrixServer) last(path string) seenRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := len(s.seen) - 1; i >= 0; i-- {
		if s.seen[i].path == path {
			return s.seen[i]
		}
	}
	return seenRequest{}
}

// -- the client ----------------------------------------------------------------

var bg = context.Background()

func (s *matrixServer) client(opts ...Option) *Client {
	s.t.Helper()
	c, err := NewClient(s.URL, "acme", append([]Option{WithOrgSlug("acme-org")}, opts...)...)
	if err != nil {
		s.t.Fatal(err)
	}
	return c
}

func (s *matrixServer) signedIn(opts ...Option) *Client {
	s.t.Helper()
	c := s.client(opts...)
	mustDo(s.t, login(c, "a"))
	return c
}

func login(c *Client, who string) error {
	_, err := c.Login(bg, who+"@example.test", "pw")
	return err
}

func check(c *Client) error {
	_, _, err := c.CheckAccess(bg, "read", raceResource)
	return err
}

func mustDo(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func inBackground(f func() error) chan error {
	done := make(chan error, 1)
	go func() { done <- f() }()
	return done
}

func result(t *testing.T, done chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(10 * time.Second):
		t.Fatal("the call did not return")
		return nil
	}
}

// assertHolds asserts that the next call goes out with who's cookies and CSRF
// token, and the guard holds the same token.
func (s *matrixServer) assertHolds(c *Client, who string, n int) {
	s.t.Helper()
	want := who + "-" + strconv.Itoa(n)
	if got := holder(c.cookieValue(accessCookie)); got != want {
		s.t.Fatalf("access cookie of %q, want %q", got, want)
	}
	if cached, _ := c.session.guard.Load().CachedAccessToken(); holder(string(cached)) != want {
		s.t.Fatalf("guard holds %q, want %q", holder(string(cached)), want)
	}
	if c.getCSRFToken() != "csrf-"+want {
		s.t.Fatalf("csrf %q, want csrf-%s", c.getCSRFToken(), want)
	}
	before := s.count(checkPath)
	_, err := c.CheckAccessDecision(bg, "s"+strconv.Itoa(before), "read", raceResource)
	mustDo(s.t, err)
	sent := s.last(checkPath)
	if !strings.Contains(sent.cookie, accessCookie+"=") || sent.csrf != "csrf-"+want {
		s.t.Fatalf("sent cookie %q csrf %q, want those of %s", sent.cookie, sent.csrf, want)
	}
}

func (s *matrixServer) assertHoldsNothing(c *Client) {
	s.t.Helper()
	if left := c.cookiesFor(checkPath); len(left) != 0 {
		s.t.Fatalf("cookies remain: %v", left)
	}
	if left := c.cookiesFor(refreshPath); len(left) != 0 {
		s.t.Fatalf("cookies remain for refresh: %v", left)
	}
	if c.getCSRFToken() != "" || c.deviceCredential() != "" || c.adoptedOidcCredential() != "" {
		s.t.Fatal("a credential remains")
	}
	before := s.total()
	calls := map[string]func() error{
		"check": func() error { return check(c) },
		"batch": func() error {
			_, err := c.BatchCheck(bg, []AccessCheck{{Action: "read", ResourceID: raceResource}})
			return err
		},
		"list":      func() error { _, err := c.Users().ListAll(bg, PageRequest{}); return err },
		"mfaEnroll": func() error { _, err := c.MfaEnroll(bg); return err },
		"links":     func() error { _, err := c.ListMyProviderLinks(bg); return err },
		"resend":    func() error { return c.ResendOwnVerification(bg) },
		"register":  func() error { _, err := c.WebauthnRegisterStart(bg); return err },
		"refresh":   func() error { return c.Refresh(bg) },
	}
	for name, call := range calls {
		if err := call(); err == nil {
			s.t.Fatalf("%s succeeded", name)
		}
	}
	if s.total() != before {
		s.t.Fatalf("%d calls reached the wire", s.total()-before)
	}
}

func authError(t *testing.T, err error) {
	t.Helper()
	var auth *AuthError
	if !errors.As(err, &auth) {
		t.Fatalf("got %T (%v), want *AuthError", err, err)
	}
}

// -- rows 1 to 3 ---------------------------------------------------------------

func TestRow1LateRefreshAfterAnotherLogin(t *testing.T) {
	for _, code := range []int{200, 401} {
		t.Run(strconv.Itoa(code), func(t *testing.T) {
			s := newMatrixServer(t)
			c := s.signedIn()
			held := s.hold(refreshPath)
			first := inBackground(func() error { return c.Refresh(bg) })
			held.wait()
			second := inBackground(func() error { return c.Refresh(bg) })
			mustDo(t, login(c, "b"))
			if code == 200 {
				held.release(nil)
			} else {
				held.release(status(code))
			}
			authError(t, result(t, first))
			if err := result(t, second); err != nil {
				// The second caller may have come after the login, and then
				// refreshed the new session.
				authError(t, err)
			}
			n := 1
			if s.count(refreshPath) == 2 {
				n = 2
			}
			s.assertHolds(c, "b", n)
		})
	}
}

func TestRow2RefreshNotYetSentAfterAnotherLogin(t *testing.T) {
	s := newMatrixServer(t)
	c := s.signedIn()
	c.session.beforeRefreshSend = func() { mustDo(t, login(c, "b")) }
	authError(t, c.Refresh(bg))
	if s.count(refreshPath) != 0 {
		t.Fatal("a refresh went out with the next session's cookie")
	}
	s.assertHolds(c, "b", 1)
}

var ends = map[string]func(*Client) error{
	"logout": func(c *Client) error { return c.Logout(bg) },
	"close":  func(c *Client) error { return c.Close() },
}

func TestRow3RefreshOvertakenByLogoutOrClose(t *testing.T) {
	for name, end := range ends {
		t.Run(name+" with the refresh on the wire", func(t *testing.T) {
			s := newMatrixServer(t)
			c := s.signedIn()
			held := s.hold(refreshPath)
			waiter := inBackground(func() error { return c.Refresh(bg) })
			held.wait()
			generation := c.SessionGeneration()
			ending := inBackground(func() error { return end(c) })
			waitFor(t, func() bool { return c.SessionGeneration() != generation })
			held.release(nil)
			mustDo(t, result(t, ending))
			if err := result(t, waiter); err == nil {
				t.Fatal("the overtaken refresh succeeded")
			}
			if s.count(refreshPath) != 1 {
				t.Fatalf("%d refresh calls", s.count(refreshPath))
			}
			if c.cookieValue(accessCookie) != "" || c.getCSRFToken() != "" {
				t.Fatal("the late refresh restored something")
			}
			if err := c.Refresh(bg); err == nil || s.count(refreshPath) != 1 {
				t.Fatalf("a refresh went out afterwards: %v", err)
			}
		})
		t.Run(name+" with the refresh not yet sent", func(t *testing.T) {
			s := newMatrixServer(t)
			c := s.signedIn()
			c.session.beforeRefreshSend = func() { mustDo(t, end(c)) }
			if err := c.Refresh(bg); err == nil {
				t.Fatal("Refresh succeeded")
			}
			if s.count(refreshPath) != 0 || c.cookieValue(accessCookie) != "" {
				t.Fatalf("%d refresh calls", s.count(refreshPath))
			}
		})
	}
}

func waitFor(t *testing.T, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatal("condition not reached")
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// -- rows 4 and 5 --------------------------------------------------------------

var authedCalls = []struct {
	name, path string
	call       func(*Client) error
}{
	{"authz", checkPath, check},
	{"batch", batchCheckPath, func(c *Client) error {
		_, err := c.BatchCheck(bg, []AccessCheck{{Action: "read", ResourceID: raceResource}})
		return err
	}},
	{"management", "/api/v1/users", func(c *Client) error { _, err := c.Users().ListAll(bg, PageRequest{}); return err }},
	{"account", mfaEnrollPath, func(c *Client) error { _, err := c.MfaEnroll(bg); return err }},
	{"webauthn", webauthnRegisterStartPath, func(c *Client) error { _, err := c.WebauthnRegisterStart(bg); return err }},
	{"linking", "/api/v1/account/federation-links", func(c *Client) error { _, err := c.ListMyProviderLinks(bg); return err }},
}

// pathOfCall is the path call really uses, so that a held answer is the one
// asked for.
func pathOfCall(t *testing.T, call func(*Client) error) string {
	t.Helper()
	s := newMatrixServer(t)
	c := s.signedIn()
	_ = call(c)
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.seen[len(s.seen)-1].path
}

func TestRows4And5ALate401(t *testing.T) {
	for _, tc := range authedCalls {
		path := pathOfCall(t, tc.call)
		t.Run(tc.name+" neither refreshed nor replayed", func(t *testing.T) {
			s := newMatrixServer(t)
			c := s.signedIn()
			held := s.hold(path)
			done := inBackground(func() error { return tc.call(c) })
			held.wait()
			mustDo(t, login(c, "b"))
			held.release(status(401))
			authError(t, result(t, done))
			if s.count(path) != 1 || s.count(refreshPath) != 0 {
				t.Fatalf("%d requests, %d refreshes", s.count(path), s.count(refreshPath))
			}
			s.assertHolds(c, "b", 1)
		})
		t.Run(tc.name+" not replayed after a login during the refresh", func(t *testing.T) {
			s := newMatrixServer(t)
			c := s.signedIn()
			s.on(path, status(401))
			c.session.beforeReplay = func() { mustDo(t, login(c, "b")) }
			authError(t, tc.call(c))
			if s.count(path) != 1 {
				t.Fatalf("%d requests", s.count(path))
			}
			s.assertHolds(c, "b", 1)
		})
	}
}

// §9 rules 1 and 2 over REST: the ordinary case the rows above are exceptions
// to.
func TestARest401IsRefreshedAndReplayedOnce(t *testing.T) {
	for _, tc := range authedCalls {
		path := pathOfCall(t, tc.call)
		t.Run(tc.name, func(t *testing.T) {
			s := newMatrixServer(t)
			c := s.signedIn()
			s.on(path, status(401))
			mustDo(t, tc.call(c))
			if s.count(path) != 2 || s.count(refreshPath) != 1 {
				t.Fatalf("%d requests, %d refreshes", s.count(path), s.count(refreshPath))
			}
			if got := holder(cookieOf(s.last(path).cookie, accessCookie)); got != "a-2" {
				t.Fatalf("replayed with %q", got)
			}
			s.on(path, status(401), status(401))
			authError(t, tc.call(c))
			if s.count(path) != 4 || s.count(refreshPath) != 2 {
				t.Fatalf("a second 401: %d requests, %d refreshes", s.count(path), s.count(refreshPath))
			}
		})
	}
}

func cookieOf(header, name string) string {
	for _, part := range strings.Split(header, "; ") {
		if value, ok := strings.CutPrefix(part, name+"="); ok {
			return value
		}
	}
	return ""
}

func TestConcurrent401sShareOneRefresh(t *testing.T) {
	for _, code := range []int{200, 401} {
		s := newMatrixServer(t)
		c := s.signedIn()
		const n = 6
		var held []*heldRequest
		for range n {
			held = append(held, s.hold(checkPath))
		}
		refresh := s.hold(refreshPath)
		var done []chan error
		for range n {
			done = append(done, inBackground(func() error { return check(c) }))
		}
		for _, h := range held {
			h.wait()
		}
		var joined sync.WaitGroup
		joined.Add(n - 1)
		c.session.guard.Load().SetOnJoinForTest(joined.Done)
		for _, h := range held {
			h.release(status(401))
		}
		refresh.wait()
		joined.Wait()
		if code == 200 {
			refresh.release(nil)
		} else {
			refresh.release(status(code))
		}
		for _, d := range done {
			if err := result(t, d); code == 200 {
				mustDo(t, err)
			} else {
				authError(t, err)
			}
		}
		if s.count(refreshPath) != 1 {
			t.Fatalf("%d refresh calls", s.count(refreshPath))
		}
	}
}

// -- row 6 ---------------------------------------------------------------------

func TestRow6ALogoutAnsweredAfterAnotherLogin(t *testing.T) {
	clearing := func(w http.ResponseWriter, _ seenRequest) {
		http.SetCookie(w, &http.Cookie{Name: accessCookie, Path: "/", MaxAge: -1})
		http.SetCookie(w, &http.Cookie{Name: refreshCookie, Path: refreshPath, MaxAge: -1})
		w.WriteHeader(204)
	}
	for name, answer := range map[string]answerFunc{
		"204": status(204), "204 clearing": clearing, "204 setting": stamped(204, nil),
		"500": stamped(500, nil), "401": stamped(401, nil), "timeout": nil,
	} {
		t.Run(name, func(t *testing.T) {
			s := newMatrixServer(t)
			c := s.signedIn(WithTimeout(400 * time.Millisecond))
			held := s.hold(logoutPath)
			s.on(refreshPath, status(401))
			ending := inBackground(func() error { return c.Logout(bg) })
			held.wait()
			mustDo(t, login(c, "b"))
			if answer != nil {
				held.release(answer)
			}
			_ = result(t, ending)
			s.assertHolds(c, "b", 1)
		})
	}
}

// -- row 7 ---------------------------------------------------------------------

func TestRow7NothingIsLeftAfterTheLogoutOfAnExpiredSession(t *testing.T) {
	for _, mode := range []string{"204", "500", "timeout"} {
		t.Run(mode, func(t *testing.T) {
			s := newMatrixServer(t)
			s.maxAge = 1
			c := s.signedIn(WithTimeout(400 * time.Millisecond))
			waitForAccessCookieToExpire(t, c)
			switch mode {
			case "500":
				s.on(logoutPath, status(500))
			case "timeout":
				s.hold(logoutPath)
			}
			_ = c.Logout(bg)
			s.assertHoldsNothing(c)
		})
	}
}

// -- every kind of sign-in -----------------------------------------------------

var assertion = json.RawMessage(`{"id":"i"}`)

type signInKind struct {
	name string
	// path is the request whose answer signs in.
	path string
	run  func(*matrixServer, *Client) error
}

func opaqueKind(s *matrixServer, c *Client) error {
	s.opaque.enrol(s.t, c, "pw")
	_, err := c.LoginOpaque(bg, "b@example.test", "pw")
	return err
}

var cookieSignIns = []signInKind{
	{"login", loginPath, func(_ *matrixServer, c *Client) error { return login(c, "b") }},
	{"verifyMfa", mfaVerifyPath, func(_ *matrixServer, c *Client) error { _, err := c.VerifyMfa(bg, "t", "000000"); return err }},
	{"loginOpaque", opaqueLoginFinishPath, opaqueKind},
	{"webauthnAuthenticate", webauthnAuthFinishPath, func(_ *matrixServer, c *Client) error {
		_, err := c.WebauthnAuthenticateFinish(bg, "s", assertion)
		return err
	}},
	{"webauthnDiscoverable", webauthnDiscoverableFinishPath, func(_ *matrixServer, c *Client) error {
		_, err := c.WebauthnDiscoverableFinish(bg, "s", assertion)
		return err
	}},
	{"webauthnSetupRegister", webauthnSetupRegisterFinishPath, func(_ *matrixServer, c *Client) error {
		_, err := c.WebauthnSetupRegisterFinish(bg, "t", "s", "key", assertion)
		return err
	}},
	{"mfaSetupConfirm", mfaSetupConfirmPath, func(_ *matrixServer, c *Client) error { _, err := c.MfaSetupConfirm(bg, "s", "000000"); return err }},
	{"ssoComplete", ssoCompletePath, func(_ *matrixServer, c *Client) error {
		_, err := c.SsoComplete(bg, SsoCompleteParams{State: "s", Code: "c"})
		return err
	}},
	{"ssoCompleteOauth2", ssoOAuth2CompletePath, func(_ *matrixServer, c *Client) error {
		_, err := c.SsoCompleteOauth2(bg, SsoCompleteOauth2Params{State: "s", Code: "c"})
		return err
	}},
	{"ssoCompleteHandoff", ssoHandoffPath, func(_ *matrixServer, c *Client) error {
		_, err := c.SsoCompleteHandoff(bg, SsoCompleteHandoffParams{Code: "c"})
		return err
	}},
}

func (s *matrixServer) configuration() *OidcConfiguration {
	return &OidcConfiguration{
		Issuer:                      s.URL,
		TokenEndpoint:               s.URL + "/oauth2/token",
		DeviceAuthorizationEndpoint: s.URL + "/oauth2/device_authorization",
	}
}

type instantClock struct{ onSleep func() }

func (instantClock) Now() time.Time { return time.Unix(0, 0) }
func (i instantClock) Sleep(context.Context, time.Duration) error {
	if i.onSleep != nil {
		i.onSleep()
	}
	return nil
}

var cibaStarted = CibaInitiateResponse{AuthReqID: "r", ExpiresIn: 600, Interval: 1, ReceivedAt: time.Unix(0, 0)}

var bearerSignIns = []signInKind{
	{"authenticateDevice", deviceAuthPath, func(_ *matrixServer, c *Client) error { _, err := c.AuthenticateDevice(bg); return err }},
	{"clientCredentials", "/oauth2/token", func(s *matrixServer, c *Client) error {
		_, err := c.LoginClientCredentials(bg, LoginClientCredentialsParams{AdoptAsCredential: true, Configuration: s.configuration(), TenantID: raceOrg})
		return err
	}},
	{"deviceLogin", "/oauth2/token", func(s *matrixServer, c *Client) error {
		c.pollSleep = func(context.Context, time.Duration) error { return nil }
		_, err := c.DeviceLogin(bg, DeviceLoginParams{AdoptAsCredential: true, Configuration: s.configuration(), TenantID: raceOrg,
			OnUserCode: func(DeviceAuthorization) error { return nil }})
		return err
	}},
	{"nativeSignIn", "/oauth2/token", func(s *matrixServer, c *Client) error {
		_, err := c.LoginWithProviderIdToken(bg, LoginWithProviderIdTokenParams{Provider: "google", IDToken: "x", Nonce: "n",
			AdoptAsCredential: true, Configuration: s.configuration(), TenantID: raceOrg})
		return err
	}},
	{"ciba", "/oauth2/token", func(s *matrixServer, c *Client) error {
		_, err := c.CibaAwait(bg, cibaStarted, CibaAwaitParams{AdoptAsCredential: true, Configuration: s.configuration(), TenantID: raceOrg, Clock: instantClock{}})
		return err
	}},
}

func TestRow8ASignInOvertakenByLogoutOrClose(t *testing.T) {
	cert, key := selfSignedClientCert(t)
	for _, kind := range append(append([]signInKind{}, cookieSignIns...), bearerSignIns...) {
		for end, endIt := range ends {
			t.Run(kind.name+"/"+end, func(t *testing.T) {
				s := newMatrixServer(t)
				s.users = nil
				c := s.client(WithClientCertificate(cert, key), WithOidcClientID("app"), WithOidcClientSecret("s"))
				held := s.hold(kind.path)
				done := inBackground(func() error { return kind.run(s, c) })
				held.wait()
				_ = endIt(c)
				held.release(nil)
				if err := result(t, done); err == nil {
					t.Fatal("the overtaken sign-in succeeded")
				}
				if len(c.cookiesFor(checkPath)) != 0 || len(c.cookiesFor(refreshPath)) != 0 ||
					c.getCSRFToken() != "" || c.deviceCredential() != "" || c.adoptedOidcCredential() != "" {
					t.Fatal("the overtaken sign-in left a credential")
				}
			})
		}
	}
}

// -- row 9 ---------------------------------------------------------------------

func TestRow9ASecondSignInThatYieldsNoSession(t *testing.T) {
	answers := map[string]answerFunc{
		"undecodable body": func(w http.ResponseWriter, _ seenRequest) {
			setSession(w, "b", 1, 0)
			_, _ = w.Write([]byte("{not json"))
		},
		"MFA challenge": func(w http.ResponseWriter, _ seenRequest) {
			setSession(w, "b", 1, 0)
			w.WriteHeader(202)
			_, _ = w.Write([]byte(`{"mfa_required":true,"challenge_token":"c"}`))
		},
		"MFA setup required": stamped(403, map[string]any{"mfa_setup_required": true, "setup_token": "s"}),
		"no access cookie": func(w http.ResponseWriter, _ seenRequest) {
			http.SetCookie(w, &http.Cookie{Name: refreshCookie, Value: "r-b-1", Path: refreshPath})
			w.Header().Set("X-CSRF-Token", "csrf-b-1")
			_ = json.NewEncoder(w).Encode(signInBody("b"))
		},
		"500 that sets cookies": stamped(500, nil),
	}
	for name, answer := range answers {
		t.Run(name, func(t *testing.T) {
			s := newMatrixServer(t)
			c := s.signedIn()
			s.on(loginPath, answer)
			_ = login(c, "b")
			s.assertHolds(c, "a", 1)
		})
	}
}

// -- row 10 --------------------------------------------------------------------

func TestRow10LateAnswersSetNothing(t *testing.T) {
	calls := append([]struct {
		name, path string
		call       func(*Client) error
	}{}, authedCalls...)
	calls = append(calls, struct {
		name, path string
		call       func(*Client) error
	}{"unauthenticated account", resendVerificationPath, func(c *Client) error { return c.ResendVerification(bg, "a@example.test", raceOrg) }})
	for _, tc := range calls {
		path := pathOfCall(t, tc.call)
		for _, code := range []int{200, 500} {
			t.Run(tc.name+"/"+strconv.Itoa(code), func(t *testing.T) {
				s := newMatrixServer(t)
				c := s.signedIn(WithRetryDisabled())
				held := s.hold(path)
				done := inBackground(func() error { return tc.call(c) })
				held.wait()
				mustDo(t, login(c, "b"))
				held.release(stamped(code, map[string]any{"allowed": true, "items": []any{}}))
				_ = result(t, done)
				s.assertHolds(c, "b", 1)
			})
		}
	}
}

// -- row 11 --------------------------------------------------------------------

func TestRow11TheDecisionMemo(t *testing.T) {
	// Allowed for user a only.
	byUser := answerFunc(func(w http.ResponseWriter, r seenRequest) {
		allowed := strings.HasPrefix(holder(cookieOf(r.cookie, accessCookie)), "a-")
		_ = json.NewEncoder(w).Encode(map[string]any{"allowed": allowed})
	})
	decide := func(c *Client) bool {
		allowed, _, err := c.CheckAccess(bg, "read", raceResource)
		if err != nil {
			t.Error(err)
		}
		return allowed
	}
	memoed := func(s *matrixServer) *Client { return s.signedIn(WithDecisionMemoTTL(5 * time.Second)) }

	t.Run("a check completing after the second login is not kept", func(t *testing.T) {
		s := newMatrixServer(t)
		c := memoed(s)
		held := s.hold(checkPath)
		s.on(checkPath, byUser)
		done := inBackground(func() error { return check(c) })
		held.wait()
		mustDo(t, login(c, "b"))
		held.release(byUser)
		_ = result(t, done)
		if decide(c) {
			t.Fatal("b got a's decision")
		}
	})
	t.Run("a check completing while the second login is in flight is dropped", func(t *testing.T) {
		s := newMatrixServer(t)
		c := memoed(s)
		held := s.hold(checkPath)
		s.on(checkPath, byUser)
		done := inBackground(func() error { return check(c) })
		held.wait()
		second := s.hold(loginPath)
		signingIn := inBackground(func() error { return login(c, "b") })
		second.wait()
		held.release(byUser)
		_ = result(t, done)
		second.release(nil)
		mustDo(t, result(t, signingIn))
		if decide(c) {
			t.Fatal("b got a's decision")
		}
	})
	t.Run("a successful refresh clears it", func(t *testing.T) {
		s := newMatrixServer(t)
		c := memoed(s)
		held := s.hold(refreshPath)
		done := inBackground(func() error { return c.Refresh(bg) })
		held.wait()
		decide(c)
		held.release(nil)
		mustDo(t, result(t, done))
		decide(c)
		if s.count(checkPath) != 2 {
			t.Fatalf("%d checks", s.count(checkPath))
		}
	})
}

// -- row 12 --------------------------------------------------------------------

func TestRow12AnOperationOfSeveralRequests(t *testing.T) {
	user := map[string]any{"id": raceOrg, "username": "u", "email": "u@example.test", "status": "Active", "tenant_id": raceOrg}
	page := func(offset int) answerFunc {
		return reply(200, map[string]any{"items": []any{user}, "total": 2, "offset": offset, "limit": 1})
	}
	for name, change := range map[string]func(*Client) error{
		"login":  func(c *Client) error { return login(c, "b") },
		"logout": func(c *Client) error { return c.Logout(bg) },
	} {
		t.Run("listAll with "+name, func(t *testing.T) {
			s := newMatrixServer(t)
			c := s.signedIn()
			held := s.hold("/api/v1/users")
			s.on("/api/v1/users", page(1))
			done := inBackground(func() error { _, err := c.Users().ListAll(bg, Limited(1)); return err })
			held.wait()
			mustDo(t, change(c))
			held.release(page(0))
			authError(t, result(t, done))
			if s.count("/api/v1/users") != 1 {
				t.Fatalf("%d pages asked for", s.count("/api/v1/users"))
			}
		})
	}
	manifest := ManagementManifest{Resources: []ResourceSpec{{Key: "k", Name: "r", ResourceType: "x"}}}
	for name, run := range map[string]func(*Client) error{
		"plan":  func(c *Client) error { _, err := c.Manifest().Plan(bg, manifest); return err },
		"apply": func(c *Client) error { _, err := c.Manifest().Apply(bg, manifest); return err },
	} {
		t.Run("manifest "+name, func(t *testing.T) {
			s := newMatrixServer(t)
			c := s.signedIn()
			held := s.hold("/api/v1/resources")
			done := inBackground(func() error { return run(c) })
			held.wait()
			mustDo(t, login(c, "b"))
			before := s.total()
			held.release(nil)
			if err := result(t, done); err == nil {
				t.Fatal("the run went on under another session")
			}
			if s.total() != before {
				t.Fatalf("%d more requests", s.total()-before)
			}
		})
	}
}

// -- row 13 --------------------------------------------------------------------

func TestRow13RefreshAfterTheAccessCookieExpired(t *testing.T) {
	for _, kind := range cookieSignIns {
		t.Run(kind.name, func(t *testing.T) {
			s := newMatrixServer(t)
			s.users, s.maxAge = []string{"b"}, 1
			c := s.client()
			mustDo(t, kind.run(s, c))
			s.maxAge = 0
			waitForAccessCookieToExpire(t, c)
			mustDo(t, c.Refresh(bg))
			var body refreshRequestBody
			mustDo(t, json.Unmarshal([]byte(s.last(refreshPath).body), &body))
			if body.TenantID.String() != idFor("tenant", "b") || body.OrgID.String() != idFor("org", "b") {
				t.Fatalf("refreshed for %v %v", body.TenantID, body.OrgID)
			}
			s.assertHolds(c, "b", 2)
		})
	}
}

// An expired access cookie is refreshed on the way of an ordinary call too.
func TestACallWithAnExpiredAccessCookieRefreshes(t *testing.T) {
	for _, tc := range authedCalls {
		t.Run(tc.name, func(t *testing.T) {
			path := pathOfCall(t, tc.call)
			s := newMatrixServer(t)
			s.maxAge = 1
			c := s.signedIn()
			waitForAccessCookieToExpire(t, c)
			s.maxAge = 0
			s.on(path, func(w http.ResponseWriter, r seenRequest) {
				if cookieOf(r.cookie, accessCookie) != "" {
					t.Error("an expired cookie was sent")
				}
				w.WriteHeader(401)
			})
			mustDo(t, tc.call(c))
			if s.count(refreshPath) != 1 || s.count(path) != 2 {
				t.Fatalf("%d refreshes, %d requests", s.count(refreshPath), s.count(path))
			}
		})
	}
}

// -- row 14 --------------------------------------------------------------------

// stall sends headers and part of a body, then nothing, or a byte now and then
// so that no single read times out.
func (s *matrixServer) stall(trickle bool) answerFunc {
	return func(w http.ResponseWriter, _ seenRequest) {
		w.Header().Set("Content-Length", "1000")
		w.WriteHeader(200)
		_, _ = w.Write([]byte("{"))
		flusher := w.(http.Flusher)
		flusher.Flush()
		for i := 0; i < 100; i++ {
			select {
			case <-s.stop:
				return
			case <-time.After(50 * time.Millisecond):
			}
			if trickle {
				if _, err := w.Write([]byte(" ")); err != nil {
					return
				}
				flusher.Flush()
			}
		}
	}
}

func TestRow14AStalledBody(t *testing.T) {
	for name, trickle := range map[string]bool{"silent": false, "trickling": true} {
		within := func(t *testing.T, call func() error) error {
			t.Helper()
			started := time.Now()
			err := result(t, inBackground(call))
			if time.Since(started) > 2*time.Second {
				t.Fatalf("held for %v", time.Since(started))
			}
			return err
		}
		t.Run(name+" login", func(t *testing.T) {
			s := newMatrixServer(t)
			c := s.signedIn(WithTimeout(300 * time.Millisecond))
			s.on(loginPath, s.stall(trickle))
			if within(t, func() error { return login(c, "b") }) == nil {
				t.Fatal("login succeeded")
			}
			s.assertHolds(c, "a", 1)
		})
		t.Run(name+" refresh", func(t *testing.T) {
			s := newMatrixServer(t)
			c := s.signedIn(WithTimeout(300 * time.Millisecond))
			s.on(refreshPath, s.stall(trickle))
			first := inBackground(func() error { return c.Refresh(bg) })
			second := inBackground(func() error { return c.Refresh(bg) })
			for _, done := range []chan error{first, second} {
				if within(t, func() error { return <-done }) == nil {
					// A caller after the failed flight made its own refresh.
					continue
				}
			}
			mustDo(t, c.Refresh(bg))
		})
		t.Run(name+" logout", func(t *testing.T) {
			s := newMatrixServer(t)
			c := s.signedIn(WithTimeout(300 * time.Millisecond))
			s.on(logoutPath, s.stall(trickle))
			_ = within(t, func() error { return c.Logout(bg) })
			s.assertHoldsNothing(c)
		})
	}
}

// -- row 15 --------------------------------------------------------------------

func TestRow15ACancelledCaller(t *testing.T) {
	t.Run("login", func(t *testing.T) {
		s := newMatrixServer(t)
		c := s.signedIn()
		held := s.hold(loginPath)
		ctx, cancel := context.WithCancel(bg)
		done := inBackground(func() error { _, err := c.Login(ctx, "b@example.test", "pw"); return err })
		held.wait()
		cancel()
		if result(t, done) == nil {
			t.Fatal("login succeeded")
		}
		held.release(nil)
		s.assertHolds(c, "a", 1)
	})
	for _, cancelled := range []string{"leader", "waiter"} {
		t.Run("refresh "+cancelled, func(t *testing.T) {
			s := newMatrixServer(t)
			c := s.signedIn()
			held := s.hold(refreshPath)
			ctxA, cancelA := context.WithCancel(bg)
			ctxB, cancelB := context.WithCancel(bg)
			defer cancelA()
			defer cancelB()
			leader := inBackground(func() error { return c.Refresh(ctxA) })
			held.wait()
			joined := make(chan struct{})
			c.session.guard.Load().SetOnJoinForTest(func() { close(joined) })
			waiter := inBackground(func() error { return c.Refresh(ctxB) })
			<-joined
			stays := waiter
			if cancelled == "leader" {
				cancelA()
				if result(t, leader) == nil {
					t.Fatal("the cancelled caller succeeded")
				}
			} else {
				cancelB()
				if result(t, waiter) == nil {
					t.Fatal("the cancelled caller succeeded")
				}
				stays = leader
			}
			held.release(nil)
			mustDo(t, result(t, stays))
			if s.count(refreshPath) != 1 {
				t.Fatalf("%d refreshes", s.count(refreshPath))
			}
			mustDo(t, c.Refresh(bg))
			s.assertHolds(c, "a", 3)
		})
	}
	t.Run("logout", func(t *testing.T) {
		s := newMatrixServer(t)
		c := s.signedIn()
		s.hold(logoutPath)
		ctx, cancel := context.WithCancel(bg)
		cancel()
		if c.Logout(ctx) == nil {
			t.Fatal("logout succeeded")
		}
		s.assertHoldsNothing(c)
	})
}

// -- row 16 --------------------------------------------------------------------

func TestRow16NoSettledRefreshIsReused(t *testing.T) {
	t.Run("after a refused refresh", func(t *testing.T) {
		s := newMatrixServer(t)
		c := s.signedIn()
		s.on(checkPath, status(401), status(401))
		s.on(refreshPath, status(401), status(401), status(401))
		authError(t, check(c))
		if s.count(refreshPath) != 1 {
			t.Fatalf("%d refreshes", s.count(refreshPath))
		}
		authError(t, c.Refresh(bg))
		if s.count(refreshPath) != 2 {
			t.Fatalf("%d refreshes after an explicit one", s.count(refreshPath))
		}
	})
	t.Run("after a discarded refresh", func(t *testing.T) {
		s := newMatrixServer(t)
		c := s.signedIn()
		held := s.hold(refreshPath)
		stale := inBackground(func() error { return c.Refresh(bg) })
		held.wait()
		mustDo(t, login(c, "b"))
		mustDo(t, c.Refresh(bg))
		held.release(nil)
		authError(t, result(t, stale))
		s.assertHolds(c, "b", 2)
	})
	t.Run("a late 401 of an earlier token is replayed without another refresh", func(t *testing.T) {
		s := newMatrixServer(t)
		c := s.signedIn()
		held := s.hold(checkPath)
		done := inBackground(func() error { return check(c) })
		held.wait()
		mustDo(t, c.Refresh(bg))
		held.release(status(401))
		mustDo(t, result(t, done))
		if s.count(refreshPath) != 1 || s.count(checkPath) != 2 {
			t.Fatalf("%d refreshes, %d checks", s.count(refreshPath), s.count(checkPath))
		}
		// A 401 that refuses the current token, and an explicit refresh, each
		// make one.
		s.on(checkPath, status(401))
		mustDo(t, check(c))
		mustDo(t, c.Refresh(bg))
		if s.count(refreshPath) != 3 {
			t.Fatalf("%d refreshes", s.count(refreshPath))
		}
	})
}

// -- row 17 --------------------------------------------------------------------

func (s *matrixServer) paths() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, r := range s.seen[1:] {
		out = append(out, r.path)
	}
	return out
}

func samePaths(t *testing.T, got []string, want ...string) {
	t.Helper()
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("requests %v, want %v", got, want)
	}
}

func TestRow17LogoutOfAnExpiredSession(t *testing.T) {
	expired := func(t *testing.T) (*matrixServer, *Client) {
		s := newMatrixServer(t)
		s.maxAge = 1
		c := s.signedIn()
		s.maxAge = 0
		waitForAccessCookieToExpire(t, c)
		return s, c
	}
	t.Run("refreshes once and logs out with the new token", func(t *testing.T) {
		s, c := expired(t)
		mustDo(t, c.Logout(bg))
		samePaths(t, s.paths(), refreshPath, logoutPath)
		refresh, logout := s.seen[1], s.seen[2]
		if cookieOf(refresh.cookie, refreshCookie) != "r-a-1" || refresh.csrf != "csrf-a-1" {
			t.Fatalf("refresh sent %q %q", refresh.cookie, refresh.csrf)
		}
		if holder(cookieOf(logout.cookie, accessCookie)) != "a-2" || logout.csrf != "csrf-a-2" {
			t.Fatalf("logout sent %q %q", logout.cookie, logout.csrf)
		}
		s.assertHoldsNothing(c)
	})
	t.Run("a refused refresh is a failure and no logout is sent", func(t *testing.T) {
		s, c := expired(t)
		s.on(refreshPath, status(401))
		authError(t, c.Logout(bg))
		samePaths(t, s.paths(), refreshPath)
		s.assertHoldsNothing(c)
	})
	t.Run("only a 204 is success", func(t *testing.T) {
		for _, code := range []int{200, 202, 302, 307} {
			s := newMatrixServer(t)
			c := s.signedIn()
			s.on(logoutPath, status(code))
			if c.Logout(bg) == nil {
				t.Fatalf("a logout answered %d succeeded", code)
			}
			s.assertHoldsNothing(c)
		}
	})
	t.Run("a failed refresh is reported", func(t *testing.T) {
		s, c := expired(t)
		s.on(refreshPath, status(500))
		if c.Logout(bg) == nil {
			t.Fatal("logout succeeded")
		}
		samePaths(t, s.paths(), refreshPath)
		s.assertHoldsNothing(c)
	})
	t.Run("a logout answered 401 is retried once", func(t *testing.T) {
		s := newMatrixServer(t)
		c := s.signedIn()
		s.on(logoutPath, status(401), status(401))
		authError(t, c.Logout(bg))
		samePaths(t, s.paths(), logoutPath, refreshPath, logoutPath)
	})
	for _, code := range []int{200, 401, 500} {
		t.Run("waits for the refresh on the wire and uses its "+strconv.Itoa(code), func(t *testing.T) {
			s := newMatrixServer(t)
			c := s.signedIn()
			held := s.hold(refreshPath)
			refresh := inBackground(func() error { return c.Refresh(bg) })
			held.wait()
			generation := c.SessionGeneration()
			ending := inBackground(func() error { return c.Logout(bg) })
			waitFor(t, func() bool { return c.SessionGeneration() != generation })
			if code == 200 {
				held.release(nil)
			} else {
				held.release(status(code))
			}
			err := result(t, ending)
			mustDo(t, err)
			_ = result(t, refresh)
			if s.count(refreshPath) != 1 {
				t.Fatalf("%d refreshes", s.count(refreshPath))
			}
			switch code {
			case 200:
				if got := holder(cookieOf(s.last(logoutPath).cookie, accessCookie)); got != "a-2" {
					t.Fatalf("logged out with %q", got)
				}
			case 401:
				// A refused refresh proves nothing: the held token ends the session.
				if s.count(logoutPath) != 1 || holder(cookieOf(s.last(logoutPath).cookie, accessCookie)) != "a-1" {
					t.Fatal("not logged out with the held token")
				}
			default:
				// The access token is still usable, so it ends the session.
				if s.count(logoutPath) != 1 {
					t.Fatal("not logged out")
				}
			}
		})
	}
	for _, code := range []int{401, 500} {
		t.Run("reports the logout refused after a running refresh answered "+strconv.Itoa(code), func(t *testing.T) {
			s := newMatrixServer(t)
			c := s.signedIn()
			s.on(logoutPath, status(401))
			held := s.hold(refreshPath)
			refresh := inBackground(func() error { return c.Refresh(bg) })
			held.wait()
			generation := c.SessionGeneration()
			ending := inBackground(func() error { return c.Logout(bg) })
			waitFor(t, func() bool { return c.SessionGeneration() != generation })
			held.release(status(code))
			authError(t, result(t, ending))
			_ = result(t, refresh)
			if s.count(refreshPath) != 1 || s.count(logoutPath) != 1 {
				t.Fatalf("%d refreshes, %d logouts", s.count(refreshPath), s.count(logoutPath))
			}
			s.assertHoldsNothing(c)
		})
	}
	t.Run("reports a failed refresh in flight once the access token expired", func(t *testing.T) {
		s, c := expired(t)
		held := s.hold(refreshPath)
		refresh := inBackground(func() error { return c.Refresh(bg) })
		held.wait()
		generation := c.SessionGeneration()
		ending := inBackground(func() error { return c.Logout(bg) })
		waitFor(t, func() bool { return c.SessionGeneration() != generation })
		held.release(status(500))
		if result(t, ending) == nil {
			t.Fatal("logout succeeded")
		}
		_ = result(t, refresh)
		samePaths(t, s.paths(), refreshPath)
	})
}

// -- row 18 --------------------------------------------------------------------

func TestRow18AWaitingRetry(t *testing.T) {
	changes := map[string]func(*Client) error{
		"login":  func(c *Client) error { return login(c, "b") },
		"logout": func(c *Client) error { return c.Logout(bg) },
		"close":  func(c *Client) error { return c.Close() },
	}
	failures := map[string]answerFunc{"429": status(429), "503": status(503), "network error": drop}
	for _, tc := range authedCalls[:3] {
		path := pathOfCall(t, tc.call)
		for failure, answer := range failures {
			for change, run := range changes {
				t.Run(tc.name+"/"+failure+"/"+change, func(t *testing.T) {
					s := newMatrixServer(t)
					// On a reused connection net/http itself repeats a GET that
					// was cut off, which is not the retry under test.
					s.Config.SetKeepAlivesEnabled(false)
					var c *Client
					waited := false
					c = s.signedIn(WithTelemetryHook(func(event TelemetryEvent) {
						// Emitted before the wait; the change completes in it.
						if _, ok := event.(RetryEvent); ok && !waited {
							waited = true
							mustDo(t, run(c))
						}
					}))
					s.on(path, answer)
					authError(t, tc.call(c))
					if !waited || s.count(path) != 1 {
						t.Fatalf("waited %v, %d requests", waited, s.count(path))
					}
				})
			}
		}
	}
}

func TestRow18PollingLoops(t *testing.T) {
	changes := map[string]func(*Client) error{
		"login":  func(c *Client) error { return login(c, "b") },
		"logout": func(c *Client) error { return c.Logout(bg) },
		"close":  func(c *Client) error { return c.Close() },
	}
	type poll struct {
		run func(*matrixServer, *Client, func()) error
	}
	polls := map[string]poll{
		"device": {func(s *matrixServer, c *Client, during func()) error {
			c.pollSleep = func(context.Context, time.Duration) error { during(); return nil }
			_, err := c.DeviceLogin(bg, DeviceLoginParams{Configuration: s.configuration(), TenantID: raceOrg,
				OnUserCode: func(DeviceAuthorization) error { return nil }})
			return err
		}},
		"ciba": {func(s *matrixServer, c *Client, during func()) error {
			_, err := c.CibaAwait(bg, cibaStarted, CibaAwaitParams{Configuration: s.configuration(), TenantID: raceOrg, Clock: instantClock{during}})
			return err
		}},
	}
	for kind, p := range polls {
		for change, run := range changes {
			t.Run(kind+" waiting, "+change, func(t *testing.T) {
				s := newMatrixServer(t)
				c := s.signedIn(WithOidcClientID("app"), WithOidcClientSecret("s"))
				once := sync.Once{}
				if p.run(s, c, func() { once.Do(func() { mustDo(t, run(c)) }) }) == nil {
					t.Fatal("the poll went on")
				}
				if s.count("/oauth2/token") != 0 {
					t.Fatalf("%d token requests", s.count("/oauth2/token"))
				}
			})
			t.Run(kind+" answered after "+change, func(t *testing.T) {
				s := newMatrixServer(t)
				c := s.signedIn(WithOidcClientID("app"), WithOidcClientSecret("s"))
				held := s.hold("/oauth2/token")
				done := inBackground(func() error { return p.run(s, c, func() {}) })
				held.wait()
				mustDo(t, run(c))
				held.release(nil)
				if result(t, done) == nil {
					t.Fatal("the late token set was returned")
				}
			})
		}
	}
}

// -- rows 24 and 25 ------------------------------------------------------------

func TestRow24ALogoutNamesTheSessionThatIsCurrent(t *testing.T) {
	for _, kind := range cookieSignIns {
		for _, late := range []bool{false, true} {
			t.Run(kind.name+"/refresh answered after the logout: "+strconv.FormatBool(late), func(t *testing.T) {
				s := newMatrixServer(t)
				c := s.signedIn()
				held := s.hold(refreshPath)
				refresh := inBackground(func() error { return c.Refresh(bg) })
				held.wait()
				mustDo(t, kind.run(s, c))
				if !late {
					held.release(nil)
					_ = result(t, refresh)
				}
				mustDo(t, result(t, inBackground(func() error { return c.Logout(bg) })))
				if late {
					held.release(nil)
					_ = result(t, refresh)
				}
				if n := s.count(logoutPath); n != 1 {
					t.Fatalf("%d logouts were sent, want 1", n)
				}
				sent := s.last(logoutPath)
				if sent.csrf != "csrf-b-1" || holder(cookieIn(sent.cookie, accessCookie)) != "b-1" {
					t.Fatalf("the logout carried %q and CSRF token %q, want those of b", holder(cookieIn(sent.cookie, accessCookie)), sent.csrf)
				}
				if n := s.count(refreshPath); n != 1 {
					t.Fatalf("%d refreshes were sent, want 1", n)
				}
				s.assertHoldsNothing(c)
			})
		}
	}
}

func cookieIn(header, name string) string {
	for _, part := range strings.Split(header, "; ") {
		if value, ok := strings.CutPrefix(part, name+"="); ok {
			return value
		}
	}
	return ""
}

// overtakenOpaque runs a LoginOpaque that is overtaken while the answer to its
// login/start is held, and returns its error.
func overtakenOpaque(t *testing.T, s *matrixServer, c *Client, password string, overtake func()) error {
	t.Helper()
	s.opaque.enrol(t, c, "pw")
	held := s.hold(opaqueLoginStartPath)
	done := inBackground(func() error {
		_, err := c.LoginOpaque(bg, "b@example.test", password)
		return err
	})
	held.wait()
	overtake()
	held.release(s.opaqueStart(t))
	return result(t, done)
}

// opaqueStart is the ordinary answer to login/start.
func (s *matrixServer) opaqueStart(t *testing.T) answerFunc {
	t.Helper()
	return func(w http.ResponseWriter, r seenRequest) {
		again := httptest.NewRequest(http.MethodPost, opaqueLoginStartPath, strings.NewReader(r.body))
		s.opaque.loginStart(w, again)
	}
}

func TestRow25AnOvertakenOpaqueLoginSendsNothingMore(t *testing.T) {
	overtaking := map[string]func(*testing.T, *Client){
		"logout": func(t *testing.T, c *Client) { mustDo(t, c.Logout(bg)) },
		"close":  func(t *testing.T, c *Client) { mustDo(t, c.Close()) },
		"login":  func(t *testing.T, c *Client) { mustDo(t, login(c, "b")) },
	}
	for name, overtake := range overtaking {
		for _, password := range []string{"pw", "wrong"} { // wrong: the fallback of an optional tenant
			t.Run(name+"/"+password, func(t *testing.T) {
				s := newMatrixServer(t)
				s.opaque.mode = opaqueModeOptional
				c := s.signedIn()
				logins := s.count(loginPath)
				err := overtakenOpaque(t, s, c, password, func() {
					overtake(t, c)
					logins = s.count(loginPath)
				})
				authError(t, err)
				if s.count(opaqueLoginFinishPath) != 0 || s.count(loginPath) != logins {
					t.Fatal("the overtaken sign-in sent another request")
				}
				if name == "login" {
					s.assertHolds(c, "b", 1)
				} else {
					s.assertHoldsNothing(c)
				}
			})
		}
	}
}

// A sign-in that ends in an adopted bearer token sends no token request once it
// is overtaken while it reads the discovery document.
func TestRow25AnOvertakenGrantSendsNoTokenRequest(t *testing.T) {
	const discovery = "/.well-known/openid-configuration"
	grants := map[string]func(*Client) error{
		"clientCredentials": func(c *Client) error {
			_, err := c.LoginClientCredentials(bg, LoginClientCredentialsParams{AdoptAsCredential: true, TenantID: raceOrg})
			return err
		},
		"nativeSignIn": func(c *Client) error {
			_, err := c.LoginWithProviderIdToken(bg, LoginWithProviderIdTokenParams{Provider: "google", IDToken: "x", Nonce: "n",
				AdoptAsCredential: true, TenantID: raceOrg})
			return err
		},
		"deviceLogin": func(c *Client) error {
			_, err := c.DeviceLogin(bg, DeviceLoginParams{AdoptAsCredential: true, TenantID: raceOrg,
				OnUserCode: func(DeviceAuthorization) error { return nil }})
			return err
		},
		"ciba": func(c *Client) error {
			_, err := c.CibaAwait(bg, cibaStarted, CibaAwaitParams{AdoptAsCredential: true, TenantID: raceOrg, Clock: instantClock{}})
			return err
		},
	}
	for name, grant := range grants {
		for end, endIt := range ends {
			t.Run(name+"/"+end, func(t *testing.T) {
				s := newMatrixServer(t)
				c := s.signedIn(WithOidcClientID("app"), WithOidcClientSecret("s"))
				held := s.hold(discovery)
				done := inBackground(func() error { return grant(c) })
				held.wait()
				mustDo(t, endIt(c))
				before := s.total()
				held.release(reply(http.StatusOK, map[string]any{
					"issuer": s.URL, "authorization_endpoint": s.URL + "/oauth2/authorize", "token_endpoint": s.URL + "/oauth2/token",
					"jwks_uri": s.URL + "/oauth2/jwks", "device_authorization_endpoint": s.URL + "/oauth2/device_authorization",
				}))
				if err := result(t, done); err == nil {
					t.Fatal("the overtaken sign-in succeeded")
				}
				if n := s.total() - before; n != 0 {
					t.Fatalf("%d requests were sent after the %s", n, end)
				}
				s.assertHoldsNothing(c)
			})
		}
	}
}

func TestRow25AClosedClientSendsNoSignIn(t *testing.T) {
	cert, key := selfSignedClientCert(t)
	for _, kind := range append(append([]signInKind{}, cookieSignIns...), bearerSignIns...) {
		t.Run(kind.name, func(t *testing.T) {
			s := newMatrixServer(t)
			c := s.client(WithClientCertificate(cert, key), WithOidcClientID("app"), WithOidcClientSecret("s"))
			s.opaque.enrol(t, c, "pw")
			mustDo(t, c.Close())
			before := s.total()
			run := kind.run
			if kind.name == "loginOpaque" { // enrolling needs an open client
				run = func(_ *matrixServer, c *Client) error {
					_, err := c.LoginOpaque(bg, "b@example.test", "pw")
					return err
				}
			}
			if err := run(s, c); err == nil {
				t.Fatal("a closed client signed in")
			}
			if n := s.total() - before; n != 0 {
				t.Fatalf("a closed client sent %d requests", n)
			}
		})
	}
}
