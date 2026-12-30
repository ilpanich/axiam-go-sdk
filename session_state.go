package axiam

// The session's credential state: what one request may read from the session and
// what its answer may write into it (CONTRACT.md §9 rules 8 to 10).
//
// Every request goes out through send, which binds it to the session it is sent
// under. What its response sets is written only if that session is still the
// current one. A sign-in is adopted in one step, or not at all.

import (
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"slices"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/ilpanich/axiam-go-sdk/internal/refreshguard"
	"github.com/ilpanich/axiam-go-sdk/internal/sendmark"
)

// sessionJar is the SDK's cookie jar: a cookiejar.Jar that can be emptied,
// so a logout or close leaves no cookie behind, at any path.
type sessionJar struct {
	mu    sync.RWMutex
	inner *cookiejar.Jar
}

func newSessionJar() (*sessionJar, error) {
	inner, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}
	return &sessionJar{inner: inner}, nil
}

// Cookies implements http.CookieJar.
func (j *sessionJar) Cookies(u *url.URL) []*http.Cookie {
	j.mu.RLock()
	defer j.mu.RUnlock()
	return j.inner.Cookies(u)
}

// SetCookies implements http.CookieJar.
func (j *sessionJar) SetCookies(u *url.URL, cookies []*http.Cookie) {
	j.mu.RLock()
	defer j.mu.RUnlock()
	j.inner.SetCookies(u, cookies)
}

func (j *sessionJar) reset() {
	inner, err := cookiejar.New(nil)
	if err != nil {
		return // cookiejar.New(nil) has no failing path.
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	j.inner = inner
}

type heldCookies struct {
	u       *url.URL
	cookies []*http.Cookie
}

// sendingJar is the jar one request is sent with. net/http stores cookies on
// receipt, before the SDK can know whether the answer is still wanted, so this
// jar keeps them aside. The cookies of the first hop were read together with the
// session the request belongs to.
type sendingJar struct {
	c        *Client
	epoch    uint64
	outbound bool
	first    string
	cookies  []*http.Cookie

	mu   sync.Mutex
	held []heldCookies
}

// Cookies implements http.CookieJar.
func (j *sendingJar) Cookies(u *url.URL) []*http.Cookie {
	if !j.outbound {
		return nil
	}
	if u.String() == j.first {
		return j.cookies
	}
	// A redirect: only while the session is still the one that sent it.
	j.c.session.credMu.Lock()
	defer j.c.session.credMu.Unlock()
	if j.c.session.credEpoch != j.epoch {
		return nil
	}
	return j.c.httpc.Jar.Cookies(u)
}

// SetCookies implements http.CookieJar.
func (j *sendingJar) SetCookies(u *url.URL, cookies []*http.Cookie) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.held = append(j.held, heldCookies{u: u, cookies: cookies})
}

// sending is what is known of one request after it was answered.
type sending struct {
	epoch  uint64 // the session the request belongs to
	access string // the access cookie it carried
	held   []heldCookies
	csrf   string // the response's X-CSRF-Token
}

func heldValue(held []heldCookies, name string) string {
	value := ""
	for _, h := range held {
		for _, ck := range h.cookies {
			if ck.Name == name && ck.MaxAge >= 0 {
				value = ck.Value
			}
		}
	}
	return value
}

// commit writes what an answer set into the session, unless the session it was
// sent under is gone. It reports whether it did.
func (c *Client) commit(s *sending) bool {
	c.session.credMu.Lock()
	defer c.session.credMu.Unlock()
	if c.session.credEpoch != s.epoch {
		return false
	}
	c.store(s.held, s.csrf)
	return true
}

// store writes cookies and a CSRF token; the caller holds credMu.
func (c *Client) store(held []heldCookies, csrf string) {
	for _, h := range held {
		c.httpc.Jar.SetCookies(h.u, h.cookies)
	}
	if csrf != "" {
		c.session.csrfMu.Lock()
		c.session.csrfToken = csrf
		c.session.csrfMu.Unlock()
	}
}

// refreshFlight is the session refresh on the wire, kept so that a logout can
// use its result instead of presenting the same single-use refresh token again.
// The fields below done are set before it is closed.
type refreshFlight struct {
	done   chan struct{}
	status int
	held   []heldCookies
	csrf   string
	err    error
}

// signIn is one sign-in in progress: it is adopted whole, or not at all.
type signIn struct {
	ended   uint64 // how often the session had been ended when it began
	started uint64 // its place in the order sign-ins were started
	held    []heldCookies
	csrf    string
}

func (t *signIn) keep(s *sending) {
	t.held = append(t.held, s.held...)
	if s.csrf != "" {
		t.csrf = s.csrf
	}
}

// beginSignIn is called by every sign-in and credential adoption before its
// first request.
func (c *Client) beginSignIn() *signIn {
	c.session.credMu.Lock()
	defer c.session.credMu.Unlock()
	c.session.started++
	return &signIn{ended: c.session.ended, started: c.session.started}
}

// stillWanted refuses a sign-in that a logout or close has overtaken, or that
// completes after a later-started one was adopted; the caller holds credMu.
func (c *Client) stillWanted(t *signIn) error {
	if c.session.ended != t.ended {
		return &AuthError{Message: "the client was logged out or closed while signing in"}
	}
	if t.started < c.session.adopted {
		return &AuthError{Message: "a sign-in started after this one has already been adopted"}
	}
	return nil
}

// requireWanted refuses the challenge or pending setup of a sign-in that was
// overtaken: nothing may be continued from it (§9 rule 10).
func (c *Client) requireWanted(t *signIn) error {
	c.session.credMu.Lock()
	defer c.session.credMu.Unlock()
	return c.stillWanted(t)
}

// newGeneration records a session change; the caller holds credMu.
func (c *Client) newGeneration() {
	c.session.credEpoch++
	c.session.changedAt = sendmark.Tick()
	// A refresh still on the wire belongs to the session that is gone.
	c.session.inflight = nil
}

// adoptCookieSession replaces whatever the client holds with the cookie session
// a sign-in's response established, in one step. A response without a readable
// access token changes nothing.
func (c *Client) adoptCookieSession(t *signIn, apply func()) error {
	access := heldValue(t.held, accessCookie)
	if access == "" {
		return &AuthError{Message: "server response did not set the axiam_access cookie"}
	}
	claims, err := decodeUnverifiedClaims(access)
	if err != nil {
		return &AuthError{Message: "failed to decode access token claims: " + err.Error()}
	}

	c.session.credMu.Lock()
	defer c.session.credMu.Unlock()
	if err := c.stillWanted(t); err != nil {
		return err
	}
	// The federation browser binding is not a session credential: a sign-in in
	// between a provider sign-in and the acceptance of its link offer must keep
	// it (contract 1.75, §38.1 rule 10). What this response sets wins.
	binding := c.federationBinding()
	c.forgetSession()
	c.session.adopted = t.started
	c.restoreFederationBinding(binding)
	c.store(t.held, t.csrf)
	c.keepSessionIdentity(uuidOrNil(claims.OrgID), uuidOrNil(claims.TenantID))
	c.session.guard.Load().Seed(
		refreshguard.Sensitive(access),
		refreshguard.Sensitive(heldValue(t.held, refreshCookie)),
		claims.Exp)
	c.session.signedOut = false
	c.newGeneration()
	if apply != nil {
		apply()
	}
	return nil
}

// adoptBearer replaces the credential with a bearer token (the mTLS device
// login, or an OAuth2 grant adopted as the Client's credential). It is a login:
// the cookies, CSRF token and identifiers of the session held before go in the
// same step, and what the sign-in's own responses set is not kept.
func (c *Client) adoptBearer(t *signIn, apply func()) error {
	c.session.credMu.Lock()
	defer c.session.credMu.Unlock()
	if err := c.stillWanted(t); err != nil {
		return err
	}
	c.forgetSession()
	c.session.adopted = t.started
	c.session.signedOut = false
	c.newGeneration()
	apply()
	return nil
}

// SessionGeneration identifies the session this Client currently holds. It
// changes on every login, adopted credential, logout and Close. A request
// belongs to the generation it was sent under: whoever repeats one (the gRPC
// clients, after a refresh) compares it first and does not repeat a request
// under another session (CONTRACT.md §9 rule 8).
func (c *Client) SessionGeneration() uint64 {
	c.session.credMu.Lock()
	defer c.session.credMu.Unlock()
	return c.session.credEpoch
}

// boundToSender ties a Refresh made on behalf of a request already sent (the
// gRPC clients, after UNAUTHENTICATED) to the session that request was sent
// under: it refuses if that session is gone, and leaves a check for the sender
// to run again right before it repeats the request.
func (c *Client) boundToSender(mark *sendmark.Mark) error {
	c.session.credMu.Lock()
	changedAt, epoch := c.session.changedAt, c.session.credEpoch
	c.session.credMu.Unlock()
	if changedAt > mark.SentAt {
		return errSessionChanged()
	}
	mark.Still = func() error { return c.ensureSameSession(epoch) }
	return nil
}

// noteRenewal records that a refresh renewed the session's access token.
func (c *Client) noteRenewal() {
	c.session.credMu.Lock()
	defer c.session.credMu.Unlock()
	c.session.renewedAt = sendmark.Tick()
}

// renewedSince reports whether a refresh succeeded after the clock read at.
func (c *Client) renewedSince(at uint64) bool {
	c.session.credMu.Lock()
	defer c.session.credMu.Unlock()
	return c.session.renewedAt > at
}

// signedIn records that a new session or credential is now held.
func (c *Client) signedIn() {
	c.session.credMu.Lock()
	defer c.session.credMu.Unlock()
	c.session.signedOut = false
}

// dropTokenOf drops a kept service-account token once that account's secret has
// been rotated: the rotation ends it (CONTRACT.md §12.1, contract 1.76). That is
// a session change. A token that names another account, and a cookie session,
// stay.
func (c *Client) dropTokenOf(account uuid.UUID) {
	c.session.credMu.Lock()
	defer c.session.credMu.Unlock()
	names := func(token Sensitive) bool {
		if token == "" {
			return false
		}
		claims, err := decodeUnverifiedClaims(token.expose())
		if err != nil {
			return false
		}
		subject, err := uuid.Parse(claims.Sub)
		return err == nil && subject == account
	}
	device, adopted := names(c.deviceCredential()), names(c.adoptedOidcCredential())
	if !device && !adopted {
		return
	}
	if device {
		// Not adoptDeviceCredential: it takes credMu.
		c.session.deviceMu.Lock()
		c.session.deviceToken = ""
		c.session.deviceMu.Unlock()
	}
	if adopted {
		c.adoptOidcCredential("")
	}
	c.newGeneration()
	c.session.memo.clear()
}

// forgetSession drops everything the client holds of the session: cookies,
// CSRF token, adopted bearer credentials, the refresh guard, the decision memo
// and the identifiers kept for a refresh.
func (c *Client) forgetSession() {
	if jar, ok := c.httpc.Jar.(*sessionJar); ok {
		jar.reset()
	}
	c.session.csrfMu.Lock()
	c.session.csrfToken = ""
	c.session.csrfMu.Unlock()
	c.adoptOidcCredential("")
	c.adoptDeviceCredential("")
	c.session.guard.Store(&refreshguard.Guard{})
	c.keepSessionIdentity(nil, nil)
	c.session.principalTenantMu.Lock()
	c.session.principalTenant = nil
	c.session.principalTenantMu.Unlock()
	c.resetScopeUnknown()
	c.session.memo.clear()
}

// endSession marks the session ended and forgets it; the caller holds credMu.
func (c *Client) endSession() {
	c.newGeneration()
	c.session.ended++
	c.session.signedOut = true
	c.forgetSession()
}

// signOut marks the session ended and forgets it.
func (c *Client) signOut() {
	c.session.credMu.Lock()
	defer c.session.credMu.Unlock()
	c.endSession()
}

// ensureSignedIn refuses an authenticated call after a logout without
// sending it (CONTRACT.md §9 rule 8).
func (c *Client) ensureSignedIn() error {
	c.session.credMu.Lock()
	defer c.session.credMu.Unlock()
	if c.session.signedOut {
		return &AuthError{Message: "logged out: sign in again before this call"}
	}
	return nil
}

// ensureSameSession is checked before a request is repeated.
func (c *Client) ensureSameSession(generation uint64) error {
	if c.SessionGeneration() != generation {
		return errSessionChanged()
	}
	return nil
}

func errSessionChanged() error {
	return &AuthError{Message: "the session changed under this call (login, logout or close)"}
}

// totalTimeout bounds a sign-in, refresh or logout, the response body
// included, even when the client was configured with no timeout.
func totalTimeout(configured time.Duration) time.Duration {
	if configured > 0 {
		return configured
	}
	return defaultConnectRequestTimeout
}

// The names of the browser-binding cookie of a federation flow: with the Secure
// prefix, and the plain one of a server without TLS.
var federationBindingCookies = []string{"__Host-axiam_fed_bind", "axiam_fed_bind"}

// federationBindingMaxAge is the server's own lifetime of that cookie.
const federationBindingMaxAge = 15 * 60

// federationBinding reads the binding cookies the jar holds for this origin.
func (c *Client) federationBinding() []*http.Cookie {
	var held []*http.Cookie
	for _, ck := range c.httpc.Jar.Cookies(c.baseURL) {
		if slices.Contains(federationBindingCookies, ck.Name) {
			held = append(held, ck)
		}
	}
	return held
}

// restoreFederationBinding puts them back into the emptied jar. The jar keeps
// no attributes, so they are set again as the server sets them.
func (c *Client) restoreFederationBinding(held []*http.Cookie) {
	for _, ck := range held {
		c.httpc.Jar.SetCookies(c.baseURL, []*http.Cookie{{
			Name: ck.Name, Value: ck.Value, Path: "/", MaxAge: federationBindingMaxAge,
			Secure: c.baseURL.Scheme == "https", HttpOnly: true, SameSite: http.SameSiteStrictMode,
		}})
	}
}
