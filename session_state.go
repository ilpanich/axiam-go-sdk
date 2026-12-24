package axiam

// The session's credential state: what decides whether a refresh that was on
// the wire may still be applied, or a request repeated (CONTRACT.md §9
// rule 8), and the refusal that follows a logout.

import (
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"sync"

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

// heldJar sends the real jar's cookies and keeps a response's Set-Cookie
// aside: net/http stores cookies on receipt, before the SDK can know whether
// the refresh that received them is still wanted.
type heldJar struct {
	real http.CookieJar
	mu   sync.Mutex
	held []heldCookies
}

type heldCookies struct {
	u       *url.URL
	cookies []*http.Cookie
}

// Cookies implements http.CookieJar.
func (j *heldJar) Cookies(u *url.URL) []*http.Cookie { return j.real.Cookies(u) }

// SetCookies implements http.CookieJar.
func (j *heldJar) SetCookies(u *url.URL, cookies []*http.Cookie) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.held = append(j.held, heldCookies{u: u, cookies: cookies})
}

// beginCredentialChange is called by every operation that establishes or ends
// a session, before its request: a refresh already on the wire is discarded,
// and none starts until the returned function runs.
func (c *Client) beginCredentialChange() (end func()) {
	s := c.session
	s.credMu.Lock()
	s.credEpoch++
	s.changedAt = sendmark.Tick()
	s.changing++
	s.credMu.Unlock()
	s.guard.Store(&refreshguard.Guard{})
	return func() {
		s.credMu.Lock()
		s.changing--
		s.credMu.Unlock()
	}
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

// signedIn records that a new session or credential is now held.
func (c *Client) signedIn() {
	c.session.credMu.Lock()
	defer c.session.credMu.Unlock()
	c.session.signedOut = false
}

// forgetSession drops everything the client holds of the session: cookies,
// CSRF token, adopted bearer credentials and the refresh guard.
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
}

// signOut marks the session ended and forgets it.
func (c *Client) signOut() {
	c.session.credMu.Lock()
	c.session.credEpoch++
	c.session.changedAt = sendmark.Tick()
	c.session.signedOut = true
	c.session.credMu.Unlock()
	c.forgetSession()
}

// refreshEpoch is the generation a refresh starting now belongs to; false
// while a login or logout is in progress, or after a logout or close.
func (c *Client) refreshEpoch() (uint64, bool) {
	c.session.credMu.Lock()
	defer c.session.credMu.Unlock()
	return c.session.credEpoch, c.session.changing == 0 && !c.session.signedOut
}

// commitRefresh stores what a refresh response carried, unless a credential
// change has happened since the refresh started.
func (c *Client) commitRefresh(epoch uint64, jar *heldJar, resp *http.Response) bool {
	c.session.credMu.Lock()
	defer c.session.credMu.Unlock()
	if c.session.credEpoch != epoch {
		return false
	}
	for _, h := range jar.held {
		c.httpc.Jar.SetCookies(h.u, h.cookies)
	}
	c.captureCSRFFromResponse(resp)
	return true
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
