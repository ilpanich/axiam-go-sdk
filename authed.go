package axiam

import (
	"context"
	"errors"
	"net/http"
)

// doAuthed sends a request that acts for the signed-in session. A 401 is
// answered by one shared refresh and one replay (CONTRACT.md §9 rules 1 and 2),
// for the session the request was sent under only.
func (c *Client) doAuthed(req *http.Request) (*http.Response, error) {
	if err := c.ensureSignedIn(); err != nil {
		return nil, err
	}
	// Taken before sending, which adds the session's headers and cookies.
	again := req.Clone(req.Context())
	resp, sent, err := c.send(req, sendOptions{})
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		return resp, err
	}
	// The order matters: the token the guard holds is read before the jar's,
	// so a refresh that settles in between is not repeated.
	observed, _ := c.session.guard.Load().CachedAccessToken()
	if err := c.ensureSameSession(sent.epoch); err != nil {
		drain(resp)
		return nil, err
	}
	if !c.canRefreshAfter401() {
		return resp, nil
	}
	drain(resp)

	if current := c.cookieValue(accessCookie); current == "" || current == sent.access {
		if err := c.refresh(req.Context(), &sent.epoch, string(observed)); err != nil {
			return nil, refreshFailed(err)
		}
	}

	if hook := c.session.beforeReplay; hook != nil {
		c.session.beforeReplay = nil
		hook()
	}

	if req.GetBody != nil {
		body, err := req.GetBody()
		if err != nil {
			return nil, &NetworkError{Message: "failed to rewind the request body: " + err.Error()}
		}
		again.Body = body
	}
	// send refuses if the session changed while the refresh ran.
	resp, _, err = c.send(again, sendOptions{only: &sent.epoch})
	return resp, err
}

// refreshFailed reports the failure of a refresh made for a refused request:
// an AuthError to every waiter (§9 rule 2), and never retried. A caller that
// stopped waiting keeps its context's error.
func refreshFailed(err error) error {
	var auth *AuthError
	if errors.As(err, &auth) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	return &AuthError{Message: "the refresh after a 401 failed: " + err.Error()}
}

// canRefreshAfter401 reports whether a cookie session that can be refreshed is
// held. An adopted bearer credential is never refreshed (§6.1 rule 6).
func (c *Client) canRefreshAfter401() bool {
	if c.ensureSignedIn() != nil || c.deviceCredential() != "" || c.adoptedOidcCredential() != "" {
		return false
	}
	for _, ck := range c.cookiesFor(refreshPath) {
		if ck.Name != refreshCookie {
			continue
		}
		_, haveTenant := c.resolvedOrgTenantID()
		_, haveOrg := c.resolvedOrgID()
		return haveTenant && haveOrg
	}
	return false
}
