package axiam

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
)

// doAuthed sends a request that acts for the signed-in session. A 401 is
// answered by one shared refresh and one replay (CONTRACT.md §9 rules 1 and 2),
// for the session the request was sent under only.
//
// A request that carries the current password or a single-use proof, and one
// marked by sendOnce, is sent once: its 401 starts no refresh and is the
// caller's answer.
func (c *Client) doAuthed(req *http.Request) (*http.Response, error) {
	if err := c.ensureSignedIn(); err != nil {
		return nil, err
	}
	once := isSentOnce(req)
	// An access token the client knows to be gone is renewed before such a
	// request, which could not be repeated afterwards.
	if once && !usable(c.cookieValue(accessCookie)) && c.canRefreshAfter401() {
		epoch := c.SessionGeneration()
		if err := c.refresh(req.Context(), &epoch, ""); err != nil {
			return nil, refreshFailed(err)
		}
	}
	// Taken before sending, which adds the session's headers and cookies.
	again := req.Clone(req.Context())
	resp, sent, err := c.send(req, sendOptions{})
	if err != nil || resp.StatusCode != http.StatusUnauthorized || once {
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

// sentOnceKey marks a request context whose request is never repeated.
type sentOnceKey struct{}

// sendOnce marks a call as one that is sent once whatever its body says (the
// provider-link operations other than the list, §38.1 rule 12).
func sendOnce(ctx context.Context) context.Context {
	return context.WithValue(ctx, sentOnceKey{}, true)
}

// singleUseMembers are the request body members that must not be sent twice:
// the current password, which the server counts towards a lockout, and proofs
// that are good for one use.
var singleUseMembers = []string{
	"current_password", "totp_code", "state_token", "setup_token", "state", "token",
	"factor_proof", "step_up_token",
}

func isSentOnce(req *http.Request) bool {
	if req.Context().Value(sentOnceKey{}) != nil {
		return true
	}
	if req.GetBody == nil {
		return false
	}
	body, err := req.GetBody()
	if err != nil {
		return false
	}
	var members map[string]json.RawMessage
	if json.NewDecoder(body).Decode(&members) != nil {
		return false
	}
	for _, name := range singleUseMembers {
		if _, ok := members[name]; ok {
			return true
		}
	}
	return false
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
