package axiam

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/google/uuid"
)

// Logout performs POST /api/v1/auth/logout (CONTRACT.md §1) and clears
// in-memory token state.
func (c *Client) Logout(ctx context.Context) error {
	if err := c.ensureOpen(); err != nil {
		return err
	}
	// The client holds nothing of the session from here on, whatever the
	// server answers and whenever it does (§9 rule 9).
	d := c.detach()
	if d.sessionless {
		// The adopted token names no session of this client's own: it is
		// discarded and nothing is sent (§6.1 rule 11).
		return nil
	}

	ctx, cancel := context.WithTimeout(ctx, totalTimeout(c.httpc.Timeout))
	defer cancel()

	spent := false // the single-use refresh token has been presented
	if d.flight != nil {
		select {
		case <-d.flight.done:
		case <-ctx.Done():
			return newNetworkError(fmt.Sprintf("logout abandoned while a refresh was in flight: %v", ctx.Err()), nil, ctx.Err())
		}
		// That refresh spent the token. However it went, the logout is sent
		// once, with its result or with the access token already held.
		spent = true
		if d.flight.status == http.StatusOK && heldValue(d.flight.held, accessCookie) != "" {
			d.absorb(d.flight.held, d.flight.csrf)
		} else if d.access == "" && d.flight.err != nil {
			return d.flight.err
		}
	}

	if !spent && !usable(d.access) && d.canRefresh() {
		spent = true
		if err := d.refresh(ctx); err != nil {
			return err
		}
	}
	if d.bearer != "" {
		return d.sendBearer(ctx)
	}
	if d.access == "" {
		return &AuthError{Message: "no active session to log out"}
	}

	resp, err := d.send(ctx)
	if err != nil {
		return err
	}
	if resp.StatusCode == http.StatusUnauthorized && !spent && d.canRefresh() {
		drain(resp)
		if err := d.refresh(ctx); err != nil {
			return err
		}
		if resp, err = d.send(ctx); err != nil {
			return err
		}
	}
	return loggedOut(resp)
}

// loggedOut reads the answer to a logout. Only a 204 is a success (CONTRACT.md
// §9 rule 9).
func loggedOut(resp *http.Response) error {
	defer drain(resp)
	if resp.StatusCode == http.StatusNoContent {
		return nil
	}
	return mapErrorResponse(resp)
}

// detached is what a logout took with it. Nothing here goes back into the
// client.
type detached struct {
	c             *Client
	access        string
	refreshWith   []*http.Cookie
	logoutWith    []*http.Cookie
	csrf          string
	workspace     refreshRequestBody
	workspaceSeen bool
	flight        *refreshFlight
	bearer        Sensitive // an native sign-in token, which ends its own session
	sessionless   bool      // an adopted token that names no session
}

// detach takes what a logout needs and ends the session in one step.
func (c *Client) detach() *detached {
	c.session.credMu.Lock()
	defer c.session.credMu.Unlock()

	d := &detached{
		c:           c,
		access:      c.cookieValue(accessCookie),
		refreshWith: c.cookiesFor(refreshPath),
		logoutWith:  c.cookiesFor(logoutPath),
		csrf:        c.getCSRFToken(),
		flight:      c.session.inflight,
	}
	tenantID, haveTenant := c.resolvedOrgTenantID()
	orgID, haveOrg := c.resolvedOrgID()
	d.workspace = refreshRequestBody{TenantID: tenantID, OrgID: orgID}
	d.workspaceSeen = haveTenant && haveOrg
	switch token, grant := c.adoptedBearer(); {
	case token != "" && grant == nativeGrant:
		d.bearer = token
	case token != "" || c.deviceCredential() != "":
		d.sessionless = true
	}
	c.session.inflight = nil
	c.endSession()
	return d
}

// cookiesFor is what the jar would send to path.
func (c *Client) cookiesFor(path string) []*http.Cookie {
	u, err := url.Parse(c.url(path))
	if err != nil {
		return nil
	}
	return c.httpc.Jar.Cookies(u)
}

// usable reports whether an access token is held and not past its expiry.
func usable(access string) bool {
	if access == "" {
		return false
	}
	claims, err := decodeUnverifiedClaims(access)
	return err != nil || claims.Exp == 0 || claims.Exp > time.Now().Unix()
}

func (d *detached) canRefresh() bool {
	if !d.workspaceSeen {
		return false
	}
	for _, ck := range d.refreshWith {
		if ck.Name == refreshCookie {
			return true
		}
	}
	return false
}

// absorb takes a refresh's cookies for this logout only.
func (d *detached) absorb(held []heldCookies, csrf string) {
	if access := heldValue(held, accessCookie); access != "" {
		d.access = access
		cookies := []*http.Cookie{{Name: accessCookie, Value: access}}
		for _, ck := range d.logoutWith {
			if ck.Name != accessCookie {
				cookies = append(cookies, ck)
			}
		}
		d.logoutWith = cookies
	}
	if csrf != "" {
		d.csrf = csrf
	}
}

// post sends one request carrying the detached credentials and storing nothing.
func (d *detached) post(ctx context.Context, path string, body any, cookies []*http.Cookie) (*http.Response, error) {
	payload, err := json.Marshal(body)
	if err != nil {
		return nil, &NetworkError{Message: fmt.Sprintf("failed to encode the request: %v", err)}
	}
	req, err := d.c.newRequest(ctx, http.MethodPost, path, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Tenant-ID", d.c.tenantSlug)
	if d.c.actingTenant != nil {
		req.Header.Set("X-Axiam-Tenant", d.c.actingTenant.String())
	}
	if d.csrf != "" {
		req.Header.Set("X-CSRF-Token", d.csrf)
	}
	if d.bearer != "" {
		req.Header.Set("Authorization", "Bearer "+d.bearer.expose())
	}
	for _, ck := range cookies {
		req.AddCookie(ck)
	}
	sender := *d.c.httpc
	sender.Jar = nil
	sender.Timeout = totalTimeout(sender.Timeout)
	resp, err := sender.Do(req)
	if err != nil {
		return nil, newNetworkError(fmt.Sprintf("request failed: %v", err), nil, err)
	}
	return resp, nil
}

// refresh is the one private refresh of a logout. A refusal is an error like
// any other: a 401 does not prove that the session is over.
func (d *detached) refresh(ctx context.Context) error {
	resp, err := d.post(ctx, refreshPath, d.workspace, d.refreshWith)
	if err != nil {
		return err
	}
	defer drain(resp)
	if resp.StatusCode != http.StatusOK {
		return mapErrorResponse(resp)
	}
	d.absorb([]heldCookies{{cookies: resp.Cookies()}}, resp.Header.Get("X-CSRF-Token"))
	return nil
}

func (d *detached) send(ctx context.Context) (*http.Response, error) {
	claims, err := decodeUnverifiedClaims(d.access)
	if err != nil {
		return nil, &AuthError{Message: fmt.Sprintf("failed to decode access token claims: %v", err)}
	}
	sessionID, err := uuid.Parse(claims.Jti)
	if err != nil {
		return nil, &AuthError{Message: "access token has no session id (jti) to log out"}
	}
	return d.post(ctx, logoutPath, logoutRequestBody{SessionID: sessionID}, d.logoutWith)
}

// sendBearer ends the session of an native sign-in token, which authenticates
// its own logout.
func (d *detached) sendBearer(ctx context.Context) error {
	var sessionID uuid.UUID
	if claims, err := decodeUnverifiedClaims(d.bearer.expose()); err == nil {
		// The server takes the session from the token; the body is not read.
		sessionID, _ = uuid.Parse(claims.Jti)
	}
	resp, err := d.post(ctx, logoutPath, logoutRequestBody{SessionID: sessionID}, nil)
	if err != nil {
		return err
	}
	return loggedOut(resp)
}

// drain consumes and closes a response body so its connection can be reused.
func drain(resp *http.Response) {
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
}
