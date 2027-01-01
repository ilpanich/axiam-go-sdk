package axiam

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/ilpanich/axiam-go-sdk/internal/refreshguard"
	"github.com/ilpanich/axiam-go-sdk/internal/sendmark"
)

const (
	loginPath     = "/api/v1/auth/login"
	mfaVerifyPath = "/api/v1/auth/mfa/verify"
	refreshPath   = "/api/v1/auth/refresh"
	logoutPath    = "/api/v1/auth/logout"
	accessCookie  = "axiam_access"
	refreshCookie = "axiam_refresh"
	csrfCookie    = "axiam_csrf"
)

// ---------------------------------------------------------------------------
// Wire request/response shapes (mirror crates/axiam-api-rest/src/handlers/
// auth.rs exactly — mirror only, no server dependency).
// ---------------------------------------------------------------------------

// workspaceBody is the org/tenant selector every unauthenticated endpoint
// carries.
//
// Extracted from loginRequestBody so the password path, the OPAQUE login path
// and OPAQUE enrolment resolve the workspace through one function. They used
// to share it by embedding the whole login body, which meant OPAQUE enrolment
// would have had to send an empty username and password to reach the two
// fields it actually needs.
type workspaceBody struct {
	TenantID   *uuid.UUID `json:"tenant_id,omitempty"`
	OrgID      *uuid.UUID `json:"org_id,omitempty"`
	TenantSlug *string    `json:"tenant_slug,omitempty"`
	OrgSlug    *string    `json:"org_slug,omitempty"`
}

type loginRequestBody struct {
	workspaceBody
	UsernameOrEmail string `json:"username_or_email"`
	Password        string `json:"password"`
}

type mfaVerifyRequestBody struct {
	ChallengeToken string `json:"challenge_token"`
	TotpCode       string `json:"totp_code"`
}

type refreshRequestBody struct {
	TenantID uuid.UUID `json:"tenant_id"`
	OrgID    uuid.UUID `json:"org_id"`
}

type logoutRequestBody struct {
	SessionID uuid.UUID `json:"session_id"`
}

type loginSuccessResponseWire struct {
	SessionID uuid.UUID         `json:"session_id"`
	ExpiresIn uint64            `json:"expires_in"`
	User      loginUserInfoWire `json:"user"`
}

// loginUserInfoWire is the user object of a login/me response.
//
// Only the one field this SDK surfaces is modelled. OrganizationLevel is absent
// on a server older than contract 1.31, and Go's zero value for bool is false —
// which is the safe reading of absent: the client then offers no cross-tenant
// action rather than one that would 403 (CONTRACT.md §5.2).
type loginUserInfoWire struct {
	OrganizationLevel bool `json:"organization_level"`
	// TenantID is the tenant a request ACTS ON — CONTRACT.md §5.2.2.
	TenantID *uuid.UUID `json:"tenant_id"`
	// PrincipalTenantID is the tenant this principal's record LIVES IN.
	//
	// Absent on a server older than contract 1.34, which cannot switch the
	// acting tenant either — so absent reads as equal to TenantID rather
	// than as unknown (§5.2.2 rule 1).
	PrincipalTenantID *uuid.UUID `json:"principal_tenant_id"`
	// PrincipalTenantSlug is the slug of PrincipalTenantID.
	PrincipalTenantSlug *string `json:"principal_tenant_slug"`
	// OrgID is the caller's organization as a UUID (§5.2.2 rule 3).
	OrgID *uuid.UUID `json:"org_id"`
	// ReachableTenantIDs are the tenants this caller's roles reach, when
	// narrowed. Absent means unrestricted (§5.2.3).
	ReachableTenantIDs []uuid.UUID `json:"reachable_tenant_ids"`
}

type mfaRequiredResponseWire struct {
	ChallengeToken   string   `json:"challenge_token"`
	AvailableMethods []string `json:"available_methods"`
}

// mfaSetupRequiredResponseWire is the 403 body of POST /api/v1/auth/login when
// the tenant requires MFA and the account has none (CONTRACT.md §25.2).
type mfaSetupRequiredResponseWire struct {
	MfaSetupRequired bool   `json:"mfa_setup_required"`
	SetupToken       string `json:"setup_token"`
}

type refreshSuccessResponseWire struct {
	ExpiresIn uint64 `json:"expires_in"`
}

// ---------------------------------------------------------------------------
// Public result type — CONTRACT.md §1, CF-04 (discriminated login result)
// ---------------------------------------------------------------------------

// LoginResult is the outcome of Login/VerifyMfa (CF-04). MFA required is an
// expected outcome, not an error: check MFARequired before assuming the
// session is established.
type LoginResult struct {
	// MFARequired is true when the server responded with an MFA challenge
	// instead of a completed session; call VerifyMfa next with MFAToken.
	MFARequired bool
	// MFAToken carries the opaque challenge token when MFARequired is
	// true. Treated as sensitive (short-lived bearer of "logging in as
	// this user").
	MFAToken Sensitive
	// AvailableMethods lists MFA methods available to satisfy the
	// challenge (only populated when MFARequired is true).
	AvailableMethods []string
	// MFASetupRequired is true when the tenant requires MFA and this
	// account has none — CONTRACT.md §25.2 rule 1.
	//
	// An OUTCOME, not an error. The server answers 403 here with the token
	// to finish, and mapping that through §2 to *AuthzError told the caller
	// they lacked permission to log in, when what the server said was
	// recoverable and came with the means to recover. Pass SetupToken to
	// MfaSetupEnroll, show the user the URI, then MfaSetupConfirm, which
	// completes this login.
	//
	// Additive here rather than a new type, because this result has always
	// been one struct with flags rather than a discriminated union — so
	// nothing that reads MFARequired today has to change.
	MFASetupRequired bool
	// SetupToken authorizes the MfaSetupEnroll/MfaSetupConfirm pair, and is
	// populated only when MFASetupRequired is true.
	SetupToken Sensitive
	// SessionID is the server-issued session id (only populated on a
	// completed, non-MFA-pending login/verify_mfa).
	SessionID string
	// ExpiresIn is the access token lifetime in seconds, as reported by
	// the server (only populated on a completed login/verify_mfa).
	ExpiresIn uint64
	// OrganizationLevel reports whether the account that just signed in is
	// an ORGANIZATION-LEVEL principal — CONTRACT.md §5.2.
	//
	// Such a principal's record lives in its organization's reserved tenant,
	// so its global grants apply in every tenant of that organization, and
	// it can act on a different one by sending a different X-Axiam-Tenant on
	// the next request — no re-login, because it already is a principal of
	// every tenant there.
	//
	// An ordinary tenant principal is a principal of exactly one tenant.
	// Changing the header for one of those produces a 403, so this flag is
	// what an application checks BEFORE offering a tenant switch, rather
	// than discovering the answer from a failed request.
	//
	// False on a completed login against a server older than contract 1.31,
	// and false on the two pending outcomes, where no principal has been
	// established yet.
	//
	// Since contract 1.35 that reach can be narrowed per assignment, so this
	// flag alone no longer decides what to offer: consult
	// ReachableTenantIDs as well (§5.2.3 rule 3).
	OrganizationLevel bool
	// TenantID is the tenant this login ACTS ON — CONTRACT.md §5.2.2.
	// Nil on the two pending outcomes and against a server older than
	// contract 1.34.
	TenantID *uuid.UUID
	// PrincipalTenantID is the tenant this principal's record LIVES IN.
	//
	// This is where the account's own credentials belong, and what a §23
	// registration record for THIS account must be sealed against — see
	// Client.OpaqueEnrollmentForSelf.
	//
	// Falls back to TenantID when the server omits it, which is exactly
	// right there: a server older than contract 1.34 cannot switch the
	// acting tenant, so the two cannot differ.
	PrincipalTenantID *uuid.UUID
	// PrincipalTenantSlug is the slug of PrincipalTenantID —
	// "organization" for an organization-level principal.
	PrincipalTenantSlug *string
	// OrgID is the caller's organization as a UUID — CONTRACT.md §5.2.2
	// rule 3. Read this rather than resolving a slug through
	// GET /api/v1/organizations, which is super-admin-only and returns only
	// the caller's own organization.
	OrgID *uuid.UUID
	// ReachableTenantIDs are the tenants this caller's roles reach, when
	// narrowed — CONTRACT.md §5.2.3.
	//
	// Nil means UNRESTRICTED, which is both the common case and the only
	// thing a server older than contract 1.35 can mean. A present slice is a
	// deliberately narrowed organization-level account: confine any tenant
	// switch to it, because naming anything outside is refused at the
	// header.
	//
	// Note the pairing with OrganizationLevel: a narrowed account still
	// reports true there, so gating on that flag alone offers tenants the
	// server will refuse.
	ReachableTenantIDs []uuid.UUID
}

// principalScope copies the §5.2.2/§5.2.3 fields out of a login response.
//
// One function for the four completed-login paths, so a copy that forwards
// three of the five fields cannot appear in one of them. The fallback is the
// whole point and is easy to lose at a call site: §5.2.2 rule 1 says an absent
// PrincipalTenantID means EQUAL to the acting tenant, not unknown.
func principalScope(user loginUserInfoWire, into *LoginResult) {
	into.TenantID = user.TenantID
	into.PrincipalTenantID = user.PrincipalTenantID
	if into.PrincipalTenantID == nil {
		into.PrincipalTenantID = user.TenantID
	}
	into.PrincipalTenantSlug = user.PrincipalTenantSlug
	into.OrgID = user.OrgID
	// Nil rather than an empty slice when absent: an empty one would read as
	// "reaches nothing", the opposite of what an omitted field means here.
	if len(user.ReachableTenantIDs) > 0 {
		into.ReachableTenantIDs = user.ReachableTenantIDs
	}
}

// ---------------------------------------------------------------------------
// Minimal unverified JWT claim decode (org_id resolution only)
// ---------------------------------------------------------------------------

// unverifiedClaims is the subset of access-token claims this plan needs to
// decode WITHOUT verifying the signature — signature verification is the
// middleware/JWKS concern of a later plan (per this task's <action>).
type unverifiedClaims struct {
	Sub      string `json:"sub"`
	TenantID string `json:"tenant_id"`
	OrgID    string `json:"org_id"`
	Jti      string `json:"jti"`
	Exp      int64  `json:"exp"`
}

// decodeUnverifiedClaims base64url-decodes a JWT's payload segment without
// verifying its signature (RESEARCH.md Pitfall 3 / this plan's <action>:
// "base64url JWT payload parse — do not verify signature here").
func decodeUnverifiedClaims(token string) (unverifiedClaims, error) {
	var claims unverifiedClaims
	parts := splitJWT(token)
	if len(parts) != 3 {
		return claims, fmt.Errorf("malformed JWT: expected 3 segments, got %d", len(parts))
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return claims, fmt.Errorf("failed to decode JWT payload: %w", err)
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return claims, fmt.Errorf("failed to parse JWT claims: %w", err)
	}
	return claims, nil
}

func splitJWT(token string) []string {
	var parts []string
	start := 0
	for i := 0; i < len(token); i++ {
		if token[i] == '.' {
			parts = append(parts, token[start:i])
			start = i + 1
		}
	}
	parts = append(parts, token[start:])
	return parts
}

// ---------------------------------------------------------------------------
// Shared post-success handling: extract cookies, decode claims, cache state
// ---------------------------------------------------------------------------

// cookieValue reads a named cookie's value out of the SDK's cookie jar for
// the client's configured base URL.
func (c *Client) cookieValue(name string) string {
	for _, ck := range c.httpc.Jar.Cookies(c.baseURL) {
		if ck.Name == name {
			return ck.Value
		}
	}
	return ""
}

// ---------------------------------------------------------------------------
// Public REST auth methods (CONTRACT.md §1, D-05 ctx-first)
// ---------------------------------------------------------------------------

// Login performs POST /api/v1/auth/login (CONTRACT.md §1). On success (no
// MFA), tokens are already present in the cookie jar and the org_id claim
// has been resolved+cached. When the server signals MFA is required,
// returns LoginResult{MFARequired: true, ...} — this is an expected
// outcome, not an error.
func (c *Client) Login(ctx context.Context, email, password string) (LoginResult, error) {
	if err := c.ensureOpen(); err != nil {
		return LoginResult{}, err
	}
	return c.login(ctx, c.beginSignIn(), email, password)
}

// login is Login under a sign-in already begun.
func (c *Client) login(ctx context.Context, signingIn *signIn, email, password string) (LoginResult, error) {

	body := c.buildLoginBody(email, password)
	payload, err := json.Marshal(body)
	if err != nil {
		return LoginResult{}, &NetworkError{Message: fmt.Sprintf("failed to encode login request: %v", err)}
	}

	req, err := c.newRequest(ctx, http.MethodPost, loginPath, bytes.NewReader(payload))
	if err != nil {
		return LoginResult{}, err
	}

	resp, err := c.signInSend(signingIn, req)
	if err != nil {
		return LoginResult{}, err
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK:
		return c.completeLogin(signingIn, resp.Body)
	case http.StatusAccepted:
		var wire mfaRequiredResponseWire
		if err := json.NewDecoder(resp.Body).Decode(&wire); err != nil {
			return LoginResult{}, deserErr(err)
		}
		if err := c.requireWanted(signingIn); err != nil {
			return LoginResult{}, err
		}
		return LoginResult{
			MFARequired:      true,
			MFAToken:         Sensitive(wire.ChallengeToken),
			AvailableMethods: wire.AvailableMethods,
		}, nil
	case http.StatusForbidden:
		return c.mfaSetupOutcome(signingIn, resp)
	default:
		return LoginResult{}, mapErrorResponse(resp)
	}
}

// mfaSetupOutcome reads the 403 of a login, plain or OPAQUE.
//
// CONTRACT.md §25.2 rule 1: a 403 carrying mfa_setup_required is an OUTCOME,
// not a refusal. It is matched on the body's own discriminant rather than the
// status alone: a genuine authorization refusal is also a 403, and only one of
// the two carries a setup_token. The body is read into a buffer first so a
// non-matching 403 still reaches mapErrorResponse with its message intact.
func (c *Client) mfaSetupOutcome(signingIn *signIn, resp *http.Response) (LoginResult, error) {
	body, readErr := io.ReadAll(resp.Body)
	if readErr == nil {
		var wire mfaSetupRequiredResponseWire
		if json.Unmarshal(body, &wire) == nil && wire.MfaSetupRequired && wire.SetupToken != "" {
			if err := c.requireWanted(signingIn); err != nil {
				return LoginResult{}, err
			}
			return LoginResult{
				MFASetupRequired: true,
				SetupToken:       Sensitive(wire.SetupToken),
			}, nil
		}
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	return LoginResult{}, mapErrorResponse(resp)
}

// VerifyMfa performs POST /api/v1/auth/mfa/verify (CONTRACT.md §1),
// completing the two-phase flow started by Login when MFARequired was
// true.
func (c *Client) VerifyMfa(ctx context.Context, mfaToken Sensitive, code string) (LoginResult, error) {
	if err := c.ensureOpen(); err != nil {
		return LoginResult{}, err
	}
	signingIn := c.beginSignIn()

	body := mfaVerifyRequestBody{
		ChallengeToken: mfaToken.expose(),
		TotpCode:       code,
	}
	payload, err := json.Marshal(body)
	if err != nil {
		return LoginResult{}, &NetworkError{Message: fmt.Sprintf("failed to encode verify_mfa request: %v", err)}
	}

	req, err := c.newRequest(ctx, http.MethodPost, mfaVerifyPath, bytes.NewReader(payload))
	if err != nil {
		return LoginResult{}, err
	}

	resp, err := c.signInSend(signingIn, req)
	if err != nil {
		return LoginResult{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return LoginResult{}, mapErrorResponse(resp)
	}

	return c.completeLogin(signingIn, resp.Body)
}

// completeLogin turns a 200 login-success body into a LoginResult and leaves
// the client holding the session: it decodes the body, absorbs the session
// cookies, and records the principal's tenant and reachable scope. Shared by
// every endpoint that ends a sign-in with the same body (Login, VerifyMfa,
// MfaSetupConfirm, the OPAQUE and WebAuthn completions).
func (c *Client) completeLogin(signingIn *signIn, body io.Reader) (LoginResult, error) {
	var wire loginSuccessResponseWire
	if err := json.NewDecoder(body).Decode(&wire); err != nil {
		return LoginResult{}, deserErr(err)
	}
	result := LoginResult{
		SessionID:         wire.SessionID.String(),
		ExpiresIn:         wire.ExpiresIn,
		OrganizationLevel: wire.User.OrganizationLevel,
	}
	principalScope(wire.User, &result)
	if err := c.adoptCookieSession(signingIn, func() {
		c.setPrincipalTenantID(result.PrincipalTenantID)
		c.setScope(result.OrganizationLevel, result.ReachableTenantIDs)
	}); err != nil {
		return LoginResult{}, err
	}
	return result, nil
}

// Refresh performs POST /api/v1/auth/refresh (CONTRACT.md §1), routed
// through the sync.Mutex single-flight guard (§9) so concurrent 401s share
// exactly one in-flight refresh call. A 401 on the refresh call itself is
// AuthError with no retry (§9.3).
func (c *Client) Refresh(ctx context.Context) error {
	if err := c.ensureOpen(); err != nil {
		return err
	}
	// §17.1 rule 9: the memo is keyed by subject, and a refresh can change
	// what that subject resolves to.
	c.onCredentialChange()

	// A refresh made for a request already sent belongs to that request's
	// session (§9 rule 8).
	if mark, ok := sendmark.From(ctx); ok {
		if err := c.boundToSender(mark); err != nil {
			return err
		}
		// The token was renewed after that request went out: it is repeated
		// with the new one, without a second refresh.
		if c.renewedSince(mark.SentAt) {
			return nil
		}
	}
	return c.refresh(ctx, nil, "")
}

// refreshTarget is the guard of the session, read together with its
// generation; false after a logout or close.
func (c *Client) refreshTarget() (*refreshguard.Guard, uint64, bool) {
	c.session.credMu.Lock()
	defer c.session.credMu.Unlock()
	return c.session.guard.Load(), c.session.credEpoch, !c.session.signedOut
}

// refresh refreshes the session's tokens. expected, when set, is the session
// the caller's request belongs to; observed is the access token a refused
// request found current ("" for an explicit refresh), so that a refresh which
// has already replaced it is not repeated (§9 rule 6(d)).
func (c *Client) refresh(ctx context.Context, expected *uint64, observed string) error {
	guard, epoch, ok := c.refreshTarget()
	if !ok {
		return &AuthError{Message: "no session to refresh: the client is logged out"}
	}
	if expected != nil && *expected != epoch {
		return errSessionChanged()
	}

	// The jar drops an expired access cookie, which is when a refresh is
	// needed: the identifiers kept at sign-in are enough to go on.
	cookie := c.cookieValue(accessCookie)
	if _, kept := c.keptTenantID(); cookie == "" && !kept {
		return &AuthError{Message: "no access token to refresh — call Login() first"}
	}
	if observed == "" {
		if cached, has := guard.CachedAccessToken(); has {
			observed = string(cached)
		} else {
			observed = cookie
		}
	}

	tenantID, ok := c.resolvedOrgTenantID()
	if !ok {
		return &AuthError{Message: "tenant_id could not be resolved; Login() must succeed before Refresh()"}
	}
	orgID, ok := c.resolvedOrgID()
	if !ok {
		return &AuthError{Message: "org_id could not be resolved; Login() must succeed before Refresh() — supply WithOrgID/WithOrgSlug or call Login() first"}
	}

	_, err := guard.RefreshIfNeeded(ctx, observed, func(ctx context.Context) (tokens refreshguard.RefreshedTokens, err error) {
		flight := &refreshFlight{done: make(chan struct{})}
		defer func() {
			flight.err = err
			c.session.credMu.Lock()
			if c.session.inflight == flight {
				c.session.inflight = nil
			}
			c.session.credMu.Unlock()
			close(flight.done)
		}()

		payload, err := json.Marshal(refreshRequestBody{TenantID: tenantID, OrgID: orgID})
		if err != nil {
			return tokens, &NetworkError{Message: fmt.Sprintf("failed to encode refresh request: %v", err)}
		}

		req, err := c.newRequest(ctx, http.MethodPost, refreshPath, bytes.NewReader(payload))
		if err != nil {
			return tokens, err
		}

		if hook := c.session.beforeRefreshSend; hook != nil {
			c.session.beforeRefreshSend = nil
			hook()
		}

		// The session is checked together with reading its cookies, as the
		// last step before the request goes out (§9 rule 10).
		resp, sent, err := c.send(req, sendOptions{
			only:  &epoch,
			hold:  true,
			bound: true,
			sent:  func() { c.session.inflight = flight },
		})
		if err != nil {
			return tokens, err
		}
		defer resp.Body.Close()
		flight.status, flight.held, flight.csrf = resp.StatusCode, sent.held, sent.csrf
		if !c.commit(sent) {
			return tokens, errSessionChanged()
		}

		if resp.StatusCode != http.StatusOK {
			return tokens, mapErrorResponse(resp)
		}

		var wire refreshSuccessResponseWire
		if err := json.NewDecoder(resp.Body).Decode(&wire); err != nil {
			return tokens, deserErr(err)
		}
		c.session.memo.clear()
		c.noteRenewal()

		newAccess := c.cookieValue(accessCookie)
		if newAccess == "" {
			return tokens, &AuthError{Message: "refresh response did not set axiam_access"}
		}
		newRefresh := c.cookieValue(refreshCookie)
		claims, err := decodeUnverifiedClaims(newAccess)
		if err != nil {
			return tokens, &AuthError{Message: fmt.Sprintf("failed to decode refreshed access token claims: %v", err)}
		}
		return refreshguard.RefreshedTokens{
			Access:  refreshguard.Sensitive(newAccess),
			Refresh: refreshguard.Sensitive(newRefresh),
			Exp:     claims.Exp,
		}, nil
	})

	// Whatever the shared call returned, a session change since this caller
	// began makes it moot for this caller (§9 rule 8).
	if changed := c.ensureSameSession(epoch); changed != nil {
		return changed
	}
	// A caller that stopped waiting is a transport failure (§2), with the
	// context's error as its cause. The shared refresh goes on.
	if ctxErr := ctx.Err(); ctxErr != nil && errors.Is(err, ctxErr) {
		return newNetworkError(fmt.Sprintf("refresh abandoned by its caller: %v", ctxErr), nil, ctxErr)
	}
	return err
}

func (c *Client) buildLoginBody(email, password string) loginRequestBody {
	return loginRequestBody{
		workspaceBody:   c.buildWorkspaceBody(),
		UsernameOrEmail: email,
		Password:        password,
	}
}

// buildWorkspaceBody resolves the org/tenant selector.
//
// One function, so the two login paths and OPAQUE enrolment cannot drift about
// which identifier wins — a drift that would present as a login working on one
// route and 401-ing on the other.
func (c *Client) buildWorkspaceBody() workspaceBody {
	body := workspaceBody{TenantSlug: strPtr(c.tenantSlug)}
	switch {
	case c.org.id != nil:
		body.OrgID = c.org.id
	case c.org.slug != "":
		body.OrgSlug = strPtr(c.org.slug)
	}
	return body
}

// uuidOrNil parses a claim that names a UUID, or returns nil.
func uuidOrNil(claim string) *uuid.UUID {
	id, err := uuid.Parse(claim)
	if err != nil {
		return nil
	}
	return &id
}

// resolvedOrgTenantID returns the session's tenant UUID. The server's
// RefreshRequest requires a UUID (not a slug) — resolved from the access
// token's tenant_id claim at sign-in and kept with the session, since the
// client may have been constructed with a tenant SLUG.
func (c *Client) resolvedOrgTenantID() (uuid.UUID, bool) {
	if id, ok := c.keptTenantID(); ok {
		return id, true
	}
	access := c.cookieValue(accessCookie)
	if access == "" {
		return uuid.UUID{}, false
	}
	claims, err := decodeUnverifiedClaims(access)
	if err != nil || claims.TenantID == "" {
		return uuid.UUID{}, false
	}
	id, err := uuid.Parse(claims.TenantID)
	if err != nil {
		return uuid.UUID{}, false
	}
	return id, true
}

func strPtr(s string) *string { return &s }

func deserErr(err error) error {
	return &NetworkError{Message: fmt.Sprintf("failed to parse response body: %v", err)}
}

// mapErrorResponse maps a non-2xx REST response to an error per
// CONTRACT.md §2, using the 18-01 status mappers. resp is consumed
// (Body read and discarded) but NOT closed here — callers close it via
// their own defer.
//
// When the mapped error is an *AuthzError (403/409), the raw body bytes are
// additionally best-effort parsed for the structured `action`/`resource_id`
// fields (CONTRACT.md §2) via parseAuthzFields — this is the only part of
// the body ever read into caller-visible state; readBodyForError's WR-01
// redaction of the free-text message is untouched.
func mapErrorResponse(resp *http.Response) error {
	message, body := readBodyForError(resp.Body)
	err := errorFromHTTPStatus(resp.StatusCode, message, resp, nil)
	if authzErr, ok := err.(*AuthzError); ok {
		authzErr.Action, authzErr.ResourceID = parseAuthzFields(body)
	}
	if netErr, ok := err.(*NetworkError); ok {
		netErr.RetryAfter = parseRetryAfter(resp.Header.Get("Retry-After"))
	}
	return asSecondFactor(err, resp.StatusCode, body)
}

// mapFederationSignInError is mapErrorResponse for a federation sign-in: a
// refusal also carries the server's `error`, `reason_code`, `message` and, on a
// 409 whose address already has an account, the `link_offer` (contract 1.75).
func mapFederationSignInError(resp *http.Response) error {
	_, body := readBodyForError(resp.Body)
	resp.Body = io.NopCloser(bytes.NewReader(body))
	err := mapErrorResponse(resp)
	var authzErr *AuthzError
	if errors.As(err, &authzErr) {
		parsed := parseLinkError(body)
		authzErr.ErrorCode, authzErr.ReasonCode = parsed.Error, parsed.ReasonCode
		authzErr.ServerMessage, authzErr.LinkOffer = parsed.Message, Sensitive(parsed.LinkOffer)
	}
	return err
}

// parseRetryAfter reads an RFC 7231 Retry-After header as a duration, zero when
// absent or unparseable.
//
// Both forms are accepted: delta-seconds and an HTTP-date. The date form is not
// hypothetical — 429 and 503 responses from CDNs and proxies commonly use it,
// and treating it as unparseable would silently drop the server's own
// instruction about when it will be ready.
//
// The parsed DURATION is what reaches NetworkError, never the raw header text,
// so the redaction invariant in errors.go is untouched: a duration cannot carry
// a token. A negative or absurd value collapses to zero rather than becoming a
// floor, since §16 honors this as a minimum wait and a negative minimum is
// meaningless.
func parseRetryAfter(header string) time.Duration {
	header = strings.TrimSpace(header)
	if header == "" {
		return 0
	}
	if secs, err := strconv.Atoi(header); err == nil {
		if secs <= 0 {
			return 0
		}
		return time.Duration(secs) * time.Second
	}
	if when, err := http.ParseTime(header); err == nil {
		if d := time.Until(when); d > 0 {
			return d
		}
	}
	return 0
}

// readBodyForError drains a bounded amount of the error response body (so the
// connection can be reused) and returns both a fixed, non-echoing message
// string and the raw bounded body bytes for structured field extraction
// (parseAuthzFields). The returned message deliberately does NOT echo the
// raw body: it flows into an exported error Message field, which
// participates in json.Marshal / %v / %+v / .Error() with no redaction
// surface (unlike Sensitive). A server error body can reflect request headers,
// cookies, or token-shaped payloads (WAF/proxy pages, misconfigured debug
// handlers), so echoing it verbatim would defeat the header-redaction work in
// errors.go (WR-01). Diagnostic detail belongs in the optional WithLogger sink,
// not in caller-visible/loggable error state — the raw body bytes returned
// here are only ever fed into the narrow, typed authzErrorBody parse, never
// surfaced verbatim.
func readBodyForError(r io.Reader) (message string, body []byte) {
	body, _ = io.ReadAll(io.LimitReader(r, 4096))
	return "server returned an error response (body redacted; enable WithLogger for details)", body
}
