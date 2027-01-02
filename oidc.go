// Package axiam — OIDC / SSO relying-party helpers (CONTRACT.md §12,
// contract 1.4).
//
// The nine canonical §12 operations, under the exact §12.2 Go names, as
// methods on the existing *Client: OidcDiscover, OidcBegin, OidcExchange,
// OidcRefresh, LoginClientCredentials, Introspect, Revoke, SsoStart,
// SsoComplete.
//
// Everything besides the PKCE/CSPRNG primitives (oidc_pkce.go) and the
// issuer/audience/time/nonce checklist (oidc_idtoken.go) is reuse, not
// reimplementation (§12 forbids forking):
//   - transport + §2 error mapping + §3 CSRF + §4 cookie jar + §5 tenant
//     header + §6 TLS -> the SAME *http.Client / doRequest/newRequest choke
//     point client.go already built;
//   - §12.4 signature verification -> internal/jwks.Verifier, extended
//     (never forked) with a raw-payload entry point;
//   - §7/§12.5 redaction -> the existing Sensitive type.
package axiam

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/ilpanich/axiam-go-sdk/internal/jwks"
)

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

const (
	oidcDiscoveryPath = "/.well-known/openid-configuration"
	ssoStartPath      = "/api/v1/auth/federation/oidc/start"
	ssoCompletePath   = "/api/v1/auth/federation/oidc/callback"
	openIDScope       = "openid"

	// Contract 1.38's public "Sign in with X" surface.
	ssoProvidersPath      = "/api/v1/auth/federation/providers"
	ssoOAuth2StartPath    = "/api/v1/auth/federation/oauth2/start"
	ssoOAuth2CompletePath = "/api/v1/auth/federation/oauth2/callback"
	ssoHandoffPath        = "/api/v1/auth/federation/handoff"
)

// MinOidcDiscoveryTTL is the CONTRACT.md §12.3 rule 6 FLOOR for the OIDC
// discovery-document cache TTL: 5 minutes. WithOidcDiscoveryTTL raises any
// smaller configured value up to this floor; it is also the default when
// unconfigured.
const MinOidcDiscoveryTTL = 5 * time.Minute

// reservedAuthorizeParams are the eight query parameters OidcBegin owns
// (CONTRACT.md §12.1 rule 5). Caller-supplied ExtraParams may add to the
// authorization request but must never override these.
var reservedAuthorizeParams = map[string]bool{
	"response_type":         true,
	"client_id":             true,
	"redirect_uri":          true,
	"scope":                 true,
	"state":                 true,
	"nonce":                 true,
	"code_challenge":        true,
	"code_challenge_method": true,
}

// idpHintParam is the one query parameter that names a provider (§12.1 idp_hint,
// contract 1.65). There is no kc_idp_hint alias and this SDK never emits one.
const idpHintParam = "axiam_idp_hint"

// maxIdpHintBytes is the longest idp_hint the SDK accepts (UTF-8 bytes); the
// server would drop a longer one silently, so a developer is told here.
const maxIdpHintBytes = 256

// validateIdpHint applies §12.1 idp_hint rule 2: emptiness and length, and
// nothing else — no trimming, case folding, UUID parsing or provider lookup.
// A nil hint is "unset" and is valid. The error is a *ValidationError
// (localRefusal), so errors.As catches it.
func validateIdpHint(operation string, hint *string) error {
	if hint == nil {
		return nil
	}
	if *hint == "" {
		return localRefusal(operation, "IdpHint", "must not be empty; leave it nil to send no hint (CONTRACT.md §12.1 idp_hint rule 2)")
	}
	if len(*hint) > maxIdpHintBytes {
		return localRefusal(operation, "IdpHint", fmt.Sprintf("is %d bytes; the limit is %d (CONTRACT.md §12.1 idp_hint rule 2)", len(*hint), maxIdpHintBytes))
	}
	return nil
}

// ---------------------------------------------------------------------------
// Options (CONTRACT.md §12) — functional options for NewClient, alongside
// the existing WithCustomCA/WithClientCertificate/... in client.go.
// ---------------------------------------------------------------------------

// WithOidcClientID sets the relying party's OAuth2 client_id (CONTRACT.md
// §12.1), used on every §12 grant and matched against the ID token's
// aud/azp (§12.4 rule 4). Required before calling any §12 operation other
// than OidcDiscover.
func WithOidcClientID(clientID string) Option {
	return func(c *clientConfig) { c.oidcClientID = clientID }
}

// WithOidcClientSecret configures a confidential client's client_secret
// (CONTRACT.md §12.1), held behind Sensitive (§12.5). Omit for a public
// client: LoginClientCredentials and Introspect then return an *AuthError
// client-side, without a wire call (§12.1 note 4 — a public client cannot
// call them). Revoke works for a public client.
func WithOidcClientSecret(clientSecret string) Option {
	return func(c *clientConfig) { c.oidcClientSecret = Sensitive(clientSecret) }
}

// WithOidcIssuer names the issuer the application expects (CONTRACT.md §12.3
// rule 6). A discovery document naming another one is refused with an
// *AuthError before any of its endpoints is used. Without this option the
// document's issuer is taken as it is; it is never compared with the base URL.
func WithOidcIssuer(issuer string) Option {
	return func(c *clientConfig) { c.oidcIssuer = issuer }
}

// checkOidcIssuer holds doc to the issuer WithOidcIssuer configured, if any.
func (c *Client) checkOidcIssuer(doc OidcConfiguration) error {
	if want := c.session.oidc.issuer; want != "" && doc.Issuer != want {
		return &AuthError{Message: "discovery document: issuer is not the configured one (CONTRACT.md §12.3 rule 6)"}
	}
	return nil
}

// WithOidcDiscoveryTTL overrides the OIDC discovery-document cache TTL.
// Floored at MinOidcDiscoveryTTL (5 minutes) per CONTRACT.md §12.3 rule 6 —
// a smaller configured value is silently raised to the floor.
func WithOidcDiscoveryTTL(ttl time.Duration) Option {
	return func(c *clientConfig) { c.oidcDiscoveryTTL = ttl }
}

// WithOidcClockSkew overrides the permitted ID-token clock skew, in seconds.
// Clamped to [1, MaxIDTokenClockSkewSec] (60s) per CONTRACT.md §12.4 rule 5 —
// the contract forbids configuring it above that bound.
func WithOidcClockSkew(seconds int) Option {
	return func(c *clientConfig) { c.oidcClockSkewSec = seconds }
}

func normalizeDiscoveryTTL(ttl time.Duration) time.Duration {
	if ttl < MinOidcDiscoveryTTL {
		return MinOidcDiscoveryTTL
	}
	return ttl
}

func normalizeClockSkewSec(sec int) int {
	return resolveClockSkewSec(sec)
}

// ---------------------------------------------------------------------------
// Runtime state attached to *Client (a single `oidc oidcState` field in
// client.go's Client struct)
// ---------------------------------------------------------------------------

// oidcDiscoveryFetch is the shared, in-flight discovery fetch: concurrent
// OidcDiscover callers block on done and then read doc/err, giving exactly
// one HTTP request for any number of concurrent callers (CONTRACT.md §12.3
// rule 6 single-flight requirement).
//
// Like oidcRefreshFuture below it is a result-sharing channel, not a busy
// flag: doc/err are published and done is closed BEFORE
// oidcState.discoveryFetch is vacated, so a caller can never find an empty
// slot whose outcome has not been handed over yet. See the
// completion-ordering comment in OidcDiscover.
type oidcDiscoveryFetch struct {
	done chan struct{}
	doc  OidcConfiguration
	err  error
}

// oidcRefreshFuture is OidcRefresh's OWN single-flight in-flight marker
// (CONTRACT.md §9's Go mechanism — a mutex plus a channel carrying the
// result — applied to the independent oidc_refresh operation). See
// OidcRefresh's doc comment for why this is a separate guard instance from
// the cookie-session Client.guard (internal/refreshguard.Guard).
//
// It is a result-sharing channel, not a busy flag: set/err are published and
// done is closed BEFORE oidcState.pendingRefresh is vacated, so a caller can
// never find an empty slot whose outcome has not been published yet. See the
// completion-ordering comment in OidcRefresh for why that ordering is
// load-bearing against single-use rotating refresh tokens, and why an
// occupied slot therefore does not imply a live wire call.
type oidcRefreshFuture struct {
	done chan struct{}
	set  OidcTokenSet
	err  error
}

// oidcState is the OIDC / SSO relying-party runtime state attached to a
// *Client (CONTRACT.md §12): configuration set at construction time plus the
// per-client discovery cache, the per-jwks_uri verifier cache, the
// oidc_refresh single-flight guard, and the optional adopted
// LoginClientCredentials bearer token.
//
// Because a *Client is bound to exactly ONE base URL for its whole lifetime,
// the discovery cache below needs no origin-keyed map the way a
// multi-origin SDK would: every OidcDiscover call for a given *Client always
// targets the same origin, so a single cached document already satisfies
// §12.3 rule 6's "keyed by origin, never process-global, never shared
// across tenants" requirement (each *Client owns its own oidcState).
type oidcState struct {
	clientID     string
	clientSecret Sensitive // empty for a public client
	discoveryTTL time.Duration
	clockSkewSec int
	issuer       string // WithOidcIssuer; empty when unconfigured
	// now is a testing seam for token time checks; nil means time.Now.
	now func() time.Time

	discoveryMu    sync.Mutex
	discoveryDoc   *OidcConfiguration
	discoveryExp   time.Time
	discoveryFetch *oidcDiscoveryFetch

	// afterDiscoveryPublish is the OidcDiscover counterpart of
	// afterRefreshPublish below: a visible-for-testing seam that runs on the
	// fetching goroutine between OidcDiscover's two completion steps — after
	// the fetch outcome has been published to waiters and before the
	// discoveryFetch slot is vacated — while that goroutine holds no lock.
	// Never set in production (always nil); written once, before any
	// concurrent OidcDiscover call, and only read by the fetching goroutine.
	afterDiscoveryPublish func()

	verifiersMu sync.Mutex
	verifiers   map[string]*jwks.Verifier

	// pendingRefresh holds one in-flight (or published-but-not-yet-vacated)
	// OidcRefresh future per refresh token, keyed by oidcRefreshFlightKey —
	// never by the raw token. A key's slot is deleted once vacated, so the
	// map does not grow. Lazily created under refreshMu.
	refreshMu      sync.Mutex
	pendingRefresh map[string]*oidcRefreshFuture

	// afterRefreshPublish is a visible-for-testing seam: it runs on the
	// refreshing goroutine at the exact instant between OidcRefresh's two
	// completion steps — after the single flight's outcome has been
	// published to waiters and before the pendingRefresh slot is vacated —
	// while that goroutine holds no lock. It lets a test pin that window
	// open deterministically instead of racing for it. Never set in
	// production (always nil); written once, before any concurrent
	// OidcRefresh call, and only read by the refreshing goroutine.
	afterRefreshPublish func()

	adoptedMu    sync.Mutex
	adoptedToken Sensitive
	adoptedGrant bearerGrant
}

// ---------------------------------------------------------------------------
// 1. OidcDiscover
// ---------------------------------------------------------------------------

// OidcDiscover performs `GET /.well-known/openid-configuration`
// (CONTRACT.md §12.1) — fetch and cache the OIDC discovery document, with a
// >=5-minute TTL and single-flight de-duplication of concurrent calls
// (§12.3 rule 6).
//
// The document's own Issuer is authoritative for ID-token validation and
// may legitimately differ from the Client's base URL behind a proxy, so a
// mismatch is never treated as an error.
func (c *Client) OidcDiscover(ctx context.Context) (OidcConfiguration, error) {
	c.session.oidc.discoveryMu.Lock()
	if c.session.oidc.discoveryDoc != nil && time.Now().Before(c.session.oidc.discoveryExp) {
		doc := *c.session.oidc.discoveryDoc
		c.session.oidc.discoveryMu.Unlock()
		return doc, nil
	}
	if f := c.session.oidc.discoveryFetch; f != nil {
		c.session.oidc.discoveryMu.Unlock()
		<-f.done
		return f.doc, f.err
	}
	f := &oidcDiscoveryFetch{done: make(chan struct{})}
	c.session.oidc.discoveryFetch = f
	c.session.oidc.discoveryMu.Unlock()

	doc, err := c.fetchOidcDiscovery(ctx)

	// Publish the outcome BEFORE vacating the slot, exactly as OidcRefresh
	// does — see the completion-ordering comment there for the full
	// reasoning; the invariant is identical and deliberately uniform across
	// both of this file's single-flight guards. discoveryFetch is a
	// result-SHARING channel, not a busy flag: closing f.done is what hands
	// this fetch's outcome to every waiter, so the slot must stay populated
	// until that hand-over has happened. A caller at any instant then either
	// (a) finds the warm cache, or (b) finds the slot occupied and joins the
	// shared outcome — a CLOSED channel stays readable forever, so joining an
	// already-settled fetch is free — or (c) finds the slot empty with this
	// fetch fully retired and legitimately starts its own. It can never
	// observe "slot empty and nothing published".
	//
	// The ERROR path is why this ordering is load-bearing here: it writes no
	// cache, so publication is the only thing that can keep a late arrival
	// from re-fetching. (The success path was already benign, because the
	// cache below is populated under the same lock that vacates the slot.)
	// A redundant discovery GET is idempotent, so the old ordering cost a
	// spurious extra request rather than a wrong result — unlike the
	// equivalent window in OidcRefresh, which replayed a single-use refresh
	// token. Made unreachable rather than left merely harmless.
	//
	// As in OidcRefresh, the price is a brief window in which the slot holds
	// an already-settled fetch, so occupancy alone does NOT mean "a fetch is
	// on the wire": anything added later that needs to know whether a fetch
	// is genuinely live must also test f.done for completion (a non-blocking
	// select), not mere occupancy. The compare-and-clear keeps a leader from
	// ever retiring a newer leader's flight.
	c.session.oidc.discoveryMu.Lock()
	f.doc, f.err = doc, err
	if err == nil {
		docCopy := doc
		c.session.oidc.discoveryDoc = &docCopy
		c.session.oidc.discoveryExp = time.Now().Add(c.session.oidc.discoveryTTL)
	}
	close(f.done)
	c.session.oidc.discoveryMu.Unlock()

	if hook := c.session.oidc.afterDiscoveryPublish; hook != nil {
		hook()
	}

	c.session.oidc.discoveryMu.Lock()
	if c.session.oidc.discoveryFetch == f {
		c.session.oidc.discoveryFetch = nil
	}
	c.session.oidc.discoveryMu.Unlock()

	return doc, err
}

func (c *Client) fetchOidcDiscovery(ctx context.Context) (OidcConfiguration, error) {
	req, err := c.newRequest(ctx, http.MethodGet, oidcDiscoveryPath, nil)
	if err != nil {
		return OidcConfiguration{}, err
	}

	resp, err := c.doRequest(req)
	if err != nil {
		return OidcConfiguration{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return OidcConfiguration{}, mapErrorResponse(resp)
	}

	var doc OidcConfiguration
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return OidcConfiguration{}, deserErr(err)
	}
	if err := c.checkOidcIssuer(doc); err != nil {
		return OidcConfiguration{}, err
	}
	return doc, nil
}

// ---------------------------------------------------------------------------
// 2. OidcBegin
// ---------------------------------------------------------------------------

// OidcBegin builds an authorization request (CONTRACT.md §12.1) — PURE
// LOCAL COMPUTATION, no network I/O.
//
// Generates a 32-byte CSPRNG State and Nonce (base64url, unpadded) and a
// fresh PKCE verifier/challenge pair using S256 ONLY — "plain" is not
// implemented anywhere in this SDK. The URL is built from configuration's
// AuthorizationEndpoint with exactly the eight parameters §12.1 rule 5
// mandates, plus any ExtraParams the caller adds.
//
// Nothing is stored: persist the returned State, Nonce and CodeVerifier
// yourself (§12.3 rule 1).
//
// Returns a plain (non-taxonomy) error — deliberately NOT *AuthError — when
// ExtraParams tries to override one of the eight SDK-owned parameters: this
// is a programming error caught at call time (§12 port addendum item 9).
func (c *Client) OidcBegin(configuration OidcConfiguration, params OidcBeginParams) (AuthorizationRequest, error) {
	// §12.1 idp_hint rule 2: refuse an empty or over-long hint BEFORE anything
	// is generated or built.
	if err := validateIdpHint("OidcBegin", params.IdpHint); err != nil {
		return AuthorizationRequest{}, err
	}
	if err := c.checkOidcIssuer(configuration); err != nil {
		return AuthorizationRequest{}, err
	}
	if err := checkEndpoint("authorization_endpoint", configuration.AuthorizationEndpoint); err != nil {
		return AuthorizationRequest{}, err
	}
	state := randomURLSafeToken(pkceCSPRNGBytes)
	nonce := randomURLSafeToken(pkceCSPRNGBytes)
	codeVerifier := generateCodeVerifier()
	codeChallenge := computeCodeChallenge(codeVerifier.expose())

	scope := normalizeScope(params.Scope)

	target, err := url.Parse(configuration.AuthorizationEndpoint)
	if err != nil {
		return AuthorizationRequest{}, &NetworkError{Message: fmt.Sprintf("invalid authorization_endpoint in discovery document: %v", err)}
	}
	query := target.Query()

	for key, value := range params.ExtraParams {
		if reservedAuthorizeParams[key] {
			return AuthorizationRequest{}, fmt.Errorf("OidcBegin: ExtraParams may not override the SDK-owned authorization parameter %q (CONTRACT.md §12.1 rule 5)", key)
		}
		// §12.1 idp_hint rule 3: when IdpHint is set it is the single source of
		// axiam_idp_hint, so a same-named extra is dropped, not emitted twice.
		if key == idpHintParam && params.IdpHint != nil {
			continue
		}
		query.Set(key, value)
	}

	query.Set("response_type", "code")
	query.Set("client_id", c.session.oidc.clientID)
	query.Set("redirect_uri", params.RedirectURI)
	query.Set("scope", scope)
	query.Set("state", state)
	query.Set("nonce", nonce)
	query.Set("code_challenge", codeChallenge)
	query.Set("code_challenge_method", codeChallengeMethodS256)
	if params.IdpHint != nil {
		query.Set(idpHintParam, *params.IdpHint)
	}

	target.RawQuery = encodeQueryRFC3986(query)

	return AuthorizationRequest{URL: target.String(), State: state, Nonce: nonce, CodeVerifier: codeVerifier}, nil
}

// encodeQueryRFC3986 renders v with spaces percent-encoded as %20 rather
// than url.Values.Encode's default `+` (CONTRACT.md §12.1 rule 5, §12 port
// addendum item 10). Safe: url.Values.Encode already percent-encodes any
// LITERAL '+' in a value as %2B, so a bare '+' in its output can only ever
// be its own space-encoding, never a value's actual character.
func encodeQueryRFC3986(v url.Values) string {
	return strings.ReplaceAll(v.Encode(), "+", "%20")
}

// normalizeScope returns a space-separated scope string that always
// contains "openid" first (CONTRACT.md §12.1 rule 4), with duplicates
// collapsed.
func normalizeScope(scope string) string {
	fields := strings.Fields(scope)
	ordered := make([]string, 0, len(fields)+1)
	seen := make(map[string]bool, len(fields)+1)
	ordered = append(ordered, openIDScope)
	seen[openIDScope] = true
	for _, f := range fields {
		if f == "" || seen[f] {
			continue
		}
		seen[f] = true
		ordered = append(ordered, f)
	}
	return strings.Join(ordered, " ")
}

// ---------------------------------------------------------------------------
// 3. OidcExchange
// ---------------------------------------------------------------------------

// OidcExchange performs `POST /oauth2/token` with
// `grant_type=authorization_code` (CONTRACT.md §12.1) — exchange an
// authorization code for a token set, validating the returned ID token in
// full before returning.
//
// params.Nonce is mandatory: this grant always requests the "openid" scope,
// so §12.4 rule 6 always applies. If ANY §12.4 rule fails, the whole token
// set is discarded and *AuthError is raised with the matching Reason code —
// the access and refresh tokens from the same response are never returned
// (§12.4 rule 7).
func (c *Client) OidcExchange(ctx context.Context, params OidcExchangeParams) (OidcTokenSet, error) {
	configuration, err := c.resolveOidcConfiguration(ctx, params.Configuration)
	if err != nil {
		return OidcTokenSet{}, err
	}

	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", params.Code)
	form.Set("code_verifier", params.CodeVerifier.expose())
	form.Set("redirect_uri", params.RedirectURI)
	form.Set("client_id", c.session.oidc.clientID)
	c.appendOidcClientSecret(form)

	wire, err := c.postToken(ctx, configuration, form, params.TenantID)
	if err != nil {
		return OidcTokenSet{}, err
	}

	// This exchange asked for openid: an answer without an id_token would skip
	// the signature, audience and nonce checks (§12.4), so none of it is used.
	if wire.IDToken == nil || *wire.IDToken == "" {
		return OidcTokenSet{}, idTokenAuthError(ReasonIDTokenMissing, "the code exchange returned no id_token")
	}
	return c.toTokenSet(ctx, wire, configuration, idTokenExpectations{
		issuer:       configuration.Issuer,
		clientID:     c.session.oidc.clientID,
		nonce:        params.Nonce,
		hasNonce:     true,
		clockSkewSec: c.session.oidc.clockSkewSec,
	})
}

// ---------------------------------------------------------------------------
// 4. OidcRefresh
// ---------------------------------------------------------------------------

// oidcRefreshFlightKey is the single-flight key of an OidcRefresh call
// (CONTRACT.md §9, §12.3 rule 4): a SHA-256 digest of the canonical tenant_id
// and the refresh token. tenant must already be resolved and canonical (see
// OidcRefresh); scope and every other optional parameter are NOT part of the
// key. The raw token is never a map key, never logged and never in an error.
// The tenant is length prefixed so no (tenant, token) pair can collide with
// another by moving the boundary.
func oidcRefreshFlightKey(tenant string, token Sensitive) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%d:%s", len(tenant), tenant)
	_, _ = h.Write([]byte(token.expose()))
	return hex.EncodeToString(h.Sum(nil))
}

// OidcRefresh performs `POST /oauth2/token` with `grant_type=refresh_token`
// (CONTRACT.md §12.1) under a single-flight refresh guard (§9): concurrent
// callers presenting the SAME refresh token collapse into ONE HTTP request and
// all receive the same OidcTokenSet (or the same failure), with no retry loop
// on failure (§9.3). The flight is keyed per refresh token (a SHA-256 digest,
// see oidcRefreshFlightKey): a caller presenting a different token makes its
// own wire call and receives its own outcome.
//
// This is a DISTINCT operation from Client.Refresh, which drives the
// cookie/opaque-token session path at POST /api/v1/auth/refresh (§5.1). The
// two are never merged, aliased, or made to fall back to one another
// (§12.1 "oidc_refresh vs refresh").
//
// This method uses its OWN single-flight guard (oidcState.pendingRefresh) —
// a SEPARATE instance from the cookie-session Client.guard
// (internal/refreshguard.Guard). That type's RefreshIfNeeded API compares an
// "observed" axiam_access cookie value against its own cache, which has no
// meaning for an OAuth2 refresh_token grant operating on an entirely
// different, cookie-independent token namespace; reusing the literal same
// Guard instance for both would corrupt its cookie-session comparison state
// with an unrelated token stream. A dedicated guard, built from the exact
// mechanism CONTRACT.md §9 prescribes for Go (a mutex plus a channel
// carrying the shared result), still satisfies §9's actual requirement for
// THIS operation — exactly one in-flight refresh, waiters share the outcome,
// no retry on failure — without that cross-talk. (Documented deviation from
// the literal wording of the TypeScript reference, which shares one generic
// mutex-based guard across both operations because its guard has no
// token-comparison state to corrupt in the first place.)
//
// An id_token in the response is validated against §12.4 rules 1-5 and 7;
// rule 6 (nonce) is skipped, since OIDC Core §12.2 does not require a nonce
// in a refresh-issued ID token.
func (c *Client) OidcRefresh(ctx context.Context, params OidcRefreshParams) (OidcTokenSet, error) {
	// Resolve the tenant ONCE, before the guard: the same canonical value
	// (lower-case hyphenated UUID) is both the flight key's tenant and the
	// wire request's tenant_id, so a login or tenant switch between the two
	// can never give them different tenants (two flights, one rotating token:
	// a replay). An unresolvable tenant fails here — no slot, no discovery
	// fetch, no token call.
	tenant, err := c.resolveOidcTenantID(params.TenantID)
	if err != nil {
		return OidcTokenSet{}, err
	}
	id, err := uuid.Parse(tenant)
	if err != nil {
		return OidcTokenSet{}, &AuthError{Message: "tenant_id must be a UUID for the /oauth2 query parameter (CONTRACT.md §12.3 rule 4)"}
	}
	params.TenantID = id.String()
	key := oidcRefreshFlightKey(params.TenantID, params.RefreshToken)

	c.session.oidc.refreshMu.Lock()
	if f := c.session.oidc.pendingRefresh[key]; f != nil {
		c.session.oidc.refreshMu.Unlock()
		<-f.done
		return f.set, f.err
	}
	f := &oidcRefreshFuture{done: make(chan struct{})}
	if c.session.oidc.pendingRefresh == nil {
		c.session.oidc.pendingRefresh = make(map[string]*oidcRefreshFuture)
	}
	c.session.oidc.pendingRefresh[key] = f
	c.session.oidc.refreshMu.Unlock()

	set, err := c.doOidcRefresh(ctx, params)

	// Publish the outcome BEFORE vacating the slot — never the other way
	// round. pendingRefresh is a result-SHARING channel, not a busy flag: it
	// must stay populated until this flight's outcome has been published,
	// because a caller that finds the slot already emptied starts a SECOND
	// refresh_token grant, and AXIAM refresh tokens are single-use with
	// rotation — that second grant replays a consumed token and fails with
	// invalid_grant (CONTRACT.md §9 rule 2's observable requirement: one
	// wire call per burst, that one outcome shared with every concurrent
	// caller). With this ordering a caller at any instant either (a) finds
	// the slot occupied and joins the shared outcome — a CLOSED channel
	// stays readable forever, so joining an already-settled flight is free
	// and returns the published f.set/f.err — or (b) finds the slot empty,
	// with this flight fully retired, and legitimately starts its own. It
	// can never observe "slot empty and nothing published", the one state
	// that permits a redundant second wire call.
	//
	// Publishing under refreshMu pairs the writes to f.set/f.err with the
	// lock every joiner already takes to read pendingRefresh, so the
	// close(f.done) that hands over the result cannot be reordered ahead of
	// the values it publishes. The price of the ordering is a brief window
	// in which the slot holds an already-settled future, so occupancy alone
	// does NOT mean "a refresh is on the wire": anything added later that
	// needs to know whether a refresh is genuinely live must also test
	// f.done for completion (a non-blocking select), not mere occupancy.
	//
	// The failure path is identical by construction: err is published to
	// every waiter exactly once and is never retried here (§9 rule 3 — the
	// caller must re-authenticate), and vacating the slot afterwards leaves
	// the guard immediately usable for a genuinely new refresh.
	c.session.oidc.refreshMu.Lock()
	f.set, f.err = set, err
	close(f.done)
	c.session.oidc.refreshMu.Unlock()

	if hook := c.session.oidc.afterRefreshPublish; hook != nil {
		hook()
	}

	c.session.oidc.refreshMu.Lock()
	// Identity-checked vacate: only this flight's own slot is removed, never
	// a newer flight's for the same key.
	if c.session.oidc.pendingRefresh[key] == f {
		delete(c.session.oidc.pendingRefresh, key)
	}
	c.session.oidc.refreshMu.Unlock()

	return set, err
}

func (c *Client) doOidcRefresh(ctx context.Context, params OidcRefreshParams) (OidcTokenSet, error) {
	configuration, err := c.resolveOidcConfiguration(ctx, params.Configuration)
	if err != nil {
		return OidcTokenSet{}, err
	}

	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", params.RefreshToken.expose())
	form.Set("client_id", c.session.oidc.clientID)
	c.appendOidcClientSecret(form)
	if params.Scope != "" {
		form.Set("scope", params.Scope)
	}

	wire, err := c.postToken(ctx, configuration, form, params.TenantID)
	if err != nil {
		return OidcTokenSet{}, err
	}

	// No nonce: rule 6 does not apply to a refresh-issued ID token.
	return c.toTokenSet(ctx, wire, configuration, idTokenExpectations{
		issuer:       configuration.Issuer,
		clientID:     c.session.oidc.clientID,
		clockSkewSec: c.session.oidc.clockSkewSec,
	})
}

// ---------------------------------------------------------------------------
// 5. LoginClientCredentials
// ---------------------------------------------------------------------------

// LoginClientCredentials performs `POST /oauth2/token` with
// `grant_type=client_credentials` (CONTRACT.md §12.1) — service-account
// machine-to-machine login.
//
// Requests no "openid" scope, so the response carries no id_token. Pass
// params.AdoptAsCredential = true to additionally use the returned access
// token as this Client's bearer credential for subsequent REST calls
// (§12.1, a MAY).
//
// Returns *AuthError, client-side with no wire call, when the Client was
// not constructed with WithOidcClientSecret — this grant cannot be
// performed by a public client.
func (c *Client) LoginClientCredentials(ctx context.Context, params LoginClientCredentialsParams) (OidcTokenSet, error) {
	signingIn := c.beginSignIn()
	configuration, err := c.resolveOidcConfiguration(ctx, params.Configuration)
	if err != nil {
		return OidcTokenSet{}, err
	}
	if params.AdoptAsCredential {
		if err := c.requireWanted(signingIn); err != nil {
			return OidcTokenSet{}, err
		}
	}
	secret, err := c.requireOidcClientSecret("LoginClientCredentials")
	if err != nil {
		return OidcTokenSet{}, err
	}

	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	form.Set("client_id", c.session.oidc.clientID)
	form.Set("client_secret", secret)
	if params.Scope != "" {
		form.Set("scope", params.Scope)
	}

	wire, err := c.postToken(ctx, configuration, form, params.TenantID)
	if err != nil {
		return OidcTokenSet{}, err
	}

	// No nonce: rule 6 does not apply to this grant.
	tokenSet, err := c.toTokenSet(ctx, wire, configuration, idTokenExpectations{
		issuer:       configuration.Issuer,
		clientID:     c.session.oidc.clientID,
		clockSkewSec: c.session.oidc.clockSkewSec,
	})
	if err != nil {
		return OidcTokenSet{}, err
	}

	if params.AdoptAsCredential {
		// CONTRACT.md 1.52 N5.5/N4.4 (C-12): this adopts a NEW credential
		// carrying no LoginUserInfo, so — like the mTLS device login and a
		// WebAuthn/SSO completion that returns no LoginResult — it resets
		// the §5.2 gate to unknown (a stale organization_level/
		// reachable_tenant_ids from an earlier login on this same Client
		// must not survive it) and replaces any adopted §6.1 device
		// credential (N4.4's "client-credentials adoption" is one of the
		// session-establishing calls that does).
		if err := c.adoptBearer(signingIn, func() { c.adoptAsBearer(tokenSet.AccessToken, sessionlessGrant) }); err != nil {
			return OidcTokenSet{}, err
		}
	}
	return tokenSet, nil
}

// ---------------------------------------------------------------------------
// 6. Introspect
// ---------------------------------------------------------------------------

// Introspect performs `POST /oauth2/introspect` (RFC 7662, CONTRACT.md
// §12.1) — ask the server whether a token is active and, if so, for its
// metadata.
//
// Requires confidential-client credentials (§12.1 note 4). A 401 here is a
// CLIENT-CREDENTIAL failure surfaced as *OAuthProtocolError; it never enters
// the §9 refresh guard, because refreshing the session cannot fix a bad
// client_secret (§12.3 rule 3) — Introspect never touches Client.guard or
// the oidc_refresh guard at all.
func (c *Client) Introspect(ctx context.Context, params IntrospectParams) (IntrospectionResult, error) {
	configuration, err := c.resolveOidcConfiguration(ctx, params.Configuration)
	if err != nil {
		return IntrospectionResult{}, err
	}
	secret, err := c.requireOidcClientSecret("Introspect")
	if err != nil {
		return IntrospectionResult{}, err
	}

	form := url.Values{}
	form.Set("token", params.Token.expose())
	form.Set("client_id", c.session.oidc.clientID)
	form.Set("client_secret", secret)
	if params.TokenTypeHint != "" {
		form.Set("token_type_hint", params.TokenTypeHint)
	}

	preferred, err := c.preferredEndpoint(
		&configuration,
		func(a *MtlsEndpointAliases) string { return a.IntrospectionEndpoint },
		"introspection_endpoint", configuration.IntrospectionEndpoint,
	)
	if err != nil {
		return IntrospectionResult{}, err
	}
	endpoint, err := c.oidcEndpointURL(preferred, params.TenantID)
	if err != nil {
		return IntrospectionResult{}, err
	}

	var wire introspectionResponseWire
	if err := c.postOAuth2Form(ctx, endpoint, form, &wire); err != nil {
		return IntrospectionResult{}, err
	}
	return introspectionResultFromWire(wire), nil
}

// ---------------------------------------------------------------------------
// 7. Revoke
// ---------------------------------------------------------------------------

// Revoke performs `POST /oauth2/revoke` (RFC 7009, CONTRACT.md §12.1) —
// revoke an access or refresh token.
//
// Per RFC 7009 the server answers 200 for unknown, expired and
// already-revoked tokens alike, so revocation is IDEMPOTENT: any 2xx is
// success and no error is raised for a token the server has never seen.
// Only a 401 (client authentication failed) is an error, surfaced as
// *OAuthProtocolError (§12.1 note 5, §12.3 rule 3); a 5xx is still a
// *NetworkError (revoke returning void does not make a server error
// "success").
//
// A public client (no WithOidcClientSecret) sends its client_id alone.
func (c *Client) Revoke(ctx context.Context, params RevokeParams) error {
	configuration, err := c.resolveOidcConfiguration(ctx, params.Configuration)
	if err != nil {
		return err
	}
	form := url.Values{}
	form.Set("token", params.Token.expose())
	form.Set("client_id", c.session.oidc.clientID)
	// A public client authenticates with its client_id alone (RFC 7009 §2.1).
	if secret := c.session.oidc.clientSecret; secret != "" {
		form.Set("client_secret", secret.expose())
	}
	if params.TokenTypeHint != "" {
		form.Set("token_type_hint", params.TokenTypeHint)
	}

	preferred, err := c.preferredEndpoint(
		&configuration,
		func(a *MtlsEndpointAliases) string { return a.RevocationEndpoint },
		"revocation_endpoint", configuration.RevocationEndpoint,
	)
	if err != nil {
		return err
	}
	endpoint, err := c.oidcEndpointURL(preferred, params.TenantID)
	if err != nil {
		return err
	}
	return c.postOAuth2Form(ctx, endpoint, form, nil)
}

// ---------------------------------------------------------------------------
// 8. SsoStart
// ---------------------------------------------------------------------------

// SsoStart performs `POST /api/v1/auth/federation/oidc/start` (CONTRACT.md
// §12.1) — step 1 of first-time SSO against an UPSTREAM IdP. No JWT
// required.
//
// One tenant form (params.TenantID or params.TenantSlug) and one org form
// (params.OrgID or params.OrgSlug) must be resolvable, from the arguments or
// from the Client's own construction options (§5.1) — this Client always
// has a tenant slug (NewClient requires one), so the tenant form is always
// resolvable in practice; the organization form still needs WithOrgID/
// WithOrgSlug (or an explicit argument) unless the Client already resolved
// one from a prior Login.
//
// Redirect the browser to the returned AuthorizeURL and round-trip State
// back into SsoComplete unmodified — the server keeps the nonce to itself
// (§12.1 note 7).
//
// Returns *AuthError, client-side with no wire call, when tenant or org
// context cannot be resolved.
func (c *Client) SsoStart(ctx context.Context, params SsoStartParams) (SsoStartResult, error) {
	return c.startFederation(ctx, "SsoStart", ssoStartPath, params.FederationConfigID, params.RedirectURI,
		federationWorkspace{TenantID: params.TenantID, TenantSlug: params.TenantSlug, OrgID: params.OrgID, OrgSlug: params.OrgSlug})
}

// ---------------------------------------------------------------------------
// 9. SsoComplete
// ---------------------------------------------------------------------------

// SsoComplete performs `POST /api/v1/auth/federation/oidc/callback`
// (CONTRACT.md §12.1) — step 2 of upstream SSO: consumes the single-use
// state, provisions or links the user, and establishes the session.
//
// The session arrives as Set-Cookie, NOT in the response body (§12.1
// note 6), so this call goes through the SAME §4 cookie-jar path every
// other authenticated call already uses — no separate wiring needed. On
// success the session is marked authenticated via the same absorption
// Login/VerifyMfa perform (decode the org_id claim, seed the refresh
// guard), mirroring the TypeScript reference's onAuthenticated() hook
// (CONTRACT.md §12 T1 judgment call 16).
//
// §12.4 does not apply here — no ID token ever reaches the SDK on the
// federation path.
func (c *Client) SsoComplete(ctx context.Context, params SsoCompleteParams) (SsoCompleteResult, error) {
	return c.completeFederationSession(
		ctx,
		ssoCompletePath,
		callbackBody(params.State, params.Code, params.CallbackConfigID, params.Iss),
		"ssoComplete",
	)
}

// ---------------------------------------------------------------------------
// 10. SsoProviders  (contract 1.38)
// ---------------------------------------------------------------------------

// SsoProviders performs `GET /api/v1/auth/federation/providers`
// (CONTRACT.md §12.1) — which "Sign in with X" buttons to render for a
// workspace.
//
// The identifiers travel as QUERY parameters; this is a GET and sends no body.
// The neighbouring start operations take the same four in a JSON body, and the
// two are one copy-paste apart.
//
// # An empty list is a success
//
// An unknown organization, a known one with nothing configured, and a request
// naming no workspace at all all answer 200 with an empty providers array
// (§12.1 note 9). This method returns every one of them as an ordinary result
// and never synthesises a not-found: the endpoint is deliberately shaped so it
// cannot be used to enumerate organization or tenant slugs, and an SDK that
// reintroduced the distinction would reintroduce the oracle. A caller learns
// it named the workspace wrongly at the start operations, where every failure
// is a uniform 401.
//
// For the same reason this is the one federation operation that does NOT
// refuse client-side when no workspace resolves — it sends the request. A
// client-side refusal would be that same two-valued answer by another route.
func (c *Client) SsoProviders(ctx context.Context, params SsoProvidersParams) (FederationProviderList, error) {
	ws := c.resolveFederationWorkspace(federationWorkspace{TenantID: params.TenantID, TenantSlug: params.TenantSlug, OrgID: params.OrgID, OrgSlug: params.OrgSlug})
	tenantID, tenantSlug, orgID, orgSlug := ws.TenantID, ws.TenantSlug, ws.OrgID, ws.OrgSlug

	query := url.Values{}
	if orgID != "" {
		query.Set("org_id", orgID)
	} else if orgSlug != "" {
		query.Set("org_slug", orgSlug)
	}
	if tenantID != "" {
		query.Set("tenant_id", tenantID)
	} else if tenantSlug != "" {
		query.Set("tenant_slug", tenantSlug)
	}

	req, err := c.newRequest(ctx, http.MethodGet, ssoProvidersPath, nil)
	if err != nil {
		return FederationProviderList{}, err
	}
	// Set RawQuery on the built URL rather than appending to the path string:
	// newRequest puts its argument in url.URL.Path, where a "?" is escaped to
	// %3F and the parameters become part of the path.
	req.URL.RawQuery = query.Encode()

	resp, err := c.doRequest(req)
	if err != nil {
		return FederationProviderList{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return FederationProviderList{}, mapErrorResponse(resp)
	}

	var wire publicFederationProvidersResponseWire
	if err := json.NewDecoder(resp.Body).Decode(&wire); err != nil {
		return FederationProviderList{}, deserErr(err)
	}

	providers := make([]FederationProvider, 0, len(wire.Providers))
	for _, p := range wire.Providers {
		provider := FederationProvider{
			ID:             p.ID,
			ProviderKind:   p.ProviderKind,
			DisplayName:    p.DisplayName,
			Protocol:       p.Protocol,
			HasBundledMark: p.HasBundledMark,
			Inherited:      p.Inherited,
		}
		if p.ButtonIcon != nil {
			provider.ButtonIcon = *p.ButtonIcon
		}
		providers = append(providers, provider)
	}
	return FederationProviderList{Providers: providers}, nil
}

// ---------------------------------------------------------------------------
// 11. SsoStartOauth2  (contract 1.38)
// ---------------------------------------------------------------------------

// SsoStartOauth2 performs `POST /api/v1/auth/federation/oauth2/start`
// (CONTRACT.md §12.1) — step 1 of a login through a PLAIN-OAUTH2 upstream
// (GitHub, Facebook, generic_oauth2).
//
// Call this, rather than SsoStart, exactly when the provider's Protocol is
// ProtocolOAuth2 (§12.1 note 10). The server refuses a mismatch with 400
// rather than accepting it silently, so a client that assumes OIDC fails on
// every GitHub button.
//
// PKCE is mandatory on this path and is generated and stored SERVER-SIDE;
// nothing about it appears in the request or the response (§12.1 note 11).
//
// A 400 here can mean the RedirectURI is not on an origin the deployment
// accepts (§12.1 rule 12a). §2's 400 row makes that a *NetworkError — this
// taxonomy's configuration/programming-error member, as distinct from the
// *AuthError a 401 gets. It is not retried; the same origin will be refused
// again.
func (c *Client) SsoStartOauth2(ctx context.Context, params SsoStartOauth2Params) (SsoStartResult, error) {
	return c.startFederation(ctx, "SsoStartOauth2", ssoOAuth2StartPath, params.FederationConfigID, params.RedirectURI,
		federationWorkspace{TenantID: params.TenantID, TenantSlug: params.TenantSlug, OrgID: params.OrgID, OrgSlug: params.OrgSlug})
}

// ---------------------------------------------------------------------------
// 12. SsoCompleteOauth2  (contract 1.38)
// ---------------------------------------------------------------------------

// SsoCompleteOauth2 performs `POST /api/v1/auth/federation/oauth2/callback`
// (CONTRACT.md §12.1) — step 2 of a plain-OAuth2 login.
//
// The session arrives as Set-Cookie (§12.1 note 6) and is absorbed exactly as
// SsoComplete absorbs it, so Refresh and Logout work afterwards.
//
// §12.4 does not apply: an OAuth2 provider issues no ID token, so there is
// nothing to validate. The server authenticated the user by calling a
// configured userinfo endpoint with the access token it had just received —
// configuration and transport trust rather than cryptographic trust (§12.1
// note 11).
func (c *Client) SsoCompleteOauth2(ctx context.Context, params SsoCompleteOauth2Params) (SsoCompleteResult, error) {
	return c.completeFederationSession(
		ctx,
		ssoOAuth2CompletePath,
		callbackBody(params.State, params.Code, params.CallbackConfigID, params.Iss),
		"ssoCompleteOauth2",
	)
}

// ---------------------------------------------------------------------------
// 13. SsoCompleteHandoff  (contract 1.38)
// ---------------------------------------------------------------------------

// SsoCompleteHandoff performs `POST /api/v1/auth/federation/handoff`
// (CONTRACT.md §12.1) — redeem the single-use code the SAML and Apple flows
// deliver.
//
// Those two protocols return CROSS-SITE, so the server cannot set
// SameSite=Strict session cookies on that response. It instead redirects the
// browser to the SPA's callback URL with a HandoffQueryParam query parameter;
// this call posts that code back same-origin, and THIS response is the one
// that carries the cookies (§12.1 note 12).
//
// # The code is gone either way
//
// It is valid for HandoffCodeTTL and redeemable ONCE. Redeem it from the same
// origin, immediately, and never retry a failed redemption — a 401 is
// terminal, and this method makes exactly one wire call so that it cannot
// become a retry by accident. Unknown, expired and already-redeemed all answer
// the same 401, deliberately: telling them apart is not something a caller
// gets to do.
func (c *Client) SsoCompleteHandoff(ctx context.Context, params SsoCompleteHandoffParams) (SsoCompleteResult, error) {
	return c.completeFederationSession(
		ctx,
		ssoHandoffPath,
		map[string]string{"code": params.Code},
		"ssoCompleteHandoff",
	)
}

// federationWorkspace names the tenant and organization a federation call
// addresses: one tenant form (ID or slug) and one org form (ID or slug).
type federationWorkspace struct {
	TenantID, TenantSlug, OrgID, OrgSlug string
}

// resolveFederationWorkspace fills in whichever of the tenant and org forms
// the caller left empty from the Client's own construction options (§5.1) and
// from the org a prior Login resolved. A form the caller supplied is never
// overridden.
func (c *Client) resolveFederationWorkspace(ws federationWorkspace) federationWorkspace {
	if ws.TenantID == "" && ws.TenantSlug == "" {
		ws.TenantSlug = c.tenantSlug
	}
	if ws.OrgID == "" && ws.OrgSlug == "" {
		if c.org.id != nil {
			ws.OrgID = c.org.id.String()
		} else if c.org.slug != "" {
			ws.OrgSlug = c.org.slug
		} else if resolved, ok := c.resolvedOrgID(); ok {
			ws.OrgID = resolved.String()
		}
	}
	return ws
}

// startFederation is the shared body of SsoStart and SsoStartOauth2 (step 1 of
// an upstream login): resolve and require the workspace, POST the start body,
// and decode the authorize URL and state. operation is the exported method
// name and appears in the client-side refusals and the encode error.
//
// §12 port addendum item 12: the federation endpoints document no error
// schema, so anything but 200 falls through to the generic §2 status mapping —
// never an OAuth2ErrorResponse parse, which §12.3 rule 3 scopes to `/oauth2/*`.
func (c *Client) startFederation(
	ctx context.Context,
	operation, path, federationConfigID, redirectURI string,
	requested federationWorkspace,
) (SsoStartResult, error) {
	ws := c.resolveFederationWorkspace(requested)

	if ws.TenantID == "" && ws.TenantSlug == "" {
		return SsoStartResult{}, &AuthError{Message: operation + " requires tenant context: pass TenantID or TenantSlug, or construct the Client with one (CONTRACT.md §5.1)"}
	}
	if ws.OrgID == "" && ws.OrgSlug == "" {
		return SsoStartResult{}, &AuthError{Message: operation + " requires organization context: pass OrgID or OrgSlug, or construct the Client with WithOrgID/WithOrgSlug (CONTRACT.md §5.1)"}
	}

	body := map[string]string{
		"federation_config_id": federationConfigID,
		"redirect_uri":         redirectURI,
	}
	if ws.TenantID != "" {
		body["tenant_id"] = ws.TenantID
	} else {
		body["tenant_slug"] = ws.TenantSlug
	}
	if ws.OrgID != "" {
		body["org_id"] = ws.OrgID
	} else {
		body["org_slug"] = ws.OrgSlug
	}

	payload, err := json.Marshal(body)
	if err != nil {
		return SsoStartResult{}, &NetworkError{Message: fmt.Sprintf("failed to encode %s request: %v", strings.ToLower(operation[:1])+operation[1:], err)}
	}

	req, err := c.newRequest(ctx, http.MethodPost, path, bytes.NewReader(payload))
	if err != nil {
		return SsoStartResult{}, err
	}

	resp, err := c.doRequest(req)
	if err != nil {
		return SsoStartResult{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return SsoStartResult{}, mapErrorResponse(resp)
	}

	var wire oidcStartResponseWire
	if err := json.NewDecoder(resp.Body).Decode(&wire); err != nil {
		return SsoStartResult{}, deserErr(err)
	}
	return SsoStartResult{AuthorizeURL: wire.AuthorizeURL, State: wire.State, ExpiresInSecs: wire.ExpiresInSecs}, nil
}

// completeFederationSession is the shared body of the two session-establishing
// federation POSTs: one wire call, the §2 status mapping on anything but 200,
// and the same post-login cookie absorption Login/VerifyMfa/SsoComplete run.
func (c *Client) completeFederationSession(
	ctx context.Context,
	path string,
	body map[string]string,
	operation string,
) (SsoCompleteResult, error) {
	signingIn := c.beginSignIn()

	payload, err := json.Marshal(body)
	if err != nil {
		return SsoCompleteResult{}, &NetworkError{Message: fmt.Sprintf("failed to encode %s request: %v", operation, err)}
	}

	req, err := c.newRequest(ctx, http.MethodPost, path, bytes.NewReader(payload))
	if err != nil {
		return SsoCompleteResult{}, err
	}

	resp, err := c.signInSend(signingIn, req)
	if err != nil {
		return SsoCompleteResult{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return SsoCompleteResult{}, mapFederationSignInError(resp)
	}

	var wire ssoLoginSuccessResponseWire
	if err := json.NewDecoder(resp.Body).Decode(&wire); err != nil {
		return SsoCompleteResult{}, deserErr(err)
	}

	if err := c.adoptCookieSession(signingIn, nil); err != nil {
		return SsoCompleteResult{}, err
	}

	return SsoCompleteResult{
		UserID:      wire.UserID,
		SessionID:   wire.SessionID,
		ExpiresIn:   wire.ExpiresIn,
		RedirectURI: wire.RedirectURI,
	}, nil
}

// oidcNow is the clock token time claims are judged against.
func (c *Client) oidcNow() time.Time {
	if now := c.session.oidc.now; now != nil {
		return now()
	}
	return time.Now()
}

// callbackBody is the body of a federation callback; the optional members are
// absent when empty (§12.1 rule 12e).
func callbackBody(state, code, callbackConfigID, iss string) map[string]string {
	body := map[string]string{"state": state, "code": code}
	if callbackConfigID != "" {
		body["callback_config_id"] = callbackConfigID
	}
	if iss != "" {
		body["iss"] = iss
	}
	return body
}
