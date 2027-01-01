package axiam

// Pushed Authorization Requests — CONTRACT.md §26 (RFC 9126).
//
// PAR moves the authorization request off the browser. Instead of putting
// scope, redirect_uri, state and the PKCE challenge into a URL the user agent
// carries, the client POSTs them straight to AXIAM over an authenticated back
// channel and puts an opaque request_uri in the redirect. What travels through
// the browser is then a random string that cannot be edited into meaning
// something else.
//
// A §12 extension, not a replacement: OidcExchange afterwards is unchanged.

import (
	"context"
	"fmt"
	"net/url"
)

// PushedAuthorizationRequest is the result of OidcPar (CONTRACT.md §26.1).
//
// The server answered 201 — RFC 9126 §2.2 specifies Created, and a success
// predicate written == 200 would treat every successful push as a failure.
//
// State, Nonce and CodeVerifier are carried straight through from the
// AuthorizationRequest that was pushed: §26.2 rule 1 forbids a second
// generator, and rule 6 wants exactly one CodeVerifier so there is no second
// place for the two to disagree.
type PushedAuthorizationRequest struct {
	// AuthorizationURL is where to redirect the browser.
	//
	// It carries EXACTLY client_id and request_uri. Not response_type, not
	// redirect_uri, not scope, not state — the server refuses a request that
	// mixes a request_uri with inline authorization parameters rather than
	// merging them, because merging is where parameter confusion lives
	// (§26.2 rule 2).
	AuthorizationURL string
	// RequestURI is the opaque, single-use handle.
	//
	// Sensitive per §26.5: short-lived and single-use are both reasons it gets
	// treated as harmless, but between the push and the redirect it is a
	// bearer handle to a fully-formed authorization request, and a log line is
	// the wrong place for it to sit for the length of that window.
	RequestURI Sensitive
	// ExpiresIn is the handle's lifetime in seconds. Not advisory (§26.2 rule 3).
	ExpiresIn int
	// State is the value to compare against what the IdP returns.
	State string
	// Nonce is the value that must equal the ID token's nonce claim.
	Nonce string
	// CodeVerifier is the PKCE verifier to pass into OidcExchange — the same
	// one OidcBegin produced.
	CodeVerifier Sensitive
}

// OidcParParams are the arguments to OidcPar.
type OidcParParams struct {
	// Request is what OidcBegin returned. Its URL is replaced by the
	// PushedAuthorizationRequest's AuthorizationURL.
	Request AuthorizationRequest
	// RedirectURI is the relying party's redirect URI — the same value that
	// will be sent at OidcExchange (§26.2 rule 6).
	RedirectURI string
	// Scope is the requested scope. openid is added when absent, exactly as
	// OidcBegin does.
	Scope string
	// TenantID overrides the mandatory ?tenant_id= query parameter (§12.1 note 2).
	TenantID string
	// DPoPJKT is the RFC 7638 JWK SHA-256 thumbprint of the key the client
	// will prove possession of at the token endpoint — RFC 9449 §10.1's
	// `dpop_jkt` authorization-request parameter, accepted on PAR as of
	// contract 1.42.
	//
	// Optional, and sent ONLY when non-empty: RFC 9449 §10.1 makes it a
	// client choice, and an empty `dpop_jkt=` on the wire is a value, not an
	// omission.
	//
	// CALLER-SUPPLIED, deliberately. This SDK implements the DPoP
	// RESOURCE-SERVER half only (VerifyDPoPProof, §21.7.2) and holds no
	// client key it could thumbprint, so there is nothing for it to compute
	// here. An application that does hold such a key — one binding its own
	// JOSE stack for the client role — computes the thumbprint over that
	// key's public JWK and passes it in. Accepting the value costs nothing
	// and closes RFC 9449 §10's authorization-code-injection gap for those
	// callers; synthesising a proof generator to fill it in would be new
	// surface, not a re-sync.
	//
	// Binding it at the PUSH is the point: the thumbprint travels over the
	// authenticated back channel with everything else, so it cannot be
	// stripped or swapped in the browser the way an inline `dpop_jkt` on
	// /oauth2/authorize can.
	DPoPJKT string
	// IdpHint is the optional provider hint of OidcBeginParams.IdpHint,
	// pushed in the request BODY as axiam_idp_hint exactly once and never on
	// the authorization URL, which stays exactly client_id and request_uri
	// (CONTRACT.md §26.2 rule 8, contract 1.65). Validated as OidcBegin does
	// (empty or over 256 bytes is refused before any request). When nil, the
	// axiam_idp_hint the Request's URL carries (from OidcBegin) is pushed; this
	// argument wins when both are set (D-N36).
	IdpHint *string
	// Configuration is the discovery document; fetched via OidcDiscover when zero.
	Configuration *OidcConfiguration
}

type pushedAuthorizationWire struct {
	RequestURI string `json:"request_uri"`
	ExpiresIn  int    `json:"expires_in"`
}

// OidcPar performs POST /oauth2/par (CONTRACT.md §26.1) — push the
// authorization request over the back channel and get an opaque handle to
// redirect with.
//
// REQUIRED FOR A FAPI 2.0 CLIENT: profile: "fapi2" refuses a registration that
// does not set require_par, so such a client cannot authorize any other way
// (§21.1).
//
// Not retried on a 5xx or a transport failure — it is a POST that creates
// server state, so it falls outside §16.2's read-only eligibility exactly as
// OidcExchange does. The safe recovery is a fresh push, which costs one round
// trip and cannot double-consume anything (§26.2 rule 4).
//
// Returns an *AuthError when the discovery document advertises no
// pushed_authorization_request_endpoint. The URL is never built by
// concatenation onto the issuer.
func (c *Client) OidcPar(ctx context.Context, params OidcParParams) (PushedAuthorizationRequest, error) {
	if err := c.ensureOpen(); err != nil {
		return PushedAuthorizationRequest{}, err
	}
	if err := validateIdpHint("OidcPar", params.IdpHint); err != nil {
		return PushedAuthorizationRequest{}, err
	}
	configuration, err := c.resolveOidcConfiguration(ctx, params.Configuration)
	if err != nil {
		return PushedAuthorizationRequest{}, err
	}
	// §21.3 rule 2: prefer the mTLS alias when this call presents a client
	// certificate. An empty result at BOTH levels still means "unsupported" —
	// never a cue to build <issuer>/oauth2/par by concatenation (§26.1).
	parEndpoint, err := c.preferredEndpoint(
		&configuration,
		func(a *MtlsEndpointAliases) string { return a.PushedAuthorizationRequestEndpoint },
		"pushed_authorization_request_endpoint", configuration.PushedAuthorizationRequestEndpoint,
	)
	if err != nil {
		return PushedAuthorizationRequest{}, err
	}
	if parEndpoint == "" {
		return PushedAuthorizationRequest{}, &AuthError{Message: "the authorization server's discovery document advertises no pushed_authorization_request_endpoint: this server does not support RFC 9126 (CONTRACT.md §26.1)"}
	}

	// §26.2 rule 1: everything below was computed by OidcBegin. There is no
	// second generator here, and there must not be — two sources for state or
	// the PKCE pair are two things that can disagree.
	form := url.Values{}
	form.Set("client_id", c.session.oidc.clientID)
	form.Set("response_type", "code")
	form.Set("redirect_uri", params.RedirectURI)
	form.Set("scope", normalizeScope(params.Scope))
	form.Set("state", params.Request.State)
	form.Set("nonce", params.Request.Nonce)
	form.Set("code_challenge", computeCodeChallenge(params.Request.CodeVerifier.expose()))
	form.Set("code_challenge_method", codeChallengeMethodS256)
	// RFC 9449 §10.1 — only when the caller supplied one. §12.1 forbids
	// sending an empty value for an absent optional field.
	if params.DPoPJKT != "" {
		form.Set("dpop_jkt", params.DPoPJKT)
	}
	// §26.2 rule 8: the hint rides the pushed body (authoritative, RFC 9126
	// §4) and NEVER the redirect URL built below.
	// D-N36 (C165-11): the argument wins; when it is nil, the hint the begin URL
	// carries is pushed.
	if params.IdpHint != nil {
		form.Set(idpHintParam, *params.IdpHint)
	} else if hint := beginURLIdpHint(params.Request.URL); hint != "" {
		form.Set(idpHintParam, hint)
	}
	// `request_uri` is NOT pushed, and its absence here is load-bearing.
	// RFC 9126 §2.1 makes it the one authorization parameter a client MUST
	// NOT send to the PAR endpoint; the server models it only so it can
	// refuse it. A client able to push a request_uri is a client able to
	// chain one pushed request into another, which is the attack the refusal
	// exists to stop — so this SDK offers no way to set it.
	c.appendOidcClientSecret(form)

	endpoint, err := c.oidcEndpointURL(parEndpoint, params.TenantID)
	if err != nil {
		return PushedAuthorizationRequest{}, err
	}

	var wire pushedAuthorizationWire
	if err := c.postOAuth2Form(ctx, endpoint, form, &wire); err != nil {
		return PushedAuthorizationRequest{}, err
	}

	// §26.2 rule 2: exactly two query parameters. The server REFUSES a request
	// carrying both a request_uri and any inline authorization parameter
	// rather than merging them: an attacker supplies the inline value they
	// want and lets the pushed copy satisfy whichever check reads the other
	// one. Re-adding them "for compatibility" restores the attack.
	if err := checkEndpoint("authorization_endpoint", configuration.AuthorizationEndpoint); err != nil {
		return PushedAuthorizationRequest{}, err
	}
	target, err := url.Parse(configuration.AuthorizationEndpoint)
	if err != nil {
		return PushedAuthorizationRequest{}, &NetworkError{Message: fmt.Sprintf("invalid authorization_endpoint in discovery document: %v", err)}
	}
	query := url.Values{}
	query.Set("client_id", c.session.oidc.clientID)
	query.Set("request_uri", wire.RequestURI)
	target.RawQuery = encodeQueryRFC3986(query)

	return PushedAuthorizationRequest{
		AuthorizationURL: target.String(),
		RequestURI:       Sensitive(wire.RequestURI),
		ExpiresIn:        wire.ExpiresIn,
		State:            params.Request.State,
		Nonce:            params.Request.Nonce,
		CodeVerifier:     params.Request.CodeVerifier,
	}, nil
}

// beginURLIdpHint returns the axiam_idp_hint the OidcBegin URL carries, or ""
// when it has none or the URL does not parse (CONTRACT.md §26.2 rule 8, D-N36).
func beginURLIdpHint(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return u.Query().Get(idpHintParam)
}
