package middleware

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"

	"github.com/ilpanich/axiam-go-sdk/internal/jwks"
)

// csrfCookieName is the non-httpOnly cookie AXIAM's login flow sets
// alongside axiam_access specifically so same-site consumer apps can read it
// back for a cookie double-submit check (CONTRACT.md §3).
const csrfCookieName = "axiam_csrf"

// csrfHeaderName is the request header a same-site browser client is
// expected to echo the axiam_csrf cookie value into on state-changing
// requests (CONTRACT.md §3).
const csrfHeaderName = "X-CSRF-Token"

// safeMethods are exempt from the cookie double-submit CSRF check: they must
// not have side effects (RFC 9110 §9.2.1), so there is nothing for a
// cross-site forgery to change.
var safeMethods = map[string]bool{
	http.MethodGet:     true,
	http.MethodHead:    true,
	http.MethodOptions: true,
}

// jwksVerifier is the minimal interface this package needs from
// internal/jwks.Verifier (Plan 04) — kept as an interface so tests may
// substitute a fake without a live JWKS server, and so this package does not
// hard-depend on the concrete type's constructor signature.
//
// It deliberately names VerifyAccessTokenWithProofs — the FULL CONTRACT.md
// §10.1 local-verification set, rule 9 included — and not the raw
// VerifySignatureOnlyUnchecked primitive or the no-evidence VerifyAccessToken:
// a guard must never be wired to a signature-only check (§10.1 "The SDK's
// own guards MUST route through the full set"), and THIS guard, unlike a
// caller with no transport of its own, DOES have evidence to offer — the
// peer certificate net/http records on r.TLS for a request that arrived
// over mutual TLS (see the PresentedProofs construction in Middleware
// below).
type jwksVerifier interface {
	VerifyAccessTokenWithProofs(ctx context.Context, token []byte, opts jwks.ValidationOptions, proofs jwks.PresentedProofs) (jwks.Claims, error)
}

// errorBody is the standardized JSON error body surfaced on 401/403
// (CONTRACT.md §10 closing requirement). It carries no raw token value.
type errorBody struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

// Middleware constructs a net/http middleware (CONTRACT.md §10, D-06) that:
//  1. Extracts the session from the `Authorization: Bearer <token>` header,
//     falling back to the `axiam_access` session cookie.
//  2. Verifies the token LOCALLY via the supplied JWKS verifier's
//     VerifyAccessToken — no per-request round-trip to the AXIAM server on a
//     cache hit.
//  3. Injects the authenticated identity (user_id, tenant_id, roles) via
//     context.WithValue, retrievable by UserFromContext.
//  4. Surfaces AuthError -> HTTP 401 and AuthzError -> HTTP 403 with a
//     standardized JSON error body; the wrapped handler is never called on
//     failure.
//
// Local verification applies the COMPLETE CONTRACT.md §10.1 minimum
// local-verification set, every rule of which fails closed:
//
//  1. signature   — alg pinned to EdDSA/ES384 BEFORE any key lookup, so `alg: none`
//     and HS-family confusion are rejected without consulting a
//     key.
//
//  2. exp         — REQUIRED. A token with no exp, or a non-numeric exp, is
//     rejected; an absent exp is a permanent credential, not an
//     absent constraint.
//
//  3. nbf         — honoured when present; a future nbf is rejected. Absent
//     nbf is valid.
//
//  4. tenant_id   — REQUIRED and asserted against configuredTenant. An absent
//     claim, or an empty configuredTenant, is rejected: the JWKS
//     is organization-wide, so signature validity alone does not
//     bound a token to a tenant (TS CR-03 carry-forward).
//
//  5. iss         — checked only when WithExpectedIssuer is configured.
//
//  6. aud         — must contain a WithExpectedAudience value. Middleware
//     PANICS unless one is given or WithAcceptAnyTenantAudience is
//     (contract 1.75).
//     sub         — REQUIRED and non-empty: a token naming no subject is
//     rejected.
//
//  7. clock skew  — jwks.ClockSkewLeeway (60 s), a named constant applied to
//     rules 2 and 3, deliberately not operator-configurable.
//
//  9. cnf         — a token carrying "cnf" is not a bearer token, and MUST
//     NOT be accepted as one (contract 1.51). This guard's evidence is the
//     TLS peer certificate net/http records on r.TLS for a request that
//     arrived over mutual TLS — never a caller-settable header. A
//     certificate-bound token is accepted only when it names THAT
//     certificate; a DPoP-bound token is always refused, because this
//     guard verifies no DPoP proof; an unbound token is unaffected. See
//     "Breaking" in CHANGELOG.md: before contract 1.51 this guard ignored
//     cnf entirely and accepted a bound token as an ordinary bearer
//     credential — a token lifted off a device (CONTRACT.md §6.1, whose
//     access tokens are certificate-bound by default) therefore opened any
//     route this middleware guarded.
//
//  14. permissions — a UMA permission token is refused unless
//     WithAcceptPermissionTokens is set; User.IsPermissionToken then says
//     so, and a handler behind this guard alone must read User.Permissions.
//
// Every rejection produces the same opaque 401 body, so a caller learns
// nothing about WHICH rule it tripped.
//
// CSRF (cookie double-submit, CONTRACT.md §3): when the credential was
// sourced from the axiam_access COOKIE (not the Authorization header) and
// the request method is state-changing (anything other than GET/HEAD/
// OPTIONS), this middleware additionally requires the X-CSRF-Token request
// header to be present and equal, constant-time, to the axiam_csrf cookie
// value — rejecting with 403 on mismatch/absence. Bearer-header requests are
// CSRF-immune by construction (a cross-site attacker cannot set arbitrary
// request headers), but a cookie the browser attaches automatically is not:
// in any same-site deployment where axiam_access reaches this app, the
// non-httpOnly axiam_csrf cookie does too. This mirrors, locally, the same
// double-submit check the AXIAM server performs on its own endpoints (§3;
// see also the equivalent gate in the Java Spring filter,
// AxiamAuthenticationFilter#isCsrfValid).
//
// logger is optional (nil is safe) and, when supplied, MUST NOT be given a
// logger that would emit raw token values — this middleware never passes
// the token itself to the logger regardless.
func Middleware(verifier jwksVerifier, configuredTenant string, opts ...Option) func(http.Handler) http.Handler {
	cfg := &config{}
	for _, opt := range opts {
		opt(cfg)
	}

	audiences := cfg.expectedAudiences
	validation := jwks.ValidationOptions{
		Tenant:                  configuredTenant,
		ExpectedIssuer:          cfg.expectedIssuer,
		ExpectedAudiences:       audiences,
		AcceptAnyTenantAudience: cfg.acceptAnyTenantAudience,
		AcceptPermissionTokens:  cfg.acceptPermissionTokens,
	}

	// §28.5 rule 2: a resource server that publishes "tokens for me carry
	// this aud" and does not check aud is opened by a token minted for a
	// different resource server. Refused at construction, before a single
	// request is served — see buildMCPChallenges's doc comment for why this
	// is a panic rather than a returned error.
	// Rule 3: with several, a second audience would admit tokens the document
	// does not announce.
	if cfg.resourceMetadataURL != "" && (cfg.acceptAnyTenantAudience || len(audiences) != 1 || strings.TrimSpace(audiences[0]) == "") {
		panic("axiam: middleware.WithResourceMetadataURL requires middleware.WithExpectedAudience with exactly one value, and no middleware.WithAcceptAnyTenantAudience (CONTRACT.md §28.5 rule 2): a resource server that publishes an audience and does not check it is opened by a token minted for a different resource server")
	}
	// §10.1 "Rule 6 at start-up": refuse before the first request.
	if err := validation.CheckAudiencePolicy(); err != nil {
		panic(err.Error())
	}
	mcp := buildMCPChallenges("Middleware", cfg.resourceMetadataURL, "")

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// §28.3 rule 2: the metadata document MUST answer without a
			// credential, and this guard is normally mounted globally — so
			// the exemption is here, explicit, and derived from the one
			// path ResourceMetadataURL names.
			if isMCPMetadataRequest(r, mcp) {
				next.ServeHTTP(w, r)
				return
			}

			token, fromCookie, err := extractToken(r)
			if err != nil {
				// §28.4: no credential is not a bad credential, so the
				// challenge names no error code (RFC 6750 §3).
				setMCPChallenge401(w, mcp, false)
				writeError(w, cfg, http.StatusUnauthorized, "authentication_failed", err.Error())
				return
			}

			// Cookie-sourced credentials aren't CSRF-immune the way a
			// Bearer header is: a cross-site form/fetch can't set custom
			// headers, but the browser attaches cookies automatically. Gate
			// state-changing requests behind the cookie double-submit check
			// BEFORE spending a JWKS verification on them.
			if fromCookie && !safeMethods[r.Method] && !isCsrfValid(r) {
				// §28.5 rule 5: this 403 is not a no_grant scope denial —
				// no challenge.
				writeError(w, cfg, http.StatusForbidden, "csrf_validation_failed", "missing or invalid X-CSRF-Token for cookie-sourced credentials")
				return
			}

			// The FULL §10.1 set — signature, required exp, honoured nbf,
			// asserted tenant_id, conditional iss/aud, bounded skew, AND rule
			// 9 (cnf) — all in one call. The middleware never reimplements a
			// subset of these checks itself; that divergence is what
			// produced SEC-071/SEC-080.
			//
			// Rule 9's evidence comes from the CONNECTION, never from a
			// header a caller could set (§10.1 rule 9 normative detail 2):
			// r.TLS is populated by net/http itself from the actual TLS
			// handshake that carried this request, so there is no separate
			// "record it on connect" step to get wrong the way a
			// stream-oriented server needs one — a fresh r.TLS arrives with
			// every request, already tied to the connection it came in on.
			proofs := jwks.PresentedProofs{}
			if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
				proofs.CertificateThumbprint = jwks.CertificateThumbprintS256(r.TLS.PeerCertificates[0].Raw)
			}
			claims, err := verifier.VerifyAccessTokenWithProofs(r.Context(), []byte(token), validation, proofs)
			if err != nil {
				// One opaque body for every §10.1 rejection: a caller must not
				// learn which claim failed. §28.4/§28.8: a credential WAS
				// presented, so the challenge is invalid_token — never
				// error_description, never a hint at which rule tripped
				// (expired, wrong tenant, wrong audience, bad signature...).
				// The operator must be able to tell an outage of the keys from
				// a bad token. The error holds transport text, no token.
				if cfg.logger != nil && errors.Is(err, jwks.ErrKeysUnavailable) {
					cfg.logger.Warn("axiam middleware could not verify a token: signing keys unavailable",
						slog.String("error", err.Error()))
				}
				logRefusal(cfg, refusalKind(err))
				setMCPChallenge401(w, mcp, true)
				writeError(w, cfg, http.StatusUnauthorized, "authentication_failed", "invalid or expired token")
				return
			}

			// If the caller also supplied an X-Tenant-ID header, it must agree
			// with the token's own tenant_id claim — the header narrows which
			// tenant is being asserted for this request and can never
			// substitute for or override the claim (WR-04). Absent the header,
			// the claim check above is sufficient.
			if h := r.Header.Get("X-Tenant-ID"); h != "" && h != claims.TenantID {
				logRefusal(cfg, "tenant header")
				setMCPChallenge401(w, mcp, true)
				writeError(w, cfg, http.StatusUnauthorized, "authentication_failed", "X-Tenant-ID header does not match token tenant_id")
				return
			}

			user := &User{
				UserID:            claims.Subject,
				TenantID:          claims.TenantID,
				Roles:             claims.Roles,
				HasRoles:          claims.HasRoles,
				Scopes:            claims.Scopes,
				IsPermissionToken: claims.IsPermissionToken,
				Permissions:       claims.Permissions,
			}

			ctx := withUser(r.Context(), user)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// extractToken reads the bearer token from the Authorization header,
// falling back to the axiam_access session cookie (CONTRACT.md §10.1). The
// returned bool reports whether the credential came from the cookie (as
// opposed to the header) — callers use it to decide whether the CSRF
// double-submit check applies (§3).
func extractToken(r *http.Request) (string, bool, error) {
	if header := r.Header.Get("Authorization"); header != "" {
		scheme, credentials, found := strings.Cut(strings.TrimSpace(header), " ")
		if !found || !strings.EqualFold(scheme, "Bearer") || strings.TrimSpace(credentials) == "" {
			return "", false, errMissingCredentials
		}
		return strings.TrimSpace(credentials), false, nil
	}

	if cookie, err := r.Cookie("axiam_access"); err == nil && cookie.Value != "" {
		return cookie.Value, true, nil
	}

	return "", false, errMissingCredentials
}

// isCsrfValid implements the cookie double-submit check (CONTRACT.md §3):
// the X-CSRF-Token request header must be present and equal, constant-time,
// to the axiam_csrf cookie value. Absence of either side fails closed.
func isCsrfValid(r *http.Request) bool {
	header := r.Header.Get(csrfHeaderName)
	if header == "" {
		return false
	}
	cookie, err := r.Cookie(csrfCookieName)
	if err != nil || cookie.Value == "" {
		return false
	}
	// ConstantTimeCompare requires equal-length inputs to say anything about
	// content; a length mismatch is itself decisive (and safe to short
	// circuit on, since the lengths of a header/cookie pair aren't secret).
	if len(header) != len(cookie.Value) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(header), []byte(cookie.Value)) == 1
}

var errMissingCredentials = missingCredentialsError{}

// missingCredentialsError is a small sentinel-style error type; kept local
// (not the root package's AuthError) since this failure occurs before any
// verifier call and never carries a raw token value.
type missingCredentialsError struct{}

func (missingCredentialsError) Error() string { return "missing authentication credentials" }

// logRefusal records which kind of check refused a token. The kind is a fixed
// word of this package: no token and no claim value.
func logRefusal(cfg *config, kind string) {
	if cfg.logger != nil {
		cfg.logger.Debug("axiam middleware refused a token", slog.String("kind", kind))
	}
}

// refusalKind names the check behind a verification error.
func refusalKind(err error) string {
	for _, k := range []struct {
		err  error
		kind string
	}{
		{jwks.ErrKeysUnavailable, "keys unavailable"},
		{jwks.ErrExpired, "expired"},
		{jwks.ErrNotYetValid, "not yet valid"},
		{jwks.ErrMissingExp, "claims"},
		{jwks.ErrMissingSub, "claims"},
		{jwks.ErrTenantMismatch, "tenant"},
		{jwks.ErrIssuerMismatch, "issuer"},
		{jwks.ErrAudienceMismatch, "audience"},
		{jwks.ErrNotAccessToken, "not an access token"},
		{jwks.ErrPurposeToken, "not an access token"},
		{jwks.ErrPermissionToken, "permission token"},
		{jwks.ErrSessionRevoked, "session revoked"},
		{jwks.ErrUnverifiableConfirmation, "proof of possession"},
		{jwks.ErrNoClientCertificate, "proof of possession"},
		{jwks.ErrNoDPoPProof, "proof of possession"},
		{jwks.ErrDPoPBindingMismatch, "proof of possession"},
		{jwks.ErrCertificateBindingMismatch, "proof of possession"},
		{jwks.ErrUnexpectedAlg, "algorithm"},
		{jwks.ErrUnknownKid, "unknown key"},
		{jwks.ErrSignatureInvalid, "signature"},
	} {
		if errors.Is(err, k.err) {
			return k.kind
		}
	}
	return "invalid"
}

// writeError writes the standardized JSON error body (CONTRACT.md §10) and
// status code. No raw token value is ever included.
func writeError(w http.ResponseWriter, cfg *config, status int, errCode, message string) {
	if cfg.logger != nil {
		cfg.logger.Warn("axiam middleware rejected request", slog.Int("status", status), slog.String("error", errCode))
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(errorBody{Error: errCode, Message: message})
}

// config holds the middleware's optional settings (CF-02: injectable,
// redaction-aware logger, OFF by default).
type config struct {
	logger              *slog.Logger
	expectedIssuer      string
	expectedAudiences   []string
	resourceMetadataURL string

	acceptAnyTenantAudience bool
	acceptPermissionTokens  bool
}

// Option configures optional Middleware behavior.
type Option func(*config)

// WithLogger sets an optional structured logger for rejected requests. The
// logger is never given a raw token value. Off by default (nil logger).
func WithLogger(logger *slog.Logger) Option {
	return func(c *config) { c.logger = logger }
}

// WithExpectedIssuer configures the `iss` claim this guard requires
// (CONTRACT.md §10.1 rule 5). The check is CONDITIONAL: unset (the default)
// means no issuer check is performed at all; once set, a token whose `iss`
// differs is rejected.
//
// There is no default value and no hardcoded AXIAM issuer anywhere in this
// SDK — supply your deployment's own issuer URL.
func WithExpectedIssuer(issuer string) Option {
	return func(c *config) { c.expectedIssuer = issuer }
}

// WithExpectedAudience names the `aud` values this guard accepts (CONTRACT.md
// §10.1 rule 6): a token is admitted when its `aud` contains at least one of
// them, compared exactly. Middleware refuses to start (panics) with neither
// this nor WithAcceptAnyTenantAudience. No value, a blank one or a list with a
// blank member (an unset environment variable) counts as not set; it never
// means "any".
//
// Use "axiam:user" for a resource server that serves people and "axiam:m2m"
// for one that serves machines. Nothing is defaulted. A later call replaces an
// earlier one.
func WithExpectedAudience(audiences ...string) Option {
	audiences = slices.Clone(audiences)
	if slices.ContainsFunc(audiences, func(a string) bool { return strings.TrimSpace(a) == "" }) {
		audiences = nil
	}
	return func(c *config) { c.expectedAudiences = audiences }
}

// WithAcceptAnyTenantAudience opts out of the audience check: the guard then
// admits an access token issued for any audience of the configured tenant,
// including one minted for another resource server or for a machine. Every
// other §10.1 rule still applies. It cannot be combined with
// WithExpectedAudience or WithResourceMetadataURL.
func WithAcceptAnyTenantAudience() Option {
	return func(c *config) { c.acceptAnyTenantAudience = true }
}

// WithAcceptPermissionTokens admits UMA permission tokens (RPTs), which the
// guard refuses by default (§10.1 rule 14). It is for a service that is itself
// a UMA resource server, and does not replace WithExpectedAudience (an RPT
// carries "axiam:user"). The identity then has IsPermissionToken set; reaching
// a handler proves only that the token is genuine, so the handler must read
// User.Permissions, or sit behind RequireAccess, which does.
func WithAcceptPermissionTokens() Option {
	return func(c *config) { c.acceptPermissionTokens = true }
}

// WithResourceMetadataURL turns on CONTRACT.md §28's MCP resource-server
// support (RFC 9728) for this guard: the URL this resource server's
// protected-resource metadata document is served at — normally the
// MetadataURL field that axiam.ProtectedResourceMetadata (and
// middleware.ServeProtectedResourceMetadata, echoing it) returned. Setting
// it is what turns §28 on for this guard; unset (the default), Middleware's
// behaviour is byte-for-byte identical to what it was before §28 existed
// (CONTRACT.md §28.5 rule 1).
//
// WithExpectedAudience MUST also be configured on the same Middleware call
// (CONTRACT.md §28.5 rule 2) — Middleware panics, naming both options, if
// it is not. This is §10.1 row 6's EXISTING audience option; §28 adds no
// second one.
//
// Once set, every 401 Middleware emits (missing credentials, a rejected
// token, an X-Tenant-ID/tenant_id mismatch) carries a WWW-Authenticate
// challenge (CONTRACT.md §28.4, §28.5 rule 4), and the one path this URL
// names is served without authentication even where Middleware is mounted
// globally (§28.3 rule 2) — see middleware.ServeProtectedResourceMetadata
// for registering that route.
func WithResourceMetadataURL(url string) Option {
	return func(c *config) { c.resourceMetadataURL = url }
}
