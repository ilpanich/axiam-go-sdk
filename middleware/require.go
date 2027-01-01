package middleware

// This file adds the CONTRACT.md §11 declarative authorization helpers:
// RequireAuth, RequireAccess, and RequireRole. Go has no macro/annotation/
// decorator facility, so the idiomatic equivalent under the §11 canonical
// vocabulary is a per-route http.Handler wrapper, composed with (never
// duplicating) the §10 Middleware guard in nethttp.go: these wrappers
// consume the identity Middleware already injected into the request
// context via UserFromContext and never perform their own token extraction
// or JWKS verification.

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"github.com/google/uuid"
	axiam "github.com/ilpanich/axiam-go-sdk"
)

// ResourceResolver extracts the resource id (a UUID string) that an
// authorization check should be evaluated against, from the incoming
// request (CONTRACT.md §11.2.3). A non-nil error is treated as a
// programming/request error and surfaced as 400 invalid_request — it is
// never a silent allow and never a nil/empty fallback.
type ResourceResolver func(*http.Request) (string, error)

// ResourceFromPath returns a ResourceResolver that reads the named path
// parameter via the standard library's http.Request.PathValue (Go 1.22+
// net/http routing, e.g. mux.Handle("/docs/{id}", ...)). An empty or
// missing path value is reported as an error so RequireAccess surfaces a
// 400, never a nil-UUID fallback (CONTRACT.md §11.2.3).
func ResourceFromPath(name string) ResourceResolver {
	return func(r *http.Request) (string, error) {
		v := r.PathValue(name)
		if v == "" {
			return "", errMissingPathValue(name)
		}
		return v, nil
	}
}

// StaticResource returns a ResourceResolver that always resolves to the
// given literal resource id, for singleton resources that aren't keyed off
// a request path parameter (CONTRACT.md §11.2.3.a). An empty literal is
// still reported as an error at call time, never silently allowed through.
func StaticResource(id string) ResourceResolver {
	return func(*http.Request) (string, error) {
		if id == "" {
			return "", errEmptyStaticResource
		}
		return id, nil
	}
}

var errEmptyStaticResource = errors.New("middleware: StaticResource id must not be empty")

// pathValueError reports a missing/empty named path value; kept as a
// distinct type (rather than a bare errors.New) so its message can name the
// parameter without string-formatting at every call site.
type pathValueError struct {
	name string
}

func (e pathValueError) Error() string {
	return "middleware: path value \"" + e.name + "\" is missing or empty"
}

func errMissingPathValue(name string) error {
	return pathValueError{name: name}
}

// AccessChecker is the minimal interface RequireAccess needs from an authz
// client — satisfied by *axiam.Client's CheckAccessAs method. Kept as an
// interface (mirroring this package's unexported jwksVerifier pattern) so
// tests can substitute a fake checker without a live AXIAM server, and so
// this file does not hard-depend on axiam.Client's full concrete surface.
type AccessChecker interface {
	CheckAccessAs(ctx context.Context, subjectID, action, resourceID string, scope ...string) (bool, string, error)
}

// requireConfig holds RequireAccess's (and, for the resourceMetadataURL
// field only, RequireAuth's) optional settings.
type requireConfig struct {
	scope               string
	logger              *slog.Logger
	challenger          *UmaChallenger
	resourceMetadataURL string
}

// RequireOption configures optional RequireAccess behavior.
type RequireOption func(*requireConfig)

// WithScope sets the optional scope argument passed through to the
// underlying access check verbatim (CONTRACT.md §11.2.4).
func WithScope(scope string) RequireOption {
	return func(c *requireConfig) { c.scope = scope }
}

// WithRequireLogger sets an optional structured logger for denied/erroring
// requests. The logger is never given a raw token value; on a deny it logs
// only the action and resolved resource id at debug level (CONTRACT.md
// §11.2.8). Named distinctly from this package's existing WithLogger
// (Middleware's option) since both are exported from the same package.
func WithRequireLogger(logger *slog.Logger) RequireOption {
	return func(c *requireConfig) { c.logger = logger }
}

// WithRequireResourceMetadataURL turns on CONTRACT.md §28's MCP
// resource-server support (RFC 9728) for RequireAccess/RequireAuth — the
// same URL given to Middleware's WithResourceMetadataURL, named distinctly
// (mirroring WithLogger/WithRequireLogger) since both are exported from
// this package. Setting it is what turns §28 on for this guard; unset (the
// default), behaviour is byte-for-byte identical to what it was before §28
// existed (CONTRACT.md §28.5 rule 1).
//
// Unlike Middleware, RequireAccess/RequireAuth have no expected-audience
// option of their own to pair it with — they never verify a token or check
// its aud claim themselves (CONTRACT.md §11.2.1); that check, and its
// §28.5 rule 2 "audience MUST be set" obligation, belong to whichever
// Middleware call already verifies the identity these guards consume. §28.5
// rule 2's closing sentence forbids a second audience option for §28, so
// none is added here.
//
// Once set: every 401 RequireAccess/RequireAuth emits for a missing
// identity carries a WWW-Authenticate challenge, picking §28.4's vector by
// inspecting the request directly (CONTRACT.md §28.5 rule 4) — this fires
// even when Middleware was never mounted ahead of the guard, exactly as it
// would if it had been. RequireAccess's own insufficient_scope 403 (§28.5
// rule 5) additionally requires WithScope and a checker satisfying
// AccessDecisionChecker; see RequireAccess's doc comment.
func WithRequireResourceMetadataURL(url string) RequireOption {
	return func(c *requireConfig) { c.resourceMetadataURL = url }
}

// RequireAuth returns a middleware (CONTRACT.md §11.1 require_auth) that
// requires an authenticated AXIAM identity to already be present in the
// request context — i.e. that the request already passed through Middleware
// successfully. It performs no token extraction or verification of its own;
// it is pure sugar over checking UserFromContext, for route trees where the
// §10 guard is mounted selectively rather than globally. Responds 401
// authentication_failed when no identity is present.
//
// opts accepts WithRequireResourceMetadataURL (CONTRACT.md §28.5 rule 4): a
// prior signature took no parameters at all, and a variadic addition is
// purely additive — every existing RequireAuth() call keeps compiling and
// keeps behaving exactly as before.
func RequireAuth(opts ...RequireOption) func(http.Handler) http.Handler {
	cfg := &requireConfig{}
	for _, opt := range opts {
		opt(cfg)
	}
	mcp := buildMCPChallenges("RequireAuth", cfg.resourceMetadataURL, "")

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if _, ok := UserFromContext(r.Context()); !ok {
				setMCPChallenge401FromRequest(w, r, mcp)
				writeError(w, &config{}, http.StatusUnauthorized, "authentication_failed", "no authenticated AXIAM identity in request context")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// RequireAccess returns a middleware (CONTRACT.md §11.1 require_access) that
// requires the request's authenticated caller to pass an authorization
// check for action on a resource resolved via resolve. It runs strictly
// after the §10 guard: it never extracts or verifies a token itself, only
// consuming the identity Middleware already injected.
//
// With a permission-token identity (User.IsPermissionToken) the action and
// resource must first be named by one of the token's entries, else 403 with no
// check call; when they are, the ordinary check still runs and decides
// (§11.2 rule 12).
//
// Behavior (CONTRACT.md §11.2):
//   - No authenticated identity in context -> 401 authentication_failed.
//   - resolve returns an error, or an empty resource id -> 400 invalid_request
//     (a programming/request error, never a silent allow, never a nil-UUID
//     fallback).
//   - The check is made for the REQUEST'S authenticated user
//     (subject_id = user.UserID), not the application's own client session
//     — this is why checker takes an explicit subjectID argument.
//   - checker returns allowed=false -> 403 authorization_denied.
//   - checker returns a *axiam.NetworkError (transport failure while calling
//     the authz endpoint) -> fail CLOSED with 503 authz_unavailable; the
//     failure is never treated as an allow, and this helper does not retry
//     beyond whatever bounded retry checker's own implementation already
//     performs.
//   - Any other error from checker is also treated as fail-closed 503
//     authz_unavailable (an authz decision the helper cannot confirm is
//     never surfaced as an allow).
//
// No decision caching is performed (CONTRACT.md §11.2.6): every request
// with this middleware installed performs a fresh check.
//
// With WithUmaChallenge (CONTRACT.md §20.3), a 403 additionally carries a
// freshly minted permission ticket in WWW-Authenticate; see UmaChallenger for
// why that is opt-in and why a minting failure still denies plainly.
//
// With WithRequireResourceMetadataURL (CONTRACT.md §28.5), a missing
// identity's 401 carries a challenge, and a no_grant denial on a route that
// also used WithScope carries the §28.5 rule 5 insufficient_scope
// challenge — the latter only when checker additionally satisfies
// AccessDecisionChecker (as *axiam.Client does), since AccessChecker's
// (bool, string, error) shape carries no ReasonCode to decide it with.
// Where both a UMA challenge and a §28 challenge would apply, the UMA one
// wins and exactly one WWW-Authenticate value is ever emitted (mirroring
// §20.3's own ticket taking precedence): a live UMA ticket names an exact
// remedy, where §28.5's is a generic "ask for this scope" hint.
func RequireAccess(checker AccessChecker, action string, resolve ResourceResolver, opts ...RequireOption) func(http.Handler) http.Handler {
	cfg := &requireConfig{}
	for _, opt := range opts {
		opt(cfg)
	}
	// §28.5 rule 5's challenge is built here, from this route's own scope
	// argument, so a scope outside RFC 6750's syntax fails at route setup
	// rather than on the first denial.
	mcp := buildMCPChallenges("RequireAccess", cfg.resourceMetadataURL, cfg.scope)
	decisionChecker, _ := checker.(AccessDecisionChecker)

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			logCfg := &config{logger: cfg.logger}

			user, ok := UserFromContext(r.Context())
			if !ok {
				setMCPChallenge401FromRequest(w, r, mcp)
				writeError(w, logCfg, http.StatusUnauthorized, "authentication_failed", "no authenticated AXIAM identity in request context")
				return
			}

			resourceID, err := resolve(r)
			// A resource id is a UUID: anything else is the request's fault,
			// not something to ask the server about (§11.2 rules 3 and 16).
			if err != nil || len(resourceID) != 36 || uuid.Validate(resourceID) != nil {
				// The resolver is the application's: its error text is logged,
				// not sent to the caller.
				if err != nil && cfg.logger != nil {
					cfg.logger.Debug("axiam: the resource resolver failed",
						slog.String("action", action), slog.String("error", err.Error()))
				}
				writeError(w, logCfg, http.StatusBadRequest, "invalid_request",
					"unable to resolve a resource id from the request")
				return
			}

			// §11.2 rule 13: with no user id there is nobody to ask about, and
			// an empty subject_id must never reach the server.
			if user.UserID == "" {
				logAuthzOutcome(cfg.logger, action, resourceID, "authorization denied: no user id")
				writeError(w, logCfg, http.StatusForbidden, "authorization_denied", "you do not have permission to perform this action")
				return
			}

			// §11.2 rule 12: an RPT narrows what its subject may do here and
			// never widens it. Outside its entries: 403, and no check is made.
			if user.IsPermissionToken && !user.permits(action, resourceID) {
				logAuthzOutcome(cfg.logger, action, resourceID, "authorization denied: outside the permission token")
				setUmaChallenge(w, r, cfg, action, resourceID)
				writeError(w, logCfg, http.StatusForbidden, "authorization_denied", "you do not have permission to perform this action")
				return
			}

			var scope []string
			if cfg.scope != "" {
				scope = []string{cfg.scope}
			}

			// A §28.5 rule 5 challenge needs the decision's ReasonCode, which
			// AccessChecker's tuple does not carry. Where the checker also
			// satisfies AccessDecisionChecker (as *axiam.Client does) and an
			// insufficient_scope challenge is even reachable (mcp configured
			// with a scope), use the richer call — the SAME wire endpoint,
			// decoded into the fuller type, never a second network call.
			var allowed bool
			var reason, reasonCode string
			var checkErr error
			if decisionChecker != nil && mcp != nil && mcp.insufficientScope != "" {
				var result axiam.AccessResult
				result, checkErr = decisionChecker.CheckAccessDecision(r.Context(), user.UserID, action, resourceID, scope...)
				allowed, reason, reasonCode = result.Allowed, result.Reason, result.ReasonCode
			} else {
				allowed, reason, checkErr = checker.CheckAccessAs(r.Context(), user.UserID, action, resourceID, scope...)
			}
			if checkErr != nil {
				// Fail CLOSED (CONTRACT.md §11.2.5): ANY error contacting the
				// authz endpoint — a *axiam.NetworkError or otherwise — is
				// surfaced as 503, never treated as an allow. This SDK's
				// bounded read-only retry already happens inside the checker
				// call itself; this helper never retries beyond that.
				logAuthzOutcome(cfg.logger, action, resourceID, "authz check failed")
				writeError(w, logCfg, http.StatusServiceUnavailable, "authz_unavailable", "authorization service unavailable")
				return
			}

			if !allowed {
				logAuthzOutcome(cfg.logger, action, resourceID, "authorization denied: "+reason)
				// §20.3: with a challenger configured, tell the caller where to
				// obtain authority rather than only that they lack it. Header
				// first — writeError commits the status line.
				setUmaChallenge(w, r, cfg, action, resourceID)
				if w.Header().Get("WWW-Authenticate") == "" {
					setMCPChallenge403(w, mcp, reasonCode)
				}
				writeError(w, logCfg, http.StatusForbidden, "authorization_denied", "you do not have permission to perform this action")
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// logAuthzOutcome logs a denial/error at debug level, never including a raw
// token value (CONTRACT.md §11.2.8). No-op when logger is nil (off by
// default, matching Middleware's WithLogger convention).
func logAuthzOutcome(logger *slog.Logger, action, resourceID, message string) {
	if logger == nil {
		return
	}
	logger.Debug(message, slog.String("action", action), slog.String("resource_id", resourceID))
}

// RequireRole returns a middleware (CONTRACT.md §11.1 require_role) that
// locally checks whether the verified token's roles (already injected by
// Middleware) contain at least one of the given roles. It reads the token's
// "roles" claim and nothing else (CONTRACT.md §11.2 rule 11, contract 1.68):
// it never derives a role from the OAuth2 "scope" claim, and a token with no
// "roles" claim, or an empty or malformed one, fails closed with 403.
//
// The server emits "roles" only when the client requested, and is registered
// for, the "roles" scope. An application that guards routes with RequireRole
// MUST request that scope (and register it on its OAuth2 client; a service
// account may send scope=roles on the client-credentials grant); until it
// does, every RequireRole route answers 403. Use RequireScope to gate on an
// OAuth2 scope instead.
//
// The "roles" claim is a snapshot (§11.2 rule 11 e): computed when the access
// token is minted and recomputed only on refresh, so it is stale for up to one
// access-token lifetime (15 minutes by default) — a revoked role keeps
// admitting the user until the token expires or is refreshed. It names the
// user's global roles only; a role assigned only on a resource is not in it.
// Use RequireAccess for a live decision. It never calls the
// AXIAM server — it is cheaper but coarser than RequireAccess, and is NOT a
// substitute for a resource-level check: role names are tenant-defined, and
// RequireAccess remains the authoritative authorization check (CONTRACT.md
// §11.2.9). Responds 401 authentication_failed when no identity is present,
// 403 authorization_denied when the identity has none of the given roles.
//
// A role denial's 403 carries no CONTRACT.md §28.5 challenge — §28.5 rule 5
// reserves that for a require_access no_grant denial. Its 401 can carry one,
// but not through this constructor: RequireRole already spends its one
// variadic parameter on roles ...string (Go permits at most one variadic
// parameter per function, and it must be last), so there is no room for an
// opts ...RequireOption without breaking every existing RequireRole(roles...)
// call site. RequireRoleWith is the §28 form; this function delegates to it
// with no options, so the two can never disagree about anything else.
func RequireRole(roles ...string) func(http.Handler) http.Handler {
	return RequireRoleWith(roles)
}

// RequireRoleWith is RequireRole with options, taking its roles as a slice so
// that the one variadic parameter Go permits is free for them.
//
// It exists because CONTRACT.md §28.5 rule 4 requires the challenge on "§11's
// require_auth/authentication_failed 401" without qualifying which §11 helper
// emits it, and RequireRole's missing-identity 401 is one of those — the same
// shape RequireAuth answers, from a handler that likewise holds the request.
// RequireRole's own signature has no room for the option; an additive
// companion is the ordinary Go answer to that (regexp.Compile beside
// MustCompile), and it breaks no existing call site.
//
// With WithRequireResourceMetadataURL (CONTRACT.md §28.5), a missing
// identity's 401 carries the challenge, with the vector chosen from the
// request exactly as RequireAuth chooses it: no error parameter when no
// credential was presented, invalid_token when one was. The 403 a role denial
// produces is untouched, here as everywhere — §28.5 rule 5 admits exactly one
// class of 403 and a role failure is not it. With no options, every response
// is byte-for-byte what RequireRole produced before this function existed.
func RequireRoleWith(roles []string, opts ...RequireOption) func(http.Handler) http.Handler {
	return requireClaim("RequireRoleWith", func(u *User) []string { return u.Roles }, roles, "role", opts)
}

// RequireScope returns a middleware (CONTRACT.md §11.2 rule 11 d,
// require_scope) that locally checks whether the verified token's "scope"
// claim contains at least one of the given scopes, by exact, case-sensitive
// equality. It reads "scope" only — never "roles" — and, like RequireRole,
// never calls the AXIAM server and is coarser than RequireAccess. Responds
// 401 authentication_failed when no identity is present and 403
// authorization_denied otherwise on no match; a token with no "scope" claim
// fails it. A route needing several scopes stacks the middleware.
func RequireScope(scopes ...string) func(http.Handler) http.Handler {
	return RequireScopeWith(scopes)
}

// RequireScopeWith is RequireScope with options, taking its scopes as a slice
// so the one variadic parameter Go permits is free for them (the same shape as
// RequireRoleWith, and for the same CONTRACT.md §28.5 rule 4 reason: the
// missing-identity 401 carries the challenge when
// WithRequireResourceMetadataURL is set).
func RequireScopeWith(scopes []string, opts ...RequireOption) func(http.Handler) http.Handler {
	return requireClaim("RequireScopeWith", func(u *User) []string { return u.Scopes }, scopes, "scope", opts)
}

// hasAnyRole reports whether userRoles contains at least one of required (an
// exact, case-sensitive match; it also backs RequireScope over scope values).
func hasAnyRole(userRoles, required []string) bool {
	if len(required) == 0 {
		return false
	}
	set := make(map[string]struct{}, len(userRoles))
	for _, r := range userRoles {
		set[r] = struct{}{}
	}
	for _, want := range required {
		if _, ok := set[want]; ok {
			return true
		}
	}
	return false
}

// requireClaim is the shared middleware of RequireRoleWith and RequireScopeWith:
// a missing identity is a 401 authentication_failed (carrying the CONTRACT.md
// §28.5 challenge when configured), and an identity none of whose claim values
// (picked by claim) is in want is a 403 authorization_denied naming kind
// ("role" or "scope"). name is the public constructor, for challenge
// diagnostics.
func requireClaim(name string, claim func(*User) []string, want []string, kind string, opts []RequireOption) func(http.Handler) http.Handler {
	cfg := &requireConfig{}
	for _, opt := range opts {
		opt(cfg)
	}
	mcp := buildMCPChallenges(name, cfg.resourceMetadataURL, "")

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			user, ok := UserFromContext(r.Context())
			if !ok {
				setMCPChallenge401FromRequest(w, r, mcp)
				writeError(w, &config{}, http.StatusUnauthorized, "authentication_failed", "no authenticated AXIAM identity in request context")
				return
			}
			// §11.2 rule 12: never for an RPT, whatever claims it also has.
			if user.IsPermissionToken || !hasAnyRole(claim(user), want) {
				writeError(w, &config{}, http.StatusForbidden, "authorization_denied", "you do not have the required "+kind+" for this action")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
