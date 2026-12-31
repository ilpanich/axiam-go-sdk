package axiam

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
)

// AuthError represents an authentication failure: wrong credentials, expired
// session, MFA failure, or a 401 on refresh (CONTRACT.md §2).
type AuthError struct {
	Message string
	// Reason is an OPTIONAL stable, machine-readable failure code. It is
	// populated for CONTRACT.md §12.4 ID-token validation failures — one of
	// invalid_alg, unknown_kid, invalid_signature, invalid_issuer,
	// invalid_audience, token_expired, nonce_mismatch, id_token_missing (§12 T1 reference
	// judgment call 2: the reason code rides on the EXISTING AuthError type
	// via this additive field, rather than a second error class) — and left
	// "" for every pre-existing AuthError construction site, which is fully
	// backward compatible (§12 port addendum item 17). It also carries the
	// CONTRACT.md §32.7 SET refusal codes; read those with SetFailureReasonOf,
	// which tells them apart from the §12.4 ones (invalid_issuer and
	// invalid_audience are spelled the same in both).
	Reason string
	// ReasonCode is the `reason_code` member of a refused provider-link call,
	// when the server sent one: `link_offer_invalid` says that a link offer is
	// gone (CONTRACT.md §38.2). A 401 without it is about the password or the
	// step-up token.
	ReasonCode string

	// setRefusal marks an SsfReceiver SET refusal (§32.7), so
	// SetFailureReasonOf does not mistake a §12.4 Reason for one.
	setRefusal bool
}

func (e *AuthError) Error() string {
	return fmt.Sprintf("authentication failed: %s", e.Message)
}

// Is reports whether target is the ErrAuth sentinel, enabling
// errors.Is(err, ErrAuth) to match any *AuthError.
func (e *AuthError) Is(target error) bool {
	return target == ErrAuth
}

// OAuthProtocolError represents an RFC 6749 protocol error returned by an
// `/oauth2/*` endpoint as an OAuth2ErrorResponse body — `invalid_grant`,
// `invalid_client`, `invalid_request`, `unsupported_grant_type`, etc.
// (CONTRACT.md §2, §12.3 rule 3).
//
// It is a language-idiomatic SUB-TYPE of AuthError, not a fourth peer error
// type (§12 port addendum item 17): OAuthProtocolError embeds AuthError by
// value and implements Unwrap() returning *AuthError, so:
//   - errors.Is(err, ErrAuth) matches via the promoted *AuthError.Is method
//     (Is() is checked on err itself before any unwrapping), and
//   - errors.As(err, &authErrPtr) (with authErrPtr *AuthError) matches by
//     unwrapping once to the embedded AuthError.
//
// Every pre-existing `switch err := err.(type) { case *AuthError: ... }` or
// `errors.As`/`errors.Is` call site that already handles AuthError keeps
// working unchanged against an *OAuthProtocolError value — this is precisely
// what makes contract 1.4 "non-breaking, additive" for Go.
type OAuthProtocolError struct {
	AuthError
	// ErrorCode is the RFC 6749 "error" field (e.g. invalid_grant).
	ErrorCode string
	// ErrorDescription is the RFC 6749 "error_description" field.
	ErrorDescription string
	// RetryAfter is the server's Retry-After hint on a 429
	// rate_limit_exceeded answer (zero when absent or not understood). The
	// device-grant loop waits at least this long before polling again
	// (CONTRACT.md §14.2 rule 9, contract 1.64).
	RetryAfter time.Duration
}

// Is matches ErrAuth — every OAuthProtocolError is an AuthError — and, by
// ErrorCode, the two terminal grant outcomes a poll must tell apart:
// ErrAccessDenied (access_denied: a human said no) and ErrExpiredToken
// (expired_token: nobody answered in time). CONTRACT.md §33.4 and §14.2 rule 3
// require them to be distinct typed outcomes; errors.Is(err, ErrAccessDenied)
// is how a caller branches on them.
func (e *OAuthProtocolError) Is(target error) bool {
	switch target {
	case ErrAuth:
		return true
	case ErrAccessDenied:
		return e.ErrorCode == "access_denied"
	case ErrExpiredToken:
		return e.ErrorCode == "expired_token"
	}
	return false
}

// Unwrap exposes the embedded AuthError so errors.As(err, &authErrPtr) and
// errors.Unwrap chains keep matching *AuthError for an *OAuthProtocolError
// value (see the type doc comment above).
func (e *OAuthProtocolError) Unwrap() error {
	return &e.AuthError
}

// AuthzError represents an authorization failure: the caller is
// authenticated but lacks permission for the requested operation
// (CONTRACT.md §2). Action/ResourceID are optional and populated when known
// from the response body.
type AuthzError struct {
	Message    string
	Action     string
	ResourceID string
	// ErrorCode is the body's `error` member on the provider-link operations and
	// a federation sign-in: `step_up_required`, `step_up_unavailable`,
	// `conflict`, ... Empty where the body is not read (CONTRACT.md §38.2).
	ErrorCode string
	// ReasonCode is the body's `reason_code` member, when there is one.
	ReasonCode string
	// ServerMessage is the body's `message` member on those operations. Show it
	// to the person as it is; add no advice of your own.
	ServerMessage string
	// LinkOffer is the offer of a federation sign-in refused with 409 because
	// the address already has an account (contract 1.75); empty when the server
	// made none. The SDK never acts on it. See GetProviderLinkOffer.
	LinkOffer Sensitive
}

func (e *AuthzError) Error() string {
	return fmt.Sprintf("authorization denied: %s", e.Message)
}

// Is reports whether target is the ErrAuthz sentinel, enabling
// errors.Is(err, ErrAuthz) to match any *AuthzError.
func (e *AuthzError) Is(target error) bool {
	return target == ErrAuthz
}

// NetworkError represents a transport-level failure: connection refused,
// timeout, TLS error, DNS failure, or a server-side 5xx (CONTRACT.md §2).
//
// cause is unexported and MUST only ever be populated via newNetworkError,
// which redacts sensitive headers from any wrapped *http.Response BEFORE
// constructing the error (D-04, Phase 17 CR-04 carry-forward) — never
// construct a NetworkError directly from an unredacted *http.Response.
type NetworkError struct {
	Message string
	// RetryAfter carries a server-supplied Retry-After hint (CONTRACT.md §16.1),
	// zero when the response had none.
	//
	// It is a DURATION parsed from the header, never the raw header value, so
	// the redaction invariant above is untouched: a duration cannot carry a
	// token, a URL, or anything else a header might. §16 honors it as a floor
	// on the backoff — the server is stating when it will be ready, so
	// retrying sooner is not permitted.
	RetryAfter time.Duration
	cause      error
	// status is the HTTP status of the answer, zero when none arrived.
	status int
}

func (e *NetworkError) Error() string {
	return fmt.Sprintf("network error: %s", e.Message)
}

// Unwrap exposes the underlying (already-redacted) cause for errors.Is/As
// and errors.Unwrap chains.
func (e *NetworkError) Unwrap() error {
	return e.cause
}

// Is reports whether target is the ErrNetwork sentinel, enabling
// errors.Is(err, ErrNetwork) to match any *NetworkError.
func (e *NetworkError) Is(target error) bool {
	return target == ErrNetwork
}

// Sentinel errors for errors.Is-based discrimination convenience
// (CONTRACT.md §2, D-04). These are never returned directly — only
// *AuthError/*AuthzError/*NetworkError instances are, each of which
// implements Is(target) to match the corresponding sentinel.
var (
	ErrAuth    = errors.New("axiam: authentication error")
	ErrAuthz   = errors.New("axiam: authorization error")
	ErrNetwork = errors.New("axiam: network error")

	// ErrAccessDenied matches an *OAuthProtocolError whose ErrorCode is
	// access_denied — at a CIBA or device poll, the user refused (§33.4).
	ErrAccessDenied = errors.New("axiam: access_denied")
	// ErrExpiredToken matches an *OAuthProtocolError whose ErrorCode is
	// expired_token — at a CIBA or device poll, nobody decided in time; also
	// raised locally when CibaAwait or DeviceLogin reaches its deadline.
	ErrExpiredToken = errors.New("axiam: expired_token")
)

// safeResponseHeaders is the ALLOWLIST (X-3) of response headers preserved
// verbatim in a NetworkError's wrapped cause; every header NOT listed here has
// its value redacted to a placeholder, so a custom sensitive header (e.g.
// X-Auth-Token) can never survive into a thrown error — unlike a small
// denylist, which only catches the headers it happens to enumerate. Keys are
// lower-case and compared case-insensitively. Keep small and strictly
// non-secret: standard diagnostic response headers plus this SDK's own
// non-secret request headers (e.g. x-tenant-id).
var safeResponseHeaders = map[string]struct{}{
	"content-type":   {},
	"content-length": {},
	"date":           {},
	"server":         {},
	"retry-after":    {},
	"x-request-id":   {},
	"x-tenant-id":    {},
}

// redactedHeader is the placeholder substituted for the value of any
// non-allowlisted response header.
const redactedHeader = "[REDACTED]"

// sanitizeResponse returns a shallow copy of resp in which every header not on
// safeResponseHeaders has its value redacted to redactedHeader, WITHOUT
// mutating the caller's original *http.Response. Returns nil if resp is nil.
func sanitizeResponse(resp *http.Response) *http.Response {
	if resp == nil {
		return nil
	}
	clone := *resp
	clone.Header = resp.Header.Clone()
	for name := range clone.Header {
		if _, ok := safeResponseHeaders[strings.ToLower(name)]; !ok {
			clone.Header.Set(name, redactedHeader)
		}
	}
	return &clone
}

// newNetworkError constructs a *NetworkError. This is the SINGLE choke point
// for building a NetworkError from an *http.Response — it is the only
// caller-facing constructor that accepts a response, and it ALWAYS derives
// the wrapped cause from a sanitized (Set-Cookie/Authorization/Cookie
// stripped) copy of resp, never the raw response (D-04, Phase 17 CR-04
// carry-forward: redact BEFORE wrap, never after).
//
// resp may be nil (pure transport failure with no HTTP response, e.g. DNS/
// connection-refused/TLS handshake failure) — in that case cause is used
// as-is, since there is no response to redact. When resp is non-nil, any
// caller-supplied cause is IGNORED in favor of an error built from the
// sanitized response, so a caller cannot accidentally smuggle raw response
// data into cause by pre-building it from the unredacted resp before
// calling this constructor.
func newNetworkError(message string, resp *http.Response, cause error) *NetworkError {
	if resp != nil {
		sanitized := sanitizeResponse(resp)
		return &NetworkError{
			Message: message,
			cause:   fmt.Errorf("http status %d, headers: %v", sanitized.StatusCode, sanitized.Header),
			status:  sanitized.StatusCode,
		}
	}
	return &NetworkError{Message: message, cause: cause}
}

// linkErrorBody is what a refused provider-link call or federation sign-in
// says beside its status.
type linkErrorBody struct {
	Error      string `json:"error"`
	Message    string `json:"message"`
	ReasonCode string `json:"reason_code"`
	LinkOffer  string `json:"link_offer"`
}

// parseLinkError best-effort decodes body; a body that is not JSON, or has
// another shape, yields zero values.
func parseLinkError(body []byte) linkErrorBody {
	var parsed linkErrorBody
	if err := json.Unmarshal(body, &parsed); err != nil {
		return linkErrorBody{}
	}
	return parsed
}

// errorFromHTTPStatus maps an HTTP status code to an AxiamError-family
// value per CONTRACT.md §2's HTTP status table:
//
//	400           -> NetworkError (malformed request / SDK programming error)
//	401           -> AuthError
//	403           -> AuthzError
//	408, 429      -> NetworkError (timeout / rate-limited)
//	409           -> AuthzError (resource-level conflict)
//	5xx           -> NetworkError
//	other         -> NetworkError
//
// message is caller-controlled and MUST NOT contain a raw token value. resp,
// if non-nil, is redacted before being wrapped into a NetworkError cause.
func errorFromHTTPStatus(status int, message string, resp *http.Response, cause error) error {
	switch {
	case status == 401:
		return &AuthError{Message: message}
	case status == 403 || status == 409:
		return &AuthzError{Message: message}
	default:
		return newNetworkError(message, resp, cause)
	}
}

// authzErrorBody is the shape of the server's structured authorization-denied
// error body, e.g.:
//
//	{"error":"authorization_denied","message":"...","action":"users:get","resource_id":"<uuid>"}
//
// `action` is present when the denied action is known; `resource_id` is
// present only for a resource-scoped denial (absent otherwise). We only ever
// read the two structured fields here — the body's own `message`/`error`
// keys are intentionally ignored (see readBodyForError's WR-01 redaction
// rationale in login.go): only Action/ResourceID are safe, bounded,
// non-free-text values to lift out of a server-controlled body.
type authzErrorBody struct {
	Action     string `json:"action"`
	ResourceID string `json:"resource_id"`
}

// parseAuthzFields best-effort decodes body (the raw, bounded HTTP error
// response body) as an authzErrorBody and returns its action/resource_id
// fields. Any decode failure (non-JSON body, unexpected shape, empty body)
// is swallowed and both results are "" — this is best-effort diagnostic
// enrichment of an AuthzError, never load-bearing, so a malformed or
// adversarial body must never surface as a decode error here.
func parseAuthzFields(body []byte) (action, resourceID string) {
	var parsed authzErrorBody
	if err := json.Unmarshal(body, &parsed); err != nil {
		return "", ""
	}
	return parsed.Action, parsed.ResourceID
}

// errorFromGRPCStatus maps a gRPC status code to an AxiamError-family value
// per CONTRACT.md §2's gRPC status table:
//
//	UNAUTHENTICATED (16)    -> AuthError
//	PERMISSION_DENIED (7)   -> AuthzError
//	UNAVAILABLE (14)        -> NetworkError
//	DEADLINE_EXCEEDED (4)   -> NetworkError
//	INTERNAL (13)           -> NetworkError
//	RESOURCE_EXHAUSTED (8)  -> NetworkError
//	other                   -> NetworkError
//
// message is caller-controlled and MUST NOT contain a raw token value.
//
// Unlike the HTTP path, a gRPC status carries no structured JSON body to
// parse action/resource_id out of, so the resulting AuthzError always leaves
// those fields "" (CONTRACT.md §2: they are SHOULD-carry-if-available, not
// MUST).
func errorFromGRPCStatus(code int, message string) error {
	switch codes.Code(code) {
	case codes.Unauthenticated:
		return &AuthError{Message: message}
	case codes.PermissionDenied:
		return &AuthzError{Message: message}
	default:
		return newNetworkError(message, nil, nil)
	}
}

// Note on JSON safety: AuthError/AuthzError have no sensitive fields (the one
// unexported field, AuthError.setRefusal, is a flag), so their default
// json.Marshal encoding is already safe.
// NetworkError's cause is unexported and thus never included in default
// json.Marshal output either (encoding/json only marshals exported fields),
// which is itself part of the redaction guarantee for D-04/CR-04.
