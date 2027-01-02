package axiam

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/google/uuid"
)

// The one request path every §27 management operation goes through.
//
// §27.8 is explicit that the generated layer MUST sit on the SDK's existing
// request path and MUST NOT build its own. That is what this file is: 190
// generated operations all funnel into sendManagement, so they inherit §3
// (CSRF), §4 (the cookie jar), §5 (X-Tenant-ID), §6 (TLS), §16 (retry) and §19
// (telemetry) by construction rather than by 190 opportunities to forget one.

// managementCall is one management call, fully resolved.
type managementCall struct {
	// operation is "users.create" — the registry's namespace-qualified name.
	operation string
	// method is the HTTP verb. Only GET is retry-eligible (§27.4 rule 8).
	method string
	// pathTemplate is "/api/v1/users/{user_id}", ids NOT substituted — the
	// §19.1 telemetry label, which must not carry identifiers.
	pathTemplate string
	// path is the same path with ids substituted, ready to send.
	path string
	// query carries the query parameters; unset ones are never added.
	query url.Values
	// body is the request body, already converted to its wire shape.
	body any
	// public marks an operation the registry says needs no session (§27.4
	// rule 1).
	public bool
	// session is the generation of the session an id in path was taken from, nil
	// when none was (§27.4 rule 3).
	session *uint64
	// anonymous is set on a public call made without one.
	anonymous bool
}

// requireSession refuses a management call with no session (§27.4 rule 1).
//
// Letting the request go out trades a clear local error for a 401 that the
// caller must then interpret, two indirections from the actual mistake.
//
// A cookie-jar session (Login/VerifyMfa/LoginOpaque/WebAuthn) satisfies
// this, and so does an adopted §6.1 device credential (AuthenticateDevice):
// CONTRACT.md §6.1 rule 10 says a device token "is accepted by ... the §27
// operations listed in §27.13's S-9 note", so a management call under one
// must reach the wire rather than being refused for holding no cookie —
// the device token was never going to have one, by design (§6.1 rule 6:
// "the server sets no cookie on this route").
// The same holds for a client-credentials token adopted with
// LoginClientCredentials (§12.1).
func (c *Client) requireSession(operation string) error {
	if c.cookieValue(accessCookie) != "" || c.deviceCredential() != "" ||
		c.adoptedOidcCredential() != "" || c.canRefreshAfter401() {
		return nil
	}
	return &AuthError{Message: fmt.Sprintf(
		"%s: no active session — call Login before using the management API", operation)}
}

// admit applies §27.4 rule 1 before any wire call: without a session only a
// public operation is sent, and then without a credential.
func (c *Client) admit(call *managementCall) error {
	err := c.requireSession(call.operation)
	if !call.public {
		return err
	}
	call.anonymous = err != nil || c.ensureSignedIn() != nil
	return nil
}

// sendManagement issues a management request and decodes its body into T.
//
// Only GET is routed through the §16 retry runner (§27.4 rule 8). No write
// here is retriable, not even the ones that look idempotent — generating a
// certificate twice mints two, and rotating a secret twice invalidates the one
// the caller already stored.
func sendManagement[T any](ctx context.Context, c *Client, call managementCall) (T, error) {
	var zero T
	if err := c.ensureOpen(); err != nil {
		return zero, err
	}
	if err := checkPathSegments(call.operation, call.path); err != nil {
		return zero, err
	}
	ctx, err := c.pinTo(ctx, call.session)
	if err != nil {
		return zero, err
	}
	if err = c.admit(&call); err != nil {
		return zero, err
	}

	var decoded T
	generation := c.SessionGeneration()
	attempt := func(ctx context.Context, n int) error {
		if err := c.ensureSameSession(generation); err != nil && !call.anonymous {
			return err
		}
		raw, err := c.sendManagementOnce(ctx, call, n)
		if err != nil {
			return err
		}
		if len(raw) == 0 {
			decoded = zero
			return nil
		}
		if err := json.Unmarshal(raw, &decoded); err != nil {
			return &NetworkError{Message: fmt.Sprintf(
				"%s: could not decode the server's response: %v", call.operation, err)}
		}
		return nil
	}

	if call.method != http.MethodGet {
		if err := attempt(ctx, 1); err != nil {
			return zero, err
		}
		c.afterWrite(call)
		return decoded, nil
	}
	if err := c.retryReadOnly(ctx, call.operation, attempt); err != nil {
		return zero, err
	}
	return decoded, nil
}

// afterWrite applies what a successful write means for the session.
func (c *Client) afterWrite(call managementCall) {
	if call.operation != "service_accounts.rotate_secret" {
		return
	}
	// /api/v1/service-accounts/{sa_id}/rotate-secret
	parts := strings.Split(call.path, "/")
	if account, err := uuid.Parse(parts[len(parts)-2]); err == nil {
		c.dropTokenOf(account)
	}
}

// sendManagementRaw issues a management request whose body is data for the
// caller, not a model (§27.8, "Raw bodies"): it is returned as received. A
// failed call maps as any other.
func sendManagementRaw(ctx context.Context, c *Client, call managementCall) ([]byte, error) {
	if err := c.ensureOpen(); err != nil {
		return nil, err
	}
	if err := checkPathSegments(call.operation, call.path); err != nil {
		return nil, err
	}
	ctx, err := c.pinTo(ctx, call.session)
	if err != nil {
		return nil, err
	}
	if err = c.admit(&call); err != nil {
		return nil, err
	}
	var body []byte
	generation := c.SessionGeneration()
	attempt := func(ctx context.Context, n int) error {
		if err := c.ensureSameSession(generation); err != nil && !call.anonymous {
			return err
		}
		raw, err := c.sendManagementOnce(ctx, call, n)
		if err != nil {
			return err
		}
		body = append([]byte{}, raw...)
		return nil
	}
	if call.method != http.MethodGet || spentByOneAnswer(call.operation) {
		if err := attempt(ctx, 1); err != nil {
			return nil, err
		}
		return body, nil
	}
	if err := c.retryReadOnly(ctx, call.operation, attempt); err != nil {
		return nil, err
	}
	return body, nil
}

// sendManagementNoContent issues a management request that returns no body.
func sendManagementNoContent(ctx context.Context, c *Client, call managementCall) error {
	if err := c.ensureOpen(); err != nil {
		return err
	}
	if err := checkPathSegments(call.operation, call.path); err != nil {
		return err
	}
	ctx, err := c.pinTo(ctx, call.session)
	if err != nil {
		return err
	}
	if err = c.admit(&call); err != nil {
		return err
	}
	generation := c.SessionGeneration()
	attempt := func(ctx context.Context, n int) error {
		if err := c.ensureSameSession(generation); err != nil && !call.anonymous {
			return err
		}
		_, err := c.sendManagementOnce(ctx, call, n)
		return err
	}
	if call.method != http.MethodGet || spentByOneAnswer(call.operation) {
		return attempt(ctx, 1)
	}
	return c.retryReadOnly(ctx, call.operation, attempt)
}

// sendManagementOnce performs exactly one attempt, with its §19 request pair.
func (c *Client) sendManagementOnce(ctx context.Context, call managementCall, attempt int) ([]byte, error) {
	var payload io.Reader
	if call.body != nil {
		encoded, err := json.Marshal(call.body)
		if err != nil {
			return nil, &NetworkError{Message: fmt.Sprintf(
				"%s: could not encode the request body: %v", call.operation, err)}
		}
		payload = bytes.NewReader(encoded)
	}

	if err := c.ensureSignedIn(); err != nil && !call.anonymous {
		return nil, err
	}
	req, err := c.newRequest(ctx, call.method, call.path, payload)
	if err != nil {
		return nil, err
	}
	// net/http itself replays a bodiless GET when a reused connection closes
	// without an answer. A body it cannot rewind, empty and so never sent,
	// stops that for a single-use token.
	if spentByOneAnswer(call.operation) {
		req.Body = io.NopCloser(bytes.NewReader(nil))
	}
	// The query goes on RawQuery rather than into the path string: newRequest
	// routes through Client.url, which assigns to url.URL.Path, and a "?" in
	// that assignment is escaped into the path rather than starting a query.
	if len(call.query) > 0 {
		req.URL.RawQuery = call.query.Encode()
	}

	// §19.1: the telemetry label is the TEMPLATE, never the substituted path —
	// a label carrying a tenant's user ids is a cardinality explosion and a
	// disclosure at once.
	sp := c.telemetry.startRequest(call.operation, call.method, call.pathTemplate, attempt)

	var resp *http.Response
	if call.anonymous {
		// No session credential, no refresh on a 401, and nothing the answer
		// sets is adopted. The tenant header is routing, not a credential.
		req.Header.Set("X-Tenant-ID", c.tenantSlug)
		resp, _, err = c.send(req, sendOptions{bare: true, hold: true})
	} else {
		resp, err = c.doAuthed(req)
	}
	if err != nil {
		sp.end(0, OutcomeFailure)
		return nil, err
	}
	defer resp.Body.Close()

	body, readErr := io.ReadAll(resp.Body)
	if readErr != nil {
		sp.end(resp.StatusCode, OutcomeFailure)
		return nil, &NetworkError{status: resp.StatusCode, Message: fmt.Sprintf(
			"%s: could not read the server's response: %v", call.operation, readErr)}
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		sp.end(resp.StatusCode, OutcomeFailure)
		return nil, managementError(call.operation, resp, body)
	}

	sp.end(resp.StatusCode, OutcomeSuccess)
	if resp.StatusCode == http.StatusNoContent {
		return nil, nil
	}
	return body, nil
}

// spentByOneAnswer names the GETs whose token the server spends when it
// answers (CONTRACT.md §16.2). They are sent once: a replay would report a 404
// in place of the cause.
func spentByOneAnswer(operation string) bool {
	return operation == "privacy.download_export" || operation == "privacy.cancel_delete"
}

// managementError maps a failed management response onto the §2 taxonomy.
//
// Delegates to the shared errorFromHTTPStatus for everything §27 does not
// classify, so the two mappers cannot drift: this function's whole job is the
// three statuses §27.4 rule 7 names, and 404 is the one §2 genuinely lacks.
func managementError(operation string, resp *http.Response, body []byte) error {
	detail := describeManagementFailure(body)

	switch resp.StatusCode {
	case http.StatusNotFound:
		return &NotFoundError{
			Operation: operation,
			Code:      parseErrorCode(body),
			Message: fmt.Sprintf(
				"%s: not found (or not visible to this tenant)%s", operation, detail),
		}
	case http.StatusConflict:
		return &ConflictError{
			Operation:  operation,
			Message:    fmt.Sprintf("%s: conflict%s", operation, detail),
			ReasonCode: parseReasonCode(body),
		}
	case http.StatusBadRequest, http.StatusUnprocessableEntity:
		return &ValidationError{
			Operation: operation,
			Status:    resp.StatusCode,
			Message:   fmt.Sprintf("%s: request rejected%s", operation, detail),
			Fields:    parseFieldErrors(body),
		}
	}
	err := errorFromHTTPStatus(resp.StatusCode, operation+detail, resp, nil)
	// §2's SDK-Q02 members: a 403 names the permission that was missing in
	// `action` and the node it was checked on in `resource_id` (CONTRACT §36.3
	// rule 1, §36.4), and the SDK surfaces both without parsing `message`.
	switch typed := err.(type) {
	case *AuthzError:
		typed.Action, typed.ResourceID = parseAuthzFields(body)
		parsed := parseLinkError(body)
		typed.ErrorCode, typed.ReasonCode, typed.ServerMessage = parsed.Error, parsed.ReasonCode, parsed.Message
	case *AuthError:
		typed.ReasonCode = parseReasonCode(body)
	}
	return asSecondFactor(err, resp.StatusCode, body)
}

// describeManagementFailure is a short suffix naming the server's complaint,
// where it made one.
func describeManagementFailure(body []byte) string {
	var envelope struct {
		Message string `json:"message"`
		Error   string `json:"error"`
	}
	if err := json.Unmarshal(body, &envelope); err == nil {
		if envelope.Message != "" {
			return ": " + envelope.Message
		}
		if envelope.Error != "" {
			return ": " + envelope.Error
		}
	}
	if len(body) > 0 && !json.Valid(body) {
		text := string(body)
		if len(text) > 200 {
			text = text[:200]
		}
		return ": " + text
	}
	return ""
}
