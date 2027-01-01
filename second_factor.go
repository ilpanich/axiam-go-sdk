package axiam

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
)

const webauthnStepUpStartPath = "/api/v1/auth/webauthn/step-up/start"

// SecondFactorRequired is the *AuthzError sub-type of CONTRACT.md §2 (contract
// 1.77): a change on the caller's own account needs a FactorProof. The client
// keeps its sign-in and nothing was spent; ask the person for the proof and
// call again. errors.As matches it as *AuthzError too.
type SecondFactorRequired struct {
	AuthzError
}

// Unwrap makes errors.As and errors.Is see the *AuthzError.
func (e *SecondFactorRequired) Unwrap() error { return &e.AuthzError }

// asSecondFactor turns err into a *SecondFactorRequired when a 403 body says
// both step_up_required and second_factor, and returns it as it is otherwise.
func asSecondFactor(err error, status int, body []byte) error {
	denied, ok := err.(*AuthzError)
	if !ok || status != http.StatusForbidden {
		return err
	}
	parsed := parseLinkError(body)
	if parsed.Error != "step_up_required" || parsed.ReasonCode != "second_factor" {
		return err
	}
	denied.ErrorCode, denied.ReasonCode, denied.ServerMessage = parsed.Error, parsed.ReasonCode, parsed.Message
	return &SecondFactorRequired{AuthzError: *denied}
}

// FactorProof proves a second factor the account already has (CONTRACT.md §5.2
// rule 4): a code of its authenticator app, or the answer of a passkey or
// security key to WebauthnStepUpStart. Make one with TOTPFactorProof or
// WebauthnFactorProof; its content is never rendered. Each proof works once.
type FactorProof struct {
	totpCode   Sensitive
	stateToken Sensitive
	response   json.RawMessage
}

// TOTPFactorProof is a proof by a code of the account's authenticator app.
func TOTPFactorProof(code Sensitive) *FactorProof {
	return &FactorProof{totpCode: code}
}

// WebauthnFactorProof is a proof by a passkey or security key: the StateToken
// of WebauthnStepUpStart and the authenticator's answer to its challenge, a
// marshalled value or the platform's own JSON string.
func WebauthnFactorProof(stateToken Sensitive, response any) (*FactorProof, error) {
	raw, err := webauthnResponseJSON(response, "WebauthnFactorProof")
	if err != nil {
		return nil, err
	}
	return &FactorProof{stateToken: stateToken, response: raw}, nil
}

// String implements fmt.Stringer without the content.
func (FactorProof) String() string { return "FactorProof(" + redacted + ")" }

// Format implements fmt.Formatter for every verb, %#v included.
func (p FactorProof) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, p.String()) }

type factorProofWire struct {
	TOTPCode   string          `json:"totp_code,omitempty"`
	StateToken string          `json:"state_token,omitempty"`
	Response   json.RawMessage `json:"response,omitempty"`
}

func (p *FactorProof) wire() *factorProofWire {
	if p == nil {
		return nil
	}
	return &factorProofWire{TOTPCode: p.totpCode.expose(), StateToken: p.stateToken.expose(), Response: p.response}
}

// ChangeProof is what confirms a change of the account's own factors (contract
// 1.77): the current password or, for an account without one of its own, the
// StepUpToken of CompleteProviderLinkStepUp; and beside either, FactorProof
// when the account has a factor. Every member is optional: the server says
// what is missing.
type ChangeProof struct {
	CurrentPassword *Sensitive
	StepUpToken     *Sensitive
	FactorProof     *FactorProof
}

func (p ChangeProof) wire() stepUpRequestWire {
	return stepUpRequestWire{
		CurrentPassword: exposeOptional(p.CurrentPassword),
		FactorProof:     p.FactorProof.wire(),
		StepUpToken:     exposeOptional(p.StepUpToken),
	}
}

// MfaConfirmWithProof is MfaConfirm with a ChangeProof. totpCode is the code of
// the new app; proof.FactorProof holds the old one's. Sent once.
func (c *Client) MfaConfirmWithProof(ctx context.Context, totpCode string, proof ChangeProof) (bool, error) {
	return c.mfaConfirm(ctx, mfaConfirmBody{TotpCode: totpCode, stepUpRequestWire: proof.wire()})
}

// WebauthnRegisterFinishWithProof is WebauthnRegisterFinish with a ChangeProof.
// Sent once.
func (c *Client) WebauthnRegisterFinishWithProof(
	ctx context.Context,
	stateToken Sensitive,
	credentialName string,
	response any,
	proof ChangeProof,
) (WebauthnCredential, error) {
	return c.webauthnRegisterFinish(ctx, stateToken, credentialName, response, proof.wire())
}

// WebauthnStepUpStart performs POST /api/v1/auth/webauthn/step-up/start
// (CONTRACT.md §24.1): the challenge and state token of a passkey or security
// key of the signed-in account, for WebauthnFactorProof. It signs nobody in and
// changes neither the session nor its tokens. A 401 (*AuthError) after the
// usual refresh says the account has no passkey or security key.
func (c *Client) WebauthnStepUpStart(ctx context.Context) (WebauthnChallenge, error) {
	if err := c.ensureOpen(); err != nil {
		return WebauthnChallenge{}, err
	}
	if err := c.requireWebauthnSession("WebauthnStepUpStart"); err != nil {
		return WebauthnChallenge{}, err
	}
	return c.webauthnStart(ctx, func(ctx context.Context, path string, _ any) (*http.Response, error) {
		req, err := c.newRequest(ctx, http.MethodPost, path, nil)
		if err != nil {
			return nil, err
		}
		return c.doAuthed(req)
	}, webauthnStepUpStartPath, nil)
}
