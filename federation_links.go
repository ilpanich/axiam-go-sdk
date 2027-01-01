package axiam

// Linking a sign-in provider to an existing account — CONTRACT.md §38
// (contract 1.74), the browser flow of row 1.
//
// These four operations sit on the client beside the §25 account-lifecycle
// operations, not in a §27 namespace (the registry excludes them, §27.0).
// The administrator's invitation (row 2) is the generated
// Users().InviteProviderLink. The native ID-token link (row 3) is a MAY for
// this SDK and is not provided.
//
// What binds the caller (§38.1 rules 9-13):
//
//   - A console sign-in, and nothing else (rule 9). A token minted for an OAuth2
//     client — every token from the §12, §14, §33 or §37 flows, a native
//     sign-in's included — is refused 403 (*AuthzError). The SDK never tries
//     another credential it holds on a 403. An app that signed its user in with
//     the §37 native sign-in cannot link a second provider through these
//     operations; it sends the user to the AXIAM console.
//   - One cookie jar from start to completion (rule 10). StartProviderLink sets
//     the browser-binding cookie and CompleteProviderLink is refused 401 without
//     it. Both go through this Client and its one cookie jar, so call both on the
//     SAME *Client. A second Client has a second, empty jar and the completion
//     fails with an *AuthError.
//   - The SDK does not run the browser leg (rule 11). It never opens
//     AuthorizeURL, follows a redirect, parses the provider's response, or makes
//     PKCE or a nonce. RedirectURI is sent verbatim and is not validated here.
//   - No retry, no fallback (rule 12). Each call is sent exactly once, whatever
//     the status; a request carrying current_password is never re-sent after a
//     401. AlreadyLinked == true is a success, and a 409 is never turned into an
//     unlink and re-link.
//   - Show what was linked (rule 13). The result carries the whole link, whose
//     ExternalAccount the application shows the person.
//
// Sensitive (§38.3): current_password, invitation_token, code, step_up_token,
// link offers and the content of a LinkProof never appear in an error message or
// a log line.
//
// Contract 1.75 adds a proof that is the current password or a step-up token
// (StartProviderLinkWithProof, UnlinkProviderWithProof), the step-up at a linked
// provider (StartProviderLinkStepUp, CompleteProviderLinkStepUp) and the link
// offer of a federation sign-in (GetProviderLinkOffer, DeclineProviderLinkOffer,
// AcceptProviderLinkOffer). Each is sent once. The SDK picks no proof, starts no
// step-up, signs in for nobody and repeats no acceptance.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"

	"github.com/google/uuid"
)

const (
	federationLinksPath         = "/api/v1/users/me/federation-links"
	federationLinksStartPath    = federationLinksPath + "/start"
	federationLinksCompletePath = federationLinksPath + "/complete"

	stepUpStartPath    = federationLinksPath + "/step-up/start"
	stepUpCompletePath = federationLinksPath + "/step-up/complete"
	offerAcceptPath    = federationLinksPath + "/offer/complete"

	offerDescribePath = "/api/v1/auth/federation/link-offer"
	offerDeclinePath  = offerDescribePath + "/decline"
)

// LinkedProvider is a provider identity linked to the caller's account.
type LinkedProvider struct {
	// ID is the link's id; pass it to UnlinkProvider.
	ID uuid.UUID `json:"id"`
	// FederationConfigID is the provider configuration the link belongs to.
	FederationConfigID uuid.UUID `json:"federation_config_id"`
	// ProviderName is the provider's display name.
	ProviderName string `json:"provider_name"`
	// ProviderKind is the provider's kind, decoded openly: a value this SDK
	// does not know still decodes.
	ProviderKind string `json:"provider_kind"`
	// ExternalAccount is the email the provider reported, or its subject masked
	// to the last four characters. Show it to the person before calling the link
	// done (§38.1 rule 3). Not secret.
	ExternalAccount string `json:"external_account"`
	// ExternalEmail is the email the provider reported, when it reported one.
	ExternalEmail *string `json:"external_email,omitempty"`
	// CreatedAt is when the link was made (RFC 3339).
	CreatedAt string `json:"created_at"`
	// CanStepUp says whether a new sign-in at this provider can confirm a change
	// to the links (contract 1.75); nil from an older server, which is not the
	// same as false. true does not promise it.
	CanStepUp *bool `json:"can_step_up,omitempty"`
}

// LinkableProvider is a provider the caller could link.
type LinkableProvider struct {
	// ID is the provider configuration id: the FederationConfigID of
	// StartProviderLink.
	ID uuid.UUID `json:"id"`
	// ProviderName is the provider's display name.
	ProviderName string `json:"provider_name"`
	// ProviderKind is the provider's kind, decoded openly.
	ProviderKind string `json:"provider_kind"`
	// Protocol is the provider's protocol, decoded openly.
	Protocol string `json:"protocol"`
	// LinkableInBrowser says whether StartProviderLink applies.
	LinkableInBrowser bool `json:"linkable_in_browser"`
	// LinkableWithNativeToken says whether the native ID-token link applies.
	LinkableWithNativeToken bool `json:"linkable_with_native_token"`
}

// MyProviderLinks is the answer of ListMyProviderLinks.
type MyProviderLinks struct {
	// Links are the identities already linked to the caller.
	Links []LinkedProvider `json:"links"`
	// Providers are the providers the caller could link.
	Providers []LinkableProvider `json:"providers"`
	// StepUp says how the account confirms a change to its links (contract
	// 1.75); empty from an older server.
	StepUp LinkStepUpMethod `json:"step_up,omitempty"`
	// FirstPassword says how the account can get a password; set only when
	// StepUp is StepUpUnavailable.
	FirstPassword FirstPasswordRoute `json:"first_password,omitempty"`
	// Managed is true when a provider manages the accounts it signs in: the
	// account then changes none of its links itself, and those calls are
	// refused with ReasonCode managed_by_provider. Only an administrator can
	// change them (an invitation still works, so nothing is refused locally).
	// false from a server that does not send it.
	Managed bool `json:"managed,omitempty"`
}

// LinkStepUpMethod is how an account confirms a change to its provider links.
// An open set: a value this SDK does not know is kept as received.
type LinkStepUpMethod string

// The known values of LinkStepUpMethod.
const (
	StepUpPassword    LinkStepUpMethod = "password"
	StepUpProvider    LinkStepUpMethod = "provider"
	StepUpUnavailable LinkStepUpMethod = "unavailable"
)

// FirstPasswordRoute is how an account without a password can get one. An open
// set.
type FirstPasswordRoute string

// The known values of FirstPasswordRoute.
const (
	FirstPasswordResetMail        FirstPasswordRoute = "reset_mail"
	FirstPasswordVerifyEmailFirst FirstPasswordRoute = "verify_email_first"
	FirstPasswordAdministrator    FirstPasswordRoute = "administrator"
)

// StartProviderLinkInput is the argument of StartProviderLink.
type StartProviderLinkInput struct {
	// FederationConfigID is the provider to link.
	FederationConfigID uuid.UUID
	// RedirectURI is where the provider sends the browser back to. It must be
	// on the deployment's SPA origin list; the SDK sends it verbatim and does
	// not validate it (§38.1 rule 11).
	RedirectURI string
	// CurrentPassword is the caller's own password, required by the server
	// before any provider round-trip (§38.1 rule 2).
	CurrentPassword Sensitive
	// InvitationToken is the token from an administrator's invitation, when
	// the link was started from one. Omitted from the request when empty.
	InvitationToken Sensitive
}

// ProviderLinkStart is the answer of StartProviderLink.
type ProviderLinkStart struct {
	// AuthorizeURL is where the application sends the browser. The SDK never
	// opens it. Not secret.
	AuthorizeURL string `json:"authorize_url"`
	// State is the single-use state to pass back to CompleteProviderLink.
	State string `json:"state"`
	// ExpiresInSecs is how long the state lives.
	ExpiresInSecs int64 `json:"expires_in_secs"`
}

// ProviderLinkResult is the answer of CompleteProviderLink.
type ProviderLinkResult struct {
	// Link is the linked identity; show Link.ExternalAccount to the person.
	Link LinkedProvider `json:"link"`
	// AlreadyLinked is true when the identity was already linked to the caller
	// and nothing changed. It is a success, not an error.
	AlreadyLinked bool `json:"already_linked"`
}

type startProviderLinkWire struct {
	FederationConfigID uuid.UUID `json:"federation_config_id"`
	RedirectURI        string    `json:"redirect_uri"`
	CurrentPassword    string    `json:"current_password"`
	InvitationToken    *string   `json:"invitation_token,omitempty"`
}

type completeProviderLinkWire struct {
	State            string `json:"state"`
	Code             string `json:"code"`
	CallbackConfigID string `json:"callback_config_id,omitempty"`
	Iss              string `json:"iss,omitempty"`
}

type unlinkProviderWire struct {
	CurrentPassword string `json:"current_password"`
}

// ListMyProviderLinks performs GET /api/v1/users/me/federation-links
// (CONTRACT.md §38): the identities linked to the caller and the providers the
// caller could still link. Requires a console sign-in (§38.1 rule 9).
func (c *Client) ListMyProviderLinks(ctx context.Context) (MyProviderLinks, error) {
	return sendFederationLink[MyProviderLinks](ctx, c, managementCall{
		operation:    "federation_links.list_mine",
		method:       http.MethodGet,
		pathTemplate: federationLinksPath,
		path:         federationLinksPath,
	})
}

// StartProviderLink performs POST /api/v1/users/me/federation-links/start
// (CONTRACT.md §38). The application sends the browser to the result's
// AuthorizeURL, and at its RedirectURI passes the returned state and code to
// CompleteProviderLink on the SAME Client (§38.1 rule 10: the binding cookie
// this response sets lives in this Client's cookie jar).
//
// Errors: 400 *ValidationError (missing password, invalid redirect URI,
// provider not linkable, bad invitation); 401 *AuthError (wrong password);
// 403 *AuthzError (not a console sign-in, or no password of its own to step up
// with); 404 *NotFoundError. Never retried.
func (c *Client) StartProviderLink(ctx context.Context, in StartProviderLinkInput) (ProviderLinkStart, error) {
	wire := startProviderLinkWire{
		FederationConfigID: in.FederationConfigID,
		RedirectURI:        in.RedirectURI,
		CurrentPassword:    in.CurrentPassword.expose(),
	}
	if in.InvitationToken != "" {
		token := in.InvitationToken.expose()
		wire.InvitationToken = &token
	}
	return sendFederationLink[ProviderLinkStart](ctx, c, managementCall{
		operation:    "federation_links.start",
		method:       http.MethodPost,
		pathTemplate: federationLinksStartPath,
		path:         federationLinksStartPath,
		body:         wire,
	})
}

// CompleteProviderLink performs POST /api/v1/users/me/federation-links/complete
// (CONTRACT.md §38) with the state StartProviderLink returned and the code the
// provider handed the redirect URI. It must run on the Client that started the
// link: without that Client's binding cookie the server answers 401
// (*AuthError). A 409 (*AuthzError) means the identity is linked to another
// account. AlreadyLinked == true is a success. Never retried.
func (c *Client) CompleteProviderLink(ctx context.Context, state string, code Sensitive, callback ...CallbackParams) (ProviderLinkResult, error) {
	return sendFederationLink[ProviderLinkResult](ctx, c, managementCall{
		operation:    "federation_links.complete",
		method:       http.MethodPost,
		pathTemplate: federationLinksCompletePath,
		path:         federationLinksCompletePath,
		body:         completeProviderLinkBody(state, code, callback),
	})
}

// CallbackParams are what the provider put on the callback besides code and
// state (§12.1 rule 12e, contract 1.77), sent as given.
type CallbackParams struct {
	// CallbackConfigID is the provider id at the end of the callback path the
	// browser came back to, when the provider has a callback URL of its own.
	CallbackConfigID string
	// Iss is the callback's iss parameter (RFC 9207).
	Iss string
}

func completeProviderLinkBody(state string, code Sensitive, callback []CallbackParams) completeProviderLinkWire {
	wire := completeProviderLinkWire{State: state, Code: code.expose()}
	if len(callback) > 0 {
		wire.CallbackConfigID, wire.Iss = callback[0].CallbackConfigID, callback[0].Iss
	}
	return wire
}

// UnlinkProvider performs DELETE /api/v1/users/me/federation-links/{link_id}
// (CONTRACT.md §38) with {"current_password": ...} as the body of the DELETE.
// A 409 (*AuthzError) means the unlink would remove the account's last way in.
// Never retried.
func (c *Client) UnlinkProvider(ctx context.Context, linkID uuid.UUID, currentPassword Sensitive) error {
	_, err := sendFederationLinkRaw(ctx, c, managementCall{
		operation:    "federation_links.unlink",
		method:       http.MethodDelete,
		pathTemplate: federationLinksPath + "/{link_id}",
		path:         fmt.Sprintf("%s/%s", federationLinksPath, linkID.String()),
		body:         unlinkProviderWire{CurrentPassword: currentPassword.expose()},
	})
	return err
}

// sendFederationLink issues one request, exactly once whatever the method — a
// GET included, which the generated surface would route through the §16 retry
// runner (§38.1 rule 12) — and decodes the answer into T.
func sendFederationLink[T any](ctx context.Context, c *Client, call managementCall) (T, error) {
	var zero T
	raw, err := sendFederationLinkRaw(ctx, c, call)
	if err != nil {
		return zero, err
	}
	var decoded T
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return zero, &NetworkError{Message: fmt.Sprintf(
			"%s: could not decode the server's response: %v", call.operation, err)}
	}
	return decoded, nil
}

func sendFederationLinkRaw(ctx context.Context, c *Client, call managementCall) ([]byte, error) {
	if err := c.ensureOpen(); err != nil {
		return nil, err
	}
	if err := c.requireSession(call.operation); err != nil {
		return nil, err
	}
	if call.method != http.MethodGet {
		ctx = sendOnce(ctx)
	}
	return c.sendManagementOnce(ctx, call, 1)
}

// LinkProof confirms a change to the provider links: the caller's current
// password or the token of a step-up at a linked provider, never both. Make one
// with LinkProofPassword or LinkProofStepUpToken; its content is never
// rendered. The zero value holds no proof and is refused before a request.
type LinkProof struct {
	password    *Sensitive
	stepUpToken *Sensitive
	factor      *FactorProof
}

// WithFactor is p with the proof of a second factor beside it, which the server
// asks of an account that has one (§38.1 rule 20, contract 1.77). Use it with
// StartProviderLinkWithProof, UnlinkProviderWithProof and
// AcceptProviderLinkOffer.
func (p LinkProof) WithFactor(factor *FactorProof) LinkProof {
	p.factor = factor
	return p
}

// LinkProofPassword is a proof by the caller's current password (a directory
// account: its directory password).
func LinkProofPassword(password Sensitive) LinkProof {
	return LinkProof{password: &password}
}

// LinkProofStepUpToken is a proof by the step_up_token of
// CompleteProviderLinkStepUp. The token is used once.
func LinkProofStepUpToken(token Sensitive) LinkProof {
	return LinkProof{stepUpToken: &token}
}

// String implements fmt.Stringer without the content.
func (LinkProof) String() string { return "LinkProof(" + redacted + ")" }

// Format implements fmt.Formatter for every verb, %#v included.
func (p LinkProof) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, p.String()) }

// wire is the one body member the proof becomes; the other is absent, not null.
type linkProofWire struct {
	CurrentPassword *string          `json:"current_password,omitempty"`
	StepUpToken     *string          `json:"step_up_token,omitempty"`
	FactorProof     *factorProofWire `json:"factor_proof,omitempty"`
}

func (p LinkProof) wire(operation string) (linkProofWire, error) {
	out := linkProofWire{FactorProof: p.factor.wire()}
	switch {
	case p.password != nil:
		v := p.password.expose()
		out.CurrentPassword = &v
	case p.stepUpToken != nil:
		v := p.stepUpToken.expose()
		out.StepUpToken = &v
	default:
		return out, &ValidationError{Operation: operation, Message: operation +
			": the LinkProof is empty; make it with LinkProofPassword or LinkProofStepUpToken"}
	}
	return out, nil
}

// ProviderLinkStepUp is the answer of CompleteProviderLinkStepUp.
type ProviderLinkStepUp struct {
	// StepUpToken takes the place of the password on one start or unlink of
	// this session (LinkProofStepUpToken).
	StepUpToken Sensitive `json:"step_up_token"`
	// ExpiresInSecs is how long the token lives.
	ExpiresInSecs int64 `json:"expires_in_secs"`
}

// StartProviderLinkStepUp performs
// POST /api/v1/users/me/federation-links/step-up/start (contract 1.75): an
// account without a password signs in again at the provider of one of its own
// links (LinkedProvider.CanStepUp). Send the browser to the result's
// AuthorizeURL and pass state and code from the return to
// CompleteProviderLinkStepUp on the SAME Client. A 403 (*AuthzError with
// ErrorCode step_up_unavailable) says that this cannot work; an account that has a password is answered
// 400. A step-up return may carry an error instead of a code (another_identity,
// sign_in_time_missing, sign_in_too_old, provider_error or the provider's own):
// an open set. Sent once.
func (c *Client) StartProviderLinkStepUp(ctx context.Context, linkID uuid.UUID, redirectURI string) (ProviderLinkStart, error) {
	return sendFederationLink[ProviderLinkStart](ctx, c, managementCall{
		operation:    "federation_links.step_up_start",
		method:       http.MethodPost,
		pathTemplate: stepUpStartPath,
		path:         stepUpStartPath,
		body: struct {
			LinkID      uuid.UUID `json:"link_id"`
			RedirectURI string    `json:"redirect_uri"`
		}{linkID, redirectURI},
	})
}

// CompleteProviderLinkStepUp performs
// POST /api/v1/users/me/federation-links/step-up/complete (contract 1.75).
// Errors: 401 *AuthError (another identity, another account, an unknown or spent
// state); 403 *AuthzError with ErrorCode step_up_unavailable and ReasonCode
// sign_in_time_missing (use another linked provider or a password) or
// sign_in_too_old (sign out at the provider and try again). A refused call uses
// up the state. Sent once.
func (c *Client) CompleteProviderLinkStepUp(ctx context.Context, state string, code Sensitive, callback ...CallbackParams) (ProviderLinkStepUp, error) {
	return sendFederationLink[ProviderLinkStepUp](ctx, c, managementCall{
		operation:    "federation_links.step_up_complete",
		method:       http.MethodPost,
		pathTemplate: stepUpCompletePath,
		path:         stepUpCompletePath,
		body:         completeProviderLinkBody(state, code, callback),
	})
}

// StartProviderLinkWithProofInput is the argument of StartProviderLinkWithProof.
type StartProviderLinkWithProofInput struct {
	// FederationConfigID is the provider to link.
	FederationConfigID uuid.UUID
	// RedirectURI is as in StartProviderLinkInput.
	RedirectURI string
	// Proof is the current password or a step-up token.
	Proof LinkProof
	// InvitationToken is omitted from the request when empty.
	InvitationToken Sensitive
}

// StartProviderLinkWithProof is StartProviderLink with a LinkProof in place of
// the password (contract 1.75). A 403 (*AuthzError) with ErrorCode
// step_up_required means: confirm at a linked provider first. Sent once.
func (c *Client) StartProviderLinkWithProof(ctx context.Context, in StartProviderLinkWithProofInput) (ProviderLinkStart, error) {
	const operation = "federation_links.start"
	proof, err := in.Proof.wire(operation)
	if err != nil {
		return ProviderLinkStart{}, err
	}
	wire := struct {
		FederationConfigID uuid.UUID `json:"federation_config_id"`
		RedirectURI        string    `json:"redirect_uri"`
		linkProofWire
		InvitationToken *string `json:"invitation_token,omitempty"`
	}{FederationConfigID: in.FederationConfigID, RedirectURI: in.RedirectURI, linkProofWire: proof}
	if in.InvitationToken != "" {
		token := in.InvitationToken.expose()
		wire.InvitationToken = &token
	}
	return sendFederationLink[ProviderLinkStart](ctx, c, managementCall{
		operation:    operation,
		method:       http.MethodPost,
		pathTemplate: federationLinksStartPath,
		path:         federationLinksStartPath,
		body:         wire,
	})
}

// UnlinkProviderWithProof is UnlinkProvider with a LinkProof in place of the
// password (contract 1.75). Sent once.
func (c *Client) UnlinkProviderWithProof(ctx context.Context, linkID uuid.UUID, proof LinkProof) error {
	const operation = "federation_links.unlink"
	wire, err := proof.wire(operation)
	if err != nil {
		return err
	}
	_, err = sendFederationLinkRaw(ctx, c, managementCall{
		operation:    operation,
		method:       http.MethodDelete,
		pathTemplate: federationLinksPath + "/{link_id}",
		path:         fmt.Sprintf("%s/%s", federationLinksPath, linkID.String()),
		body:         wire,
	})
	return err
}

// ProviderLinkOffer describes a link offer. Everything in it is as the provider
// reported it; nothing is read from the existing account.
type ProviderLinkOffer struct {
	// ProviderName is the provider's display name.
	ProviderName string `json:"provider_name"`
	// ProviderKind is the provider's kind, decoded openly.
	ProviderKind string `json:"provider_kind"`
	// FederationConfigID is the provider the sign-in used.
	FederationConfigID uuid.UUID `json:"federation_config_id"`
	// ExternalAccount is the address the provider reported or, when it gave no
	// name, its subject masked to the last four characters.
	ExternalAccount string `json:"external_account"`
	// ExternalName is the provider's name for the person, if it gave one. Show it
	// together with ExternalAccount before asking for a password.
	ExternalName *string `json:"external_name,omitempty"`
	// Email is the address, to fill in on a sign-in form.
	Email string `json:"email"`
	// OrgSlug is the organization to sign in to.
	OrgSlug string `json:"org_slug"`
	// TenantSlug is the tenant to sign in to; nil for the organization's own
	// scope.
	TenantSlug *string `json:"tenant_slug,omitempty"`
	// ExpiresInSecs is how long the offer still lives.
	ExpiresInSecs int64 `json:"expires_in_secs"`
}

type linkOfferWire struct {
	Offer string `json:"offer"`
}

// GetProviderLinkOffer performs POST /api/v1/auth/federation/link-offer
// (contract 1.75): what a LinkOffer of a refused federation sign-in would link.
// It needs no session, but must run on the Client that made that sign-in: the
// offer works only in its cookie jar. Read only. A 401 (*AuthError with
// ReasonCode link_offer_invalid) says the offer is gone. Sent once.
//
// An offer tells nothing about the account: do not conclude from it that the
// account has a password.
func (c *Client) GetProviderLinkOffer(ctx context.Context, offer Sensitive) (ProviderLinkOffer, error) {
	raw, err := c.sendLinkOffer(ctx, "federation_links.offer_describe", offerDescribePath, offer)
	var out ProviderLinkOffer
	if err != nil {
		return out, err
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return out, deserErr(err)
	}
	return out, nil
}

// DeclineProviderLinkOffer performs
// POST /api/v1/auth/federation/link-offer/decline (contract 1.75). The server
// answers 204 also when the offer is already gone. Sent once.
func (c *Client) DeclineProviderLinkOffer(ctx context.Context, offer Sensitive) error {
	_, err := c.sendLinkOffer(ctx, "federation_links.offer_decline", offerDeclinePath, offer)
	return err
}

// AcceptProviderLinkOffer performs
// POST /api/v1/users/me/federation-links/offer/complete (contract 1.75): link
// the offer's provider account to the signed-in account. Call it after an
// ordinary sign-in (second factor included) made after the offer, on the SAME
// Client; pass a nil proof. A session made before the offer, or through a
// provider, also needs a proof.
//
// Errors, offer kept: 409 *ConflictError with ReasonCode
// signed_in_to_another_account; 403 *AuthzError with ErrorCode step_up_required
// (ReasonCode current_password: send the password; none: send a step-up token)
// or step_up_unavailable; 401 *AuthError without ReasonCode (the proof was
// wrong). A 401 with ReasonCode link_offer_invalid says the offer is gone. Sent
// once.
func (c *Client) AcceptProviderLinkOffer(ctx context.Context, offer Sensitive, proof *LinkProof) (ProviderLinkResult, error) {
	const operation = "federation_links.offer_complete"
	wire := struct {
		linkOfferWire
		linkProofWire
	}{linkOfferWire: linkOfferWire{Offer: offer.expose()}}
	if proof != nil {
		p, err := proof.wire(operation)
		if err != nil {
			return ProviderLinkResult{}, err
		}
		wire.linkProofWire = p
	}
	return sendFederationLink[ProviderLinkResult](ctx, c, managementCall{
		operation:    operation,
		method:       http.MethodPost,
		pathTemplate: offerAcceptPath,
		path:         offerAcceptPath,
		body:         wire,
	})
}

// sendLinkOffer sends one public offer request, with the Client's cookie jar and
// no session credential of its own; a 401 starts no refresh.
func (c *Client) sendLinkOffer(ctx context.Context, operation, path string, offer Sensitive) ([]byte, error) {
	if err := c.ensureOpen(); err != nil {
		return nil, err
	}
	if err := c.checkPin(ctx); err != nil {
		return nil, err
	}
	payload, err := json.Marshal(linkOfferWire{Offer: offer.expose()})
	if err != nil {
		return nil, &NetworkError{Message: operation + ": could not encode the request body"}
	}
	req, err := c.newRequest(ctx, http.MethodPost, path, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	sp := c.telemetry.startRequest(operation, http.MethodPost, path, 1)
	resp, _, err := c.send(req, sendOptions{signIn: true})
	if err != nil {
		sp.end(0, OutcomeFailure)
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		sp.end(resp.StatusCode, OutcomeFailure)
		return nil, &NetworkError{Message: fmt.Sprintf("%s: could not read the server's response: %v", operation, err)}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		sp.end(resp.StatusCode, OutcomeFailure)
		return nil, managementError(operation, resp, body)
	}
	sp.end(resp.StatusCode, OutcomeSuccess)
	return body, nil
}
