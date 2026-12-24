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
// Sensitive (§38.3): current_password, invitation_token and code are Sensitive
// on the way in and never appear in an error message or a log line.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/google/uuid"
)

const (
	federationLinksPath         = "/api/v1/users/me/federation-links"
	federationLinksStartPath    = federationLinksPath + "/start"
	federationLinksCompletePath = federationLinksPath + "/complete"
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
}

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
	State string `json:"state"`
	Code  string `json:"code"`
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
func (c *Client) CompleteProviderLink(ctx context.Context, state string, code Sensitive) (ProviderLinkResult, error) {
	return sendFederationLink[ProviderLinkResult](ctx, c, managementCall{
		operation:    "federation_links.complete",
		method:       http.MethodPost,
		pathTemplate: federationLinksCompletePath,
		path:         federationLinksCompletePath,
		body:         completeProviderLinkWire{State: state, Code: code.expose()},
	})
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
