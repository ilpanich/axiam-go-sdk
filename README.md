# axiam SDK (Go)

[![CI](https://github.com/ilpanich/axiam-go-sdk/actions/workflows/sdk-ci-go.yml/badge.svg?branch=main)](https://github.com/ilpanich/axiam-go-sdk/actions/workflows/sdk-ci-go.yml)
[![Coverage Status](https://coveralls.io/repos/github/ilpanich/axiam-go-sdk/badge.svg?branch=main)](https://coveralls.io/github/ilpanich/axiam-go-sdk?branch=main)
[![Go Reference](https://pkg.go.dev/badge/github.com/ilpanich/axiam-go-sdk.svg)](https://pkg.go.dev/github.com/ilpanich/axiam-go-sdk)
[![Go Report Card](https://goreportcard.com/badge/github.com/ilpanich/axiam-go-sdk)](https://goreportcard.com/report/github.com/ilpanich/axiam-go-sdk)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Official Go client SDK for [AXIAM](https://github.com/ilpanich/axiam) — Access eXtended Identity and Authorization Management.

**Platform documentation:** <https://ilpanich.github.io/axiam/> — getting started, the authorization model, the OAuth2/OIDC surface, and the operations guides. This README covers the SDK; the site covers the server it talks to.

## Package identity

- **Go module:** `github.com/ilpanich/axiam-go-sdk`
- **Version tags:** `vX.Y.Z`
- **API docs:** [pkg.go.dev/github.com/ilpanich/axiam-go-sdk](https://pkg.go.dev/github.com/ilpanich/axiam-go-sdk)
- **License:** Apache-2.0
- **Go:** `1.26` minimum (`axiam.MinGoVersion`) — see [Supported Go versions](#supported-go-versions)

## Contract conformance

This SDK conforms to **contract 1.77** (§34.21):

- **Breaking:** every address is `https` (loopback excepted, [below](#https-only-and-what-a-custom-ca-does-6-contract-177));
  role grants whose effect or scopes differ from the manifest are now drift; a resource id given to
  `RequireAccess`, and a UMA resource set id, must be a UUID; `VerifyPossession` refuses a verdict that
  is not valid.
- `ES384` beside `EdDSA`; DPoP proofs with `PS256`, `ES256`, `ES384` or `EdDSA`, each bound to its key type.
- `BatchCheck` **splits** more than 100 checks into ordered requests and fails whole; an action or
  scope is at most 256 bytes.
- **Type-level guards: this SDK has none** (§11.2 rule 14). Every guard is a handler wrapper applied
  to one route.
- A custom CA adds to the system roots on REST, gRPC, the feeds and AMQP.
- The revocation feed is fetched in the background, one request at a time, with the client or custom
  CA it was given (§10.4.1).

It conforms to **contract 1.76** (§34.20), the client side of AXIAM 1.9.0:

- **Needs AXIAM 1.9.0 or later:** `client.EmailTemplates()` (eight operations) and
  `client.Privacy().GetOIDCConsentClient`. The new optional members are empty from an older server.
- A string path value (a template kind, an export token, a `client_id`) is sent as one segment,
  encoded once; `""`, `.` and `..` are a `*ValidationError` with nothing sent.
- Rotating the secret of the account whose token the client holds drops that token (§12.1).
- Cancelling `Apply` during a rebind does not lose the role (§27.6.1, see
  [the manifest](#management-api-27)).
- `AccountLockReport` and `AddressChange` print without their addresses.

It conforms to **contract 1.75** (§34.19), which adds to 1.74 the rules described in the changelog: only a `204` is a
successful logout, the webhook header rules, `client_ip` on a token exchange, `client.OAuth2Clients().RevokeRegistrationToken`
and managed provider links. It conforms to **contract 1.74** (1.62's surface, released as 1.1.0, plus the 1.63 clarifications — no session cookie or `X-CSRF-Token` on `/oauth2/*`, and the manifest's refusal of an unknown open-enum value — the 1.64 rule that `DeviceLogin` waits out a `429 rate_limit_exceeded` on a poll, and the 1.65 additions: native sign-in with a provider ID token, §37, and the `idp_hint` input of `OidcBegin` and `OidcPar`, §12.1 and §26.2 rule 8, and the 1.66 rule that a federated sign-in completes through the cookie jar that started it, §12.1 rule 12b, confirmed by test with no API change; the 1.68 rules — §10.1 rules 10–12, §11.2 rule 11 and the §8 signed authorization responses — and the 1.69 rules of §34.13: the logout token is verified by its `kid`, §12.7.3 rule 1, and the AMQP authorization requester offers no unsigned-response opt-out and logs the §8 consumer obligation 4 discard event): CONTRACT.md §1–§13 and §12.7, §14, §15, §17, §19,
§20, §21, §22, §23, §24, §25, §26, §27, §28, §28.12, §29, §30, §31, §32, §33, §36 and §37, with §32.7
and §33.2 signed (including §6.1 mTLS), and the §34.2 clarifications with the §34.4 rows
contract 1.60 assigns it. §35 (certificate revocation lists) is informative and has no SDK
surface. §12 is implemented in full at its 1.38 shape: all
**thirteen** operations, including the four public "Sign in with X" entry points, on the
same `*axiam.Client` as the nine that preceded them.

**Server floor:** the federation-config admin calls (`Federation.CreateConfig`, `GetConfig`, `ListConfigs`, `UpdateConfig`) of this 1.2-line SDK need an AXIAM server **1.2.0 or later**: `FederationConfigResponse.NativeLogin` is required from 1.2.0, and a response from an older server decodes with `NativeLogin` set to its zero value.

§12.7, §14, §15, §20, §22, §23, §24, §25, §26, §27, §28, §28.12, §29, §30, §31, §32, §32.7,
§33, §36 and §37 are named rather than folded into the range because they landed after this SDK
already claimed §1–§13: widening the range silently would turn a statement that was true
when written into a different claim without anyone editing it. The §21.3.1 amendment of
contract 1.58 (the seventh `mtls_endpoint_aliases` member,
`backchannel_authentication_endpoint`) is decoded and honoured on an mTLS CIBA call.

**Contract 1.74 (security audit remediation).** This SDK implements the SDK-facing changes of
§34.18 and §38: provider linking in the browser (§38, below), the §27.16 additions (account lock
reports, `Users().ListRoles` rows that name their `Source`, the step-up `current_password`), and
the §5.2 rule 4 `current_password` on `MfaConfirm` and `WebauthnRegisterFinish`.

- **§38 posture (§38.6).** Row 1, browser link: **MUST — implemented**
  (`ListMyProviderLinks`, `StartProviderLink`, `CompleteProviderLink`, `UnlinkProvider`). Row 3,
  native ID-token link: **MAY — not implemented**. Row 2, `Users().InviteProviderLink`:
  **MUST — implemented**.
- **Console sign-in only (§38.1 rule 9).** A token minted for an OAuth2 client — including one from
  the §37 native sign-in — is refused `403` (`*AuthzError`); the SDK does not try another credential.
- **One client, one cookie jar (rule 10).** `StartProviderLink` sets the binding cookie in the
  `*Client`'s jar and `CompleteProviderLink` must run on that same `*Client`, or the server answers
  `401`. The SDK never opens `AuthorizeURL`, follows a redirect, or makes PKCE or a nonce; the
  application sends the browser and passes the returned `state` and `code` back.
- **No retry (rule 12).** Each of these calls is sent once, a `GET` included. `AlreadyLinked: true`
  is a success; `Link.ExternalAccount` is what to show the person.
- **Secrets.** `current_password`, `invitation_token`, `code`, `step_up_token`, link offers and a
  `LinkProof` are `Sensitive` and never appear in an error or a log line.
- `MfaConfirm(ctx, code, currentPassword...)` and `WebauthnRegisterFinish(ctx, ..., currentPassword...)`
  take the password as an optional trailing argument, omitted from the body when absent.
  `Users().DeleteMFAMethod` and `Users().ResetMFA` take an optional `*Sensitive` (nil sends no body).

**Provider linking, contract 1.75 (§38), additive.** The released operations are unchanged.

- **One proof, chosen by you.** `StartProviderLinkWithProof` and `UnlinkProviderWithProof` take a
  `LinkProof`: `LinkProofPassword` or `LinkProofStepUpToken`. The SDK never picks one, keeps one or
  starts a step-up after a `403`.
- **Step-up.** `ListMyProviderLinks` says how the account confirms a change (`StepUp`, per link
  `CanStepUp`, and `FirstPassword` when it cannot). An account without a password calls
  `StartProviderLinkStepUp`, sends the browser to `AuthorizeURL`, and passes `state` and `code` from
  the return to `CompleteProviderLinkStepUp` on the same `*Client`.
- **Errors.** A `403` is an `*AuthzError` with `ErrorCode` `step_up_required` or
  `step_up_unavailable`, `ReasonCode` and `ServerMessage`. Whether an account without a password can
  set one by "forgot password" depends on its providers. Show the server's message, or use
  `FirstPassword`; do not add advice of your own. What a person can do next depends on the
  `ReasonCode`: `sign_in_too_old`, sign out at the provider and try again; `sign_in_time_missing`
  or `provider_cannot_prove_sign_in`, another linked provider or a password (set with an
  administrator's help); `managed_by_provider`, only an administrator.
- **Managed accounts.** `ListMyProviderLinks` answers `Managed: true` when a provider manages the
  account: it changes none of its links itself, and the server says so with `403`
  `managed_by_provider`. Show the server's message and offer no other way. The SDK refuses nothing
  locally: an administrator's invitation still works.
- A step-up return may carry `error` instead of `code` (`another_identity`,
  `sign_in_time_missing`, `sign_in_too_old`, `provider_error` or the provider's own). It is an open
  set. A refused `CompleteProviderLinkStepUp` uses up its `state`.
- **Link offers.** A federation sign-in (`SsoComplete`, `SsoCompleteOauth2`, `SsoCompleteHandoff`)
  whose address already has an account is still refused with `409`; `AuthzError.LinkOffer` may now
  carry an offer. `GetProviderLinkOffer` describes it, `DeclineProviderLinkOffer` deletes it and
  `AcceptProviderLinkOffer` links it after an ordinary sign-in on the same `*Client`, second factor
  included. The SDK never signs in, accepts or declines on its own. If your application has its own
  callback page instead (the SAML and Apple returns), read `axiam_link_offer` beside
  `error=account_exists`, comparing `state` first.

```go
_, err := client.SsoComplete(ctx, axiam.SsoCompleteParams{State: state, Code: code})
var refused *axiam.AuthzError
if !errors.As(err, &refused) || refused.LinkOffer == "" {
	return err // no offer: an ordinary refusal
}
offer, err := client.GetProviderLinkOffer(ctx, refused.LinkOffer)
if err != nil {
	return err
}
// Show offer.ProviderName and BOTH offer.ExternalName and offer.ExternalAccount
// before asking for a password.
if _, err := client.Login(ctx, offer.Email, password); err != nil { // and VerifyMfa if asked
	return err
}
linked, err := client.AcceptProviderLinkOffer(ctx, refused.LinkOffer, nil)
```

`signed_in_to_another_account` leaves the offer valid: sign in with the other account on the same
`*Client`. Do not call `Logout` first; it clears every cookie, the offer's browser binding included.

**Contract 1.73 §6.3 (TLS 1.3 minimum).** This SDK also conforms to §6.3 (§34.17 clauses a, b
and d): every TLS transport it builds — REST, gRPC, AMQP, JWKS/discovery and §6.1 mTLS — sets
TLS 1.3 as its minimum, per client and with no opt-out, and the caller-owned transports of
clause (c) are recorded — see [TLS 1.3 minimum](#tls-13-minimum-63-contract-173). This is a
statement about §6.3 alone; the conformance level above is unchanged by it.

**Contract 1.71 §34.15 (ECDSA P-384 and P-521 keys).** This SDK also conforms to §34.15:
`KeyAlgorithm` gains `KeyAlgorithmEcdsaP384` and `KeyAlgorithmEcdsaP521`; it stays an open
enumeration (a plain string, like `CertificateType` under §27.13), so a `key_algorithm` this SDK
does not list decodes verbatim rather than failing the response, and a request carries whatever
value it holds without refusing or rewriting it. Client identities on P-384 and P-521 load and
are presented (clause d), and P-384 and P-521 server chains are verified (clause e) — see
[ECDSA P-384 and P-521](#ecdsa-p-384-and-p-521-contract-171-3415). This is a statement about
§34.15 alone; the conformance level above is unchanged by it.

**Contract 1.70 §6.2 (post-quantum key exchange).** This SDK also conforms to §6.2: every TLS
transport it ships (REST, gRPC, AMQP), with or without a §6.1 client certificate, offers the
hybrid group `X25519MLKEM768` first, keeps X25519 and P-256 as fallbacks, never requires the
hybrid group, and touches no process-global TLS state. `axiam.PostQuantumKexAvailable()`
reports it per transport, and the negotiated group is readable on every transport — see
[Post-quantum key exchange](#post-quantum-key-exchange-62-contract-170). This is a statement
about §6.2 alone; the conformance level above is unchanged by it.

§27 is the management API — 216 administrative operations across 30 namespaces,
generated from the vendored [`management-registry.json`](./management-registry.json)
and re-checked against it in CI. See [Management API (§27)](#management-api-27).

§36 (network segments, reply profiles and the RADIUS decision) is a §27 namespace, stated by name
as CONTRACT.md's Conformance Statement gives it; §36.11's decision route is not SDK surface.
Manifest pruning: not offered in any namespace (§27.10) — this SDK's manifest deletes no object,
so `network` has none either. The one thing `apply` removes is a role **assignment** a manifest does
not list for a subject and role it does name (§27.6.1); run `Plan` first.

**Contract 1.53 – 1.58 — what this SDK ships:**

| Section | Here |
|---|---|
| §28.12 RFC 7592 client configuration | `Client.ReadClientRegistration`, `UpdateClientRegistration`, `DeleteClientRegistration`; `ClientRegistration`. See [RFC 7592 client configuration](#rfc-7592-client-configuration-2812). |
| §29 SAML service providers | `client.SAML()` — eleven generated operations with the §29.3 call-site notes; `ParseSAMLSpMetadataFromURL` / `FromXML`; `SAMLServiceProvider.ToInput()` |
| §30 directory | `client.Directory()` — six generated operations; `BindSecret` `Sensitive`; explicit `null` on `Update` through `Nullable[T]`, and an empty list (`[]string{}`) sent as `[]`; `DirectoryConfig.ToInput()` |
| §31 outbound SCIM targets | `client.SCIMTargets()` — six generated operations; `Credential` `Sensitive`; `SCIMTargetResponse.ToInput()` |
| §32 SSF streams | `client.Ssf()` — five generated operations; `AuthorizationHeader` `Sensitive`; `SsfStream.ToInput()` |
| §32.7 SSF receiver helper | `NewSsfReceiver`, `SsfReceiver.VerifySet`, `SsfReceiver.Poll`. See [SSF receiver](#ssf-receiver-327). |
| §33 CIBA | `Client.CibaInitiate`, `CibaPoll`, `CibaAwait`, `CibaHandlePing`. See [CIBA](#ciba--client-initiated-backchannel-authentication-contractmd-33). |
| §33.2 signed request | `CibaRequestSigner` — PS256, ES256 and EdDSA, the caller's key and algorithm |

Nothing in 1.53 – 1.58 is carved out. The §27.6 manifest has no kind for the four
namespaces contract 1.54 – 1.57 added, by the contract's design.

**Contract 1.59 (the §34 cross-SDK review: clarifications, no wire change).** The
section list above is unchanged; 1.59 tightens how §30, §31, §32.7 and §33 behave,
and this SDK carries the §34.3 rows its follow-up (F-59-07) names:

| Row | Here |
|---|---|
| R-11 (P8) | On `CibaPoll` a `5xx` is transient whatever its body — AXIAM's `500 {"error":"server_error"}` is retried under §16 and never ends `CibaAwait`. |
| R-1 (P1) | `SsfReceiver.Poll` judges the whole batch (steps 1 – 8) before it records any `jti`; a JWKS or discovery failure mid-batch aborts the poll having recorded nothing. |
| R-4 (P4) | `SsfReplayStore` cannot report a failure, so its documentation tells an implementer to fail closed: a store that cannot answer returns `false`. `MemorySsfReplayStore` is bounded in time, unbounded in count. *Superseded in contract 1.60: that route is withdrawn — `CheckAndRecord` now returns an `error`, see [SSF receiver](#ssf-receiver-327).* |
| R-21 (P12.2) | An unknown `SCIMTargetAuth` / `SCIMTargetScope` arm renders for a log line; only the request path refuses it, locally. |
| R-26 | A sparse `Directory().Update` (and every sparse update body) sends a non-nil empty list as `[]`. |
| R-28 | The generated documentation agrees with the types: replacements have optional members, and only a sparse update body is called sparse. |

The choices 1.59 leaves to an SDK: P1's first form (judge the whole batch, then
record); P4's documentation route; P10's anchor is the instant `CibaInitiate`'s
response was received (`CibaInitiateResponse.ReceivedAt`), while the waits use the
injected `CibaClock`. §33.2 signed means all three algorithms (P12.7).

**Contract 1.62 (the 1.1.0 release, §34.6).** One new management namespace and the SDK side of
the release's other changes. What changed here:

| Item | Here |
|---|---|
| (l) the `network` namespace | `client.Network()`: `ListSegments`/`ListSegmentsAll`, `CreateSegment`, `GetSegment`, `ReplaceSegment`, `DeleteSegment`, `ListProfiles`/`ListProfilesAll`, `CreateProfile`, `GetProfile`, `ReplaceProfile`, `DeleteProfile`, `GetPolicy`, `ReplacePolicy`: twelve operations (216 across 30 namespaces in all today). Every write is conditional on the version you read and is never retried; `DeleteSegment` and `DeleteProfile` take it as an `int64`. A `409` is a `*ConflictError` whose `ReasonCode` says which (`stale_version`, `strands_profile`, `duplicate_vlan`, ...; the vocabulary is open, an unknown value is surfaced verbatim). A `403` is an `*AuthzError` carrying `Action` and `ResourceID`. `POST /api/v1/network/decide` is FreeRADIUS's route and is not in this SDK. |
| (n), (u), (v), (w) `network` in the manifest | `ManagementManifest.Network`: a segment by site + kind + name (`kind` is the wire spelling, `"access"` or `"quarantine"`), a profile by its segment, the policy a singleton; planned policy, segments, profiles. `filter_ids` compare as a set and a repeat is refused at `Plan` with zero wire calls; every member is judged on the value as the read returns it, so a `SessionTimeoutSecs` above the tenant's cap plans an `Update` whose `Apply` the server refuses with `403`, reported as the step's failure. A `409` fails its step and `StepOutcome.ReasonCode` / `ManifestFailure.ReasonCode` carry the reason. **No pruning**: this SDK's manifest deletes nothing in any namespace, so `network` has none either. |
| (e) the change-taking form | `SsfStream.ToInputWith(SsfStreamChanges{...})` applies the changes over the read, sends `EventsRequested` and `ExpectedUpdatedAt` as read, and cuts `EventsRequested` to a lowered `EventsAllowed`. `ToInput()` remains; cutting is the caller's duty there. |
| (f), (g) | Already held: a request member that can be unset is a pointer, an assigned `nil` is omitted and `null` is never sent; `SsfStream.UpdatedAt` and `SCIMTargetResponse.UpdatedAt` are the server's own strings. |
| (h) | `SsfAPI.UpdateStream`'s documentation states the three meanings of `EventsRequested`. |
| (i) **source-breaking** | `CreateCertificateRequest.UserID` and `SignCertificateCSRRequest.UserID` are `*string`, no longer `*uuid.UUID`: a value that is not a UUID reaches the server and its `400` is surfaced. `Certificate.UserID` (the response) stays `*uuid.UUID`. |
| (m), (t) the device grant | A client built with `WithOidcClientSecret` sends it as `client_secret` in the form body at `DeviceAuthorize` and at every `DevicePoll`, never `Authorization: Basic`; a public client sends no credential at either; an mTLS client presents its certificate at both; the poll sends `client_id`. A `401 invalid_client` is an `*OAuthProtocolError`, one request, never refreshed. This SDK generates no `private_key_jwt` assertion and no DPoP proof, so a client that needs either is refused `invalid_client`. |

**Contract 1.61 (the 1.0.1 fields, §34.5).** Additive and clarifying: no route and no
operation, one new optional member on each of three models. What changed here:

| Row | Here |
|---|---|
| §27.11 rule 5 `Certificate.user_id` | `UserID *uuid.UUID` on `Certificate` and `GeneratedCertificate`: a UUID decodes, `null` and an absent member both give `nil` ("no account named"), never synthesised from `Metadata`. On `CreateCertificateRequest` and `SignCertificateCSRRequest` a non-nil `UserID` is sent exactly as given and a nil one is absent (never `null`); the SDK does not judge it, the server answers `400`. |
| §32.2, §32.3 rule 4 `SsfStreamInput.expected_updated_at` | `ExpectedUpdatedAt *string`, sent exactly as the stream's `UpdatedAt` was read and absent when nil. `SsfStream.ToInput()` sets it to the read's `UpdatedAt`, so an update built from a read is `409` (`ErrConflict`, never retried) if the stream was written since — the receiver's pause or narrowing included. |
| §32.2 `events_requested` on update | A nil `EventsRequested` is absent (the update resets the stream to every event of `EventsAllowed`); a non-nil empty slice is sent as `[]` (the receiver's "none"); a list is sent as given. The field is now generated with `omitzero`, not `omitempty`, so `[]` is no longer dropped. `ToInput()` always carries the list it read — an empty read stays a non-nil empty slice. If you lower `EventsAllowed`, cut `EventsRequested` to it. |
| §33.3 rule 16 `CibaPendingList.total_pending`, `truncated` | Not modelled: the type belongs to the console's `GET /api/v1/ciba/requests` route, which no registry operation returns and no SDK drives. |

**Contract 1.60 (the answers to ilpanich/axiam#588, and the 1.0.0 model additions).** The
section list is unchanged; no wire shape moves. The §34.4 rows for this SDK:

| Row | Here |
|---|---|
| B1 (P3, P4; C-1, C-2) | `SsfReplayStore.CheckAndRecord` returns `(bool, error)`: a store that cannot answer gives no verdict — `VerifySet` returns a `*NetworkError` (no reason code, the store's error as its cause), `Poll` leaves the SET unjudged in `SsfPollResult.Unjudged`. One of this SDK's own §2 errors returned by a store passes through unchanged. **Breaking.** |
| P1 (C-3, C-4) | After the store fails inside a `Poll` batch it is asked nothing more; what was recorded before is returned, with no error. Such a poll emits `SsfUnjudgedEvent` (§19.1 `ssf_unjudged`). |
| P6 (C-5) | The SSF key cache expires 300 s after the fetch that filled it; a failed fill or refresh counts toward the once-a-minute limit, a successful one does not — inside the minute after a failed fetch, no fetch is made and the SET gets no verdict. |
| B3 (P10; C-6) | A §16 retry inside a `CibaAwait` poll never waits past the deadline; then the local `expired_token`, no request. |
| A2 (P12.4; C-7) | `UpdateClientRegistration` sends no list the read did not carry, keeps a member of unexpected shape as read, and keeps a list with a non-string item whole in `Extra`. |
| §31 `expected_updated_at` | `SCIMTargetInput.ExpectedUpdatedAt`, sent exactly as given; `SCIMTargetResponse.ToInput()` sets it to the read's `UpdatedAt`, so an update built from a read is `409` if someone wrote the target since. |
| §27.15 notes 1, 6 – 8 | `WindowMinutes` on the notification-rule models, never clamped; `AllowSha1Signatures` and `IdpMetadataSigningCertPEM` on the federation models, sent only when set; the ten nullable members of `UpdateFederationConfigRequest` are `Nullable[string]` — `NullOf` clears, absent leaves. **Breaking** for a caller that set them as `*string`. |
| §12.1 refresh `scope`, §21.5 discovery | The `scope` of an `OidcRefresh` response is the token set's scope; `OidcConfiguration` decodes the four revocation / introspection members as optional. |
| §15.2 rule 9, §8 | The actor token comes from the same client's `LoginClientCredentials`; a broker confirm is not evidence that AXIAM saw a message. |

**Contract 1.51 (dogfooding remediation), shipped or declined:**

| Item | Status | Notes |
|---|---|---|
| §5.2 rule 1 — acting tenant | Shipped | `WithActingTenant(uuid.UUID)`, `Client.ActingTenant(uuid.UUID)` / `ClearActingTenant()`. See [Acting on another tenant](#acting-on-another-tenant-52-rule-1). |
| §6.1 rules 6–10 — `authenticate_device()` | Shipped | `Client.AuthenticateDevice(ctx)`. See [mTLS device login](#mtls-device-login-authenticatedevice-61-rules-6-10). |
| §1.1.1, §10.3 — gRPC `validate_token`/`introspect_token` | Shipped | `grpc.TokenGrpcClient`. See [gRPC token validation](#grpc-token-validation--introspection-111-103). |
| §10.1 rule 9 at the default verify entry point | Fixed (Breaking) | `axiam.JWKSVerifier.VerifyAccessToken` (and `middleware.Middleware`) now refuse a `cnf`-bound token without evidence; `VerifyAccessTokenWithProofs` accepts one with matching evidence. See [Local verification](#local-verification-101) and CHANGELOG. |
| §27.6.1 item 1 — `resources[].metadata` | Shipped | `ResourceSpec.Metadata`, `ManifestBuilder.ResourceMetadata`. |
| §27.6.1 item 2 — resource-scoped / non-inheriting role bindings | Shipped | `RoleBinding`, `RoleKey`/`ScopedRole`/`NonInheritedRole`, `GroupRole`/`UserRole`/`ServiceAccountRole`. |
| §27.6.1 item 3 — `service_accounts` in the manifest | Shipped | `ServiceAccountSpec`, `ManifestBuilder.ServiceAccount`/`ServiceAccountRole`, `ApplyReport.CreatedServiceAccounts()`. |
| `network` in the manifest (§27.6.2, contract 1.62) | Shipped | `ManagementManifest.Network` (`NetworkSpec`: `Policy`, `Segments`, `Profiles`). No pruning, like every other namespace of this SDK's manifest. See [Declarative management](#declarative-management-276--277). |
| `webhooks` in the manifest (§27.6) | Declined | The contract names it and leaves it unspecified; no consumer has asked. |

See [`CONTRACT.md`](./CONTRACT.md) for the full cross-language behavioral contract.

## Status

Implemented (Phase 18). REST client (login/MFA/refresh/logout, authz
check/can/batch-check, the acting-tenant helper, the mTLS device login), gRPC
client (authz check/batch-check, `GetUserInfo`, token validate/introspect),
AMQP consumer with HMAC verification, local JWKS verification,
`net/http` middleware, OIDC/SSO relying-party helpers (§12 — "Login with
AXIAM"), a webhook-signature verifier (§13), the reactor runtime (§22 —
`ReactorServe`) and the OPAQUE login path (§23 — `LoginOpaque`) are all
available. Runnable examples live under
[`examples/`](./examples).

## Installation

**Requires Go 1.26 or later.** That is a step up from the 1.25 this module used
to need, and it comes from `github.com/bytemare/opaque` — the RFC 9807
implementation the OPAQUE login path binds (see [OPAQUE](#opaque-contractmd-23)
for why this SDK depends on one at all rather than shipping its own).

The alternative was pinning an older release of that library to keep the 1.25
floor, and it is worth saying why that was refused: the last version compatible
with 1.25 predates RFC 9807's publication by more than two years, so it
implements a CFRG draft. Trading a verified byte-for-byte interoperability with
the AXIAM server for a lower minimum Go version would be trading the thing that
actually matters for the thing that looks tidier.

```bash
go get github.com/ilpanich/axiam-go-sdk@latest
```

Or pin an explicit release:

```bash
go get github.com/ilpanich/axiam-go-sdk@v1.1.2
```

```go
import axiam "github.com/ilpanich/axiam-go-sdk"
```

## Supported Go versions

| | Version | Why this one |
|---|---|---|
| **Floor** | 1.26 | The `go` directive in `go.mod` (written `go 1.26.0`, the form `golang.org/x/net` v0.60.0 forces through `go mod tidy`; every 1.26.x satisfies it), and the reason for it is above: `github.com/bytemare/opaque` needs it. Exported as `axiam.MinGoVersion`. |
| **Newest** | 1.27 | The current release (1.27.0 on 2026-08-19; CI builds 1.27.5). 1.26 stays supported until Go 1.28 ships, expected February 2027, so the floor is not raised yet. |

Go supports exactly the two most recent majors, so that pair is not a sample
of the supported range — it **is** the supported range, with nothing in
between to interpolate.

**The module is built against the floor, and runs on the newest.** CI proves
each separately: the gating matrix in `sdk-ci-go.yml` runs `build`, `vet` and
the full test suite on **1.26.12 and on 1.27.5** (each major's latest patch). The floor leg is what keeps
the `go.mod` directive honest — a 1.27-only stdlib call compiles clean on the
newest leg and then breaks every consumer who took the module at its declared
word. `govulncheck` runs once, on the floor leg, since the floor is the oldest
stdlib any consumer will be using.

`axiam.MinGoVersion` exposes the floor as a readable constant. The toolchain
enforces the `go` directive at build time, but a consumer cannot read it back
at run time — `debug.ReadBuildInfo` reports the toolchain that produced the
binary and the module graph, never a dependency's declared language version.
`version_policy_test.go` asserts the constant, the `go` directive and the CI
matrix all still agree, so the constant cannot go stale.

See [`examples/version-compatibility`](./examples/version-compatibility) for a
runnable preflight built on it.

## Usage

### Login + MFA (§1, §5)

```go
// tenantSlug is required — no default tenant (§5). Login and Refresh also
// require organization context (§5.1) — a tenant slug is only unique within
// an organization — so pass the org via WithOrgSlug (or WithOrgID for a UUID);
// a login without it is rejected with 400 "must provide org_id or org_slug".
client, err := axiam.NewClient(baseURL, tenantSlug, axiam.WithOrgSlug(orgSlug))
if err != nil {
	// handle error
}

result, err := client.Login(ctx, email, password)
if err != nil {
	// handle error
}
if result.MFARequired {
	completed, err := client.VerifyMfa(ctx, result.MFAToken, totpCode)
	// ...
}
```

See [`examples/login-mfa`](./examples/login-mfa).

### REST authorization checks — CheckAccess / Can / BatchCheck (§1)

```go
allowed, reason, err := client.CheckAccess(ctx, "resource:read", resourceID)
canWrite, err := client.Can(ctx, "resource:write", resourceID)
results, err := client.BatchCheck(ctx, []axiam.AccessCheck{
	{Action: "resource:read", ResourceID: resourceID},
})
```

See [`examples/authz-check`](./examples/authz-check).

### One client, one session at a time (§9)

A REST call answered `401` is refreshed and replayed once; concurrent calls share that one refresh.
A request that carries the current password or a single-use proof (a TOTP code, a WebAuthn state
token, a provider-link state) and the provider-link operations other than the list are sent once:
their `401` is the answer and starts no refresh. When the access token is already gone, the client
refreshes before sending them. No redirect is followed for any request other than `GET` or `HEAD`.
A sign-in, `Logout` or `Close` overtakes everything sent before it: late answers are not stored,
their requests are not repeated, waiting retries and device or CIBA polls are abandoned, and
`ListAll` and manifest `Plan`/`Apply` stop before their next request. An overtaken sign-in sends
nothing more: neither the second request of `LoginOpaque` nor the password of its fallback. Sign-in, refresh and logout
have a total deadline, response body included.

`Logout` holds nothing of the session from the start of the call, whatever the server answers. If
the access token has expired, or is refused, it refreshes once, privately, and logs out with the
result. Only a `204` of the logout is success. Every other answer is an error, a refused refresh
(`401`) included: it does not prove that the session is over, and no logout is then sent. If a refresh
was already running and failed, the logout is still sent once with the access token held.

**After a failed `Logout` do not tell the person that they are signed out.** Say that the sign-out
could not be confirmed: the session may still be live at the server.

With an adopted bearer credential, `Logout` sends a native sign-in token to the logout endpoint,
which ends its session. A client-credentials, device-certificate, device-grant or CIBA token is only
discarded: nothing is sent and `Logout` succeeds. An application that holds a refresh token from CIBA
or the device grant ends that grant with `Revoke`.

### gRPC authorization checks (§1, §5, §9)

```go
creds, err := axiamgrpc.NewTLSCredentials(nil, nil, nil) // strict TLS; arg 1 is an optional custom CA PEM for dev servers (§6)
conn, err := axiamgrpc.NewGRPCClient(target, creds, interceptor)
authzClient := axiamgrpc.NewAuthzClient(conn, refreshFn)

allowed, denyReason, err := authzClient.CheckAccess(ctx, axiamgrpc.CheckAccessRequest{
	TenantID: tenantID, SubjectID: subjectID, Action: "resource:read", ResourceID: resourceID,
})
```

A call for which the interceptor attaches no `authorization: Bearer` token fails with `*AuthError`
and is not sent, with or without a client certificate.

See [`examples/grpc-checkaccess`](./examples/grpc-checkaccess).

### gRPC userinfo — GetUserInfo (§1.1)

`GetUserInfo` is the low-latency gRPC counterpart of the server's REST
`GET /oauth2/userinfo` endpoint (CONTRACT.md §1.1). It invokes
`axiam.v1.UserInfoService/GetUserInfo` on the **same** gRPC channel and shares
the same auth + `x-tenant-id` interceptor as `CheckAccess`; the request is
empty (identity is derived server-side from the bearer token) and it drives the
same single-flight refresh + one-shot retry on `UNAUTHENTICATED` (§9).

```go
userInfoClient := axiamgrpc.NewUserInfoClient(conn, refreshFn) // same conn as NewAuthzClient

info, err := userInfoClient.GetUserInfo(ctx)
// info.Sub, info.TenantID, info.OrgID are always present.
// info.Email / info.PreferredUsername are *string — non-nil only when the
// access token carries the "email" / "profile" scope respectively.
```

See [`examples/grpc-checkaccess`](./examples/grpc-checkaccess).

### gRPC token validation / introspection (§1.1.1, §10.3, contract 1.51)

`grpc.TokenGrpcClient` wraps `axiam.v1.TokenService/ValidateToken` and
`/IntrospectToken` — built like `NewAuthzClient`/`NewUserInfoClient` on the
same shared channel, with the same single-flight-refresh-then-retry-once on
`UNAUTHENTICATED` (§9).

```go
tokenClient := axiamgrpc.NewTokenGrpcClient(conn, hasTokenFn, refreshFn)

v, err := tokenClient.ValidateToken(ctx, axiam.Sensitive(inspectedToken))
switch v.Status() {
case axiamgrpc.TokenInactive:
	// invalid/expired/foreign-tenant — an ANSWER, not an error
case axiamgrpc.TokenBearer:
	// unbound: usable by whoever presented it
case axiamgrpc.TokenUnverifiable:
	// bound (cnf present) but possession not yet checked — see below
}
```

**The token being inspected is NOT the caller's own token.** It travels in
the request message (`Sensitive`, no default — it can never silently fall
back to the caller's credential); the caller's own token authenticates the
RPC itself through the channel's existing interceptor. With no caller token,
both calls fail client-side with `*axiam.AuthError` and make zero wire calls.

**`Valid`/`Active` is not "usable as presented" (§10.3 rule 2).** When `Cnf`
is non-nil, call `VerifyPossession` with proofs from **your own** connection
— never the inspected token's presenter, which the AXIAM server itself
cannot check either:

```go
if err := v.VerifyPossession(axiam.PresentedProofs{CertificateThumbprint: peerCertThumbprint}); err != nil {
	// reject: the token is bound, and this caller did not prove possession
}
```

Possession is asked of a valid token only: on a verdict that is not `Valid`/`Active`,
`VerifyPossession` returns `ErrTokenNotValid` whatever the proofs (§10.3 rule 5).
A `Cnf` that is present but names no method this SDK can verify (or is a wire
`{}`) is refused by `VerifyPossession`, never read as unbound (§10.3 rule 3).
`TokenType` does **not** say whether a token is bound — a certificate-bound
device token still reports `"Bearer"` (§1.1.1 rule 5) — decide from `Cnf`
alone, which `Status()`/`VerifyPossession` already do for you.

Without a gRPC transport, both operations are deferred (§1.1 rule 6's posture,
extended to this pair) — see [Contract conformance](#contract-conformance).

### mTLS / client certificates (§6.1)

AXIAM can authenticate IoT devices and service accounts by mutual TLS: the
client presents an X.509 identity certificate (signed by the tenant's
organization CA) that the server binds to a service account. Configure the
client identity with `WithClientCertificate` — it is applied to **both** the
REST and gRPC transports of the same logical client, and it **never** relaxes
server verification (it is additive to `WithCustomCA`/§6, and the TLS-1.3
floor and strict `RootCAs` behavior are unchanged).

```go
// PEM cert chain + PEM private key (PKCS#8 or PKCS#1).
client, err := axiam.NewClient(baseURL, tenantSlug,
	axiam.WithCustomCA(serverCAPEM),                 // trust the server's CA (§6)
	axiam.WithClientCertificate(certPEM, keyPEM),    // present our identity (§6.1)
)

// The same identity over gRPC — pass the SAME cert chain + key:
creds, err := axiamgrpc.NewTLSCredentials(serverCAPEM, certPEM, keyPEM)
```

mTLS is opt-in: omitting `WithClientCertificate` leaves the default
bearer-cookie behavior unchanged. The private key is secret material (§7) —
it is held behind the SDK's `Sensitive` type and never appears in any log,
error, or display output, and there is no public getter for it.

#### ECDSA P-384 and P-521 (contract 1.71, §34.15)

- **Client identities (clause d): implemented for both curves.** A PEM PKCS#8 (or SEC 1) ECDSA
  P-384 or P-521 private key loads through `WithClientCertificate` and is presented on the REST
  and gRPC transports. Go's `crypto/tls` signs TLS 1.3 handshakes with
  `ecdsa_secp384r1_sha384` and `ecdsa_secp521r1_sha512`, so no curve is refused at construction.
  Nothing process-global is touched: the identity lives in this client's own `tls.Config`.
- **Server certificates (clause e): implemented for both curves.** An AXIAM listener presenting a
  P-384 or P-521 leaf under a P-384 or P-521 CA, trusted through `WithCustomCA`, verifies like any
  other chain (`crypto/x509` verifies ECDSA signatures on P-256, P-384 and P-521).
- Both are proved by a TLS 1.3 mutual-TLS handshake test on the REST transport over a P-384 and a P-521 chain
  (`contract_171_test.go`, with the CA, server and client material generated at test time); the gRPC transport loads the identity through the same `crypto/tls` call.
- **Which value to ask for.** `KeyAlgorithmEcdsaP384` is the value for a `Server` certificate a
  browser will validate: browsers accept P-384 and RSA chains, but refuse Ed25519 (as leaf or CA)
  and a P-521 TLS leaf.

#### RFC 8705 §5 `mtls_endpoint_aliases` (contract 1.40, CONTRACT.md §21.3 rule 2)

A TLS listener decides whether to ask for a client certificate during the
handshake, before it has seen a byte of HTTP, so "request one on
`/oauth2/token` but not on `/oauth2/authorize`" is not something a single
listener can do. A deployment that wants both runs two — and
`mtls_endpoint_aliases` in the discovery document is how the second one is
named.

Once a client is built with `WithClientCertificate`, every request it makes
presents that certificate, so the §12 helpers **prefer the alias** over the
top-level entry of the same name wherever the document publishes one:

| Operation | Endpoint aliased |
|---|---|
| `OidcExchange`, `OidcRefresh`, `LoginClientCredentials`, `DevicePoll`, `TokenExchange`, `UmaExchangeTicket` | `token_endpoint` |
| `Introspect` | `introspection_endpoint` |
| `Revoke` | `revocation_endpoint` |
| `DeviceAuthorize` | `device_authorization_endpoint` |
| `OidcPar` | `pushed_authorization_request_endpoint` |
| `CibaInitiate` | `backchannel_authentication_endpoint` (§21.3.1, contract 1.58) |

Three things this deliberately does **not** do:

- **A nil `MtlsEndpointAliases` is not an error.** It means "this deployment
  terminates mutual TLS on the issuer's own host", so the conventional
  endpoints keep being used. A deployment running `client_auth = optional` on
  one listener serves both populations there and correctly publishes nothing.
  The same holds one level in: every field of `MtlsEndpointAliases` is
  `omitempty`, and an endpoint the object does not name falls back rather than
  failing the document.
- **No alias is ever synthesised.** Only the seven endpoints §21.3.1 names
  (RFC 8705 §5's aliases, `backchannel_authentication_endpoint` the seventh)
  can be aliased — never `authorization_endpoint`, `end_session_endpoint` or
  `jwks_uri`. The first two are front-channel and the third is public key
  material; sending a browser to an mTLS host raises a native
  certificate-chooser dialog most users cannot answer.
- **`Issuer` does not move.** It is an identifier, not an endpoint. §12.4
  rule 3 still requires a token's `iss` to equal the document's `Issuer` by
  exact string comparison, including for a token minted at an alias endpoint —
  the expected issuer is never derived from the host that was called.

A client built without `WithClientCertificate` keeps using the top-level
endpoints even when the document publishes aliases: the alias exists for the
handshake, and there is no handshake to make.

##### A malformed alias is refused, never fallen back from (contract 1.43)

An alias that is *present* and cannot carry a certificate returns an
`*AuthError` rather than reverting to the top-level endpoint. Falling back looks
like the safe answer and is the dangerous one: the caller asked to authenticate
with a certificate, the operator published something unusable, and sending the
certificate to the front-channel host authenticates nothing while appearing to
work.

Two defects, each a refusal on its own — **not an absolute URL**, and **a scheme
weaker than the top-level endpoint the alias replaces**. The second compares
like with like: an alias substitutes for exactly one endpoint, so `https` →
`http` is a downgrade, while `http` → `http` is a development deployment and is
accepted.

It is an `*AuthError`, not a `*NetworkError`, and that is not cosmetic: §16.3
retries `*NetworkError` and only `*NetworkError`, so the other choice would have
attempted a permanent, deterministic misconfiguration three times and reported
it as transient.

The refusal is per endpoint, like the fallback itself: one malformed alias stops
the calls that would have used it and leaves every other endpoint working. And a
client built without `WithClientCertificate` never reads the member at all, not
even to validate it, so a deployment whose aliases are malformed cannot break
the clients that never use them.

#### mTLS device login — `AuthenticateDevice` (§6.1 rules 6–10, contract 1.51)

Once a client is built with `WithClientCertificate`, it can sign in AS that
device: the certificate the TLS handshake already presented is the
credential, and `POST /api/v1/auth/device` carries no body.

```go
client, err := axiam.NewClient(baseURL, tenantSlug,
	axiam.WithClientCertificate(deviceCertPEM, deviceKeyPEM),
)

token, err := client.AuthenticateDevice(ctx)
// token.AccessToken (Sensitive), token.TokenType ("Bearer"), token.ExpiresIn (seconds)
```

- **Reachable only with a certificate (§6.1 rule 7).** On a client built
  without `WithClientCertificate`, this returns `*AuthError` with **zero wire
  calls** — without a certificate the server would answer `401` in any case,
  so this SDK refuses client-side instead of making a call that cannot
  succeed. Go has no builder typestate that could make calling this on an
  unconfigured client a *compile* error (rule 7's first form): one concrete,
  non-generic `Client` type is fixed at `NewClient`, so this is rule 7's
  runtime-refusal form instead — the decline of the compile-time one.
- **Adopted automatically.** The returned token becomes this `Client`'s
  credential for the management surface and `CheckAccess`/`BatchCheck` — no
  further wiring. Unlike a password/OPAQUE/WebAuthn login, the server sets no
  cookie on this route, so the token travels as `Authorization: Bearer`; every
  subsequent request also carries no `Cookie` header at all, so a session
  cookie left over from an earlier `Login()` on the same `Client` cannot
  silently outrank the device credential.
- **Held until replaced.** The adopted token keeps being sent on every
  request — REST and, where the caller has wired one, gRPC (see
  [gRPC authorization checks](#grpc-authorization-checks-1-5-9)) — until
  `Logout()` clears it or a later session-establishing call replaces it:
  `Login`, `VerifyMfa`, `LoginOpaque`, `MfaSetupConfirm`, a WebAuthn
  ceremony, an SSO completion, `LoginClientCredentials`/device-grant
  adoption, or another `AuthenticateDevice`. `Refresh()` never touches it.
- **No refresh token** (a server decision, not an SDK gap). A later `401` —
  on the login itself or on any request made under the adopted token — is
  returned as `*AuthError` without a refresh attempt; call `AuthenticateDevice`
  again to re-authenticate, at the cost of one more TLS handshake. A `429`
  (the route is rate-limited per client IP) maps to `*NetworkError`, is not an
  authentication failure, and is not retried.
- **The token is certificate-bound** (`cnf.x5t#S256`), and §10.1 rule 9
  applies to it everywhere this SDK verifies tokens locally — see
  [Local verification](#local-verification-101).

See [`examples/device-mtls-login`](./examples/device-mtls-login) for the
minimal shape, and [`examples/device-mtls-provisioning`](./examples/device-mtls-provisioning)
for the full operator-provisions/device-authenticates lifecycle.

### Post-quantum key exchange (§6.2, contract 1.70)

A recorded TLS session can be decrypted later by whoever breaks its key exchange. The hybrid
group `X25519MLKEM768` (ML-KEM-768 combined with X25519) closes that off; it changes key
exchange only — certificates, signatures and AXIAM's JWTs stay classical. AXIAM's listeners
pick the first group **in the client's order**, so a connection is post-quantum only if the
client offers the hybrid group first. This SDK does, on all three transports.

| Transport | TLS stack | Offers `X25519MLKEM768` first from | Negotiated group |
|---|---|---|---|
| REST (`axiam.Client`) | Go `crypto/tls` via `net/http` | Go 1.24 — so on every supported Go (floor 1.26) | `client.NegotiatedKeyExchangeGroup()` (most recent handshake) |
| gRPC (`axiamgrpc.NewTLSCredentials`) | Go `crypto/tls` via grpc-go `credentials.NewTLS` | Go 1.24 — every supported Go | `axiamgrpc.NegotiatedKeyExchangeGroup(p.AuthInfo)` with a `grpc.Peer(&p)` call option or `peer.FromContext` |
| AMQP (`amqp.AMQPSDialer`) | Go `crypto/tls` via `rabbitmq/amqp091-go` | Go 1.24 — every supported Go | `amqp.NegotiatedKeyExchangeGroup(conn)` for an `*amqp091.Connection`; a `ReactorTransport` from `AMQPSDialer` satisfies `interface{ NegotiatedKeyExchangeGroup() string }` |

**How it is offered.** The SDK does not set `tls.Config.CurvePreferences`: since Go 1.24 the
runtime default *is* `X25519MLKEM768` first (followed, from Go 1.26, by `SecP256r1MLKEM768` and
`SecP384r1MLKEM1024`, then the classical curves), and a classical key share is sent beside
the hybrid one, so a classical-only server can usually answer without a `HelloRetryRequest`. An explicit
list could not do better — `crypto/tls` ignores the *order* of an explicit `CurvePreferences`
and only filters its own default order by it. The SDK configures only the `tls.Config` values
it builds itself; `http.DefaultTransport`, GODEBUG and every caller-owned object are left as
they are.

**The further hybrid groups (§6.2 rule 7, contract 1.75).** `SecP256r1MLKEM768` and
`SecP384r1MLKEM1024` are offered after `X25519MLKEM768` by every Go version this module supports
(1.26 and later, the floor being 1.26), with no key share of their own and no pure ML-KEM group.
`GODEBUG=tlssecpmlkem=0` or `tlsmlkem=0` removes them. The order of the classical curves follows
your application's Go version: X25519, P-256, P-384, P-521 up to a `go 1.26` module, and P-384,
P-521, X25519, P-256 from `go 1.27` (`GODEBUG=tlsdemote256ecc=0` restores the former). The SDK
cannot reorder them.

**No `prefer_strongest_kex` option (§6.2 rule 8).** The SDK declines it because `crypto/tls`
ignores the order of `CurvePreferences` (since Go 1.24): `X25519MLKEM768` is always preferred
over `SecP384r1MLKEM1024` when both are offered, and dropping the other groups instead would
break the required fallback.

**The capability query.** `axiam.PostQuantumKexAvailable()` returns a
`PostQuantumKexSupport{REST, GRPC, AMQP bool}`; `client.PostQuantumKexAvailable()` answers REST
for that client's own transport; `axiamgrpc.PostQuantumKexAvailable(creds)` answers for any gRPC
credentials, including ones the caller built. None is hard-coded and none does network I/O:
each runs the configuration's client handshake against an in-memory `net.Pipe` peer that reads
the ClientHello and aborts, and reports whether that ClientHello offered `X25519MLKEM768` first.

**Below the floor, or opted out.** The only way a supported Go runtime does not offer the group
is the process-wide `GODEBUG=tlsmlkem=0` opt-out (an operator's decision the SDK respects, not
overrides). Then the handshake proceeds with classical key exchange (X25519 first), the query
reports `false`, and nothing fails. FIPS 140-3 mode keeps the hybrid group (it is FIPS-allowed)
and drops X25519. The SDK never requires the hybrid group; there is no
"require post-quantum" option.

**Caller-supplied objects.** `WithHTTPClient` never modifies the caller's client: the SDK clones
its transport and installs its own TLS configuration on the clone, so the REST query describes
the configuration that is actually used. gRPC credentials a caller builds are reported honestly
by `axiamgrpc.PostQuantumKexAvailable(creds)`. An `*amqp091.Channel` handed to `amqp.Consume` or
`amqp.NewAuthzRequester` rides the caller's own connection, which the SDK neither configures nor
describes: `PostQuantumKexAvailable().AMQP` covers the connection `AMQPSDialer` opens, and
`amqp.NegotiatedKeyExchangeGroup(conn)` reads what the caller's connection negotiated. Brokers
and reverse proxies negotiate what they support; the SDK's obligation is to offer.

The required tests (`post_quantum_test.go`, `grpc/post_quantum_test.go`,
`amqp/post_quantum_test.go`) run against local Go `crypto/tls` servers that accept only
`X25519MLKEM768` or only X25519, with a CA generated at test time, and assert the hybrid-only
outcome against the query — so they hold in any runtime.

### `https` only, and what a custom CA does (§6, contract 1.77)

Every HTTP and gRPC address the SDK sends a request to is `https`: the base URL, the gRPC target, the
JWKS, revocation-feed and SSF addresses you configure, and every endpoint a discovery document names.
`http` is accepted only for `localhost`, `127.0.0.0/8` and `[::1]`. A configured address is refused
when the client, channel, verifier or feed is built, a discovered one before the first request to it,
and there is no option that accepts anything else. A gRPC target without a scheme (`host:port`,
`dns:///host:port`) needs TLS credentials.

A custom CA (`WithCustomCA`, `NewTLSCredentials`, the reactor's and the feed's CA options) **adds** to
the system roots, on every transport. An `*http.Client` you pass to `WithHTTPClient` has its TLS
configuration and TLS dialers replaced. One you pass to `NewJWKSVerifier` or `NewRevocationFeed` gets
the TLS 1.3 floor on a plain `*http.Transport` and is otherwise yours: you then answer for host name
verification and for the floor.

`WithOidcIssuer` holds a discovery document to the issuer you expect; without it the document's issuer
is taken as it is, and is never compared with the base URL.

### TLS 1.3 minimum (§6.3, contract 1.73)

Every TLS connection this SDK builds sets `tls.Config.MinVersion = tls.VersionTLS13`: the REST
client (custom CA and §6.1 client certificate included), gRPC credentials from
`axiamgrpc.NewTLSCredentials`, the AMQP connection `amqp.AMQPSDialer` opens, the JWKS fetcher
(`NewJWKSVerifier` and the OIDC relying-party helpers' discovery `jwks_uri`) and the
session-revocation feed poller (`NewRevocationFeed`). A peer that offers only TLS 1.2 or older
fails the handshake with the transport's usual error (`crypto/tls` names the protocol version).
The floor is set per client on the SDK's own `tls.Config`; `http.DefaultTransport` and other
process-wide state are never touched. There is no option that lowers it:

- `WithHTTPClient` — the SDK installs its own TLS configuration on a clone of the caller's
  transport, whatever `MinVersion` the caller set.
- An `*http.Client` handed to `NewJWKSVerifier` or `NewRevocationFeed` — when its transport is an
  `*http.Transport` (or nil, meaning the default transport) below TLS 1.3, the SDK uses a clone
  with the floor raised; the caller's client and configuration are not modified.

**Floor enforced by the caller (§6.3 rule 4).** The SDK does not own the TLS of: a custom
`http.RoundTripper` (anything but an `*http.Transport`) handed to `NewJWKSVerifier` or
`NewRevocationFeed`; gRPC `credentials.TransportCredentials` the caller builds and passes to
`NewGRPCClient`; and the `*amqp091.Channel` a caller hands to `amqp.Consume` or
`amqp.NewAuthzRequester`, which rides the caller's own connection. Set
`MinVersion: tls.VersionTLS13` on those yourself.

The required tests (`tls_floor_test.go`, `grpc/tls_floor_test.go`, `amqp/tls_floor_test.go`,
`internal/jwks/tls_floor_test.go`, `internal/revocation/tls_floor_test.go`) start a local server
capped at TLS 1.2, which is refused, and a TLS 1.3 server, which is accepted, trusting a CA
generated at test time through the SDK's custom-CA option.

### AMQP consumer with HMAC verification (§8)

A broker confirm (a publisher confirm, or the broker's `basic.ack` of a publish) is
not evidence that AXIAM saw a message: it means only that the broker accepted it. A
server in the minimal profile (`AXIAM__AMQP__ENABLED=false`) reads no AMQP queue
(`axiam.authz.request`, `axiam.audit.events`), whatever a broker holds — against one,
use REST or gRPC (`GET /health` reports `profile: minimal`).

```go
handler := func(ctx context.Context, event amqp.Event) error {
	// process event.Fields — parsed from the bytes the HMAC covered (the received
	// body minus its trailing hmac_signature member, never a re-serialization),
	// so every value was signed; a body with duplicate keys, keys encoding/json
	// folds together, or a non-trailing signature is nacked before the handler runs
	// Only the server's compact wire form verifies: members in the server's order,
	// no insignificant whitespace, hmac_signature as the last member. A re-ordered
	// or re-printed body is nacked, even if its values were signed.
	return nil // Ack; return amqp.ErrDrop for a poison message (Nack, no requeue)
}
// Typed: one consumer per message type (AuthzRequestMessage or AuditEventMessage);
// tenantID is the consumer's own tenant, the one signingKey belongs to.
err := amqp.Consume(ctx, ch, queue, amqp.AuditEventMessage, tenantID, signingKey, handler,
	amqp.WithSecurityLogger(securityLog))
```

- **Typed consume (contract 1.69).** `AuthzRequest`, `AuditEventMessage` and `AuthzResponse` share
  one signing scheme and one tenant subkey, so a genuine message of one type replayed onto a queue
  of another would pass the signature check. `Consume` checks the canonical bytes against the
  configured type's exact member layout only and refuses any other layout as `malformed` before the
  HMAC and before decoding. An application that consumes both types runs two `Consume` loops.
- **The body's tenant (contract 1.76).** A correctly signed message whose `tenant_id` is not the
  `tenantID` given to `Consume`, compared as UUIDs, is discarded as `malformed`: the handler never
  runs and its nonce is not spent. Every holder of the tenant's subkey can sign, so the signature
  alone does not show which tenant a message is for.
- **Discard event.** Every refused delivery is nacked without requeue and logged once through
  `WithSecurityLogger` as `axiam_sdk_security: AMQP message discarded` with exactly `timestamp`,
  `exchange`, `routing_key`, `tenant_id` (the configured tenant, never the message's) and `reason`:
  the first that applies of `malformed` (not one JSON object, including a byte-order mark or any
  other byte before the `{`, which is refused and never stripped), `unsigned`, `malformed` (an
  ambiguous member name, a non-trailing signature, another type's layout), `signature`,
  `malformed` (verified bytes that do not decode: a wrong JSON type, an `issued_at` that is not
  RFC 3339, a `nonce` that is not a UUID, or a `tenant_id` that is not the configured tenant),
  `key_version`, `stale`, `replay`. No signature value,
  nonce, key or body is ever logged. No delivery, whatever its bytes, stops the loop.

See [`examples/amqp-consumer`](./examples/amqp-consumer).

### AMQP authorization requester (§8, contract 1.68)

`amqp.NewAuthzRequester` publishes an `AuthzRequest` on `axiam.authz.request` and
returns only an answer that verifies as the server's signed response to *that* request:

```go
req, err := amqp.NewAuthzRequester(ctx, ch, tenantID, signingKey) // signingKey: the tenant subkey (§8.1)
if err != nil {
	return err
}
defer req.Close() // cancels the reply-queue consumer; ch stays open
d, err := req.Check(ctx, subjectID, "documents:read", resourceID) // optional trailing scope
if err == nil && d.Allowed { /* allowed */ }
```

- **Private reply queue.** The requester declares an exclusive, auto-delete, broker-named
  (`amq.gen-…`) queue only it consumes and names it in `reply_to` (`req.ReplyTo()`); it never reads
  the shared `axiam.authz.response`. A queue name starting `axiam.` is refused. A transport of your
  own that uses a **named** reply queue needs the server operator to list it in
  `AXIAM__AMQP__AUTHZ_REPLY_QUEUES`, or every check times out.
- **Fresh ids.** Each request carries a new random `correlation_id` and `nonce`, tracked in an
  outstanding-request map; an accepted answer retires its entry.
- **Verification.** A response must have a boolean `allowed` and `tenant_id`, `nonce`,
  `hmac_signature`; the signature (HMAC-SHA256, tenant subkey, key_version 2) is checked over the
  **received bytes** with the trailing signature member removed, and the decision is decoded from
  those same bytes; `tenant_id` must be the requester's own and `correlation_id` and `nonce` must
  match one outstanding request. Anything else — tampered, for another tenant or nonce, missing a
  member, unsigned, with duplicate keys or keys `encoding/json` folds together — is nacked without
  requeue, logged, and never an allow; `Check` keeps waiting for the genuine answer until its
  context or `WithAuthzTimeout` (default 10 s) ends.
- **Discard event (contract 1.69, §8 consumer obligation 4).** Each discarded response logs one
  warning on `WithAuthzSecurityLogger`'s logger, `axiam_sdk_security: AMQP authz response
  discarded`, with exactly the members `timestamp` (RFC 3339 UTC), `exchange` (`""`, the default
  exchange), `routing_key` (the reply queue, `req.ReplyTo()`), `tenant_id` (the requester's **own**
  tenant, never the one the response claims) and `reason` (`malformed`, `unsigned`, `signature`,
  `tenant`, `unknown_request`), the first that applies in the contract's normative order: not one
  JSON object → `malformed`; no `hmac_signature` member → `unsigned`, whatever else is missing; a
  signature member that is not a trailing 64-hex string, or `allowed`, `tenant_id`, `nonce` or
  `correlation_id` missing or ill-typed → `malformed`; then `signature`, `tenant`,
  `unknown_request`. It never carries a signature value, a nonce, the body or any member read
  from it. An answer that arrives after `Close` is not decoded: it is nacked without requeue and
  logs no event.
- **Requires a 1.68 server; no unsigned opt-out.** The AMQP authorization requester requires an
  AXIAM server of 1.68 or later (contract 1.68). Such a server signs every authorization response
  with the tenant's AMQP subkey and answers on the requester's private `reply_to` queue. A server
  older than 1.68 ignores `reply_to` and answers, unsigned, only on the shared
  `axiam.authz.response` queue, which this requester never reads: against it every check times
  out. There is no option to accept unsigned responses (CONTRACT 1.69 §8): no AXIAM server sends
  one to a reply queue, so an unsigned response can only have been published by someone else, and
  it is discarded and logged. During a rolling upgrade from a pre-1.68 server, use REST or gRPC
  authorization until every replica runs 1.68 or later.
- **`Close`** cancels the broker consumer of the reply queue (by its consumer tag) and stops the
  goroutines reading it; the exclusive, auto-delete queue then goes away. The channel you passed
  stays open. `Close` may block until the broker confirms the cancel or the connection fails.
- Where several services of one tenant use AMQP authorization, each needs its own requester (its own
  queue), and operators should deny SDK principals read access on `axiam.authz.request`.
- `action` and `scope` must be valid UTF-8 without U+2028/U+2029 (encoders disagree on them).
  `NewAuthzRequesterWithTransport` takes any `amqp.AuthzTransport`, for tests.

### Reactors — AMQP extension actors (CONTRACT.md §22)

A **reactor** is an external process that subscribes to named hook events on the AXIAM
bus and answers back — allow, deny, or a field-allow-listed mutation — inside a timeout
the server declared. Zitadel Actions and Keycloak SPIs solve the same problem by loading
third-party code *into* the authorization server; a reactor stays outside it, reachable
only through a signed reply schema the server validates before it believes a word of it.

```go
err := amqp.ReactorServe(ctx,
    // §8b: amqps:// only, optional CA bundle, no verification-skip switch anywhere.
    amqp.AMQPSDialer("amqps://broker.example:5671", amqp.WithReactorCABundle(caPEM)),
    amqp.ReactorConfig{
        TenantID:   tenantID,
        ReactorID:  reactorID, // the queue name is derived from it; the SERVER declared it
        SigningKey: subkey,    // the tenant AMQP subkey from the management API (§8.1)
    },
    func(ctx context.Context, ev amqp.ReactorEvent) (amqp.ReactorAnswer, error) {
        switch ev.Event {
        case amqp.ReactorEventTokenPreIssue:
            // `ext.` is the COMPLETE allow-list for this event.
            return amqp.ReactorMutate(map[string]string{"ext.department": "eng"}), nil
        case amqp.ReactorEventLoginPostAuth:
            if fraudulent(ev) {
                return amqp.ReactorDeny("embargoed region"), nil
            }
            return amqp.ReactorAllow(), nil // or ReactorAllowWithStepUp()
        }
        return amqp.ReactorAllow(), nil
    },
)
```

**Before a handler runs** (contract 1.77) a delivery is refused when its body is
larger than 1 MiB or nested deeper than 128 levels, when the MAC over the
**received bytes** does not match, or when it does not decode to one object with an
object `payload` and no name twice; then `key_version`, tenant, freshness and nonce
are checked. A refused delivery is settled without requeue. A handler is waited for
`timeout_ms` only: after that no reply is sent, the delivery is acknowledged and the
result is discarded, so honour `ctx`.

A `grant.pre_assign` handler **must read `grantee_kind` and answer
`ReactorDeny` for a value it does not know** (§22.5): the event also fires for grants
to a role, group membership, `is_global` changes, removed denies and renames.

```go
var payload struct{ GranteeKind string `json:"grantee_kind"` }
if err := ev.DecodePayload(&payload); err != nil {
    return amqp.ReactorAnswer{}, err
}
switch payload.GranteeKind {
case "user", "service_account", "group":
    return amqp.ReactorAllow(), nil // after your own checks
default:
    return amqp.ReactorDeny("unknown grantee_kind"), nil
}
```

#### Binding handlers per event — `ReactorMux` (§22.14)

The switch above is the shape every multi-event reactor grows, and it has two failure
modes that cost nothing to remove. `ReactorMux` is §22.14's declarative form for Go — pure
sugar over the same `ReactorServe`, in the spirit of the §11 declarative authorization
helpers:

```go
handler, err := amqp.NewReactorMux().
    On(amqp.ReactorEventTokenPreIssue, enrichToken).
    On(amqp.ReactorEventLoginPostAuth, screenLogin).
    Handler()
if err != nil {
    return err // every rejected binding at once, not one per run
}
err = amqp.ReactorServe(ctx, dialer, cfg, handler)
```

- **A misspelled event is refused when you bind it**, not discovered as an event that
  never fires. `ReactorMux` accepts only names in the §22.5 registry — which is also why
  it refuses the three hot-path operations §22.7 excludes: they are in no registry row.
- **An unbound event abstains** — no reply, `failure_policy` decides (§22.8). A `default:`
  arm returning `ReactorAllow()` answers on behalf of code that never ran, which is how an
  operator's `fail_closed` setting gets defeated from inside the library (§22.10 rule 2).
- A duplicate binding is an error rather than a silent overwrite, and `mux.Events()` feeds
  `amqp.ReactorDefaultFailurePolicy` so you can see what an unreachable reactor costs
  before you go live.

It adds no transport, no verification and no signing: it produces exactly the
`ReactorHandler` `ReactorServe` already takes, and a handler's own error or panic reaches
the runtime unchanged so nothing is published.

`ReactorServe` verifies every delivery **before** the handler sees it — key version, MAC,
freshness, nonce, in that order — then signs the reply with the same tenant subkey. §8's
HMAC runs in **both directions** here: a reply is an instruction to change a token or
refuse a login, so an unsigned or stale one is not a weak reply, it is not a reply at all.

Five things this runtime does that are easy to get wrong, and are asserted against the
server-generated vectors in
[`amqp/testdata/reactor_v2_reference_vectors.json`](amqp/testdata/reactor_v2_reference_vectors.json)
rather than documented and hoped for:

- **`hmac_signature` is serialized as `null` inside a reactor body**, not omitted the way
  §8's own two message types omit it. This is the single most likely place to produce a
  MAC that never verifies, in either direction.
- **`reason`, `patch` and `require_mfa` are omitted when absent/false.** A reply that
  serializes `"require_mfa": false` produces different canonical bytes and a different MAC.
- **A patch is sent unfiltered.** One forbidden key rejects the *whole* patch server-side,
  and this SDK will not quietly drop `sub` to rescue the rest — that would leave you
  believing a field was set when it was dropped.
- **A handler that fails publishes nothing.** No synthesized `allow`: the registration's
  `failure_policy` decides, which is what the operator configured. `login.post_auth`
  defaults to `fail_closed`.
- **It never declares an exchange, a queue or a binding.** The server declares the
  per-reactor queue from the registration. A reactor that could bind could bind itself to
  `*.token.pre_issue` and read another tenant's issuance events.

The event registry, its per-event mutable-field allow-lists and §22.8's strictest-wins
failure-policy composition are mirrored locally (`amqp.ReactorEvents()`,
`amqp.ReactorDefaultFailurePolicy(events)`) because the delivery path validates against
them with no network available; `GET /api/v1/reactors/events` serves the live copy.

**Not hookable, and not offered anywhere in this SDK:** the hot-path decision operations
(the authorization check, the batch check and token introspection) are absent from the
registry by design — §22.7 writes this as a MUST NOT because a reactor round-trip is
milliseconds and the check path's budget is microseconds. An application that needs
external input on an authorization decision writes a **deny grant**, which the engine
evaluates in the hot path at hot-path cost.

`timeout_ms` reaches the handler both as `ev.Timeout` and as the handler context's
deadline, so a handler that honours `ctx` sheds load instead of answering into a closed
window. Telemetry (§19) is available via `WithReactorTelemetryHook` — and worth wiring,
because a `fail_open` timeout produces `allow` *and* an audit record, so reactor health
must never be inferred from the outcome alone.

See [`examples/reactor`](./examples/reactor).

### Webhook signature verification (§13)

AXIAM signs every delivery:
`X-Axiam-Signature: t=<unix_seconds>,v1=<hex>,v2=<hex>`, where
`v1 = HMAC-SHA256(secret, "<t>.<raw_body>")` and
`v2 = HMAC-SHA-512(secret, "axiam-webhook-v2\n<t>\n<X-Axiam-Delivery>\n<X-Axiam-Event>\n<raw_body>")`.
`v2` covers the delivery id and the event type; `v1` covers neither. After a secret change the server
signs with the new and the previous secret until the grace window ends.

Pass the `X-Axiam-Delivery` and `X-Axiam-Event` headers. When your server is AXIAM 1.8.0 or later,
switch on `webhook.WithRequireV2()`: without it, somebody who captured a delivery can strip the new
signature and replay the body for up to five minutes under another delivery id.

```go
// r.Body MUST be read into raw bytes and passed to Verify UNMODIFIED — never
// re-serialize a parsed JSON body, since that changes key order/whitespace
// and breaks the MAC.
body, err := io.ReadAll(r.Body)
if err != nil {
	http.Error(w, "failed to read body", http.StatusBadRequest)
	return
}

event, err := webhook.Verify(axiam.Sensitive(webhookSecret), r.Header.Get("X-Axiam-Signature"), body,
	webhook.WithDelivery(r.Header.Get("X-Axiam-Delivery"), r.Header.Get("X-Axiam-Event")),
	webhook.WithRequireV2(), // AXIAM 1.8.0 or later
)
if err != nil {
	http.Error(w, "invalid webhook signature", http.StatusUnauthorized)
	return
}

// Deduplicate on (this webhook, event.DeliveryID), from a v2 result only.
// seen is your own store; Claim is an atomic set-if-absent with an expiry that
// reports what it found.
key := ""
if event.SignatureVersion == webhook.SignatureV2 {
	key = "orders-webhook:" + event.DeliveryID
	switch seen.Claim(key, 30*time.Second) { // a lease shorter than the retries that remain
	case Done:
		w.WriteHeader(http.StatusOK) // the work is done; do not repeat it
		return
	case InProgress:
		http.Error(w, "in progress", http.StatusServiceUnavailable) // try again later
		return
	}
}
if err := handle(event); err != nil {
	if key != "" {
		seen.Release(key) // the retry must be able to claim it
	}
	http.Error(w, "try again", http.StatusInternalServerError)
	return
}
if key != "" {
	seen.MarkDone(key, 24*time.Hour) // only after the work succeeded
}
w.WriteHeader(http.StatusOK)
```

**Deduplication.** The SDK ships no store; `seen` above is yours (for example Redis `SET NX PX`).
The key is the webhook plus `Event.DeliveryID`, only from a result verified with `v2`. A key that is
**done** is answered `2xx` without doing the work again. One that is **in progress** is answered
`503`, so the server tries again. A **new** one is claimed atomically with a short lease, then the
work is done, then the key is marked done and kept at least as long as the webhook retries and never
under 24 hours; release it when the work fails. A `2xx` for a delivery still in progress loses the
event if that work fails. The server retries at most `retry_policy.max_retries` times (5 by default,
possibly 0), so the lease must be shorter than the retry time that remains. Never key on the
signature, `t` or the body. With a `v1` result there is no safe key. Give each webhook its own secret.

**Event type after `v1`.** `Event.Type` is then the string member `event` of the signed body, and
AXIAM's user events have no such member, so expect `""`. Do not read the `X-Axiam-Event` header in
its place: `v1` does not sign it, and somebody who captured a delivery could change it (for example
`user.created` to `user.deleted`). Upgrade the server to AXIAM 1.8.0 first; then `v2` signs the type.

`webhook.Verify` defaults to a ±300-second freshness window (override with
`webhook.WithTolerance`) and returns a `*webhook.VerifyError` (matchable via
`errors.Is(err, webhook.ErrVerify)`) on any failure — never a signature value,
in either the returned error or any log output.

### `net/http` middleware (§10)

```go
verifier, err := axiam.NewJWKSVerifier(ctx, baseURL, nil)
guarded := middleware.Middleware(verifier, tenantID, // the tenant UUID
	middleware.WithExpectedAudience("axiam:user"),
)(mux)

// inside a handler:
user, ok := middleware.UserFromContext(r.Context())
```

See [`examples/middleware-guard`](./examples/middleware-guard).

#### Local verification (§10.1)

`Middleware` applies the complete CONTRACT.md §10.1 **minimum
local-verification set** on every request. Each rule fails closed — a required
claim that is absent, unparseable, or of the wrong JSON type is a rejection,
never a skipped check:

| # | Claim | What the guard does |
|---|---|---|
| 1 | signature | Verified against the org JWKS with `alg` pinned to `EdDSA` and `ES384`, each bound to its key type, **before** any key lookup, so `alg: none` and HS-family confusion are rejected without ever consulting a key. A JWKS entry is used only if it is an Ed25519 key whose own `alg` is `EdDSA` or absent (§12.4 rule 1). |
| 2 | `exp` | **Required.** No `exp`, or a non-numeric `exp`, is rejected. An absent `exp` is a permanent credential, not an absent constraint. |
| 3 | `nbf` | Honoured when present; an `nbf` in the future is rejected. An absent `nbf` is valid. |
| 4 | `tenant_id` | **Required and asserted** against the configured tenant. An absent claim — or a guard constructed with an empty tenant — is rejected. The JWKS is organization-wide, so a valid signature alone never bounds a token to a tenant. |
| 5 | `iss` | Checked **only** when `WithExpectedIssuer` is configured. Unset by default. |
| 6 | `aud` | Must contain one of the `WithExpectedAudience` values. **`Middleware` panics** unless one is given or `WithAcceptAnyTenantAudience` is (contract 1.75). |
| 7 | clock skew | `axiam.ClockSkewLeeway` — a named 60-second constant applied to rules 2 and 3. Deliberately **not** operator-configurable. |
| 9 | `cnf` | A token carrying `cnf` is **not** a bearer token, and is not accepted as one without evidence (contract 1.51). See below. |
| 10 | `typ` (contract 1.68) | When the protected header carries `typ`, it must be `at+jwt` (ASCII case-insensitive, an `application/` prefix allowed). An MFA-challenge, WebAuthn-state or logout token is refused, and so is a pre-1.67 access token (`typ: JWT`). A token with no `typ` is not refused by this rule. |
| 11 | `purpose` (contract 1.68) | A token carrying a `purpose` claim, `null` included, is refused: AXIAM signs its MFA and WebAuthn purpose tokens with the access-token key. |
| 12 | `kid` (contract 1.68) | **Required.** The key is selected by the header's `kid`, enforced by the JWKS library's key-set verification: no `kid` is refused, with no fallback to the only key of the set. An unknown `kid` causes at most one JWKS re-fetch per 60 s cooldown window, however many such tokens arrive, and is then refused (§12.4 rule 2). |
| 14 | `permissions` (contract 1.75) | A UMA permission token (RPT) is **refused** unless `WithAcceptPermissionTokens` is set. |

Rules 10–12 apply to the access-token path only (`VerifyAccessToken*`, `Middleware` and
everything built on it); the ID-token and logout-token verifiers keep their own rules (§10.1
"Scope"). **Upgrading the SDK before the server:** an access token minted by a server before 1.67
carries `typ: JWT` and is refused by rule 10, so every such token answers 401 until its holder
refreshes it against a 1.67 or later server; upgrade the server first, or accept 401s for at most
one access-token lifetime (15 minutes by default).

**Name the audience (required).** `iss` is checked only when configured. The audience is
required: without one, a token minted for another resource server, or for a machine, would be a
sign-in here. Expect `axiam:user` where people call you and `axiam:m2m` where machines do; give
several values to accept any of them. Nothing is filled in for you, and a blank value (an unset
environment variable) counts as not set.

```go
guarded := middleware.Middleware(verifier, tenantID,
	middleware.WithExpectedIssuer("https://axiam.example.com"),
	middleware.WithExpectedAudience("axiam:user"),
)(mux)
```

`WithAcceptAnyTenantAudience()` switches the check off, deliberately: any access token of the
tenant is then admitted. It cannot be combined with `WithExpectedAudience` or
`WithResourceMetadataURL`. `VerifyAccessToken` and `VerifyAccessTokenWithProofs` apply the same
rule through `TokenValidationOptions` (`ExpectedAudience` or `ExpectedAudiences`, or
`AcceptAnyTenantAudience`); with neither they return `ErrGuardConfiguration` before reading the
token, which is your configuration error and not a reason to answer 401.
`VerifySignatureOnlyUnchecked` checks no claim and is unaffected.

**UMA permission tokens.** A token with a `permissions` claim answers for those resources and
scopes, not for everything its subject may do, so the guard refuses it (401). A service that is
a UMA resource server sets `WithAcceptPermissionTokens()` as well as the audience
(`AcceptPermissionTokens` when verifying directly). `User.IsPermissionToken` then marks the
identity and `User.Permissions` lists its unexpired entries. Reaching a handler proves only that
the token is genuine: **a handler behind `Middleware` alone must read `User.Permissions`**, or
sit behind `RequireAccess` (below), which does.

**Rule 9 (`cnf`), and the contract-1.51 fix (BREAKING).** Before contract 1.51,
`VerifyAccessToken` — the only method `Middleware` ever called — applied rules
1–8 and never looked at `cnf` at all, so a certificate-bound token (every
device token from `AuthenticateDevice` carries one by default) or a DPoP-bound
token verified as an ordinary bearer credential through every route this SDK's
middleware guarded. That is fixed now:

- `JWKSVerifier.VerifyAccessToken(ctx, token, opts)` keeps its signature and
  applies rules 1–8 exactly as before, **plus** rule 9 with no evidence: a
  token carrying **any** `cnf` is refused, whatever it names. An unbound token
  is unaffected.
- `JWKSVerifier.VerifyAccessTokenWithProofs(ctx, token, opts, proofs)` is rule
  9 in full: a certificate-bound token is accepted when
  `proofs.CertificateThumbprint` matches, refused otherwise; a DPoP-bound
  token is refused unless you have independently verified the proof and
  supply `proofs.DPoPThumbprint` (see `VerifyDPoPProof`).
- `Middleware` calls `VerifyAccessTokenWithProofs`, building `proofs` from
  `r.TLS.PeerCertificates[0]` when the request arrived over mutual TLS —
  net/http populates `r.TLS` fresh from the actual handshake that carried each
  request, so there is nothing extra to wire up for the common case of a
  resource server that terminates client-certificate TLS itself. No DPoP
  verification is wired into `Middleware`; a `jkt`-bound token is always
  refused by it.

If your resource server needs to accept `AuthenticateDevice`'s certificate-bound
tokens and terminates mTLS itself, this requires no code change on your part —
`Middleware`'s new default already covers it. If a trusted proxy terminates TLS
and forwards the certificate some other way, build `PresentedProofs` yourself
and call `VerifyAccessTokenWithProofs` directly instead of `Middleware`.

`JWKSVerifier.VerifySignatureOnlyUnchecked` is the raw signature-only
primitive §10.1 permits for integrators implementing their own policy. **It is
not a guard**: it checks no claim at all, so an expired token, a token with no
`exp`, and a token minted for a *different tenant* under the same org-wide
JWKS all verify successfully. Use `VerifyAccessToken`/`VerifyAccessTokenWithProofs`
(which `Middleware` wraps) unless you are implementing rules 2–12 yourself.

#### The session-revocation feed (§10.4, contract 1.44, opt-in)

§10.2 records the gap this narrows: local verification proves a token was issued
and has not expired, never that the session behind it still exists. A logout or
a role removal does not reach a token already in a caller's hands until it
expires — up to fifteen minutes. The documented answer has been "route the
decision through gRPC introspection instead", which is correct and costs a round
trip **per request**.

A deployment can publish `GET /oauth2/revocations`: the hashed ids of the
sessions revoked within the last access-token lifetime. Attach a poller and the
guard rejects a revoked session within **one poll interval** instead, for one
cacheable fetch per interval:

```go
feed, err := axiam.NewRevocationFeed(httpClient, baseURL) // the client your calls use
// or, with nil for the client: feed.WithCustomCA(caPEM)
verifier, err := axiam.NewJWKSVerifier(ctx, baseURL, nil)
guarded := middleware.Middleware(verifier.WithRevocationFeed(feed), tenantID,
	middleware.WithExpectedAudience("axiam:user"))(mux)
```

**It is not a control, and every property follows from that.** It is off unless
you attach one. It is never fetched on the request path: a due poll runs in the
background, one at a time, while `VerifyAccessToken` answers from the held set (only
before the first poll has ended do guards wait, together, up to its 5 s timeout).
Cancelling a request neither stops nor fails a poll. The set ages out after the
document's `ttl`, `Retry-After`, `ETag` and `Cache-Control` are honoured, and three
failures in a row are logged once (`WithLogger`, default `slog.Default()`), as is the
recovery. And it **never fails closed**: an
unreachable feed, a non-`200`, a body that does not parse, or an `alg` this
build does not know all behave exactly as no feed at all — and specifically not
as an empty list, which would assert that nothing has been revoked and is a
guard silently honouring no revocations while appearing to honour them. All
seven rules above run first and still decide; the feed can only ever turn an
accept into a reject, and it reports `jwks.ErrSessionRevoked` when it does —
never `ErrExpired`, because "the session is gone" is not "the credential was
never valid".

A token with no `sid` — a client-credentials token, an RPT, a token exchange —
is never matched against it. There is no session behind one, and hashing `jti`
instead would match nothing while looking like it worked.

`RevocationFeedDefaultPollInterval` is 30 seconds and
`RevocationFeedMinPollInterval` clamps anything shorter to 15; the cached set is
bounded at `RevocationFeedMaxEntries`, and a document larger than the bound is
treated as unusable rather than truncated — a truncated set is a guard that
admits some revoked sessions and reports none. A `*RevocationFeed` is safe for
concurrent use: share one across the guards that should poll once between them
rather than once each.

### Declarative authorization helpers (§11)

On top of the §10 `Middleware` guard, `middleware.RequireAuth`,
`middleware.RequireAccess`, and `middleware.RequireRole` add a per-route
authorization layer (CONTRACT.md §11). Go has no macro/annotation/decorator
facility, so these are per-route `http.Handler` wrappers under the same
canonical `require_auth` / `require_access` / `require_role` vocabulary every
other AXIAM SDK uses. They run strictly *after* the §10 guard — they never
extract or verify a token themselves, only consuming the identity
`Middleware` already injected — and they perform no decision caching: every
request re-checks.

`RequireAccess` asks about the request's verified user, not about the application's own account
(`CanAs` with that user's id). **The account your application signs in with therefore needs the
`authz:check_as` permission** (§11.2 rule 13); without it every check is refused with `403`.

With a permission-token identity (`WithAcceptPermissionTokens`, above), `RequireAuth` admits it;
`RequireAccess` requires one of its entries to name the resource and action before it asks the
server (else 403, no check call); `RequireRole` and `RequireScope` always answer 403.

```go
verifier, err := axiam.NewJWKSVerifier(ctx, baseURL, nil)
client, err := axiam.NewClient(baseURL, tenantSlug) // *axiam.Client satisfies middleware.AccessChecker

mux := http.NewServeMux()

// GET /docs/{id} requires the authenticated caller to pass a
// "documents:read" check for the {id} resolved from the path.
mux.Handle("/docs/{id}", middleware.RequireAccess(
	client, "documents:read", middleware.ResourceFromPath("id"),
)(docHandler))

// A route that only needs an authenticated identity, no resource check.
mux.Handle("/whoami", middleware.RequireAuth()(whoamiHandler))

// A cheap, LOCAL role check — no server round-trip, and NOT a substitute
// for RequireAccess's resource-level check. It reads the token's `roles`
// claim ONLY (see below): the application must request the `roles` scope.
mux.Handle("/admin", middleware.RequireRole("admin")(adminHandler))

// A cheap, LOCAL OAuth2-scope check: reads the `scope` claim only.
mux.Handle("/reports", middleware.RequireScope("reports:read")(reportsHandler))

guarded := middleware.Middleware(verifier, tenantSlug)(mux) // §10 guard wraps the whole mux
```

**`RequireRole` reads `roles`, never `scope` (contract 1.68, §11.2 rule 11).**
`RequireRole` matches the verified token's `roles` claim — the names of the
user's global roles in the tenant — by exact, case-sensitive equality, and
fails **closed** (403 `authorization_denied`) when the claim is absent, empty
or not an array of strings. It never derives a role from the OAuth2 `scope`
claim, which the *client* chooses and which says nothing about what the user
holds. The server emits `roles` only when the client requested, and is
registered for, the `roles` scope, so **an application that guards routes with
`RequireRole` must request the `roles` scope** (register it on its OAuth2
client; a service account may send `scope=roles` on the client-credentials
grant). Until it does, every `RequireRole` route answers 403. Use
`RequireScope` (or `RequireScopeWith`) to gate on an OAuth2 scope. The
identity `middleware.User` carries `Roles`, `HasRoles` (distinguishes an absent
claim from `[]`) and `Scopes`.

**`roles` is a snapshot (§11.2 rule 11 e).** The claim is computed when the
access token is minted and recomputed only on refresh, so it is stale for up to
one access-token lifetime (15 minutes by default): a role revoked now keeps
admitting the user on `RequireRole` routes until the token expires or is
refreshed. It lists the user's **global** role names only; a role assigned only
on a resource is not in it. Use `RequireAccess` for a live, resource-level
decision — it is the authoritative check. `RequireScope` splits the `scope`
claim on single spaces (rule 11 d).

The check is always made for the **request's** authenticated user
(`subject_id`), never the application's own client session — this is why
`RequireAccess` takes a `middleware.AccessChecker` (satisfied by
`*axiam.Client`'s additive `CheckAccessAs` method) rather than reusing
`CheckAccess` directly. A resource id that can't be resolved (missing path
value, empty `StaticResource`, or a failing custom `ResourceResolver`) is a
400, never a silent allow. A transport failure while calling the authz
endpoint fails **closed** with 503 — it is never treated as an allow.

See [`examples/middleware-guard`](./examples/middleware-guard) (the `GET
/docs/{id}` route).

### OIDC / SSO relying-party helpers — "Login with AXIAM" (§12)

`*axiam.Client` exposes the thirteen canonical CONTRACT.md §12 operations for
building an OIDC relying party against AXIAM's own OIDC provider, driving
its `client_credentials` service-account grant, introspecting/revoking
tokens, stepping through the upstream-IdP federation endpoints, and — as of
**contract 1.38** — rendering and driving the public "Sign in with X"
buttons:

| Operation | Wire call | Purpose |
|---|---|---|
| `OidcDiscover(ctx)` | `GET /.well-known/openid-configuration` | Fetch and cache the discovery document (≥5 min TTL, single-flight per client). |
| `OidcBegin(configuration, params)` | *(none — pure local computation)* | Build the authorization URL with a CSPRNG `state`/`nonce` and an S256 PKCE challenge. |
| `OidcExchange(ctx, params)` | `POST /oauth2/token` (`authorization_code`) | Exchange a code for a token set, validating the ID token in full. |
| `OidcRefresh(ctx, params)` | `POST /oauth2/token` (`refresh_token`) | Refresh an `OidcTokenSet` under a single-flight guard. |
| `LoginClientCredentials(ctx, params)` | `POST /oauth2/token` (`client_credentials`) | Service-account machine-to-machine login. |
| `Introspect(ctx, params)` | `POST /oauth2/introspect` | RFC 7662 token introspection. |
| `Revoke(ctx, params)` | `POST /oauth2/revoke` | RFC 7009 token revocation (idempotent). A public client sends its `client_id` alone; `Introspect` needs the secret. |
| `SsoStart(ctx, params)` | `POST /api/v1/auth/federation/oidc/start` | Step 1 of upstream-IdP SSO. |
| `SsoComplete(ctx, params)` | `POST /api/v1/auth/federation/oidc/callback` | Step 2: establishes the session via `Set-Cookie`. |
| `SsoProviders(ctx, params)` | `GET /api/v1/auth/federation/providers` | Which "Sign in with X" buttons to render. Identifiers go in the **query string**, not a body. An **empty list is a success** — see below. |
| `SsoStartOauth2(ctx, params)` | `POST /api/v1/auth/federation/oauth2/start` | Step 1 through a **plain-OAuth2** upstream (GitHub, Facebook, `generic_oauth2`). PKCE is mandatory here and is generated and held **server-side**. |
| `SsoCompleteOauth2(ctx, params)` | `POST /api/v1/auth/federation/oauth2/callback` | Step 2 of the OAuth2 variant; same `Set-Cookie` session and same post-login absorption as `SsoComplete`. |
| `SsoCompleteHandoff(ctx, params)` | `POST /api/v1/auth/federation/handoff` | Redeems the single-use `axiam_handoff` code the SAML and Apple flows deliver. Valid 60 s, redeemable **once**; a 401 is terminal and is **never retried**. |

#### The four public login-provider operations, and their rules

**An empty provider list is a success** (§12.1 note 9). An unknown organization,
a known one with nothing configured, and a request naming no workspace at all
*all* answer `200` with an empty array. `SsoProviders` returns every one of them
as an ordinary result and never synthesises a not-found: the endpoint is
deliberately shaped so it cannot be used to enumerate organization or tenant
slugs, and telling the three apart client-side would rebuild that oracle. For
the same reason `SsoProviders` is the one federation operation that does **not**
refuse client-side when no workspace resolves — it sends the request. You learn
you named the workspace wrongly at the start operations, where every failure is
a uniform `401`.

**`Protocol` selects which start operation to call** (§12.1 note 10) — never
`ProviderKind`, which is branding:

| `provider.Protocol` | call |
|---|---|
| `ProtocolOidcConnect` | `SsoStart` |
| `ProtocolOAuth2` | `SsoStartOauth2` |
| `ProtocolSaml` | the SAML login endpoint — not a §12 vocabulary operation |

The server refuses a mismatch with `400` rather than accepting it silently, so a
client that assumes OIDC fails on every GitHub button. An `OAuth2` provider also
issues **no ID token**: the server authenticates by calling a configured
userinfo endpoint, so there is no signature, no `nonce` and no `aud`. A UI
rendering these buttons should make that distinction visible rather than
presenting the two as equivalent.

**`FederationProvider` is modelled faithfully** — `ID`, `ProviderKind`,
`DisplayName`, `Protocol`, `HasBundledMark`, `Inherited`, and the optional
`ButtonIcon` (a `data:` URL, empty for most providers). Inheritance from the
organization is resolved **server-side** (§12.1 note 13): pass back the
workspace and the `ID` `SsoProviders` gave you, and compute nothing locally.
`Inherited` is reported so an admin surface can show that a provider is not the
tenant's to edit.

**A `400` from a start call is a configuration refusal** (§12.1 rule 12a). On
the SAML and Apple flows the identity provider never validates the SPA
`RedirectURI`, so the server confines it to its own issuer origin plus
`AXIAM__AUTH__SSO_SPA_ORIGINS`. That refusal surfaces as **`*NetworkError`** —
§2's `400` row, the taxonomy's configuration/programming-error member, as
distinct from the `*AuthError` a `401` gets — and is not retried, because the
same origin will be refused again. Never build a `RedirectURI` out of anything
the identity provider supplied.

```go
list, err := client.SsoProviders(ctx, axiam.SsoProvidersParams{OrgSlug: orgSlug})
// An empty list is normal: render a password form, not an error.
for _, p := range list.Providers {
	switch p.Protocol {
	case axiam.ProtocolOidcConnect:
		start, err := client.SsoStart(ctx, axiam.SsoStartParams{FederationConfigID: p.ID, RedirectURI: redirectURI})
	case axiam.ProtocolOAuth2:
		start, err := client.SsoStartOauth2(ctx, axiam.SsoStartOauth2Params{FederationConfigID: p.ID, RedirectURI: redirectURI})
	}
}

// SAML / Apple come back through a handoff code on your own callback route.
code := r.URL.Query().Get(axiam.HandoffQueryParam)
session, err := client.SsoCompleteHandoff(ctx, axiam.SsoCompleteHandoffParams{Code: code}) // once, never retried
```

Configure the relying party's client credentials at construction time —
`client_id` is needed for every grant and for §12.4's audience check, so it
lives on the `Client`, never a per-call argument:

```go
client, err := axiam.NewClient(baseURL, tenantSlug,
	axiam.WithOidcClientID("my-app"),
	axiam.WithOidcClientSecret(clientSecret), // omit for a public client
)
```

**The caller owns the login state — the SDK stores nothing.** `OidcBegin`
returns `AuthorizationRequest{URL, State, Nonce, CodeVerifier}` and touches
no store; persist `State`, `Nonce` and `CodeVerifier` in your own session (or
via the optional `axiam.OidcStateStore` / `axiam.NewMemoryOidcStateStore`)
and pass `Nonce` + `CodeVerifier` back into `OidcExchange` yourself:

```go
configuration, err := client.OidcDiscover(ctx)
request, err := client.OidcBegin(configuration, axiam.OidcBeginParams{
	RedirectURI: redirectURI,
	Scope:       "openid profile email",
})
// ...persist request.State / request.Nonce / request.CodeVerifier, then...
http.Redirect(w, r, request.URL, http.StatusFound)

// on the callback, after checking the returned `state` matches:
tokens, err := client.OidcExchange(ctx, axiam.OidcExchangeParams{
	Code: code, CodeVerifier: request.CodeVerifier, Nonce: request.Nonce,
	RedirectURI: redirectURI, TenantID: tenantID,
})
fmt.Println(tokens.IDClaims.Sub) // the validated ID-token subject
```

`middleware.OidcLoginHandler` / `middleware.OidcCallbackHandler` wrap that
same sequence as two `http.Handler`s, using an `axiam.OidcStateStore` to
bridge the login and callback requests:

```go
store := axiam.NewMemoryOidcStateStore(0) // 10-minute TTL, single-use consume
opts := middleware.OidcLoginOptions{
	Client: client, Store: store, RedirectURI: redirectURI, Scope: "openid profile",
	TenantID: tenantID, // the tenant UUID; the code exchange sends it
	OnSuccess: func(w http.ResponseWriter, r *http.Request, tokens axiam.OidcTokenSet, entry axiam.OidcStateEntry) {
		// establish YOUR OWN application session here — the SDK never does.
	},
}
mux.Handle("/login", middleware.OidcLoginHandler(opts))
mux.Handle("/auth/callback", middleware.OidcCallbackHandler(opts))
```

**The callback is bound to the browser that started the login (CONTRACT.md
§12.8).** `OidcLoginHandler` draws 32 random bytes per login, sets them as the
cookie `__Host-axiam_oidc_bind` (`HttpOnly; Secure; SameSite=Lax; Path=/`, no
`Domain`, `Max-Age` 600) and stores their SHA-256 on the state entry as
`OidcStateEntry.BindingDigest`. `OidcCallbackHandler` consumes the entry
first, then refuses with the same `401` it returns for an unknown state — with
no code exchange and no `OnSuccess` — when the cookie is missing, the entry
has no digest, or the digests differ; every callback response clears the
cookie. Serve both routes over HTTPS: on an `http:` `redirect_uri` that is not
`localhost`, `127.0.0.1` or `[::1]` the browser drops the `__Host-` cookie and
every callback fails closed; on an `http` loopback `redirect_uri` (local
development) the glue uses the non-`Secure` name `axiam_oidc_bind` instead.
**A custom `axiam.OidcStateStore` must persist and return `BindingDigest`
unchanged** (an entry that comes back without it is refused), and a
multi-instance deployment needs the cookie to reach whichever instance serves
the callback (it is host-scoped, so any instance behind the same host does).

A refused sign-in answers one fixed `401` text; why it was refused goes to
`OidcLoginOptions.Logger` at debug level. `Middleware` likewise answers one text
for every refused token, and with `WithLogger` warns separately when it could
not fetch the signing keys.

The binding cookie lives 600 s by default; if your `OidcStateStore` expires
entries sooner, set `OidcLoginOptions.BindingMaxAge` to the same TTL (values
above 600 s are clamped). The login redirect and every callback response are
sent with `Cache-Control: no-store`.

**`return_to` is a same-origin path only (CONTRACT.md §12.8 rule 3).** The
`?return_to=` captured at login is honoured only when it starts with a single
`/`, not `//` or `/\`, and contains no `\` and no control character. It is
checked when the entry is stored (a refused value is dropped) and again before
the callback redirects (a stored value that fails is not followed); either way
the callback falls back to `SuccessRedirect`, then to the 200 JSON summary.
`https://evil.example/x` therefore never becomes a redirect. To allow other
origins, set `OidcLoginOptions.ReturnToAllowed`; it is consulted only for a
value the default rule refuses and honours it only when it returns true:

```go
opts.ReturnToAllowed = func(v string) bool { return v == "https://app.example/home" }
```

`access_token`, `refresh_token`, `id_token`, `client_secret` and
`code_verifier` are all `Sensitive` (§7/§12.5) — including while a
`code_verifier` sits inside an `AuthorizationRequest` or an `OidcStateStore`
entry. `state` and `nonce` are not secrets and are plain strings. PKCE is
**S256-only**: `plain` is not implemented anywhere in this SDK. `OidcRefresh`
runs under its own single-flight guard so concurrent callers share one wire
call; `OidcExchange`/`OidcRefresh` validate any `id_token` against the full
CONTRACT.md §12.4 checklist (`EdDSA`/`ES384`, issuer/audience/time/nonce) and
discard the WHOLE token set — access and refresh token included — on any
failure. An `OAuth2ErrorResponse` from `/oauth2/*` surfaces as
`*axiam.OAuthProtocolError`, a sub-type of `*axiam.AuthError` (existing
`errors.Is(err, axiam.ErrAuth)` / `errors.As(err, &authErr)` handling keeps
matching it unchanged); a 401 from `Introspect`/`Revoke` never enters the §9
refresh guard.

See [`examples/oidc-login`](./examples/oidc-login).

### Device authorization grant (CONTRACT.md §14)

RFC 8628 — signing in a device that cannot show a browser: a TV, a CLI, a
headless commissioning tool.

```go
tokens, err := client.DeviceLogin(ctx, axiam.DeviceLoginParams{
    OnUserCode: func(a axiam.DeviceAuthorization) error {
        // Called BEFORE the first poll. Display it however the device can —
        // screen, QR code, e-ink panel. The SDK never prints it for you.
        fmt.Printf("visit %s and enter %s\n", a.VerificationURI, a.UserCode)
        return nil
    },
})
```

`DeviceAuthorize` and `DevicePoll` are also exported, for an application driving
its own loop. The polling rules are where implementations go wrong:

- **`slow_down` raises the interval permanently.** An SDK that backs off for one
  round and returns to the original interval will be told to slow down again,
  forever.
- **`access_denied` and `expired_token` stay distinct.** A human said no, versus
  nobody answered — the only information the device can act on.
- **Polling stops at `ExpiresIn`**, even if the server has not yet said
  `expired_token`.
- **A `5xx` mid-poll is not terminal.** A server restart must not lose a grant
  the user has already approved.

`DeviceCode` is `Sensitive`; `UserCode` deliberately is not — it exists to be
read aloud, and wrapping it would defeat the one thing it is for.
**The client authenticates at both endpoints (contract 1.62, §14.1).** A `Client`
built with `WithOidcClientSecret` sends the secret as `client_secret` in the form
body at `DeviceAuthorize` and at every `DevicePoll` — never `Authorization: Basic`,
whichever method the client is registered for; one built with
`WithClientCertificate` presents the certificate at both. A **public** client (the
usual device) is built with neither, sends `client_id` and no credential, and is
never refused client-side. The poll names its client on every request. A `401
invalid_client` from either call is an `*OAuthProtocolError` after one request,
terminal, never refreshed. This SDK generates no `private_key_jwt` assertion and
no DPoP proof, so a client registered for either is refused `invalid_client`.
Returning an error from `OnUserCode` aborts before any polling, and
`ctx` cancellation is honoured *between* polls rather than only during them.

Per §14.3 rule 4, the token set is returned; `AdoptAsCredential` is the same
opt-in flag `LoginClientCredentials` uses. See
[`examples/device-login`](./examples/device-login).

### CIBA — client-initiated backchannel authentication (CONTRACT.md §33)

A client that already knows whom it wants to authenticate asks AXIAM to do it **on
the user's other device**; AXIAM notifies the user, who approves or refuses on the
console. CIBA clients are confidential: build the client with
`WithOidcClientSecret` (client_secret_post) or a §6.1 client certificate
(tls_client_auth, `client_id` only) — with neither, every call is a local
`*AuthError` and nothing is sent.

**Poll mode** — initiate once, then let `CibaAwait` poll:

```go
initiated, err := client.CibaInitiate(ctx, axiam.CibaInitiateParams{
    Scope:          "openid profile",
    LoginHint:      "ada",             // exactly one of LoginHint / IDTokenHint
    BindingMessage: "W4SCT",           // shown on the approval page
    TenantID:       tenantID,
})
if err != nil {
    return err // never retried: a lost answer is a request to let expire
}
tokens, err := client.CibaAwait(ctx, initiated, axiam.CibaAwaitParams{TenantID: tenantID})
switch {
case errors.Is(err, axiam.ErrAccessDenied):  // the user said no
case errors.Is(err, axiam.ErrExpiredToken):  // nobody answered in time
case err != nil:                             // invalid_grant, a refused call, …
default:
    store(tokens) // first: a request is redeemed once
}
```

`CibaAwait` waits `Interval` (5 s when absent) before the first poll, adds 5 s per
`slow_down` for good, waits out a transient failure or `rate_limit_exceeded`, and
stops at `ReceivedAt + ExpiresIn` with a local `expired_token`. A successful
`CibaInitiate` **proves nothing about the user**: AXIAM answers a hint naming nobody
exactly like a real one, and only `expired_token` says nobody answered.

**Ping mode** — AXIAM calls your endpoint once the request is decided (never how):

```go
notify := axiam.Sensitive(randomToken()) // ≥ 22 characters for a fapi2 client
initiated, err := client.CibaInitiate(ctx, axiam.CibaInitiateParams{
    Scope: "openid", LoginHint: "ada", TenantID: tenantID,
    Delivery: axiam.CibaDeliveryPing, ClientNotificationToken: notify,
})

http.HandleFunc("/ciba/notify", func(w http.ResponseWriter, r *http.Request) {
    body, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
    authReqID, err := client.CibaHandlePing(r.Header, body, notify) // no I/O
    if err != nil {
        w.WriteHeader(http.StatusUnauthorized)
        return
    }
    w.WriteHeader(http.StatusNoContent) // answer first …
    go func() {                         // … then poll once
        tokens, err := client.CibaPoll(context.Background(), axiam.CibaPollParams{
            AuthReqID: authReqID, TenantID: tenantID})
        handle(tokens, err)
    }()
})
```

A ping may never arrive: once half of `ExpiresIn` has passed without one, fall back
to `CibaAwait`. The bearer is compared in constant time
(`crypto/subtle.ConstantTimeCompare`).

**Signed requests** (§33.2, a `fapi2` client): the caller's key and the algorithm
it registered — PS256, ES256 or EdDSA, no default for either; a key that cannot
sign under it is refused before any request. The form then carries only the
client authentication and one `request` JWT (`iss`, `aud`, `iat`, `nbf`,
`exp` = +300 s, a fresh `jti`, every member inside):

```go
signer, err := axiam.NewCibaRequestSignerFromPEM(axiam.CibaSigningES256,
    axiam.Sensitive(keyPEM), "client-key-1") // or NewCibaRequestSigner(alg, crypto.Signer, kid)
if err != nil {
    return err
}
initiated, err := client.CibaInitiate(ctx, axiam.CibaInitiateParams{
    Scope: "openid", LoginHint: "ada", BindingMessage: "W4SCT",
    TenantID: tenantID, Signer: signer,
})
```

`AuthReqID`, `ClientNotificationToken`, the signing key and the signed request are
`Sensitive` and appear in no log line, `%v` or JSON rendering.

### Token exchange (CONTRACT.md §15)

RFC 8693 — a service holding a user's token exchanging it for a *narrower* one
before calling the next service.

```go
exchanged, err := client.TokenExchange(ctx, axiam.TokenExchangeParams{
    SubjectToken:     axiam.Sensitive(userToken),
    SubjectTokenType: axiam.SubjectTokenTypeAccessToken, // required, no default
    Scopes:           []string{"orders:read"},
    Audience:         "orders-service",
})
```

Most of what this method does is refuse to be helpful:

- **No default `SubjectTokenType`.** It is required (§15.1). Which kind of token
  you hold is something only you know, so the SDK will not pick — an empty value
  fails client-side rather than sending a type you did not choose.
- **No default `ActorToken`.** Leaving it zero asks for *impersonation*; the SDK
  will not quietly substitute the client's own session token and turn that into
  a delegation. When you do delegate, the actor token must have been issued to
  the exchanging client (§15.2 rule 9, contract 1.60): obtain it with the **same
  client's** `LoginClientCredentials` and pass its `AccessToken`. Another
  client's token, a console sign-in or a service account's token is answered
  `400 invalid_request` ("actor_token was not issued to the exchanging client"),
  which reaches you unchanged — not retried, not rewritten into an impersonation.
- **No auto-narrowing after `invalid_scope`.** The server refuses rather than
  silently narrowing precisely so the caller finds out here.
- **No refresh token, ever** — `ExchangedToken` has no such field. Re-run the
  exchange.
- **`ClientIP` is your statement, not evidence** (§15.2 rule 11). Set it to the
  end user's address as your backend saw it (one IPv4 or IPv6 address, no port,
  no list); leave it empty to send nothing. The server records it as
  `client_ip_unverified` in its audit and reactor events and decides nothing
  from it. The SDK sends it as given, never fills it from a request header and
  does not log it. A server older than AXIAM 1.8.0 ignores it.
- **No adoption**, and no flag to enable it. A MUST NOT, where
  `LoginClientCredentials` and `DeviceLogin` adoption is a MAY.

See [`examples/token-exchange`](./examples/token-exchange).

#### External-IdP subject tokens (CONTRACT.md §15.7)

The same method exchanges a token minted by a **trusted external IdP** — a
partner's Entra, Okta or Keycloak — for an AXIAM token scoped to what the
resolved AXIAM user may actually do. There is no separate operation:

```go
exchanged, err := client.TokenExchange(ctx, axiam.TokenExchangeParams{
    SubjectToken:     axiam.Sensitive(partnerToken),
    SubjectTokenType: axiam.SubjectTokenTypeJWT, // named, never guessed
    Scopes:           []string{"read:orders"},
    Audience:         "https://orders.internal",
})
```

- **`SubjectTokenType` is yours to state, and is required.** The SDK never
  decodes the subject token to pick it, and never overrides what you named.
  There is no default: leaving it empty fails client-side with no wire call
  (§15.1), because a default would be the SDK choosing for you.
- **No actor token.** Delegation across a trust boundary is unsupported in v1;
  sending one is `invalid_request`, which the SDK will not work around by
  dropping it and re-sending.
- **One refusal is distinguishable.** `invalid_grant` whose description is
  `the subject token's issuer is not configured for token exchange` means *fix
  the AXIAM trust configuration*. Every other `invalid_grant` means *fix your
  token*, and is deliberately generic.
- **Forward the result as-is.** It carries an `ext_exchange` claim naming the
  partner issuer; never strip it, and never read it as an authorization input.
  It also cannot be exchanged again — exchanges do not compose.

See [`examples/external-token-exchange`](./examples/external-token-exchange)
and the operator guide, `docs/api/federated-token-exchange.md`.

### UMA 2.0 — Protection API and ticket grant (CONTRACT.md §20)

The resource-server side of User-Managed Access: register what you guard, ask
the authorization server what a caller would need, and redeem the resulting
ticket.

```go
// A PAT is a client-credentials token carrying `uma_protection` — never a user
// token, and never this client's own session (§20.2 rule 1).
session, _ := client.LoginClientCredentials(ctx, axiam.LoginClientCredentialsParams{
    Scope: axiam.UmaProtectionScope,
})
pat := session.AccessToken

resource, _ := client.UmaRegisterResource(ctx, pat, axiam.ResourceSet{
    Name: "invoice-7", Type: "document", ResourceScopes: []string{"view"},
})

// The returned ID IS the AXIAM resource id — no translation step.
ticket, _ := client.UmaRequestTicket(ctx, pat, []axiam.RequestedPermission{
    {ResourceID: resource.ID, ResourceScopes: []string{"view"}},
})

w.Header().Set("WWW-Authenticate", axiam.UmaChallengeHeader("invoices", issuer, ticket))
```

…and on the client side, having caught that `401`:

```go
challenge, ok := axiam.UmaParseChallenge(resp.Header.Get("WWW-Authenticate"))
if ok {
    rpt, err := client.UmaExchangeTicket(ctx, axiam.UmaExchangeTicketParams{
        Ticket: challenge.Ticket, ClaimToken: axiam.Sensitive(usersAccessToken),
    })
}
```

The rules this surface exists to enforce:

- **A ticket is never retried** — not on `5xx`, not on a timeout, not on
  `invalid_grant`. It is the one documented exception to §16's retry policy,
  and a security rule rather than a performance one: the ticket is consumed
  *before* the exchange is evaluated, so a failed exchange has already spent it
  and a retry is a *second redemption*. Under concurrency that is exactly the
  redemption a server whose storage engine the SDK cannot attest may admit twice
  ([`ilpanich/axiam#302`](https://github.com/ilpanich/axiam/issues/302)).
  On failure, request a **new** ticket.
- **`UmaParseChallenge` does not exchange what it parsed.** The `as_uri` names
  an authorization server you have not necessarily chosen to trust;
  auto-exchanging would send the requesting party's `claim_token` to whatever
  host answered the `401`.
- **`ClaimToken` is required, never defaulted.** It is the only channel that
  names the requesting party — defaulting it to your own PAT would mint an RPT
  for *you*. An empty one is refused client-side, so the ticket stays unspent.
- **No auto-narrowing on `access_denied`.** A partial grant is refused whole;
  whether two-of-three permissions is useful is your application's judgement,
  not the SDK's.
- **The RPT is never adopted** as this client's credential, and
  `RequestingPartyToken` has no refresh-token field.
- **`UmaUpdateResource` replaces the scope list rather than merging it**, so
  omitting a scope removes it. There is no read-modify-write.

#### Emitting the challenge from the §11 guard

`middleware.WithUmaChallenge` wires the emit half into `RequireAccess`, so you
do not hand-roll the mint-and-format on every denial:

```go
challenger := &middleware.UmaChallenger{
    Realm: "invoices", ASURI: configuration.Issuer, PAT: pat, Minter: client,
}
mux.Handle("/invoices/{invoiceID}", middleware.RequireAccess(
    client, "invoices:read", middleware.ResourceFromPath("invoiceID"),
    middleware.WithUmaChallenge(challenger),
)(http.HandlerFunc(invoiceHandler)))
// A denial now answers 403 with
//   WWW-Authenticate: UMA realm="invoices", as_uri="…", ticket="…"
```

Two properties are deliberate, and both are asserted by counting Protection API
calls rather than by inspection:

- **Opt-in.** Emitting a challenge means minting a credential. A guard that did
  that on every denial by default would put a Protection API call — and a live
  ticket — behind every unauthorized request, which is a denial-of-service
  amplifier pointed at your own authorization server. An allow mints nothing,
  and neither does a 401 or a fail-closed 503: only a *resource denial* is
  answerable with a ticket.
- **A minting failure is not an escalation.** An expired PAT or an unreachable
  Protection API still yields the plain 403 — never a 503, and never an allow.

The requested scope is the AXIAM **action**, so the ticket asks for exactly the
authority that was refused and the engine's deny rules keep applying to
whatever RPT comes back.

**Accept the RPT that comes back.** The guard refuses permission tokens by default, so the
caller's retry answers 401 unless `Middleware` has `WithAcceptPermissionTokens()` next to
`WithExpectedAudience("axiam:user")`. `RequireAccess` then needs an unexpired entry naming the
resource and action, else 403 without asking the server, and when one does the ordinary check
still runs and its answer is final.

Both halves run end-to-end in [`examples/uma-resource-server`](examples/uma-resource-server)
and [`examples/uma-client`](examples/uma-client).

### Logout — RP-initiated and back-channel (CONTRACT.md §12.7)

`LogoutURL` builds the redirect; `VerifyLogoutToken` validates a token the OP
**pushed** to your back-channel endpoint.

```go
url, err := client.LogoutURL(ctx, axiam.LogoutURLParams{IDToken: idToken})

// …and at your registered backchannel_logout_uri:
verified, err := client.VerifyLogoutToken(ctx, logoutToken, nil)
if verified.SID != "" {
    endSession(verified.SID) // that session ONLY
}
```

Without a valid `id_token_hint` for the browser's current session, AXIAM (1.9.0) asks
the person "Do you want to sign out?". They may stay signed in, so your
`post_logout_redirect_uri` is not certain to be called.

The verifier is where the security weight sits — the input arrives unsolicited
and instructs you to terminate a session. It checks the signature (same JWKS
path as §12.4, which already pins EdDSA/ES384 and requires a `kid`), `iss`, `aud`,
that `events` carries the back-channel-logout key (**the only thing separating a
logout token from an ID token**), that `nonce` is *absent* (its presence is how
an ID token gets replayed as one), that something is named, and freshness.

It returns `SID`/`Sub`/`JTI` rather than a bare `bool`: you have to know *which*
session to end. **Dedup on `JTI` yourself** — delivery is at-least-once, so a
valid token legitimately arrives twice; the SDK has no durable store and an
in-memory guard would silently drop a real second logout after a restart.

See [`examples/logout`](./examples/logout).

### Decision reason codes (CONTRACT.md §11 rule 9)

`AccessResult.ReasonCode` distinguishes `no_grant` ("ask an admin for access")
from `denied_by_rule` ("an admin has already decided") — opposite instructions
to the person on the other end, which is why the contract forbids collapsing
them into a bare `false`.

`CheckAccess` and `AuthzClient.CheckAccess` keep their `(bool, string, error)`
tuples, which predate the field and cannot carry it; `CheckAccessDecision` on
both returns the full result. An unrecognised code is surfaced verbatim and
never changes `Allowed`.

## WebAuthn and passkeys (CONTRACT.md §24)

A passkey ceremony is **two exchanges stacked**: one with an *authenticator*,
which needs a platform API, and one with *AXIAM*, which is four ordinary JSON
round trips. Go has no authenticator, so this SDK ships the second half.

That is not a consolation prize. A Go service completing a ceremony that ran on
an Android or iOS handset is the relying party exactly as a browser is — and
§24.6b rule 2 forbids the alternative outright: an SDK must not emulate an
authenticator in software, because a "credential" held in process memory is not
a second factor.

### The three-step shape

```go
challenge, err := client.WebauthnDiscoverableStart(ctx, nil)

// The JSON form every platform authenticator API takes (§24.6a) — the exact
// string Android's CreatePublicKeyCredentialRequest and a browser's
// parseCreationOptionsFromJSON() both want.
requestJSON, err := challenge.RequestJSON()
responseJSON := yourDeviceChannel(requestJSON)

session, err := client.WebauthnDiscoverableFinish(
    ctx, challenge.StateToken, responseJSON,   // the platform's string, verbatim
)
```

The client is authenticated when that returns — §24.3 rule 1 is not a "MAY
adopt". `WebauthnRegisterStart`/`Finish` and
`WebauthnAuthenticateStart`/`Finish` follow the same shape, for enrolling a
credential and for a passkey used as a second factor after `Login` answered
`MFARequired`.

Every `*Finish` takes `any`: a `string`, a `json.RawMessage`, `[]byte`, or a
value to marshal. Requiring a caller to unmarshal a platform response into a
struct this SDK immediately re-marshals is three chances to corrupt a signed
buffer in service of nothing — a string passes through as raw JSON without
touching a Go type.

### What the SDK will not do

**It never adjusts an option.** The server generates the challenge and chooses
`residentKey`, `userVerification`, the attestation conveyance, the exclusion list
and the timeout; this SDK carries all of it through unchanged and posts the
answer back unchanged. Not because those fields are hard — because they are not,
and relaxing `userVerification` to `"preferred"` because a test authenticator
kept prompting weakens a ceremony the server believes it configured. The server
cannot catch it: an assertion produced under weaker options is a valid assertion.

**It never parses `StateToken`.** It is opaque, it is `Sensitive`, and it goes
straight back to the matching `*Finish`.

### Classifying a device's failure

Every platform reports a ceremony failure as one opaque type whose only
machine-readable part is a name — so a handset can relay just that name, and a
Go service can turn it into the same five outcomes a browser would see:

```go
failure := axiam.ClassifyWebauthnError(nameRelayedByTheDevice)
if failure == axiam.WebauthnAlreadyRegistered {
    // the only outcome whose remedy is "use a different device"
}
show(axiam.WebauthnErrorMessage(failure))
```

`WebauthnCancelled` covers **both** an explicit refusal and a silent timeout. The
WebAuthn spec deliberately refuses to distinguish them, because telling a website
which one happened leaks whether an authenticator was present — so the copy does
not accuse anyone of cancelling, and the distinction must not be recovered by
timing the call.

### Two error rows that are not the generic mapping

- A **`403` on `WebauthnRegisterFinish`** is the tenant's attestation policy
  refusing *this authenticator* — an AAGUID that is not allow-listed, a missing
  FIDO certification, a revoked status — not a permission problem with the user.
  The policy message survives into the `*AuthzError`, because it is the only way
  the person holding the key learns a different one would work. This is the one
  place the SDK's D-15 "never put a body in an error" rule bends, and it bends
  the way D-15 already permits: one **named** JSON field is decoded, exactly as
  `action`/`resource_id` already are. The raw body still never reaches an error.
- A **`503` on `WebauthnRegisterStart`** means attestation is required and the
  FIDO metadata service has no usable snapshot. A server configuration state, not
  a transient failure, and deliberately **not** retried.

The same two rows apply, unchanged, to `WebauthnSetupRegisterFinish` and
`WebauthnSetupRegisterStart` (contract 1.45) — the setup-token pair used at
forced first-login enrolment, documented in
[`Login` has a third outcome](#login-has-a-third-outcome). `400` there means
the account already has a factor: a setup token adds the first one, never a
second, the same rule `MfaSetupEnroll`'s server side enforces.

Worked example: [`examples/webauthn-relying-party`](examples/webauthn-relying-party).

## Account lifecycle and MFA enrolment (CONTRACT.md §25)

§1 locks the *middle* of an account's life — `Login`, `VerifyMfa`, `Refresh`,
`Logout` all assume an account that already exists, is verified, and already has
its second factor. These nine operations are how it gets there.

```go
enrolment, err := client.MfaEnroll(ctx)
renderQR(enrolment.TotpURI)          // Sensitive: pass it, do not stringify it
enabled, err := client.MfaConfirm(ctx, codeTypedByUser)
```

`SecretBase32` and `TotpURI` are both `Sensitive`, and the URI is the one that
matters: it *is* `otpauth://…?secret=…`, so it contains the secret it sits beside.
Wrapping only the secret would have wrapped nothing — the URI is the field that
actually reaches a log, because it is the field you hand to a QR renderer.

### A second factor on a change of one's own account (contract 1.77)

An account that already has a factor must prove it beside the password when it changes its factors or
provider links. Without the proof the answer is `*axiam.SecondFactorRequired` (also an
`*axiam.AuthzError`); the client stays signed in and nothing was spent.

```go
_, err := client.MfaConfirm(ctx, newCode, password)
var second *axiam.SecondFactorRequired
if errors.As(err, &second) {
    _, err = client.MfaConfirmWithProof(ctx, newCode, axiam.ChangeProof{
        CurrentPassword: &password,
        FactorProof:     axiam.TOTPFactorProof(codeOfTheOldApp),
    })
}
```

For a passkey or security key, sign the challenge of `WebauthnStepUpStart` and pass
`WebauthnFactorProof(challenge.StateToken, answer)`. `WebauthnRegisterFinishWithProof` takes a
`ChangeProof` too, `Users().DeleteMFAMethod` and `Users().ResetMFA` take one as a trailing argument,
and the provider-link calls take `LinkProof.WithFactor`. An account without a password of its own sends
`ChangeProof.StepUpToken` instead. An account whose password a directory (LDAP, Active Directory)
holds sends that password as the current password for **every** factor, the first included. None of
these requests is sent again after a `401`.

### Links in mail (§25.4)

A mailed link carries its token in the URL **fragment** (`…?tenant_id=…#token=…`). An application that
serves such a page reads the fragment first and the query (older servers) second, takes `tenant_id`
from the query, and passes both to `VerifyEmail` or `ConfirmPasswordReset`. This SDK parses no such
link, and a Go server never sees a fragment: the page's own script has to hand it over.

### `Login` has a third outcome

`LoginResult` gains `MFASetupRequired` and `SetupToken`. The server has always
been able to answer `403 mfa_setup_required` for an account in a tenant that
requires MFA; it used to reach you as an `*AuthzError`, saying you lacked
permission to log in when what the server said was recoverable.

```go
result, err := client.Login(ctx, email, password)
if result.MFASetupRequired {
    enrolment, _ := client.MfaSetupEnroll(ctx, result.SetupToken)
    renderQR(enrolment.TotpURI)
    _, err = client.MfaSetupConfirm(ctx, result.SetupToken, code)  // completes the login
}
```

Additive here rather than a new type, because `LoginResult` has always been one
struct with flags rather than a discriminated union — so nothing that reads
`MFARequired` today has to change. A genuine authorization refusal is still an
`*AuthzError`: the branch is matched on the body's discriminant, not the `403`
alone.

**As of contract 1.45, TOTP is not the only choice.** `WebauthnSetupRegisterStart`
/ `WebauthnSetupRegisterFinish` enrol a passkey or security key instead, from the
same `SetupToken`:

```go
if result.MFASetupRequired {
    challenge, _ := client.WebauthnSetupRegisterStart(ctx, result.SetupToken)
    responseJSON := yourDeviceChannel(challenge)
    done, err := client.WebauthnSetupRegisterFinish(
        ctx, result.SetupToken, challenge.StateToken, "My security key", responseJSON,
    )  // completes the login, exactly as MfaSetupConfirm does
}
```

Neither call needs — or is allowed to carry — a session: the setup token is the
only credential, and this client's own session cookie or an adopted bearer
credential is never attached to either request, whatever the client is
otherwise configured with (CONTRACT.md §24.1). See
[WebAuthn and passkeys](#webauthn-and-passkeys-contractmd-24) for the ceremony
itself.

### Email verification and password reset

```go
err := client.VerifyEmail(ctx, tokenFromLink, tenantID)
err = client.ResendVerification(ctx, email, tenantID)   // anonymous caller
err = client.ResendOwnVerification(ctx)                 // signed-in caller
err = client.RequestPasswordReset(ctx, axiam.PasswordResetRequest{Email: email})
```

**There are two resends, and picking the wrong one is silent.** Use the second
whenever you have a session.

`ResendVerification` takes an address from an *unauthenticated* caller, so it
returns `nil` whatever happens — unknown address, already verified, over the
daily limit. That constancy is the point: anything else is an oracle for which
addresses have accounts.

`ResendOwnVerification` is for a caller signed in to the account it is asking
about. It takes **no address at all** (the server reads it off your own record,
and a parameter would let a session mail an arbitrary one) and it says what
happened:

```go
switch err := client.ResendOwnVerification(ctx); {
case err == nil:
    // minted and enqueued
case errors.Is(err, axiam.ErrAuthz):
    // 409 — already verified, or the account may not be sent one
case errors.Is(err, axiam.ErrNetwork):
    // 429 — daily limit
default:
    return err
}
```

A profile page that called the *first* one reports success while doing nothing,
which is the bug this pair exists to separate. This SDK does not fall back from
the second to the first on either failure — that would turn both back into a
`nil` error with an extra round-trip. And `nil` means *enqueued*: delivery is
asynchronous and can still fail at the provider.

### Organization-level principals (§5.2)

A completed login also reports whether the account is an **organization-level**
principal — one whose record lives in its organization's reserved tenant, so its
global grants apply in every tenant of that organization:

```go
if result.OrganizationLevel {
    // Acts on any tenant of its organization by sending a different
    // X-Tenant-ID on the next request. No re-login: it already is a
    // principal of every tenant there.
}
```

Check it *before* offering a tenant switch. An ordinary tenant principal is a
principal of exactly one tenant, and changing the header for one of those
produces a `403` — so a UI that offers the switch to everyone has turned a
distinction the server made into a failure the user discovers. `false` against a
server older than contract 1.31, which is the safe reading of absent.

#### Acting on another tenant (§5.2 rule 1, contract 1.51)

`WithActingTenant` (at construction) and `Client.ActingTenant`/`ClearActingTenant`
(on a live client) set `X-Axiam-Tenant`, meaningful only for an
organization-level principal:

```go
client, err := axiam.NewClient(baseURL, "organization", axiam.WithOrgSlug("globex"))
result, err := client.Login(ctx, "root@example.com", password)

acmeClient, err := client.ActingTenant(acmeTenantID) // a NEW *Client
_, _, err = acmeClient.CheckAccess(ctx, "read", "doc-1") // acts on acme
_, _, err = client.CheckAccess(ctx, "read", "doc-1")     // client itself is unchanged
```

- **A new handle, not a mutation.** `ActingTenant` returns a **new** `*Client`
  sharing this one's session (cookie jar, CSRF token, refresh guard, decision
  memo, OIDC caches) but never its acting tenant: two goroutines acting on two
  tenants over one login therefore cannot race each other's header, because
  each holds its own `*Client` and neither writes to the other's field. Run
  with `-race` if you build something like this yourself — the concurrency
  property is exactly what a shared mutable field would break.
- **Gated on what the client knows.** Once `Login`/`VerifyMfa`/`LoginOpaque`/a
  WebAuthn-or-MFA-*setup* completion has reported the principal's reach,
  `ActingTenant` refuses client-side with `*AuthzError` and **zero wire
  calls** unless `OrganizationLevel` was `true`, and refuses a tenant outside
  `ReachableTenantIDs` when present (§5.2.3 rule 4). A client holding no such
  result (a device token, an injected bearer token, a session completed by
  WebAuthn authentication or by an SSO/federation completion, or one that
  has not logged in yet) has nothing to gate on: it sends the header and lets
  the server's `403` answer.
- **A `uuid.UUID` parameter, not a string.** The server silently ignores a
  header value that fails to parse and answers for the caller's own tenant —
  exactly the "reports success about the wrong tenant" failure the contract
  requires an SDK to refuse before any wire call. Go's type system refuses it
  before the program even builds.
- **REST-only.** No gRPC channel built from a `Client` reads any acting-tenant
  metadata; a gRPC call always acts on whatever tenant the bearer token
  itself names.
- **The §17 decision memo is keyed on the acting tenant too**, so a cached
  answer for one tenant is never returned for another within the TTL.

#### Signing one in (§5.2.1)

The reserved tenant has a fixed slug, `organization`, the same in every
deployment — so signing in as an organization-level principal needs no new
surface, only the ordinary constructor:

```go
client, err := axiam.NewClient("https://iam.example.com", "organization",
    axiam.WithOrgSlug("globex"))
result, err := client.Login(ctx, "root@example.com", password)
```

Prefer that form. The server also reads a login body naming *no* tenant as "the
organization's own scope", but §5 rule 2 still requires a tenant on the
`X-Tenant-ID` header of every request after the login, so the client needs one
either way.

What §5.2.1 forbids is the third possibility: an empty-string slug. Nothing can
carry one, so `tenant_slug: ""` resolves nothing — and on
`/auth/opaque/login/start` it fails on the workspace *before* the tenant's
OPAQUE mode is read, so the `404` that means "OPAQUE is not offered here" never
arrives and this SDK has no fallback to take. Sign-in then fails even against a
tenant with OPAQUE disabled. `NewClient` refuses a blank `tenantSlug`,
whitespace included, so one never reaches the wire.

`RequestPasswordReset` returns `nil` **whether or not the address exists**, and
this SDK exposes no way to tell them apart. Any signal distinguishing them —
including one inferred from timing — turns the endpoint into the account
enumeration oracle its uniform response exists to prevent.

Setting the new password takes one extra call on any tenant that might have
OPAQUE enabled, because the client has to build a registration record and cannot
know the parameters before it has a token to ask with:

```go
resetContext, err := client.PasswordResetContext(ctx, token)
// …build an OPAQUE record when resetContext.Opaque is non-nil…
err = client.ConfirmPasswordReset(ctx, axiam.PasswordResetConfirmation{
    Token: token, NewPassword: newPassword, TenantID: tenantID, Opaque: opaque,
})
```

The context discloses no identity, and a `404` covers unknown, expired and
already-consumed without distinguishing them.

Worked example: [`examples/account-lifecycle`](examples/account-lifecycle).

## Pushed authorization requests (CONTRACT.md §26)

PAR (RFC 9126) moves the authorization request off the browser: the client POSTs
`scope`, `redirect_uri`, `state` and the PKCE challenge straight to AXIAM over an
authenticated back channel and puts an opaque `request_uri` in the redirect, so
what travels through the user agent is a random string that cannot be edited into
meaning something else.

Required for a FAPI 2.0 client — `profile: "fapi2"` refuses a registration that
does not set `require_par`.

```go
configuration, _ := client.OidcDiscover(ctx)
request, _ := client.OidcBegin(configuration, axiam.OidcBeginParams{
    RedirectURI: redirectURI, Scope: "openid profile",
})

pushed, err := client.OidcPar(ctx, axiam.OidcParParams{
    Request: request, RedirectURI: redirectURI, Scope: "openid profile",
    Configuration: &configuration,
})
redirect(pushed.AuthorizationURL)

// …on the callback, unchanged by PAR:
tokens, err := client.OidcExchange(ctx, axiam.OidcExchangeParams{
    Code: code, RedirectURI: redirectURI,
    Nonce: pushed.Nonce, CodeVerifier: pushed.CodeVerifier,
})
```

`OidcBegin` still does the computing — there is no second generator for `state`,
`nonce` and PKCE — and `pushed.CodeVerifier` is the one it produced, so there is
exactly one value to keep.

Three things that are easy to get wrong:

1. **The endpoint answers `201`, not `200`.** RFC 9126 §2.2 specifies Created, and
   a success predicate written `== 200` treats every successful push as a failure.
2. **The authorization URL carries exactly `client_id` and `request_uri`.** The
   server *refuses* a request mixing a `request_uri` with inline authorization
   parameters rather than merging them, and re-adding them "for compatibility"
   restores the parameter-confusion attack the refusal prevents.
3. **`RequestURI` is single-use and short-lived.** There is nothing to retry with
   it; the safe recovery is a fresh push. `OidcPar` is correspondingly never
   retried on a `5xx` or a transport failure — it is a POST that creates state.

Worked example: [`examples/par-login`](examples/par-login).

## Native sign-in and `idp_hint` (CONTRACT.md §37, §12.1; contract 1.65)

### Native sign-in with a provider ID token (§37)

An app that uses Google's, Apple's or Facebook's *native* SDK holds an ID token the
provider signed for it, with no redirect to complete. `LoginWithProviderIdToken`
presents it to the token endpoint (`grant_type=urn:axiam:params:oauth:grant-type:provider-id-token`)
and returns the client's ordinary `OidcTokenSet`. It is not token exchange (§15).

```go
// A public client: client_id only, no secret.
client, _ := axiam.NewClient(baseURL, "acme", axiam.WithOidcClientID("mobile-app"))

// 1. A fresh pair per attempt. Give pair.Hashed to the provider's SDK as ITS nonce.
pair := axiam.NativeNonce() // Raw: Sensitive, Hashed: 64 lower-case hex characters
idToken := providerSDKSignIn(pair.Hashed)

// 2. Send AXIAM the RAW nonce — never the hash, never the token's own nonce claim.
tokens, err := client.LoginWithProviderIdToken(ctx, axiam.LoginWithProviderIdTokenParams{
    Provider: "corp-google",          // a provider UUID or its slug; not a kind name unless it is the slug
    IDToken:  axiam.Sensitive(idToken),
    Nonce:    pair.Raw,
    TenantID: tenantUUID,
    Scopes:   []string{"openid", "profile"}, // none by default: no scope, and so no id_token
})
```

Things that are easy to get wrong:

1. **The ID token is single-use across the deployment, so the call is never retried**
   — by the SDK or by you with the same pair. `invalid_grant` is the server's one
   generic answer to every refusal of the provider token and is deliberately not
   refined; recover with a *fresh* provider token and a *fresh* `NativeNonce()`.
   A transport failure after the request left is indeterminate (`*NetworkError`).
   A `429 rate_limit_exceeded` spends nothing; wait `RetryAfter` and you may reuse the pair.
2. **`openid` is not added for you**, unlike `OidcBegin`. Without it the response has no
   ID token; with it, the ID token is validated (§12.4) against the raw nonce.
3. **The ID token and the raw nonce are credentials.** The SDK never logs or keeps
   either, and neither appears in any error; hold the raw nonce only for the length
   of the attempt.
4. `consent_required` has already spent the token; it is an `*OAuthProtocolError` and
   never becomes a browser flow. `AdoptAsCredential` follows `LoginClientCredentials`.

### Choosing the provider — `IdpHint` (§12.1, §26.2 rule 8)

```go
hint := "corp-okta" // a provider UUID, its slug, or a branded kind name such as "google"
request, err := client.OidcBegin(configuration, axiam.OidcBeginParams{
    RedirectURI: redirectURI, IdpHint: &hint, // emitted once as axiam_idp_hint
})
// Under PAR the hint rides the pushed body, never the redirect URL:
pushed, err := client.OidcPar(ctx, axiam.OidcParParams{
    Request: request, RedirectURI: redirectURI, IdpHint: &hint, Configuration: &configuration,
})
```

`IdpHint` is a `*string`: `nil` sends nothing, and an empty or over-256-byte value is
refused before any URL is built or request sent. The value is otherwise sent as given
(an unresolvable hint is ignored by the server); there is no `kc_idp_hint`.

`OidcPar` pushes the `IdpHint` argument when set; when it is nil it pushes the `axiam_idp_hint` the `OidcBegin` URL in `Request` carries (the argument wins when both are set).

## OPAQUE (CONTRACT.md §23)

`LoginOpaque` proves the password to the server without the password — or
anything from which it can be cheaply recovered — ever crossing the wire. The
server stores a **registration record** whose envelope is sealed under a key
the client can only reconstruct by running the password through the server's
oblivious PRF.

```go
result, err := client.LoginOpaque(ctx, "alice", password)
```

It takes the same arguments as `Login` and returns the same `LoginResult`,
MFA branch included, so switching a tenant to OPAQUE needs no change to how the
result is handled. A runnable end-to-end example, including the fallback and
the enrolment call, is in [`examples/opaque-login`](./examples/opaque-login).

### What this buys, and what it does not

OPAQUE closes holes TLS 1.3 does not:

- a TLS-terminating reverse proxy, ingress controller, CDN or service mesh
  sees every plaintext password today; under OPAQUE it sees a blinded group
  element and a MAC;
- an accidental request-body log, a heap dump or a crash reporter can no
  longer capture a plaintext password, because the server never has one;
- **a stolen record database is not offline-crackable on its own.** Recovering
  a password additionally requires the tenant's OPRF seed, which is encrypted
  at rest separately. This is the property SRP could not offer, and the main
  reason AXIAM replaced it.

It does **not** protect against a compromised AXIAM server.

### Modes

`opaque_mode` is an organization baseline a tenant may tighten:

| mode | `/auth/login` | `LoginOpaque` |
|---|---|---|
| `disabled` (default) | works | `*NetworkError` (404) |
| `optional` | works | works, and falls back to `Login` on a failed exchange |
| `required` | `*AuthzError` (`opaque_required`) | works |

- `errors.As(err, &netErr)` from `LoginOpaque` means *this tenant does not
  offer OPAQUE*, a property of the tenant rather than of any user. Fall back to
  `Login`.
- **A failed exchange is handled inside `LoginOpaque`, not by the caller**
  (CONTRACT.md §23.4 rule 7). `login/start` reports the tenant's mode, and that
  alone decides what happens when the client cannot open `KE2` — wrong
  password, unknown identity, or an account with no registration record, which
  are indistinguishable by design. Under `optional`, `LoginOpaque` retries the
  same credentials over `Login` itself and returns that call's result or error;
  under `required`, an unrecognised mode, or a server too old to send the field
  at all, it returns `*AuthError` and never touches `/auth/login`. `KE3` is
  never sent in any of those cases.
- **The caller must still not retry an `*AuthError` over `Login`.** By the time
  one reaches you the fallback has either already happened or been ruled out by
  the tenant's own policy, and `required` refuses `/auth/login` for every
  principal anyway. The example shows the shape.
- `mode` is **not** downgrade protection: a hostile server that wanted the
  plaintext could answer `404` and get the caller's fallback regardless of what
  it puts there. `required` is what closes that, server-side.

### Enrolment

The server cannot build a record — it never sees the plaintext — so one has to
be sent with any request that sets a password:

```go
enrollment, err := client.OpaqueEnrollment(ctx, newPassword)
// send `enrollment` as the request body's `opaque` field
```

One argument, where the SRP verifier this replaces took four. There is no
`identity` — a record binds to a credential identifier the server chooses, so
enrolling against an email can no longer produce something no login can satisfy
— and no group or KDF, because the server names them in its `register/start`
response and this call honours what it names.

It takes a `context.Context` because it performs that round trip: OPAQUE's
envelope is sealed under the server's oblivious PRF, so there is no offline
computation that produces a valid record. The SRP verifier needed no network at
all.

### Cost

`LoginOpaque` runs the tenant's key-stretching function: Argon2id at 19 MiB and
t=2 by default, which is tens to hundreds of milliseconds of CPU and the memory
to go with it. That cost is the point — it is what makes a stolen record
expensive to attack even by someone holding the OPRF seed. Treat the call as
blocking work; it is not something to run per request on a hot path.

### This SDK's one permitted exception, and how it is kept honest

CONTRACT.md §23.1 forbids an SDK from implementing OPAQUE. Every other SDK
binds `crates/axiam-opaque` — compiled, through WebAssembly, or through its C
ABI. Go is the single exception and uses
[`github.com/bytemare/opaque`](https://github.com/bytemare/opaque) natively.

Both halves of the justification are required: a vetted, independently
maintained RFC 9807 implementation exists for Go, **and** binding the C ABI
would force cgo on every consumer, breaking `CGO_ENABLED=0` builds and
cross-compilation. Neither reason alone would be enough.

The risk that creates is that the two implementations disagree, and "both
implement RFC 9807" is not evidence: they must agree on the OPRF, the key
schedule, the envelope, the AKE transcript **and** the key-stretching
parameters, of which only the first four are in the specification. The KSF is
where it would actually break — `opaque-ke` stretches with a 16-byte all-zero
salt and a 64-byte output, and nothing in the RFC says it must.

So it is checked rather than assumed. `opaque_interop_test.go` completes a full
registration and login against the Rust implementation's server half, asserting
the width of every message and that the envelope opens:

```bash
# in a checkout of ilpanich/axiam
cargo build -p axiam-opaque --example interop

# here
AXIAM_INTEROP_HELPER=/path/to/axiam/target/debug/examples/interop     go test -tags interop -run Interop ./...
```

CI runs it on every pull request. If it ever fails, one side moved — find out
which, rather than loosening the test.

### Zeroization

The `password` argument is a Go `string` and therefore **cannot** be
overwritten: strings are immutable and the runtime may have copied it before
this SDK ever saw it. If that matters to your threat model, keep the plaintext
in a `[]byte` you control for as long as you can and accept that the final
conversion is outside this SDK's reach. The protocol's own intermediates are
`bytemare/opaque`'s responsibility.

`OpaqueAvailable` always reports `true` here, because the Go SDK compiles the
implementation in. It is in the API because §23.2 puts it in every SDK's
vocabulary, and in the SDKs that load a native library or a WebAssembly module
it genuinely answers `false` when that artifact is absent.

## Management API (§27)

216 administrative operations across 30 namespaces, reached as
`client.<Namespace>().<Operation>(ctx, ...)`. Acquiring a handle performs no I/O,
so there is nothing to cache and nothing to close:

```go
page, err := client.Users().List(ctx, axiam.Limited(50))
fmt.Println(page.Total)           // the whole set, not this page
everyone, err := client.Users().ListAll(ctx, axiam.Limited(100))
found, err := client.Users().List(ctx, axiam.Matching(50, "ada"))

user, err := client.Users().Create(ctx, axiam.CreateUserRequest{
    Username: "alice",
    Email:    "alice@example.test",
    Password: axiam.Sensitive(password),
})

// A sparse update sends exactly the fields you set — `ptr` is what
// distinguishes "not mentioned" from "set to the zero value".
_, err = client.Users().Update(ctx, user.ID, axiam.UpdateUserRequest{
    Email: ptr("new@example.test"),
})
```

### What the surface guarantees

| Rule | What it means here |
|------|--------------------|
| §27.2 | Namespaced, not flat. Nineteen namespaces have a `List` and nineteen a `Get`; flattening 216 operations onto `*Client` would bury the eight §1 methods most callers want. |
| §27.4 rule 1 | No session, no wire call — `Login` first, or an `*AuthError` before anything is sent. |
| §27.4 rule 3 | `{org_id}` and `{tenant_id}` default from the client. `.InOrg(...)` / `.ForTenant(...)` override them and return a *new* handle. |
| §27.4 rule 4 | `Page.Total` is the whole set. `ListAll` walks it, and stops on an empty page even if `Total` disagrees. Bare-array reads such as `Scopes().List` return a slice, not a page. `PageRequest.Search` filters **server-side**, before `Offset`/`Limit`, and `ListAll` carries the term across the whole walk. |
| §27.11 | `Tenant.Kind`, `MtlsTrustAnchorResponse.TrustedAnchors` and `Certificate.BoundServiceAccountID` are optional, and each `nil` means something specific — see below. Enum types are plain `string`, so an unrecognised value decodes rather than failing the response. |
| §27.4 rule 5 | A sparse update body sends **only** the fields you set — every optional field is a pointer with `omitempty`, and a list is a slice with `omitzero`, so `nil` is absent and a non-nil empty slice is sent as `[]` (how a sparse update clears a list). A replacement body (thirteen operations are replacements) has a `New…` constructor taking every required field. The few members where `null` is not absent (`UpdateDirectoryConfig.GroupBaseDn` / `GroupFilter`, `SAMLIdpInfo.ActiveCredentialID` / `NextCredentialID`, and the ten nullable members of `UpdateFederationConfigRequest`) are `Nullable[T]`: absent, `NullOf[T]()` or `ValueOf(v)`. |
| §27.4 rule 7 | 404 → `*NotFoundError`, 409 → `*ConflictError` (both match `ErrAuthz`), 400/422 → `*ValidationError` with per-field detail (matches `ErrNetwork`). |
| §27.4 rule 8 | Only `GET` is retried. No write is replayed, including the ones that look idempotent. |
| §27.5 | One-time secrets come back as `Sensitive` — redacted from every fmt verb, log line and JSON rendering. |

**`Search` is on the page request, and the server does the filtering.**

```go
page, err := client.Users().List(ctx, axiam.Matching(50, "ada"))
all, err := client.Users().ListAll(ctx, axiam.Matching(200, "ada"))
```

It is matched case-insensitively against the identifying fields of whatever is
being listed — a name or username, plus the record id, so a UUID out of a log
line pastes in as-is. Three consequences worth knowing:

- **`Total` counts matches, not rows**, because the filter is applied before
  `Offset`/`Limit`. That is what lets a pager built on it show a page count
  belonging to the result set it is paging. Filtering the slice yourself after
  the fetch gives you neither.
- **`ListAll` carries the term across the whole walk**, so it returns the
  matches and not the matches followed by the unfiltered tail.
- **A blank term is no term.** `Search: ""` and `Search: "   "` send no `search`
  parameter at all, so a box that fires on every keystroke does not ask a
  different question once it has been cleared. The server also caps the term's
  length; this SDK does not copy that cap, because a client-side truncation the
  server would not have made is a silently different query.

**Three model fields arrived with contract 1.31 (§27.11), and each `nil` means
something specific.** `Tenant.Kind` is `nil` on a row written before organization
scope existed — read it as `standard`. `MtlsTrustAnchorResponse.TrustedAnchors`
is `nil` when nothing was reloaded, which is *not* zero: "the listener trusts no
CAs" and "there was no listener to ask" are different states, and only one is a
problem. `RestartRequired` can be `true` beside a number (another listener could
not be reloaded), so do not derive one from the other; `Message` explains. `Certificate.BoundServiceAccountID` is resolved by
`Certificates().List` and `nil` on `Get`; the SDK does not issue a second
request to fill it in.

**Enum types are open.** Each generated enum is a `type X string` with named
constants, so a value this SDK's copy of the spec does not list still decodes,
round-trips and compares. The constant block reads like an exhaustive set and is
not one — a `switch` over it needs a `default` arm, because the next `Kind` or
`Status` the server adds will arrive as itself.

Every `{..._id}` on this surface is a `uuid.UUID`, so §27.9's "a non-UUID
identifier fails client-side with zero wire calls" is the type system's job here
rather than a runtime check: a slug does not compile.

### Directory, SAML, SSF and SCIM targets (§29 – §32)

Four namespaces of contract 1.54 – 1.57, generated like the rest, with the
contract's call-site warnings in each method's doc comment. Three things they add:

**The attribute that identifies a directory account must be one users cannot
write** (§30.3 rule 11). `UserAttributeMap.ExternalID` binds an account to its
directory entry, so keep the default the directory assigns (`entryUUID`,
`objectGUID`) unless you know that users cannot edit the attribute you name on
their own entry.

**Write-only secrets, and the URL they are bound to.** `SetDirectoryConfig.BindSecret`,
`SCIMTargetInput.Credential` and `SsfStreamInput.AuthorizationHeader` are
`*Sensitive`; no response type has a member for them, and the SDK keeps no copy.
Absent keeps the stored secret — **except** on a write that moves the connection
(`URL`, `StartTLS`, `BindDn` or `TrustAnchorsPEM` of a directory; `BaseURL`,
`Auth.TokenURL` or `Auth.Type` of a SCIM target; `EndpointURL` to another origin
of a push stream), which the server refuses with `400` unless the secret is sent
again. The `ToInput()` helpers turn a read into the replacement body with every
member carried over and the secret absent:

```go
cfg, err := client.Directory().Get(ctx)
body := cfg.ToInput()                    // BindSecret absent: kept…
body.URL = "ldaps://dc2.corp.example"    // …unless the connection moves:
secret := axiam.Sensitive(bindPassword)
body.BindSecret = &secret                // then it must be sent again
_, err = client.Directory().Set(ctx, body)

// A sparse update: nil is not sent; NullOf clears; ValueOf sets.
_, err = client.Directory().Update(ctx, axiam.UpdateDirectoryConfig{
    Enabled:     ptr(false),
    GroupFilter: axiam.NullOf[string](), // {"enabled":false,"group_filter":null}
})

target, err := client.SCIMTargets().Get(ctx, targetID)
in := target.ToInput()                   // Credential absent: kept
in.Enabled = ptr(false)                  // ExpectedUpdatedAt = the read's UpdatedAt:
_, err = client.SCIMTargets().Update(ctx, targetID, in) // 409 if written since — reload, retry

stream, err := client.Ssf().GetStream(ctx, streamID)
sin := stream.ToInput()                  // AuthorizationHeader absent: kept
sin.Description = ptr("billing RP")
_, err = client.Ssf().UpdateStream(ctx, streamID, sin)
```

**Federation configurations: an explicit `null` clears (contract 1.60, §27.15 note 8).**
`Federation().UpdateConfig` is sparse, and its ten nullable members — `MetadataURL`,
`IdpSigningCertPEM`, `IdpMetadataSigningCertPEM`, `ProviderSlug`, the three OAuth2
endpoints, `AppleTeamID`, `AppleKeyID`, `ButtonIcon` — are `Nullable[string]`: absent leaves
the stored value, `NullOf[string]()` clears it, `ValueOf(v)` sets it. The server still holds
a `null` to its rules (an OAuth2 configuration's endpoints cannot be cleared; the two Apple
ids clear together). `AllowSha1Signatures` and `IdpMetadataSigningCertPEM` are SAML-only and
sent only when you set them:

```go
_, err = client.Federation().UpdateConfig(ctx, configID, axiam.UpdateFederationConfigRequest{
    IdpMetadataSigningCertPEM: axiam.NullOf[string](), // {"idp_metadata_signing_cert_pem":null}
})
```

A notification rule's `WindowMinutes` (1 – 1440, the server's default 15) is sent as you
give it and never clamped: a value out of range is the server's `400`.

**A SAML metadata parse is a draft.** `ParseSpMetadata` stores nothing; review the
draft and pass its `ServiceProvider` to `CreateServiceProvider`. Exactly one of
the URL and the document is sent — build the body with one of the two
constructors; both or neither is a local `*ValidationError` with no request:

```go
draft, err := client.SAML().ParseSpMetadata(ctx,
    axiam.ParseSAMLSpMetadataFromURL("https://payroll.example/saml/metadata"))
for _, w := range draft.Warnings {
    log.Println("review:", w)
}
sp, err := client.SAML().CreateServiceProvider(ctx, draft.ServiceProvider)

idp, err := client.SAML().GetIdp(ctx)   // read on every call, never cached
if idp.NextCredentialID.IsNull() { /* the next slot is empty */ }
```

**Open values.** An unknown enum value (a SAML binding, a SCIM deprovision policy,
an SSF status or event-type URI) decodes as itself; the contract forbids sending
one back, so replace it before writing a read back. An unknown SCIM `auth.type` /
`scope.type` decodes too, renders for a log line (`json.Marshal` of the response
never fails), and is refused locally, before any request, if you try to send it
(contract 1.59 §34.2 P12.2).

### Declarative management (§27.6 / §27.7)

Describe the shape a tenant should have, then reconcile it. `Plan` reads only;
`Apply` stops at the first failure and reports every step, including the ones it
did not attempt — these are independent HTTP endpoints and nothing spans them, so
there is deliberately no rollback.

```go
shape, err := axiam.NewManifest().
    Resource("docs", "documents", "collection").
    Scope("docs", "draft", "draft", "Unpublished drafts").
    Permission("read", "document:read", "Read a document").
    Role("editor", "Editor", "Edits documents").
    Grant("editor", "read", "", "draft").
    Build()

plan, err := client.Manifest().Plan(ctx, shape)
if !plan.IsConverged() {
    report, err := client.Manifest().Apply(ctx, shape)
}
```

`Build` validates at the point of declaration, so a dangling key, a duplicate, or
a cycle in the resource parents fails where the manifest is *written* rather than
on the first plan against a live tenant. Plain `ManagementManifest` struct
literals work identically and are validated by `Plan`.

**Role grants have drift** (§27.6.1 item 5). `Plan` compares the `Effect` and the
`Scopes` (as a set) that a `GrantSpec` states with what the role holds, and a
difference is one `Update`, applied as revoke, then grant. An empty `Effect` and a
`nil` `Scopes` state nothing, and the new grant carries the held value; an empty,
non-nil `Scopes` states the whole resource. Between the two calls the role holds
neither grant. If the grant fails, `StepOutcome.RoleHoldsNeitherGrant` is set and
`Apply` stops; the next run plans the grant again. **Losing a `deny` this way widens
access until it is granted again.**

#### `network` (§27.6.2, contract 1.62)

```go
shape := axiam.ManagementManifest{Network: axiam.NetworkSpec{
    Policy: &axiam.NetworkPolicySpec{SessionTimeoutMaxSecs: 1800},
    Segments: []axiam.NetworkSegmentSpec{{
        Key: "iot", Site: "default", Kind: axiam.NetworkSegmentKindAccess, Name: "iot",
        VlanID: 20, Rank: axiam.ValueOf(10), FilterIDs: []string{"iot-acl"},
    }},
    Profiles: []axiam.NetworkProfileSpec{{
        Segment: "iot", SessionTimeoutSecs: 900, FilterID: axiam.ValueOf("iot-acl"),
    }},
}}
```

A segment is keyed by `Site` + `Kind` + `Name` (the wire spelling; `zones` is a
server-side path segment and appears nowhere), a profile by its segment, and the
policy is a singleton. They are planned policy, then segments, then profiles, after
everything above, and a manifest with no `Network` section makes no network request.
Every write is the version-conditional create or replace of §36, built from the read
(unstated members are carried, a member stated as `NullOf` is left out) and sent once;
a profile's `segment_version` is the response of the segment write that came before it
in the same `Apply`. `FilterIDs` compare as a set (a reorder is `NoChange`; a name
listed twice in one segment is refused before any request); a `SessionTimeoutSecs`
above the cap differs from the read, so `Plan` shows an `Update` and the server
refuses it with `403`, which fails the step and stops `Apply`. A `409` fails its step
and `StepOutcome.ReasonCode` says which. The namespace is human-only: a service
account's token meets `401`. **This SDK's manifest has no pruning in any namespace**
(it deletes no object, ever), so there is no way to prune `network`.

Certificates, CA certificates, PGP keys and SCIM tokens are deliberately absent
from the manifest: they mint one-time secrets, and "ensure a certificate exists"
either re-mints one on every run or silently accepts drift. `webhooks` is named
by the contract and left unspecified there too; this SDK does not implement it
— no consumer has asked, and its secret is caller-supplied rather than minted,
so nothing about §27.5 forces the choice either way.

#### `resources[].metadata`, two-shape role bindings, service accounts (§27.6.1, contract 1.51)

```go
shape, err := axiam.NewManifest().
    Resource("docs", "documents", "collection").
    ResourceMetadata("docs", map[string]any{"owner": "platform-team"}).
    Role("editor", "Editor", "Edits documents").
    Group("staff", "Staff", "Everyone", "editor"). // plain binding, unchanged
    User("alice", "alice", "alice@example.test", axiam.Sensitive(pw)).
    UserRole("alice", axiam.NonInheritedRole("editor", "docs")). // resource-scoped, "here only"
    ServiceAccount("fleet", "device-fleet", "IoT telemetry publishers").
    ServiceAccountRole("fleet", axiam.RoleKey("editor")). // plain binding on a service account
    Build()
```

- **`ResourceSpec.Metadata` / `ManifestBuilder.ResourceMetadata`** — `nil`
  means **unstated**: `Apply` leaves the server's metadata untouched, exactly
  like every other omitted field. A non-nil value, including the explicitly
  empty `map[string]any{}`, is **stated**: sent on Create, and on Update when
  it drifts. Drift is whole-object JSON equality, never a key-by-key merge.
- **`RoleBinding`** is one `roles[]` entry of a `GroupSpec`, `UserSpec` or
  `ServiceAccountSpec`. Three shapes: `axiam.RoleKey(key)` (plain — no
  resource, today's meaning, what `.Group`/`.AssignRole` still build
  internally so existing calls keep compiling), `axiam.ScopedRole(role,
  resource)` (resource-scoped, inheriting) and `axiam.NonInheritedRole(role,
  resource)` ("here only" — server T22.11's non-inheritable assignment). A
  subject may hold one role on several scopes, tenant-wide being one of them;
  the same role and scope twice is refused before any request, as is a global
  role bound with `NonInheritedRole` (a global role has no resource to stop at).
- **One role on several scopes (contract 1.75).** For each subject and role the
  manifest names, the scopes listed are **the complete list**:

  ```go
  UserRole("alice", axiam.ScopedRole("editor", "docs")).
  UserRole("alice", axiam.ScopedRole("editor", "archive")).
  ```

  A listed scope not held is a `Create`; a changed `NoInherit` on a held one is
  an `Update` (unassign, then assign; a failed assign restores the previous one
  and the report says whether that worked. If the process ends between the two calls, the subject holds neither until the next `apply`; losing a role that carries a `deny` grant widens access meanwhile.
  `Plan` and `Apply` of one `*axiam.Client` wait for each other, until the
  context ends; another client or process is not held back.
  After a rebind whose assign and restore both failed, run `Plan` and look before
  running `Apply` again. A restore refused as `409` does not say whether the subject
  holds the role: it is not known, and `Plan` shows what is there.
  Cancelling `Apply`'s context does not stop the pair: an unassign already sent is
  not aborted, and the previous binding is restored after its answer, each request
  bounded by the request timeout. `Close`, a logout and a new sign-in
  **do** end it, and what is left of it is refused locally: an application that
  wants to close or sign out waits for `Apply` first.); **a held scope not listed is a
  `Remove`** (`ChangeRemove`, `StatusRemoved`). So `Apply` removes assignments a
  manifest does not list for a role it names, including ones made by hand:
  **run `Plan` first**. A role the subject's list does not name is left alone,
  and a subject with no roles loses nothing. Moving a role assigns the new scope
  **before** removing the old one; a refused assign changes nothing, and a
  failed removal stops with the old assignment still there (run `Apply` again).
  AXIAM's own `404` on an unassign (`error` is `not_found`) means the assignment
  is already gone: `Apply` counts it as removed. Any other `404`, a gateway's for
  example, fails the step (a direct `UnassignFrom*` call still returns
  `*NotFoundError`).
  A new assignment carries the `tenant_scope` the subject's other assignments of
  that role share; if they differ, `Plan` returns a `*ValidationError` naming
  the subject and role. One for a subject that does not hold the role at all
  sends none, which in an organization's scope reaches every tenant.
  **Moving a role or giving it a second scope needs AXIAM
  1.8.0 or later**: an older one answers `409`, `Apply` stops with
  nothing changed, and every further `Apply` fails at the same step.
- **`ServiceAccountSpec` / `ManifestBuilder.ServiceAccount`+`ServiceAccountRole`**
  — reconciled by `Name`, which the server does **not** enforce unique:
  `Plan` fails before any write when more than one existing account matches.
  A `Create`'s outcome carries the one-time `client_secret`:

  ```go
  report, err := client.Manifest().Apply(ctx, shape)
  for _, created := range report.CreatedServiceAccounts() {
      // created.ClientID, created.ClientSecret.Expose() — store NOW, shown once
  }
  ```

  kept even when a later action of the same `Apply` fails. `Apply` never
  calls `RotateSecret` to reconcile anything — a re-run is `NoChange`.

### Regenerating the surface

```bash
go run ./internal/cmd/genmanagement          # rewrite the generated files
go run ./internal/cmd/genmanagement -check   # what CI runs; fails on drift
```

The generator reads `management-registry.json` and `openapi.json` — both vendored
from `ilpanich/axiam` — and formats its output with `go/format`, so it needs no
toolchain beyond Go itself. Do not edit `management_models.go`,
`management_api.go`, `management_<namespace>.go` or
`management_surface_generated_test.go` by hand.

### The two exports

Both return the body exactly as received. It is personal or audit data: store it, do not log it.

```go
// The link works once and the call is never retried: keep the bytes, and
// request a new export if the answer was lost.
personal, err := client.Privacy().DownloadExport(ctx, token)

// The whole trail is held in memory. For a very large one, send
// POST /api/v1/organizations/{org_id}/tenants/{tenant_id}/audit-export
// yourself and stream the answer.
trail, err := client.Tenants().ExportAudit(ctx, tenantID)
```

The request timeout (30s by default) covers the transfer: a large export can need a longer
one, set with `axiam.WithTimeout`.

## MCP resource-server helpers (CONTRACT.md §28)

The resource-server half of the Model Context Protocol authorization
handshake (RFC 9728): publish the protected-resource metadata document that
tells an MCP client which authorization server guards this resource, and
emit the `WWW-Authenticate` challenge that starts its discovery. AXIAM is the
authorization server and implements none of this — §28 is entirely the *MCP
server's* side, and this SDK's own `Middleware`/`RequireAccess`/`RequireAuth`
guards are what plays that role.

**Nothing here is a source of truth about a token.** The document is a claim
this resource server publishes about itself; the challenge is a hint given to
a caller that already failed. Whether a request is authorized stays §10.1's
and §11's decision, unchanged and unreachable from here — §28 is additive on
top of both and changes neither.

Three operations, all pure local computation (no network I/O, so §16's retry
policy and §9's single-flight refresh guard do not apply):

```go
metadata, err := axiam.ProtectedResourceMetadata(axiam.ProtectedResourceMetadataOptions{
    Resource:             "https://mcp.example.com/mcp",
    AuthorizationServers: []string{"https://axiam.example.com"},
    ScopesSupported:      []string{"mcp:read", "mcp:tools"},
})

mux := http.NewServeMux()
middleware.ServeProtectedResourceMetadata(mux, metadata) // GET /.well-known/oauth-protected-resource/mcp

verifier, err := axiam.NewJWKSVerifier(ctx, baseURL, nil)
guarded := middleware.Middleware(verifier, tenantID,
    middleware.WithExpectedAudience(metadata.Document.Resource), // §10.1 rule 6 — §28 adds no second audience option
    middleware.WithResourceMetadataURL(metadata.MetadataURL),    // turns §28 on for this guard
)(mux)
```

That one option, `WithResourceMetadataURL`, is what turns §28 on. **Unset —
the default — every guard's behaviour is byte-for-byte identical to what it
was before §28 existed**: no `WWW-Authenticate` on any response, no status
changed, no path exempted. Once set, `WithExpectedAudience` on the *same*
`Middleware` call becomes mandatory, with exactly one value —
`Middleware` panics at construction, naming both options, if it is not (CONTRACT.md §28.5 rule 2). A resource
server that publishes "tokens for me carry this `aud`" and then does not
check `aud` is opened by a token minted for a different resource server, so
this is refused rather than merely discouraged.

`middleware.WithRequireResourceMetadataURL` (named distinctly, mirroring
`WithLogger`/`WithRequireLogger`) turns the same behaviour on for
`RequireAccess` and `RequireAuth`, whichever of them the §10 guard is not
already covering:

```go
mux.Handle("GET /tool", middleware.RequireAccess(
    client, "mcp:invoke", middleware.StaticResource("d0c00000-0000-4000-8000-0000000000a1"),
    middleware.WithScope("mcp:tools"),
    middleware.WithRequireResourceMetadataURL(metadata.MetadataURL),
)(toolHandler))
```

A `no_grant` denial on a route that named a scope — and *only* that
denial — gains an `insufficient_scope` challenge naming the scope verbatim;
the JSON body stays exactly `{"error": "authorization_denied", ...}`.
`denied_by_rule`, an absent or unrecognised `reason_code`, and a denial with
no `scope` argument all carry no header, matching §11 rule 9's existing
`no_grant`/`denied_by_rule` distinction. Where a route also carries a §20.3
`WithUmaChallenge`, the UMA ticket wins and exactly one `WWW-Authenticate`
value is ever emitted.

The challenge never says *why*: expired, wrong tenant, wrong audience, bad
signature, an unsatisfiable `cnf`, a revoked `sid` are all `invalid_token`,
indistinguishably — `BearerChallenge` never accepts an `error_description`
from a guard's own 401, and every rejected value (a `"` , a `\`, a control
character, non-ASCII) is refused rather than escaped, so a challenge is never
built from anything that needed adjusting.

```go
challenge, err := axiam.BearerChallenge(axiam.BearerChallengeOptions{
    ResourceMetadataURL: metadata.MetadataURL,
    Error:               axiam.BearerChallengeErrorInsufficientScope,
    Scope:               "mcp:tools",
})
// `Bearer error="insufficient_scope", scope="mcp:tools", resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp"`
```

`ProtectedResourceMetadata` validates and refuses rather than repairs:
`Resource` must be an absolute URI with no query and no fragment, `https`
except on `127.0.0.1`/`[::1]`/`localhost`; `AuthorizationServers` needs at
least one entry, each the issuer verbatim (never tenant-qualified with a
query); `ScopesSupported` is order-preserved and omitted from the document
entirely when empty — never emitted as an empty list, which would assert
this resource server understands no scopes.

**Two Go-specific notes, both reported on this port's pull request as T9b
divergences:**

- **`RequireRole` cannot take the option; `RequireRoleWith` does.** Its
  existing signature, `RequireRole(roles ...string)`, already spends its one
  allowed variadic parameter on `roles` — Go permits at most one per
  function, and it must be last — so there is no room for an
  `opts ...RequireOption` without breaking every existing
  `RequireRole(roles...)` call site. `RequireRoleWith(roles []string, opts ...RequireOption)`
  takes the roles as a slice instead, which frees the variadic, and
  `RequireRole` now delegates to it with no options:

  ```go
  mux.Handle("/admin", middleware.RequireRoleWith(
      []string{"admin"},
      middleware.WithRequireResourceMetadataURL(metadata.MetadataURL),
  )(adminHandler))
  ```

  A role denial's 403 is still never eligible for a challenge (§28.5 rule 5
  reserves that for a `RequireAccess` `no_grant` denial). What
  `RequireRoleWith` adds is the challenge on `RequireRole`'s own
  missing-identity 401 — the same `authentication_failed` 401 §28.5 rule 4
  names, with the vector picked from the request exactly as `RequireAuth`
  picks it. This port originally left it as a declared gap; the T9d cross-SDK
  review (CONTRACT.md §28.11 row R-9) closed it, because rule 4 names §11's
  401 without qualifying which helper emits it, and an additive companion
  constructor breaks no call site.
- §28.5 rule 8 makes exposing `BearerChallenge` to a gRPC guard's
  `UNAUTHENTICATED` mapping optional, and forbids an AMQP equivalent
  outright ("there is no client waiting on a response to re-authorize
  with"). Neither is wired here: `grpc/` in this SDK is exclusively an
  outbound client for AXIAM's own gRPC APIs (authorization checks, user
  info), with no server-side interceptor that verifies inbound requests —
  there is no `UNAUTHENTICATED` status this SDK itself emits to attach
  anything to. `amqp/`'s reactor protocol is HMAC-signed, not bearer-token
  guarded, matching the contract's own "no equivalent" for that transport.

## RFC 7592 client configuration (§28.12)

A client that registered itself through `POST /oauth2/register` holds a
`registration_client_uri` and a `registration_access_token`; with them it reads,
replaces and deletes **its own** registration:

```go
token := axiam.Sensitive(storedRegistrationToken)
reg, err := client.ReadClientRegistration(ctx, registrationClientURI, token)
if err != nil {
    return err
}
reg.ClientName = ptr("Agent v2")    // change what you mean to change …
updated, err := client.UpdateClientRegistration(ctx, registrationClientURI, token, reg)
if err != nil {
    return err
}
persist(updated.RegistrationAccessToken) // … and persist the ROTATED token first
```

- **Same origin only.** The URI is used verbatim (query kept) and only at the
  client's own scheme, host and port — `http` only against an `http` loopback base
  URL. Anything else is a local `*ValidationError`, before any request.
- **Not the SDK's session.** The token travels as `Authorization: Bearer` on a bare
  transport (no cookie jar, no redirects, no SDK access token), and a `401` never
  triggers a refresh. A body carrying `error` is an `*OAuthProtocolError` at any
  status (`invalid_token`, `invalid_client_metadata`, …).
- **An update is a full replacement.** A member the metadata omits is deleted
  server-side, so start from the read: `ClientRegistration.Extra` carries every
  member this type does not name (the CIBA `backchannel_*` members, say). The SDK
  never sends the five server-stated members.
- **Neither write is retried**; the read follows §16 except on a `4xx` other than
  `408`/`429`.

## SSF receiver (§32.7)

For a relying party that **receives** AXIAM's CAEP / RISC Security Event Tokens —
a different audience from the `client.Ssf()` management namespace:

```go
receiver, err := axiam.NewSsfReceiver(client, axiam.SsfReceiverConfig{
    Issuer:   "https://iam.example.com/t/" + tenantID,
    Audience: "https://rp.example.com",
    JWKSURI:  "https://iam.example.com/oauth2/jwks", // or DiscoveryURL
    AccessTokenProvider: func(ctx context.Context) (axiam.Sensitive, error) {
        set, err := client.LoginClientCredentials(ctx, axiam.LoginClientCredentialsParams{
            Scope: "ssf.manage", TenantID: tenantID})
        return set.AccessToken, err
    },
})

// Push (RFC 8935). Check the stream's Authorization header FIRST, so that an
// unknown sender costs no key fetch; then verify, and answer a refusal with its
// RFC 8935 code.
if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte(pushAuthorization)) != 1 {
    w.WriteHeader(http.StatusUnauthorized)
    return
}
event, err := receiver.VerifySet(r.Context(), string(body))
if reason, refused := axiam.SetFailureReasonOf(err); refused {
    w.WriteHeader(http.StatusBadRequest)
    _ = json.NewEncoder(w).Encode(axiam.NewSetErr(reason))
    return
}
if err != nil { // the JWKS could not be fetched: no verdict, let AXIAM retry
    w.WriteHeader(http.StatusServiceUnavailable)
    return
}
handle(event)

// Poll (RFC 8936): acknowledge what you processed, refuse the rest.
result, err := receiver.Poll(ctx, streamID, axiam.SsfPollOptions{Ack: processed, SetErrs: refusedLastTime})
for _, ev := range result.Events {
    handle(ev) // ev.EventType == axiam.SsfEventTypeSessionRevoked, …
}
for _, r := range result.Refused {
    if r.Reason == axiam.SetFailureReplayed {
        nextAck = append(nextAck, r.Jti) // accepted earlier: acknowledge, don't report (§34.2 P2)
        continue
    }
    nextSetErrs[r.Jti] = axiam.NewSetErr(r.Reason)
}
```

`VerifySet` checks, in order and refusing at the first failure: three base64url
parts and JSON objects (`malformed`), `typ` `secevent+jwt` (`invalid_type`), `alg`
exactly `EdDSA` or `ES384`, the `kid` in the configured JWKS — one refetch on a miss, at most
once a minute — and the signature under that key, whose type fixes the algorithm (`invalid_key`), `iss` (`invalid_issuer`),
`aud` (`invalid_audience`), no `exp` / `sub`, an `iat` within the replay window and at most
300 s ahead, and exactly one event
(`invalid_request`), then the `jti` against a replay store (`replayed`; seven days
by default and at least, in memory unless you plug in a shared `SsfReplayStore`).

**Run a persistent, shared replay store in production.** The default store is forgotten on
restart and is not shared between instances: a restarted receiver accepts again any SET it had
seen that is still inside the window, and each replica accepts it once. A store is asked to hold
a `jti` for the replay window plus ten minutes. Keep the receiver's clock synchronised (NTP):
`iat` is compared with it.
A JWKS that cannot be fetched is a `*NetworkError`, not a verdict. The key set is
cached for 300 s after the fetch that filled it (§34.2 P6 bounds it at ten minutes),
and the next SET after that fetches again. The once-a-minute limit counts the
unknown-`kid` refetch and every **failed** fill or refresh — never a successful one — so
a JWKS outage costs one fetch a minute: inside the minute after a failed fetch no fetch
is made and the SET gets no verdict (a `*NetworkError`).

**Cancelling a push or a poll is not a failed fetch.** Key fetches run one at a time,
with a timeout of their own (10 s), and SETs that need the same one share it. Cancelling
`VerifySet` or `Poll` ends only that caller's wait: the fetch goes on and does not count
towards the once-a-minute limit. `Poll` records no `jti` before every SET of the batch
has its keys, so a cancelled one drops no event.

**A replay store that cannot answer gives no verdict.** `SsfReplayStore.CheckAndRecord`
returns `(bool, error)`: new, already seen, or — an `error` — cannot answer (a shared
cache that is down, a timeout). Such a SET is neither refused nor accepted
(§32.7 step 9, contract 1.60 §34.2 P4): `VerifySet` returns a `*NetworkError` that
carries no `SetFailureReason` (answer a push endpoint with a `5xx`, so the transmitter
retries) and `Poll` leaves the SET **unjudged** — in neither `Events` nor `Refused`, its
`jti` not recorded, listed in `SsfPollResult.Unjudged` — so you acknowledge nothing
for it and the transmitter offers it again. Contract 1.59's "return `false` when you
cannot answer" is withdrawn: it turned an outage into a `replayed` refusal that a
caller then acknowledges, losing an event that was never processed. This is a
**breaking** change to the interface. The default `MemorySsfReplayStore` never fails,
is bounded in time (the window) but unbounded in count; a receiver with heavy
traffic or several instances plugs in a shared store. A store that returns one of this
SDK's own §2 errors has it passed through unchanged; any other failure is wrapped. A
`Poll` that returns normally leaving SETs unjudged emits an `SsfUnjudgedEvent` (§19.1
`ssf_unjudged`: the count and the category, never a `jti`) to a telemetry hook — the
outage is otherwise visible only in `Unjudged`.

**`Poll` acknowledges nothing on your behalf.** It judges the whole batch before it
records any `jti`, so a JWKS fetch that fails mid-batch aborts the poll having
recorded nothing, and the transmitter offers every SET again (§34.2 P1). A SET it
returned is recorded; if you neither acknowledge nor refuse it, the transmitter
re-offers it and it then reads as `replayed` — acknowledge a `replayed` SET rather
than reporting it in `SetErrs`, since this receiver accepted it earlier (§34.2 P2). `PushErrorCode` answers `malformed`, `invalid_type` and
`replayed` as `invalid_request`, the RFC 8935 code (the other four are RFC 8935's
own).

## Versioning

Releases are tagged `vX.Y.Z`. From 1.0.0 the module is stable and follows
[semantic versioning](https://semver.org/): a breaking change to the exported API
takes a new major version (and, under Go's module rules, a `/v2` import path).

**What a minor release may carry.** A contract record may add a member or widen a
type with a minor bump: a new field on a model, a type that now admits more, a
request member that was typed and is now a plain string (as `UserID` became in
1.1.0, recorded in the change log as source-breaking for literal construction).
A *removal* — of an operation, a member or a type — waits for 2.0.0. Pushing a release tag triggers the module-publish CI
job, which verifies the tag was cut from `main` and asks proxy.golang.org to
fetch it; pull-request events never trigger publish.

There is no registry upload step — for Go, the git tag *is* the release, and
`go get` resolves it through the module proxy. API docs appear automatically on
pkg.go.dev once the proxy has seen the tag.

## Client quality-of-life (CONTRACT.md §16–§19)

### Retry policy (§16)

Read-only authorization checks — `CheckAccess`, `Can`, `CheckAccessAs`, `CheckAccessDecision`,
`BatchCheck` — retry transient failures under the contract's normative table: **3 attempts**
(1 initial + 2 retries), 200 ms base, 5 s cap, **full jitter** (uniform over `[0, backoff]`),
and `Retry-After` honored as a **floor**.

> **This changed in D5.** The previous policy used a 100 ms base, `backoff *= 2` with **no cap
> and no jitter**, and ignored `Retry-After` entirely. Uncapped, the wait was bounded by
> nothing but the attempt count; unjittered, every client that saw the same outage retried at
> the same instant — the thundering herd the backoff is supposed to prevent.

Only failures that could plausibly succeed on a second attempt are retried: transport errors,
`408`, `429`, `5xx`. A `401` or `403` is an answer, not a transport failure, and surfaces after
exactly one attempt. Nothing that changes server state is ever retried. A cancelled context
wins over a pending backoff.

```go
// Turn it off if you own your own retry layer — you know your deadline, this SDK doesn't.
client, err := axiam.NewClient(baseURL, "acme", axiam.WithRetryDisabled())
```

There is deliberately no option for the attempt cap, base delay or delay cap: §16.1 forbids
raising them, and eleven SDKs agreeing on one table is the point.

### Deterministic shutdown (§18)

`client.Close()` releases the client's local resources and closes idle connections. It is
idempotent, satisfies `io.Closer`, and any call afterwards returns a `*NetworkError` naming the
cause rather than silently reconnecting.

**`Close` does not log out.** It never reaches the network. The server-side session
deliberately outlives the `Client` value — that is what lets a process restart and resume — so
a `Close` that logged out would silently end every user's session on each deploy. Call `Logout`
first if ending the session is what you want.

### Telemetry hooks (§19)

Wire metrics without this module depending on any metrics library:

```go
client, err := axiam.NewClient(baseURL, "acme", axiam.WithTelemetryHook(
    func(e axiam.TelemetryEvent) {
        switch ev := e.(type) {
        case axiam.RequestEndEvent:
            histogram.Record(ctx, ev.Duration.Seconds(), /* labels */)
        case axiam.RetryEvent:
            counter.Add(ctx, 1, /* labels */)
        }
    },
))
```

- **A hook that panics cannot fail the operation that fired it** — and in Go an unrecovered
  panic would take the process down, not just the request.
- **No event payload can carry a token.** `TelemetryEvent` is a closed interface (its marker
  method is unexported) with fixed field sets — this surface exists to be shipped to a metrics
  backend.
- **Path templates, not URLs**, so a metric label cannot become a cardinality bomb.

One `RequestStartEvent`/`RequestEndEvent` pair is emitted **per attempt**, so you can count
real wire calls. Besides those and `RetryEvent`, `RefreshEvent` and `ConfigClampedEvent`,
`SsfUnjudgedEvent` (contract 1.60) reports an SSF `Poll` that left SETs unjudged. See [`examples/telemetry-hook`](examples/telemetry-hook) for the
OpenTelemetry mapping.

### Decision memo (§17) — opt-in, off by default

An optional TTL-bounded cache for `CheckAccess` results. **Disabled by default**, because
§11.2 rule 6's ban on caching authorization decisions is still the default behaviour.

```go
client, err := axiam.NewClient(baseURL, "acme", axiam.WithDecisionMemoTTL(5*time.Second))
```

**What you are accepting.** The staleness bound is the TTL, in *both* directions: a grant
revoked on the server can still read as allowed for up to the TTL, and a grant just added can
still read as denied for up to the TTL.

> **Reads-your-own-writes is not guaranteed.** An admin UI that grants a role and immediately
> re-checks is the case that breaks, and it breaks silently. If that is your workload, leave
> this off.

The TTL is clamped to `MaxMemoTTL` (5 s) rather than rejected. Allows and denies are memoized
identically — asymmetric caching would leak which outcome occurred through latency. Failures
are never memoized: caching a transport error as a deny would turn a blip into a TTL-long
outage. The memo is cleared on `Login`, `VerifyMfa`, `Refresh` and `Logout`, since entries are
keyed by subject rather than by session. It is safe for concurrent use.

## Server behaviour to know (AXIAM 1.8.0 or later)

- **Strict revocation over gRPC** refuses what REST refuses, with `UNAUTHENTICATED`: a user's token
  whose session is over or cannot be read (it fails closed), and a user's token that names no
  session, such as one of the device grant.
- **`prompt` and `max_age=0`.** For a client registered to honour them, an authorization request
  can end in `login_required`. Do not retry it automatically, and never send `axiam_login_hop` or
  `axiam_consent_hop`.
- **OPAQUE and the password sign-in.** If you fall back from a failed OPAQUE exchange to a password
  sign-in, one mistyped password counts as **two** failed attempts.
- **Apple sign-in settings.** Setting or clearing `apple_team_id` / `apple_key_id` on a federation
  configuration needs `client_secret` in the same request, else `400`.
- **Lock reports.** While a report is open, a `users.update` that sets `status` to `Active` or
  `PendingVerification` answers `409`, as `users.unlock` does. After an unlock do not assume that
  the account is `Active`: read `account_status` of the answer.
