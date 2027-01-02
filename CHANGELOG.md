# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security

- A sign-in that `Logout`, `Close` or a later sign-in overtakes sends nothing more: not the
  second request of `LoginOpaque` nor the password of its fallback, and no token request of a
  grant that is adopted as the client's credential. A closed client sends no request at all;
  before, an SSO completion or an adopted grant signed it in again (CONTRACT §9 rule 9, §18.1
  rule 4).
- An operation of several requests (auto-paging, a manifest, a poll loop) checks its session again
  at the moment a request takes the session's credentials. Before, a sign-in just after the earlier
  check could send that request as the new user (CONTRACT §9 rule 10).
- A management call that takes its organization or tenant id from the session goes out only under
  that session's credentials, and fails locally if the session changed in between. Before, a sign-in
  at that moment could send the first user's id as the second user (CONTRACT §27.4 rule 3, R-29).
  `OpaqueEnrollmentForSelf` does the same with the principal's tenant.
- `SECURITY.md` states how to report a vulnerability and which releases are supported.
- **Breaking.** The manifest compares the `effect` and scopes of a role grant with what the
  role holds (CONTRACT §27.6.1 item 5). Before, a held permission was `no-change` whatever
  it allowed, so a grant turned into a `deny`, or narrowed, was never applied. A difference
  is now an `Update`, applied as revoke, then grant, and
  `StepOutcome.RoleHoldsNeitherGrant` reports a grant that failed after its revoke. A role
  that grants one permission twice with different values is refused.
- A reactor refuses a delivery above 1 MiB or 128 levels before parsing it, checks the MAC
  over the received bytes instead of a re-serialization (a genuine event with escapes or
  numbers Go writes differently was refused), and decodes once: one object, no name twice,
  an object `payload`. A handler is no longer waited for past `timeout_ms`, so one that
  hangs cannot keep its delivery unsettled (CONTRACT §22.2, §22.3, §22.10).
- The revocation feed polls in the background, one fetch at a time, with a 5 s timeout of its
  own: guards no longer wait for a poll or start one each, and a cancelled request no longer
  counts as a failed poll that admitted a revoked session for an interval. The held set ages
  out after the document's `ttl`; `Retry-After`, `ETag` and `Cache-Control` are honoured;
  repeated failures are logged. New: `RevocationFeed.WithCustomCA`, `WithLogger`.
- The SSF receiver fetches keys once for all SETs that wait, and a caller that cancels
  `VerifySet` or `Poll` no longer stops the fetch or blocks genuine SETs for a minute.
- `ES384` (P-384) is accepted beside `EdDSA` for access, ID and logout tokens, SETs and DPoP
  proofs, and the key's type, not the header, decides the algorithm. A DPoP proof whose header
  names another algorithm than its key's, or whose `jti` exceeds 256 bytes, is refused, and
  replay records are kept 5 s past the window.
- **Breaking.** Every HTTP and gRPC address must be `https`; `http` is accepted only for
  `localhost`, `127.0.0.0/8` and `[::1]`. This covers the base URL, the gRPC target (a
  scheme-less one needs TLS credentials), JWKS, revocation feed, SSF and discovered endpoints.
- A custom CA now adds to the system roots instead of replacing them, on REST, gRPC and AMQP. A
  supplied HTTP transport's TLS dialers are dropped. The CSRF token and an adopted bearer are no
  longer sent to the base host over another scheme. New option `WithOidcIssuer` refuses a
  discovery document naming another issuer.
- **Breaking.** `VerifyPossession` on a gRPC validation or introspection verdict that is not
  valid (active) now returns `ErrTokenNotValid`; it accepted one that carried no `cnf`.
- `IntrospectionResult` carries `Cnf`, `Aud` and `Permissions`, nil when the response omits them.
- The MCP middleware exempts the metadata URL's path from authentication only when it is a
  `/.well-known/oauth-protected-resource` path.
- `FactorProof` is built with `TOTPFactorProof` or `WebauthnFactorProof` and renders nothing
  of its content.
- `BatchCheck` (REST and gRPC) splits a list of more than 100 checks, and fails whole: a failed
  request or an answer with another number of results is an error. An action or scope over 256
  bytes is refused locally. The AMQP requester refuses a request over 65536 bytes before signing.
- **Breaking.** A UMA resource set id that is not a UUID is refused with a `*NetworkError` before
  any request.
- The UMA Protection API sends the PAT as its only credential: no session cookie, CSRF token or
  refresh.
- `*SecondFactorRequired` (a sub-type of `*AuthzError`), `FactorProof`, `ChangeProof`,
  `MfaConfirmWithProof`, `WebauthnRegisterFinishWithProof`, `LinkProof.WithFactor` and
  `WebauthnStepUpStart`. `Users().DeleteMFAMethod` and `ResetMFA` take an optional trailing
  `ChangeProof`. A request with `factor_proof` or `step_up_token` is sent once.
- `SsoComplete`, `SsoCompleteOauth2` and the provider-link completions take the callback's
  `callback_config_id` and `iss`. `UserInfo` carries `EmailVerified`.
- **Breaking.** `RequireAccess` answers `400 invalid_request`, without a check, to a resource id
  that is not a UUID.

## [1.9.0] - 2026-12-31

Contract 1.76, the client side of AXIAM 1.9.0.

### Upgrade note: redirects and broker URLs

- A `GET` or `HEAD` follows a redirect only within the origin of the request (scheme, host,
  port), or from `http:80` to `https:443` of the same host; any other `3xx` is a
  `NetworkError`. Before, the session cookie, an adopted bearer and the URL (as `Referer`)
  went to another port of the host. Point the base URL at the address that answers. A
  discovery request carries no bearer.
- `amqp.AMQPSDialer` refuses a URL without a broker host or with an invalid port. An empty
  host used to dial `localhost` as `guest`.

### Breaking

- `client.Privacy().DownloadExport` and `client.Tenants().ExportAudit` return `([]byte, error)`:
  the export, exactly as received (CONTRACT §27.8, "Raw bodies"). They returned only an error and
  threw the content away. `DownloadExport` is never retried.

### Fixed

- `Platform().Health`, `Platform().Ready` and `Privacy().CancelDelete` need no session
  (CONTRACT §27.4 rule 1). They were refused with `AuthError`, so the owner of an account
  marked for deletion could not cancel it.

- A string path value was percent-encoded twice, and `""`, `.` and `..` were sent. Affects the
  management operations that take a string in the path and the UMA `resource_set` routes.
- `DirectoryConfig.ToInput()` carries `LinkDeletionGraceDays` (new with 1.76), so a
  read-modify-write does not reset it.
- `service_accounts.rotate_secret` of the account whose token the client holds drops that token.
- A management call under a client-credentials token adopted with `AdoptAsCredential` was refused
  locally as "no active session"; it is sent with that token.
- `AccountLockReport` and `AddressChange` no longer print addresses through `fmt` and `slog`.
  Their JSON encoding is unchanged.
- **The AMQP event consumer refuses a body of another tenant** (CONTRACT §8, contract 1.76). A
  correctly signed message whose `tenant_id` is not the tenant `Consume` was configured with,
  compared as UUIDs, is nacked without requeue as `malformed`; the handler does not run and the
  nonce is not recorded. `Consume` already refused a configured tenant that is not a UUID.
- A role rebind whose context is cancelled or expires between the unassign and the assign no longer
  leaves the subject without the role (CONTRACT §27.6.1). The restore of the previous assignment
  runs on a context of its own, bounded by the client's request timeout (30 seconds when that is
  off). The apply report still names the cancellation. A cancellation does not abort an unassign
  that was already sent: the SDK waits for its answer, within the same deadline, and only then
  restores. Without an answer it restores without knowing, and reports a restore refused then,
  `409` included. After an unassign that was definitely refused (such as a `403`) nothing is
  restored.

- Health, ready and cancel_delete need no session

- Keep URL tokens out of errors and send cancel_delete once

- A read follows a redirect only within its origin

- Refuse a broker URL without a host before dialling

- No error holds the export token; note the timeout

- The two exports return their content

- No dial error repeats the broker URL

- Let plan and apply of one client wait for each other

- Report a refused restore as not known

- Trace the kind of check that refused a token

- Repeat only a registered error code from the callback link

- Keep the resolver's error out of the 400

- Do not abort an unassign that has been sent

- Accept an adopted client-credentials token as a session

- Classify the unassign's failure as unknown only when it is

- Carry link_deletion_grace_days through ToInput

- Keep refusal reasons out of responses and trace a key outage

- Keep the addresses of an account lock report out of debug output

- Drop a kept service-account token when its secret is rotated

- Restore only after an unassign whose outcome is unknown

- Encode a string path value once and refuse one that names another route

- Refuse a signed body that names another tenant

- Restore a rebind whose context is cancelled

### Security

- An error of `amqp.AMQPSDialer` no longer quotes the broker URL, its host or its credentials.
  The underlying dial error is no longer in the chain.
- No transport error holds the request URL, which for `PasswordResetContext`, `CancelDelete` and
  `DownloadExport` carries a token. The `*url.Error` is no longer in the chain; its cause is.
- `CancelDelete` is never retried, like `DownloadExport`: its token is single-use.

### Added

- `client.EmailTemplates()`, eight operations, and `client.Privacy().GetOIDCConsentClient`
  (AXIAM 1.9.0 or later). The management surface is 216 operations in 30 namespaces.
- Optional members: `ServiceAccountResponse.TokensValidAfter`,
  `AccountLockReport.AddressHistory`, `LinkDeletionGraceDays` on the directory configuration,
  and `Algorithm` on `MfaMethodResponse`, `ComplianceReportEntry` and `WebauthnCredential`.
  A composite literal of one of these types without field names no longer compiles.

- WebauthnCredential.Algorithm; test a JWKS with two keys

### Changed

- Re-vendored `CONTRACT.md` (1.76), `openapi.json`, `management-registry.json` and `proto/`.
  The spec also gains the browser-only `POST /oauth2/authorize/logout`, which no SDK operation
  calls.
- The OIDC callback's `401` no longer carries the text of the exchange error; it is logged.
- The OIDC callback repeats nothing of an `error` link but a code of RFC 6749 §4.1.2.1 or §5.2;
  other values and every `error_description` are replaced by a fixed text (CONTRACT §12.8 rule 6).
- The middleware logs a debug line with the kind of check that refused a token.
- Two overlapping runs on one client could widen a role: the second read the gap of the first's
  rebind and planned a `Create` without `tenant_scope`. `Plan` and `Apply` now wait for each other.
- A restore refused as `409` is reported as "not known", not as a lost role.
- `RequireAccess`'s `400` no longer carries the text of the application's resolver error; it is
  logged at debug.
- The middleware logs a warning of its own when it cannot fetch the signing keys.

- Name the redirect targets instead of echoing the request

- re-vendor CONTRACT.md (1.76, amended)

- re-vendor CONTRACT.md (1.76, amended); CHANGELOG

- re-vendor CONTRACT.md (1.76, amended) and test the text path values

- Do not print the logout URL, it holds the ID token

- Say that AXIAM asks before it signs a person out

- Log why a token is refused instead of telling its sender

- Describe contract 1.76 in the README and CHANGELOG

- re-vendor contract 1.76 and regenerate the management surface

- re-vendor openapi.json and management-registry.json

- Bump github.com/lestrrat-go/jwx/v3

### Documentation

- README and examples: AXIAM (1.9.0) asks the person before it signs them out without a valid `id_token_hint` for the current session.

## [1.8.0] - 2026-12-28

### Fixed: a sign-in sends nothing of the previous session (CONTRACT §9 rule 10)

- A sign-in request, the start of an OPAQUE login included, no longer carries the previous session's
  access or refresh cookie, CSRF cookie or header, or an adopted bearer. The federation binding
  cookie is still sent.
- An MFA challenge or pending MFA setup answered after a logout, a close or a later sign-in is now
  an `*AuthError`.

### Fixed: `LoginOpaque` surfaces the pending MFA setup (§23.2)

- **Upgrade note:** a `403 mfa_setup_required` from the OPAQUE login is now the same
  `MFASetupRequired` result `Login` returns, with no error. Check that field before treating a
  result as signed in, as for `Login`.

### Fixed: an empty tenant scope is refused, not dropped (CONTRACT §5.2.3)

- **Upgrade note:** `Roles().AssignToUser`, `AssignToGroup` and `AssignToServiceAccount` with a
  non-nil empty `TenantScope` now return a `*ValidationError` and send nothing. Before, the field
  was left out, which assigns the role for every tenant it reaches. Leave `TenantScope` nil for
  that. A nil slice, also one that a filter left nil, still means no restriction.

### Fixed: an empty list that means something is sent (§27.4 rule 5)

- `TokenExchangeTrustRequest.AllowedClientIDs: []string{}` was left out of the request, so the server
  kept the stored restriction. It is now sent as `[]`, which lifts it.
- `WebauthnAttestationPolicy.AllowedAaguids: []uuid.UUID{}` was left out, which the server reads as
  "every authenticator". It is now sent as `[]`, which admits none.
- **Upgrade note:** code that passed an empty, non-nil slice for one of these two now changes what
  the server stores. Pass `nil` to leave the member out.

### Added: the rest of contract 1.75

- `TokenExchangeParams.ClientIP`: the end user's address as your backend saw it, sent as
  `axiam_client_ip` (§15.2 rule 11). It is a statement, not evidence.
- `client.OAuth2Clients().RevokeRegistrationToken` ends an initial access token that was not used
  (`*ConflictError` for a used one), and `RegistrationTokenResponse.RevokedAt`.
- `AccountLockReport.PreviousStatus`. After an unlock, do not assume the account is `Active`.
- `ManagesAccounts` on federation configurations and `AllowedClientIDs` and `SingleUse` in the token
  exchange block; a server up to 1.7.1 does not send them and they read as `false`, `[]`, `false`.
- Vendored `CONTRACT.md`, `openapi.json` and `management-registry.json` are the final 1.75
  (207 operations).

### Added: `MyProviderLinks.Managed` (CONTRACT §38 rule 19, contract 1.75)

- `true` when a provider manages the account's links; `false` when the server does not send it.

### Changed: the webhook signature header is read as the contract says (CONTRACT §13.3, contract 1.75)

- An element without `=` is a key with an empty value, so a bare `t` or `v2` counts; spaces and tabs
  around keys and values are removed. The 40 shared vectors pass.
- The README deduplication example answers `503` for a delivery still in progress and `2xx` for a
  done one.

### Changed: only a confirmed logout is success (CONTRACT §9 rule 9, contract 1.75)

- **Upgrade note:** `Logout` now returns an error when the refresh it needs is refused with `401`
  (before: `nil`), and for any answer of the logout other than `204`. The client is cleared either way.
  After an error, do not tell the person that they are signed out.
- A refresh already running that fails, a `401` included, no longer ends the call: the logout is sent
  once with the access token held.

### Added: provider linking, step-up and link offers (CONTRACT §38, contract 1.75)

- `StartProviderLinkStepUp`, `CompleteProviderLinkStepUp` (`ProviderLinkStepUp`),
  `StartProviderLinkWithProof` (`StartProviderLinkWithProofInput`), `UnlinkProviderWithProof`,
  `LinkProof` with `LinkProofPassword` and `LinkProofStepUpToken`.
- `GetProviderLinkOffer` (`ProviderLinkOffer`), `DeclineProviderLinkOffer`,
  `AcceptProviderLinkOffer`.
- `MyProviderLinks.StepUp` and `.FirstPassword`, `LinkedProvider.CanStepUp`;
  `AuthzError.ErrorCode`, `.ReasonCode`, `.ServerMessage`, `.LinkOffer`; `AuthError.ReasonCode`.
  Code that builds these structs with unkeyed fields must name them.
- Each new operation is sent once; a `401` starts no refresh.

### Fixed: a sign-in keeps the federation browser binding

- A sign-in replaced the whole cookie jar, the `axiam_fed_bind` binding cookie included, so a link
  offer could never be accepted after the sign-in it requires. That cookie now survives a sign-in;
  logout and `Close` still clear it.

### Fixed: a manifest `Apply` treats a `404` on an unassign as removed

- AXIAM 1.8.0 or later answers `404` when a role is unassigned on a scope the subject does not hold it on.
  `Manifest().Apply` counts that as removed, for a `Remove` and for the first half of an `Update`,
  and goes on; other errors are reported as before. A direct `Roles().UnassignFrom*` call still
  returns `*NotFoundError`.
- Only AXIAM's own `404` counts: the body must be a JSON object whose `error` is `not_found`. A
  proxy's or ingress's `404` (HTML or empty) fails the step, as before the change.
  `NotFoundError.Code` carries the body's `error` member (additive; code that builds the struct with
  unkeyed fields must name them).
- When an `Update` finds the old assignment already gone and the new assignment then fails, the
  failure says that the subject holds no such binding.

### Security: webhook signature v2 (CONTRACT §13, contract 1.75)

- `webhook.Verify` checks the `v2` signature, which covers the delivery id and the event type, when
  `webhook.WithDelivery(id, eventType)` is given. With a `v2` present, a wrong `v2` is refused
  whatever `v1` says.
- New: `WithDelivery`, `WithRequireV2` (off by default), `Event.DeliveryID`,
  `Event.SignatureVersion`, type `SignatureVersion` with `SignatureV1`/`SignatureV2`. A header with
  only `v2` is accepted.
- **Behaviour changes:** `t` must be digits only, and a stale delivery is now reported as stale
  before its signature is checked. Code that builds `Event` with unkeyed fields must name them.
- Deduplicate on webhook plus `DeliveryID` from a `v2` result only.
- Upgrade order: the server, then the SDK, pass the two headers, then switch `WithRequireV2` on.
- After a `v1` result the event type is the body's `event` member, and AXIAM's user events have
  none, so `Event.Type` is `""`. Do not read the unsigned `X-Axiam-Event` header in its place;
  upgrade the server first.
- Deduplication advice: claim the key atomically with a short lease, extend it to 24 hours after
  success, release it on failure.

### Fixed: `Revoke` for a public client

- `Revoke` sends `client_id` alone when no client secret is configured (it returned `*AuthError`
  without a request). `Introspect` still requires the secret.

### Fixed: a password or single-use proof is sent once

- **A request with `current_password`, a TOTP code, a WebAuthn `state_token` or a provider-link
  `state`, and the provider-link start, complete and unlink calls, are not replayed after a `401`**
  and start no refresh. A wrong password used to be sent, and counted by the account lockout, twice.
  With an access token the client knows to be gone, it refreshes before sending.
  Upgrade note: a `401` from these calls now reaches the caller.

### Fixed: redirects

- **No redirect is followed for any request other than `GET` or `HEAD`**, whatever the host: the
  call fails with `*NetworkError`. A `307`/`308` used to send the request, body included, again.
  Upgrade note: give the client the final base URL.

### Fixed: logout with an adopted credential

- **`Logout` ends the session of an adopted native sign-in token.** With a client-credentials,
  device-certificate, device-grant or CIBA token it discards the credential, sends nothing and
  succeeds (it returned `*AuthError`).

### Changed: a gRPC call without an access token is not sent

- **A channel built by `grpc.NewGRPCClient` refuses a call for which the interceptor attached no
  `authorization: Bearer` metadata** with `*AuthError`, before anything is sent and without a
  refresh. The server refuses every such call, with or without a client certificate. A call given its
  own per-RPC credentials is left alone. A channel built with `grpclib.NewClient` is not affected.
- **A gRPC `UNAUTHENTICATED` that arrives after the token was renewed is answered by one replay, with
  no second refresh**, when the `RefreshFunc` is `Client.Refresh`.

### Fixed: adopting a bearer credential, and the order of sign-ins

- **Adopting a bearer credential is a login** (client credentials, device grant, CIBA, native
  sign-in, device login): the cookies, CSRF token and remembered identifiers of a session held before
  are cleared in the same step. They used to be sent beside the adopted token.
  Upgrade note: the earlier cookie session is no longer usable or logged out through this client; log
  it out first, or keep it on a client of its own.
- **Sign-ins are ordered by when they started.** One that completes after a later-started sign-in was
  adopted returns `*AuthError`. A later-started sign-in that fails blocks nothing.
- **A logout after a second login ends that login's session**, also while a refresh of the first is
  unanswered.

### Changed: a code exchange without an ID token is refused

- `OidcExchange` returns `*AuthError` with reason `id_token_missing`
  (`ReasonIDTokenMissing`) and drops the other tokens when the answer has no `id_token`.

### Fixed: two manifest entries for one resource

- Two `resources` entries with one name and one parent are refused by `Plan` and `Apply` before any
  request.

### Fixed: manifest resources with a duplicate name under one parent

- **`Manifest().Plan` and `Apply` refuse with `*NetworkError`, before any write, when the server
  holds two resources with a declared name under the declared parent** (CONTRACT §27.6 rule 2); the
  first one listed used to be taken. Upgrade note: such a tenant must rename or delete a duplicate
  before its manifest plans.

### Fixed: replay stores

- **AMQP and reactor nonces and DPoP `jti`s are kept one second longer**, so none is forgotten at
  the last instant its message is still accepted. A caller's `JtiStore` is handed the later time.

### Fixed: guard and token checks

- **A security event token with an `nbf` more than 300 s ahead is refused.**
- **`RequireAccess` refuses a user with an empty id without a check call.**

### Fixed: sessions (CONTRACT.md §9 rules 8 and 9)

- **`Refresh` works after the access cookie has expired.** The server gives `axiam_access` the
  token's lifetime, so the jar drops it while the refresh cookie lives on; `Refresh`,
  `ResolvedTenantID` and the tenant default of §27 and `/oauth2` calls read the tenant from that
  cookie and failed. The tenant and organization are now kept with the session, and forgotten by
  `Logout`, `Close` and a device sign-in.
- **A refresh that a login, logout or `Close` overtakes is discarded.** Its cookies and CSRF token are
  not stored and its callers get `*AuthError`. A `Refresh` asked for after a logout fails with
  `*AuthError` without a call.
- **One refresh, shared and detached.** Callers that join a refresh receive its outcome, a failure
  included, and cancelling one caller's context no longer aborts it for the others.
- **A request is not repeated under another session.** The gRPC clients' retry after
  `UNAUTHENTICATED` (with `Client.Refresh`, or a function that passes it the `ctx`) and the §16
  retries end with `*AuthError` instead. New: `Client.SessionGeneration`.
- **`Logout` and `Close` empty the client's cookies, CSRF token and adopted credentials**, whatever
  the server answers. An authorization or management call after `Logout` is `*AuthError` without a
  request.
- **A REST `401` is refreshed and the request replayed once** (§9 rules 1 and 2), for
  authorization checks, management, account and passkey-enrolment calls, and when the access cookie
  has expired. Before, only the gRPC clients did this: a REST call failed until `Refresh` was called.
- **A response takes effect only in the session it was sent under.** A late answer of an earlier
  session stores no cookie and no CSRF token. A sign-in is adopted in one step, or not at all: one
  that cannot be read, or that answers an MFA challenge or no access cookie, leaves the previous
  session whole, and one still in flight at a `Logout` or `Close` fails and signs nobody in.
- **`Logout` clears first and then sends**, so it cannot end a session signed in meanwhile.
- **`Logout` ends the session at the server once the access token has expired** (or is answered
  `401`): one refresh, then one logout. It waits for a refresh already in flight and uses its result.
- **A login does not discard a refresh by starting**, only by succeeding.
- **`ListAll`, manifest `Plan`/`Apply` and the device and CIBA polls stop** with `*AuthError` before
  their next request when the session changes.
- **Sign-in, refresh and logout always have a total deadline** covering the response body (30 s when
  `WithTimeout(0)` was given).
- **The decision memo is cleared when a sign-in completes and after a successful refresh** (§17.1).

### Upgrade notes

- **A call answered `401` is now sent twice**, around one refresh. Code that called `Refresh` itself
  after an `*AuthError` can drop that step.
- **A successful sign-in replaces everything held**, an adopted OAuth2 bearer included.
- **A device or CIBA poll on a `Client` that signs in or out while it waits now fails.** Poll on a
  `Client` of its own if the two are unrelated.
- **`Logout` of an expired session makes a request** (the refresh) where it returned
  "no active session".

### Added

- `middleware.OidcLoginOptions.TenantID`: the tenant UUID the callback sends on the code
  exchange.
- Documented and tested: `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` are offered after
  `X25519MLKEM768` on REST, gRPC and AMQP by every supported Go version (§6.2 rule 7, PQ-1).
  No `prefer_strongest_kex` option: `crypto/tls` ignores the order of a configured list.
- A manifest may bind one role to a subject on several resources, and tenant-wide as well
  (§27.6.1, RS-1). New: `ChangeRemove`, `StatusRemoved`.

- Vendor the final contract 1.75; client_ip and registration-token revocation

- MyProviderLinks.Managed; document what a person can do next (contract 1.75)

- step-up, proof choice and link offers (contract 1.75)

- Verify the v2 signature (H-131, CA-08)

- One role on several scopes (RS-1)

- Record and test the two further hybrid groups (PQ-1)

### Changed

- **BREAKING:** for each subject and role a manifest names, the scopes listed are the complete
  list: `Apply` **removes** every other direct assignment of that role from that subject, including
  ones made outside the manifest. **Upgrade note:** run `Plan` and read the `Remove` entries first.
  Exhaustive switches on `Change` or `Status` need the new values. A move is now a `Create` then a
  `Remove` (it was an `Update`: unassign, then assign), and needs AXIAM
  1.8.0 or later; do not upgrade against an older one if your manifest moves roles. `Plan` fails
  when a new assignment would have to choose between different `tenant_scope` values.

- re-vendor CONTRACT.md (1.75, §5.2.3 rule 1 clarified)

- Name the server version as AXIAM 1.8.0 or later

- Say what a change of inherit risks between its two calls

- The session test matrix, rows 1 to 18

- Make every example work against the new rules

### Security

- **A manifest with two roles, groups, users or service accounts of one natural name** is refused
  before any request, naming both keys.
- **An ID token needs a non-empty `sub`** (reason `invalid_signature`), and a logout token's
  `sid` and `sub`, where present, are non-empty strings.
- **Time claims are range-checked on every path** (access, ID and logout tokens, SETs, DPoP
  proofs, permission entries): `exp`, `nbf` and `iat` are finite JSON numbers from 0 to
  253402300799. A fraction is now accepted and rounded so that the token never lives longer (it
  failed the decode of ID tokens, permission entries and DPoP proofs before). A logout token that
  is not yet valid (`nbf`) is refused.
- **BREAKING:** `middleware.Middleware` panics unless an expected audience
  (`WithExpectedAudience`) or the new `WithAcceptAnyTenantAudience` opt-out is given, and also with
  both; `VerifyAccessToken`/`VerifyAccessTokenWithProofs` return the new `ErrGuardConfiguration`
  for the same (CONTRACT §10.1, H-059). `WithExpectedAudience` now takes several values.
  **Upgrade note:** every guard built without an audience stops at start-up. Add
  `WithExpectedAudience("axiam:user")` (people) or `("axiam:m2m")` (machines), or, only if any
  audience of the tenant really is welcome, `WithAcceptAnyTenantAudience()`. Direct verifiers set
  `ExpectedAudience(s)` or `AcceptAnyTenantAudience`.
- **BREAKING:** UMA permission tokens (RPTs) are refused by the guard and by `VerifyAccessToken*`
  (`ErrPermissionToken`), where they were accepted as sign-ins (§10.1 rule 14).
  **Upgrade note:** a UMA resource server adds `WithAcceptPermissionTokens()`
  (`AcceptPermissionTokens`) and reads `User.Permissions`, or uses `RequireAccess`; without it,
  requests carrying an RPT answer 401. New: `User.IsPermissionToken`, `User.Permissions`,
  `RPTPermission`, `Claims.IsPermissionToken`, `Claims.Permissions`.
- With a permission-token identity, `RequireAccess` answers 403 without a check call unless an
  entry names the resource and action; `RequireRole` and `RequireScope` answer 403 (§11.2 rule 12).
- A JWK's own `alg` now decides whether it is used, on every path including SSF (§12.4 rule 1,
  CA-07): only an Ed25519 key whose `alg` is `EdDSA` or absent. A key without `alg`, which never
  verified an access token, now does; a key declaring another, empty or `null` `alg`, which
  verified ID, logout and security event tokens, no longer does. One unusable entry no longer
  stops the SSF receiver from loading the set.
- **BREAKING:** the SSF receiver refuses (`invalid_request`) a SET whose `iat` is older than the
  replay window or more than 300 s ahead (§32.7 step 8, H-116): a captured SET used to be accepted
  again once its `jti` had been forgotten. A pluggable `SsfReplayStore` is now asked to hold a
  `jti` for the window plus ten minutes (the interface is unchanged). New: `SsfIatFutureSkew`.
  **Upgrade note:** synchronise the receiver's clock; SETs older than `ReplayWindow` are refused.
- `amqp.Consume` refuses an empty signing key before touching the channel (§8). **Upgrade note:**
  a consumer started without its key now fails at start instead of accepting forgeries.
- A time claim outside ±2^53 is refused. An enormous `nbf` used to wrap to the distant past and
  pass.
- `webhook.Verify` refuses an empty secret (`ReasonSignatureMismatch`). A MAC under an empty key can
  be computed by anybody. **Upgrade note:** a receiver configured with no secret now rejects every
  delivery.
- The route guards and `VerifyAccessToken` refuse a token whose `sub` is missing or empty.
- The AMQP event consumer releases a delivery's nonce when the handler's error requeues it, so the
  redelivery is processed instead of being discarded as a replay.

### Fixed

- **Sign-in through `middleware.OidcCallbackHandler` failed for an application that never signed
  in**, because no tenant was sent. Set `OidcLoginOptions.TenantID`. With no tenant at all, both
  login handlers now answer 500 naming the option.

- LoginOpaque surfaces the pending MFA setup

- A sign-in sends nothing of the previous session; refuse an empty tenant scope

- Send an empty list that means something; contract 1.75 review points

- Read the signature header by the contract's rules; 40 vectors (contract 1.75)

- Only a 204 is success; a refused refresh is an error (contract 1.75)

- Count only AXIAM's own 404 as removed; review fixes

- Treat a 404 on unassign as removed (S2-R6)

- Let a public client revoke with its client_id alone

- End a native sign-in's session at logout, discard the other adopted tokens

- Follow no redirect for a request other than GET or HEAD

- Send a password or single-use proof once

- Send no gRPC call without a token, and refresh once for a late refusal

- Refuse two manifest entries for one resource

- Refuse a code exchange answered without an id_token

- Adopt a bearer credential as a login, and order sign-ins by start

- Refuse a manifest resource that two server resources answer to

- Take responses into the session only they belong to

- Stop multi-request operations when the session changes

- Keep the session's tenant and organization past the access cookie

- Keep replay entries through the whole acceptance window

- Refuse a future nbf in a SET and a guard user with no id

- Keep a session's refresh and requests to that session

- Let the OIDC callback handler state the tenant

- Refuse two manifest specs with one natural name (RS-1)

- Require a non-empty string subject in ID and logout tokens

- range-check signed time claims on every path

- Refuse an empty AMQP signing key at start (H-046)

- Bound a SET's age so a captured one cannot be replayed (H-116)

- Let the JWK decide the signature algorithm (CA-07)

- Require a stated audience and refuse RPTs in the guards (H-059)

- Do not drop a requeued event as a replay (H-058)

- Refuse a token with no subject in the route guards (H-045)

- Refuse an empty webhook secret (H-046)

## [1.7.1] - 2026-12-22

### Changed

- Dependencies: `golang.org/x/crypto` 0.62.0, `golang.org/x/net` 0.65.0, `golang.org/x/sys` 0.51.0,
  `golang.org/x/text` 0.45.0 (indirect; monthly refresh). Go support window unchanged: floor 1.26, newest 1.27,
  CI on 1.26.12 / 1.27.5.

- Monthly dependency and toolchain update (2026-12)

## [1.7.0] - 2026-12-21

### Added

- Contract 1.74 (security audit remediation): re-vendored `CONTRACT.md`, `openapi.json` and
  `management-registry.json` (206 operations in 29 namespaces, was 202). New `users` operations:
  `ListLockReports`/`ListLockReportsAll`, `GetLockReport`, `ResolveLockReport` (§27.16) and
  `InviteProviderLink`. New §38 browser link operations on `*Client`: `ListMyProviderLinks`,
  `StartProviderLink`, `CompleteProviderLink`, `UnlinkProvider` (one `*Client`/cookie jar from start to
  completion, never retried, secrets `Sensitive`). The native ID-token link (§38 row 3) is a MAY and is
  not implemented.

- Implement contract 1.74 — provider linking, lock reports, role sources, step-up

- Enforce the TLS 1.3 floor on every transport (contract 1.72 §6.3); pin CI tools

### Changed (source-breaking, contract 1.74)

- `Users().ListRoles` returns `[]UserRoleAssignment` (was `[]RoleAssignment`): the same fields plus
  `Source` (open enum, `direct` or `group`), `GroupID` and `GroupName` (§27.16 (a)).
- `Users().DeleteMFAMethod` and `Users().ResetMFA` take a trailing `currentPassword *Sensitive` in
  place of the raw `body any`; nil sends no body and no `Content-Type` (§5.2 rule 4, §27.16 (d)).
- `UpdateUserRequest.CurrentPassword` and `OIDCAuthorizeRequest.CurrentPassword` are `*Sensitive`
  (§5.2 rule 4, §27.16 (b), (f)); `OIDCAuthorizeResponse.State` and `OIDCCallbackResponse.ExternalAccount`
  are new required response members.
- `MfaConfirm` and `WebauthnRegisterFinish` accept an optional trailing `currentPassword ...Sensitive`
  (source-compatible).

### Changed

- Contract 1.72: re-vendored `CONTRACT.md`. §12.8 now binds the Go SDK's login glue; no new rule, no
  new operation. The Go SDK's `middleware.OidcLoginHandler` / `OidcCallbackHandler` now conform to
  §12.8 rules 1–4.
- Contract 1.73 §6.3 (TLS 1.3 minimum): re-vendored `CONTRACT.md` with §6.3 and §34.17. The JWKS
  fetcher (`NewJWKSVerifier`, OIDC `jwks_uri`) and the revocation-feed poller (`NewRevocationFeed`)
  now refuse TLS 1.2 too: a supplied or default `*http.Transport` below TLS 1.3 is used through a
  clone with the floor raised, never mutated. REST, gRPC and AMQP already set the floor; all five
  are now proved by tests against a local TLS 1.2-only server (refused) and a TLS 1.3 server
  (accepted). README documents the floor and the caller-owned transports (§6.3 rule 4).
- CI: `govulncheck` pinned to v1.11.0 instead of `@latest`, and the interop job builds the Rust
  helper with `cargo build --locked`.

- Bump google.golang.org/grpc

- Share login, federation and claim-guard helpers to remove duplicated blocks

- Leave generated code out of duplication detection

- re-vendor contract 1.73 (TLS 1.3 minimum renumbered from 1.72)

- Import coverage into SonarQube analysis

- Add SonarQube Cloud analysis with secretless (OIDC) authentication

- re-sync CONTRACT.md to 1.72 (SB-05)

### Fixed

- Guard the OIDC return_to redirect with a named check

- Build govulncheck from a lock-file-enforced tools module

- Stop presenting the tag gate as a release control (SB-25, N10)

- Resolve origin/main unambiguously in the tag-on-main gate (SB-23, N9)

- login-glue review follow-ups: binding Max-Age, no-store, predicate panic log (SB-06/SB-07, C4/C5)

- Validate return_to in the OIDC login glue (SB-07, C5)

- Bind the OIDC callback to the browser that started the login (SB-06, C4)

### Security

- `middleware.OidcLoginHandler` / `OidcCallbackHandler` now bind the OIDC
  callback to the browser that started the login (CONTRACT.md §12.8 rule 1;
  login CSRF, go-sdk #125). The login route sets the `__Host-axiam_oidc_bind`
  cookie (`axiam_oidc_bind`, without `Secure`, on an `http` loopback
  `redirect_uri`) and stores its SHA-256 in the new
  `OidcStateEntry.BindingDigest`; the callback answers the uniform `401`, with
  no code exchange and no `OnSuccess`, when the cookie is missing or does not
  match, and clears the cookie on every response.
- New optional `OidcLoginOptions.BindingMaxAge time.Duration`: the binding
  cookie's Max-Age (CONTRACT.md §12.8 rule 1a). Set it to the store's entry TTL;
  zero keeps the 600 s default and larger values are clamped to 600 s. The login
  redirect and every callback response now carry `Cache-Control: no-store`, and a
  panicking `ReturnToAllowed` predicate is logged at debug level (never the
  value) while still refusing the `return_to`.
- **Custom `OidcStateStore` implementations must persist and return
  `OidcStateEntry.BindingDigest`.** A store that drops the field makes every
  callback fail closed. `MemoryOidcStateStore` needs no change.
- `OidcLoginHandler` / `OidcCallbackHandler` no longer redirect to an
  arbitrary `?return_to=` (open redirect, CONTRACT.md §12.8 rule 3, go-sdk
  #126). Only a same-origin relative path is stored and followed; an absolute
  URL, `//host`, `/\host`, a value containing `\` or a control character is
  dropped (checked at login and again before the redirect) and the callback
  falls back to `SuccessRedirect` or the 200 JSON summary. The new optional
  `OidcLoginOptions.ReturnToAllowed func(string) bool` widens the rule for
  values the default refuses, e.g. an allowlist of the application's other
  origins. Applications that relied on an absolute `return_to` must set it.
- In-flight logins started before an upgrade have no digest and are refused;
  the user starts the login again.

## [1.6.0] - 2026-12-16

### Changed

- Maintenance release — no notable changes since v1.5.7.

## [1.5.7] - 2026-12-15

### Changed

- re-sync CONTRACT.md, openapi.json and the management registry

- Bump golang.org/x/net to v0.64.0 for GO-2026-7052

- Build with Go 1.26.12 and 1.27.5 for stdlib vulnerabilities

- Bump google.golang.org/grpc

- Bump dtolnay/rust-toolchain

### Security

- CI builds and tests with Go 1.26.12 and 1.27.5 (latest patch of each supported major) for
  GO-2026-7037, GO-2026-7039 and the other standard-library fixes in that release; the `go 1.26.0`
  floor is unchanged.
- `golang.org/x/net` v0.64.0 for GO-2026-7052 (with `golang.org/x/crypto` v0.60.0).

## [1.5.6] - 2026-12-10

### Changed

- Maintenance release — no notable changes since v1.5.5.

## [1.5.5] - 2026-12-10

### Changed

- Maintenance release — no notable changes since v1.5.1.

## [1.5.1] - 2026-12-07

### Added

- Contract 1.70 §6.2 (post-quantum key exchange). REST, gRPC and AMQP offer `X25519MLKEM768`
  first through Go `crypto/tls`'s default key-exchange order (Go 1.24+, so every supported Go),
  with X25519 and P-256 as fallbacks and no process-global TLS change. New capability query
  `axiam.PostQuantumKexAvailable()` / `(*Client).PostQuantumKexAvailable()` /
  `grpc.PostQuantumKexAvailable(creds)`, derived from an in-memory ClientHello probe (no network
  I/O), and the negotiated group via `(*Client).NegotiatedKeyExchangeGroup()`,
  `grpc.NegotiatedKeyExchangeGroup(authInfo)` and `amqp.NegotiatedKeyExchangeGroup(conn)`.
  Hybrid-only, X25519-only and no-global-state tests per transport against local TLS 1.3 servers.

- Offer X25519MLKEM768 first on REST, gRPC and AMQP (contract 1.70 §6.2)

### Changed

- Bump github.com/lestrrat-go/jwx/v3

- re-sync CONTRACT.md at 1.71 and claim contract 1.71

- re-sync CONTRACT.md with all eleven §6.2 posture rows

## [1.5.0] - 2026-12-06

### Added

- Contract 1.71 §34.15 (ECDSA P-384 and P-521 keys). `CONTRACT.md`, `openapi.json` and
  `management-registry.json` re-vendored from axiam; the generated §27 surface regenerated.
  `KeyAlgorithm` gains `KeyAlgorithmEcdsaP384` and `KeyAlgorithmEcdsaP521`, and stays an open
  enumeration: an unknown `key_algorithm` on a certificate or CA certificate decodes verbatim.
  P-384 and P-521 mTLS client identities load and are presented, and P-384 / P-521 server chains
  trusted through `WithCustomCA` verify; both are covered by a mutual-TLS handshake test over
  a PKI generated at test time. The re-vendored `CONTRACT.md` also carries contract
  1.70 §6.2 (post-quantum key exchange), which this release does not implement.

### Changed

- Generate the §34.15 P-384/P-521 PKI at test time

- Prove §34.15 key_algorithm decoding and P-384/P-521 mTLS

- re-vendor CONTRACT.md 1.71 (§34.15: ECDSA P-384 and P-521 keys)

## [1.4.2] - 2026-12-05

### Changed

- Maintenance release — no notable changes since v1.4.1.

## [1.4.1] - 2026-12-05

### Changed

- Bump github.com/lestrrat-go/jwx/v3

## [1.4.0] - 2026-11-28

### Security

- Security-audit 2026-11-14, Wave 3 (SA-26). Contract 1.68 (`CONTRACT.md`, `openapi.json` and
`management-registry.json` re-vendored byte for byte from axiam; `proto/` unchanged; the generated
§27 surface regenerated, one additive model field). Minor bump (1.4.0): three integrator-visible
behaviour changes, each listed under "Changed" below —
`RequireRole` reads only `roles` (N15), the access-token path refuses a `typ` other than `at+jwt`,
pre-1.67 `typ: JWT` access tokens included (N14), and `Event.Raw` is no longer the delivery body
(C2).
- **AMQP `Consume`: the handler only sees HMAC-covered values (C2).** `verifyHMAC` authenticated a
  canonical form rebuilt through a case-insensitive, last-key-wins struct decode, while `parseEvent`
  rebuilt `Event.Fields` from the raw body with case-sensitive map semantics. A publisher without
  the tenant subkey but holding one fresh signed message could add forged lower-case keys
  (`subject_id`, `action`, `tenant_id`) ahead of the signed values under case-variant keys and make
  the handler act on values that were never signed. `Event.Fields` and `Event.Raw` are now built
  from the matched canonical bytes, and a body with a duplicate key or with keys that differ only by
  case at the top level is nacked without requeue. `Event.Raw` changes with it (see "Changed").
- **Access tokens must be access tokens (N14, §10.1 rules 10–12).** The access-token path
  (`JWKSVerifier.VerifyAccessToken*`, `middleware.Middleware`) now refuses a token whose header
  `typ` is present and not `at+jwt` (case-insensitive, `application/` allowed; this includes a
  pre-1.67 access token, `typ: JWT`, and the MFA-challenge, WebAuthn-state and logout tokens),
  or one carrying a `purpose` claim. A token with no `typ` that passes every
  other rule still verifies. The raw `VerifySignatureOnlyUnchecked`, the ID-token and the logout-token
  verifiers are unchanged. A token with no `kid` was already refused by the JWKS library's
  default (§10.1 rule 12); no code changed for it and the tests pin it. The refusal of pre-1.67
  tokens is a migration item (see "Changed").
- **Unknown-`kid` re-fetch cooldown (GO-R1-2, §12.4 rule 2, cited by §10.1 rule 12).** Every
  token whose `kid` was unknown (or absent) forced a synchronous JWKS fetch, so an unauthenticated
  client could drive one outbound fetch per forged token. The verifier now forces at most one
  re-fetch per 60 s window, shared by the access-token, ID-token and logout-token paths and opened
  even when the fetch fails; inside the window such a token is refused from the cached set with
  no network call. A rotated key is still accepted after one fetch once the window has passed.
- **AMQP `Consume` verifies the received bytes (server #882).** `verifyHMAC` rebuilt the signed
  bytes by re-marshalling through `encoding/json`, which escapes `<`, `>`, `&` (and U+2028/U+2029)
  and rewrites `\u` escapes, so a genuine server-signed message whose action or metadata held one
  of them failed verification. It now checks the HMAC over the delivery body with its trailing
  `,"hmac_signature":"<hex>"` member cut out, exactly as the authz requester does, requires those
  bytes to be an `AuthzRequest` or `AuditEventMessage` in the server's member order, and hands the
  handler a value parsed from those same bytes. A body whose signature is not its last member, or
  that carries a member the signature does not cover, is now nacked (before, an unsigned extra
  member was dropped and the rest dispatched). Only the compact server wire form verifies — members in the server's
  order, no insignificant whitespace, the signature as the trailing member — so a body re-ordered
  or re-printed on the way, or a validly signed message of another type, is nacked.
- **Ambiguous-key check folds like `encoding/json` (GO-R1-1).** The top-level case-variant check
  used `strings.ToLower`, which does not fold `ſ` (U+017F) onto `s`, so `"subject_id"` followed by
  `"ſubject_id"` passed although the struct decode reads them as one field. Keys are now folded
  with `encoding/json`'s own rule (each rune to the smallest of its `unicode.SimpleFold` orbit), in
  `Consume` and in the authz requester.
- **`roles: ["admin", null]` is not an array of strings (GO-R1-3, §11.2 rule 11 b).** A `null`
  element decoded as `""`, so the claim read as present and `RequireRole("admin")` passed. Such a
  claim is now treated as absent and every `RequireRole` refuses it 403. The same holds for `aud`: an array with a
  `null` element is refused on the access-token path and fails the ID-token audience check, where
  it read as `["…", ""]` before.
- **AMQP `Consume` is typed, logs a fixed discard event and refuses a byte-order mark (contract 1.69
  §8; D-8, D-9, D-10; axiam#883).** `AuthzRequest`, `AuditEventMessage` and `AuthzResponse` are
  signed with one scheme under one tenant subkey, and the layout check accepted *either* event
  layout, so a genuine signed audit event replayed onto a queue of authorization requests reached
  the handler as the other type. `Consume` now takes the one `MessageType` it consumes
  (`AuthzRequestMessage` or `AuditEventMessage`) and checks only that type's exact layout, before
  the HMAC and before decoding; another type's body is refused as `malformed`. Every discard now
  logs one warning, `axiam_sdk_security: AMQP message discarded`, with exactly `timestamp`,
  `exchange`, `routing_key` (as the broker delivered the message), `tenant_id` (the consumer's own
  configured tenant, never the body's) and `reason`, in the normative order `malformed`,
  `unsigned`, `malformed` (layout/typed), `signature`, `malformed` (decode: wrong JSON type,
  `issued_at` not RFC 3339, `nonce` not a UUID — a non-UUID nonce was accepted before), `key_version`,
  `stale`, `replay`; the nonce is recorded only after every gate passes. A body whose first byte is
  not `{` — a byte-order mark, whitespace, anything — is refused as `malformed` and never stripped;
  before, a body with leading whitespace whose signature covered that whitespace verified and was
  dispatched, by `Consume` and by the authz requester alike (the requester now discards it as
  `malformed`). No body, whatever its bytes, ends the delivery loop.
- **JWKS stale-if-error is bounded (contract 1.69 §12.4 rule 2, D-10).** The JWKS cache kept the
  last fetched keys for as long as every refresh failed, so a key withdrawn upstream kept verifying
  while the fetch was blocked. The cache is now the SDK's own (the `httprc` background cache is no
  longer used): the TTL is the response's `Cache-Control: max-age`, 300 s when absent and clamped
  to at most 300 s; refreshes are conditional on the held `ETag`. Only a `200` holding a JWKS with at
  least one JWK (an object with a string `kty`; entries the library cannot use are skipped) or a
  `304` to the conditional request is a successful fetch and moves the anchor; a failed refresh
  (transport error, other status, a body that is not a JWKS, `{"keys":[]}`, `{"keys":[{}]}`) keeps
  the held keys, never moves the anchor and opens the 60 s re-fetch window (also on a cold cache).
  Held keys verify until exactly TTL + 300 s after the last successful fetch, then every token is
  refused until a fetch succeeds. An unknown-`kid` refresh that fails refuses that token and never
  extends the window. An `ETag` longer than 256 bytes or holding a control character is not stored.
  Fetches are single-flight and never hold the cache lock: a verification whose held set is usable
  never waits for one (a due refresh runs in the background), and one that must wait gives up when
  its context ends. Every fetch runs on a context detached from the caller's, bounded by its own
  10 s timeout whatever the HTTP client's, so a hanging endpoint is abandoned and a caller's
  cancellation is never recorded as a failed refresh. A clock that reads before the anchor (a
  negative age) makes a refresh due and the held keys unusable until a fetch succeeds.
  A TTL-driven refresh, successful or not, starts at most once per 60 s window, so a small advertised
  `max-age` (even `0`) is honoured as the TTL but never means one fetch per verification; a window
  opened only by a successful TTL refresh does not block the one unknown-`kid` fetch.

### Added

- **AMQP authorization requester (N2, §8 "Signed authorization responses").** `amqp.NewAuthzRequester`
  / `NewAuthzRequesterWithTransport`, `AuthzRequester.Check`, `AuthzDecision`, `AuthzTransport`,
  `WithAuthzSecurityLogger`, `WithAuthzTimeout`. Publishes a signed
  `AuthzRequest` with a fresh `correlation_id` and `nonce` and a private exclusive `reply_to` queue,
  and accepts only a response whose signature verifies under the tenant subkey over the received
  bytes, with `tenant_id`, `correlation_id` and `nonce` bound to an outstanding request; anything else
  is discarded, never an allow. This is a new feature, not a fix: the module had no requester.
  The AMQP authorization requester requires an AXIAM server of 1.68 or later (contract 1.68). Such
  a server signs every authorization response with the tenant's AMQP subkey and answers on the
  requester's private `reply_to` queue. A server older than 1.68 ignores `reply_to` and answers,
  unsigned, only on the shared `axiam.authz.response` queue, which this requester never reads:
  against it every check times out. There is no option to accept unsigned responses (CONTRACT 1.69
  §8): no AXIAM server sends one to a reply queue, so an unsigned response can only have been
  published by someone else, and it is discarded and logged. During a rolling upgrade from a
  pre-1.68 server, use REST or gRPC authorization until every replica runs 1.68 or later.
- `middleware.RequireScope(scopes ...string)` and `middleware.RequireScopeWith(scopes, opts...)`
  (§11.2 rule 11 d): a local check that the token's `scope` claim contains one of the given scopes.
  The claim is split on single spaces, empty entries dropped (GO-R1-8; it was split on any
  whitespace), so `scope: "administrator"` never passes `RequireScope("admin")`.
- `management_models.go`: the field added by contract 1.68's `openapi.json`.

### Changed

- **`amqp.Consume` takes the message type and the consumer's tenant (contract 1.69, D-8, D-9).**
  The signature is now `Consume(ctx, ch, queue, msgType, tenantID, signingKey, handler, opts...)`.
  **Migration:** pass `amqp.AuthzRequestMessage` or `amqp.AuditEventMessage`, and the tenant (a
  UUID) whose signing subkey `signingKey` is; an application that consumed both types from one
  loop runs two `Consume` loops, one per type. `Consume` returns an error for a missing type or a
  tenant that is not a UUID. The `WithSecurityLogger` event is renamed and now carries the five
  members above.
- **`amqp.Event.Raw` is the bytes the HMAC covered, not the delivery body (C2, #882).** It is the
  received body with its trailing `hmac_signature` member removed (so no member the signature did
  not cover); a handler that re-unmarshals it into a struct is unaffected.
- **Pre-1.67 access tokens (`typ: JWT`) are refused (N14, §10.1 rule 10).** Upgrading this SDK
  before the server makes every such token answer 401 until its holder refreshes it against a 1.67
  or later server (at most one access-token lifetime). Upgrade the server first.
- **`middleware.RequireRole` reads only the `roles` claim and fails closed (N15, D-1).** It no
  longer treats OAuth2 `scope` values as roles. A token with no `roles` claim, an empty one, or one
  that is not an array of strings is refused 403 `authorization_denied`. **Migration:** the
  application must request the `roles` scope (and register it on its OAuth2 client; a service
  account may send `scope=roles` on the client-credentials grant) so the server emits the claim;
  until then every `RequireRole` route answers 403. A route that really meant "this OAuth2 scope"
  moves to the new `RequireScope`.
- `jwks.Claims.Roles` (internal) and `middleware.User.Roles` are now the `roles` claim; the
  `scope` claim is split into the new `middleware.User.Scopes`, and `middleware.User.HasRoles`
  distinguishes an absent `roles` claim from `[]`.

- Monthly dependency refresh (2026-11): `github.com/rabbitmq/amqp091-go` v1.17.0, plus `golang.org/x/{crypto,net,sys,text}` and `genproto/googleapis/rpc` (indirect). CI builds Go 1.26.11 and 1.27.4 (2026-11-02 security releases), the latest patch of each supported major; the `go 1.26.0` floor is unchanged.

- re-vendor CONTRACT.md 1.69 (§9 rule 7: oidc_refresh single-flight per tenant and token)

- Prove different refresh keys run concurrently (#117)

- re-vendor CONTRACT.md after the server merged ilpanich/axiam#893

- re-vendor CONTRACT.md 1.69 (typed consume, BOM refusal, bounded JWKS stale-if-error; axiam#883)

- re-vendor CONTRACT.md 1.69 wire-form clarification (axiam#883)

- re-vendor CONTRACT.md, openapi.json and the management registry

- Bump actions/setup-go from 7.0.0 to 7.1.0

- Build and test with Go 1.26.11 for GO-2026-6859

- Monthly dependency and toolchain update (2026-11)

### Removed

- The AMQP authz requester no longer offers an opt-out for unsigned responses
  (`amqp.AllowUnsignedResponses`, with `AuthzDecision.Unsigned`, added earlier in 1.4.0 and never
  released): no AXIAM server sends one to a reply queue, so the option could admit only a forged
  response (CONTRACT 1.69 §8, server #881). The requester requires a 1.68 server.

### Fixed

- **`OidcRefresh` single-flight is keyed per refresh token (#117, §9).** The flight was one slot
  per client, so a call with refresh token B made while token A was in flight (or inside its
  publish-before-vacate window) joined A and returned A's token set; B was never sent. The slot is
  now a map keyed by a SHA-256 digest of the refresh token and the tenant (never the raw token;
  scope is not part of the key). The tenant is resolved once, before the guard (explicit argument or
  the session's tenant, canonicalised to the lower-case hyphenated UUID), and that one value is both
  the key and the wire `tenant_id`; an unresolvable tenant fails immediately with no slot, no
  discovery fetch and no token call. Rules 6a-6d apply per key with an identity-checked vacate, and
  a vacated slot is removed. The same token still shares one wire call per burst; a different token
  gets its own. `Refresh` (§1, the session's own token) is unchanged.

- `CONTRACT.md` re-vendored at contract 1.69 (byte-identical to axiam, including its later §8
  correction; `openapi.json`, the registry and `proto/` unchanged).
- **Logout-token `kid` (§12.7.3 rule 1, server #880).** `VerifyLogoutToken` already selected the
  key by `kid` and refused a kid-less token as `unknown_kid`; no code changed. Tests now pin a
  server-shaped token (header exactly `{alg: EdDSA, typ: logout+jwt, kid}`) against a two-key JWKS,
  the kid-less refusal, and that §10.1 rules 10 and 11 stay off the logout and ID-token paths.
- **The requester's discard event (§8 consumer obligation 4, server #883).** Every discard logs one
  warning, `axiam_sdk_security: AMQP authz response discarded`, with exactly `timestamp`,
  `exchange`, `routing_key` (the reply queue), `tenant_id` (the requester's own) and `reason`
  (`malformed`, `unsigned`, `signature`, `tenant`, `unknown_request`); before, it named no routing
  key and no tenant. No signature value, nonce or body member is logged.
- **Discard reason order and after-Close answers (§8 consumer obligation 4, contract 1.69 as
  corrected, server #883).** The requester checked `allowed` before the presence of
  `hmac_signature` and checked `tenant_id`, `nonce` and `correlation_id` only after the HMAC, so
  a body with neither `hmac_signature` nor `allowed` was logged `malformed` (now `unsigned`) and a
  badly signed body missing `tenant_id`, `nonce` or `correlation_id` was logged `signature` (now
  `malformed`). The reason is now the first that applies in the normative order. A response
  delivered after `Close` is no longer decoded or dispatched: it is nacked without requeue and no
  discard event is logged. Acceptance is unchanged: no body that was refused is now accepted.
- Tests: the reference vectors' `wire_json` cuts to exactly `canonical_signed_json`, verifies,
  passes the layout check and dispatches; the AuthzRequest producer emits `wire_json` byte for
  byte for the vector inputs; more consumer refusals (`hmac_signature` null, a duplicate member
  nested in `metadata`, a reordered audit event) and a genuine audit event with `< > &`,
  non-ASCII and `\u` escapes in `action` and `metadata` are pinned. `amqp/testdata/v2_reference_vectors.json`
  re-vendored (gains `wire_json`).
- **`AuthzRequester.Close` cancels its broker consumer (GO-R1-4).** Close left the reply-queue
  consumer running on the caller's channel and the goroutine adapting its deliveries blocked
  forever. It now cancels the consumer by a known consumer tag and the goroutine exits.
  `AuthzTransport` gains `Close() error` (new in 1.4.0, so no released implementation breaks).
- README: §10.1 rows for rules 10–12 and the pre-1.67 upgrade window, "rules 2–12" for the raw
  primitive, the snapshot nature of the `roles` claim on `RequireRole` (§11.2 rule 11 e), and the
  requester snippet checks `err` before `defer req.Close()` (GO-R1-5, GO-R1-6, GO-R1-9).

- Resolve the refresh tenant once for key and request (#117)

- Key the oidc_refresh single-flight per refresh token (#117)

- OI-38 review round 2 (axiam#883)

- OI-38 review round 1 (axiam#883)

- Typed consume, discard event fields, BOM refusal, bounded JWKS stale-if-error (OI-38, axiam#883)

- Align with contract 1.69 §8 (OI-16 alignment, axiam#882, axiam#883)

- Layout and drain tests, aud null elements, Close and wire-form docs (OI wave B, round 1)

- Verify received bytes, JWKS cooldown, requester rules of contract 1.69 (OI-16, #111, axiam#880, axiam#881, axiam#882, axiam#883)

- verified-bytes dispatch, access-token rules, roles claim, authz requester (SA-26, C2/N14/N15/N2)

## [1.3.1] - 2026-11-11

### Changed

- Bump bufbuild/buf-action from 1.6.0 to 1.7.0

## [1.3.0] - 2026-11-08

### Changed

- Maintenance release — no notable changes since v1.2.5.

## [1.2.5] - 2026-11-06

### Changed

- re-vendor openapi.json and the management registry (axiam 1.2.3)

## [1.2.2] - 2026-11-04

Contract 1.66 (`CONTRACT.md`, `openapi.json` and `management-registry.json` from axiam `5f9d079`;
`proto/` unchanged): re-vendored byte for byte. **No API change** — the registry is unchanged at 202
operations (only its `spec_digest` moved) and the generated §27 surface is current.

- The §12.1 rule 12b confirmation test (#837): the `axiam_fed_bind` cookie an `SsoStart` response
  sets is presented on the following `SsoComplete` from the same `Client`, and absent from a
  second `Client`'s. It passed against the existing §4 cookie jar; no code changed. Start and
  completion of one federated sign-in must go through the same `Client` (one jar).
  `reauthenticate` (rule 12c, optional) is not exposed.

Contract 1.65 (`CONTRACT.md` as amended 2026-10-31, axiam `d93976b`; `openapi.json`, `management-registry.json`
and `proto/` from axiam `76d35d9`, OpenAPI 1.2.0): vendored from those commits, byte for byte. The
registry is unchanged at 202 operations in 29 namespaces. The release number is the maintainer's.

### Added

- **Native sign-in with a provider ID token** (§37). `Client.LoginWithProviderIdToken(ctx,
  LoginWithProviderIdTokenParams) (OidcTokenSet, error)` is one `POST /oauth2/token` with
  `grant_type=urn:axiam:params:oauth:grant-type:provider-id-token`. `provider` is sent verbatim;
  the raw `nonce` is sent byte for byte; no `openid` or any other scope is added; the ID token and
  nonce are `Sensitive`, never logged or kept; it is never retried and `invalid_grant` is never
  refined. A `5xx` carrying an OAuth2 error body is an `*OAuthProtocolError`. A returned ID token is
  validated under §12.4 with the raw nonce. `AdoptAsCredential` follows `LoginClientCredentials`.
- `NativeNonce() ProviderNonce` (also `(*Client).NativeNonce`) and the `ProviderNonce` type
  (`Raw Sensitive`, `Hashed string`): 32 CSPRNG bytes, base64url without padding, and its lower-case
  SHA-256 hex (§37.4).
- **`IdpHint *string`** on `OidcBeginParams` (emitted once as `axiam_idp_hint`; a same-named
  `ExtraParams` entry is dropped) and on `OidcParParams` (pushed in the body, never in the redirect
  URL). Empty or over 256 bytes is refused before any request (§12.1, §26.2 rule 8).
- The §9 confirmation test: a `400 invalid_grant` on `OidcRefresh` makes one wire call, every
  concurrent waiter receives that one error, and the spent token is never presented again.

- Native sign-in with a provider ID token and idp_hint (contract 1.65 §37)

### Fixed

- **C165-06:** `LoginWithProviderIdToken` on a `Client` built without `WithOidcClientID` returns an
  `*AuthError` before any request (it used to send `client_id=` empty).
- **C165-07:** the local refusals of `LoginWithProviderIdToken` (empty `Provider`, `IDToken`,
  `Nonce`) and of `IdpHint` (`OidcBegin`, `OidcPar`: empty or over 256 bytes) are
  `*ValidationError`, so `errors.As` catches them; they were untyped errors.
- **C165-14 (§12.1 rule 3, contract 1.65 as amended):** a `POST` to an `/oauth2/*` endpoint never
  follows a redirect. `CheckRedirect` returns `http.ErrUseLastResponse` for it and the `3xx` is
  surfaced as a `*NetworkError` that does not echo the `Location`. Before, a `307`/`308` re-sent
  the form (client secret, provider ID token, raw nonce) to the target, cross-host included.
- **C165-11 (D-N36, §26.2 rule 8):** `OidcPar` with a nil `IdpHint` pushes the `axiam_idp_hint`
  the `OidcBegin` URL of `Request` carries; the `IdpHint` argument wins when both are set.

- Contract 1.65 review findings (C165-04, -06, -07, -08, -11, -14)

### Changed

- **Server floor (D-N33):** the federation-config admin calls (`Federation.CreateConfig`,
  `GetConfig`, `ListConfigs`, `UpdateConfig`) of this 1.2-line SDK need an AXIAM server **1.2.0 or
  later**: `FederationConfigResponse.NativeLogin` is required from 1.2.0, and a response from an
  older server decodes with `NativeLogin` set to its zero value (`encoding/json` does not enforce
  required members).
- Regenerated management members from the 1.2.0 spec and registry: `default_idp` on the OAuth2
  client create/update/response types, `refresh_reuse_response` (`RefreshReuseResponse`,
  `OAuth2Policy`) on the settings bodies, `native_login` (`NativeLoginTrustRequest` and
  `NativeLoginTrustResponse`) on the federation config types. The read-then-write settings update
  keeps `refresh_reuse_response`.
- **Server behaviour to know about:** a replayed refresh token now ends the session server-side by
  default (`oauth2.refresh_reuse_response = revoke_session`; an organization can set `refuse`). An
  `invalid_grant` from `OidcRefresh` therefore means the session is over: do not retry with the same
  token. `OidcRefresh`'s single-flight guard (§9) is what keeps this SDK from causing it.

- re-vendor CONTRACT.md 1.66 as amended at ilpanich/axiam 5f9d079

- re-sync contract 1.66 and openapi.json; confirm the federated sign-in cookie binding (§12.1 rule 12b)

- re-vendor openapi.json and the management registry (logout/reset-mfa 500, D-N44)

- re-vendor openapi.json and the management registry (end_session 500, D-N42)

- re-vendor contract 1.65, openapi 1.2.0 and the management registry

### Source compatibility

- The regenerated structs gained fields, which breaks only **unkeyed composite literals** of them
  (Go's compatibility convention tolerates new fields): `CreateFederationConfigRequest`,
  `UpdateFederationConfigRequest` and `FederationConfigResponse` (`NativeLogin`),
  `CreateOAuth2ClientRequest`, `UpdateOAuth2ClientRequest` and `OAuth2ClientResponse`
  (`DefaultIdp`), and `SecuritySettings`, `SetOrgSettings` and `TenantSettingsOverride`
  (`OAuth2` / `RefreshReuseResponse`). The hand-written `OidcBeginParams` and `OidcParParams` gained
  `IdpHint`. Add the new fields to any such literal; keyed literals are unaffected.

## [1.1.3] - 2026-10-29

### Changed

- Pin protoc-gen-go to v1.36.12 to match the protobuf runtime

- Build Go 1.27.3 and 1.26.10, the latest patch of each supported major

- Update Go module dependencies

- Bump github.com/rabbitmq/amqp091-go

- Bump Swatinem/rust-cache from 2.9.2 to 2.9.3

## [1.1.2] - Unreleased

Contract 1.64 as amended twice on 2026-10-23 (axiam `b3f8687`; `openapi.json`, `management-registry.json`
and `proto/` from `356a6da`, the platform PR #793 merge): `CONTRACT.md`, `openapi.json`,
`management-registry.json` and `proto/` are vendored from that commit, byte for byte. The
contract adds no operation (202 across 29 namespaces, unchanged) and no generated surface moves.
Every change below is source-compatible, so this is a patch: `OAuthProtocolError` gains a
field, which breaks only an unkeyed `OAuthProtocolError{…}` composite literal (one that lists
fields by position).

### Fixed

- **A `429 rate_limit_exceeded` on a device-code poll is waited out** (§14.2 rule 9, last
  paragraph; §14.6; contract 1.64 item b). `DeviceLogin` waits the `Retry-After` as a minimum
  (capped at the `expires_in` deadline, after which it raises `expired_token` and sends nothing),
  counts the wait as one interval, does not raise the interval for it, and polls again. Before,
  the loop re-polled at the plain interval and ignored the header.
- **`/oauth2/*` answers `429 {"error":"rate_limit_exceeded"}` as `*OAuthProtocolError`** with
  `ErrorCode == "rate_limit_exceeded"` and the new `RetryAfter` field, and no longer as a
  `*NetworkError` (§2, §12.3 rule 3; §14.2 rule 9 of 1.63). Any other `429` stays a
  `*NetworkError`, now carrying `Retry-After`. `DevicePoll` itself still makes one request and
  raises; only the loop waits.
- **C163-16: the JWKS fetch uses the SDK's `http.Client`.** The OIDC relying-party helpers built
  their JWKS cache with the client on the cache but not on the registered resource, so the fetch
  went out on the JWKS library's default client, without the SDK's CA, client certificate or
  timeout. `jwk.WithHTTPClient` is now passed to `Register` (on a jar-less copy; see below).
- **A 5xx on a device poll is a transport failure whatever its body** (§14.2 rule 6 as amended;
  C164-16). `500 {"error":"server_error"}`, the body the server sends, does not end the flow;
  that held already, and is now tested.
- **The status decides on a poll's 429** (§14.2 rule 9 as amended; C164-04, C164-17). Only a `429`
  whose body is `rate_limit_exceeded` is the typed `*OAuthProtocolError`; a `429` naming
  `slow_down`, `authorization_pending` or `invalid_grant`, or with no body, and a `503`, is a
  `*NetworkError` carrying `Retry-After`, never read as the answer its body names. `DeviceLogin` waits any of them as a minimum, counted as
  one interval, the interval unchanged.
- **The device poll is §16-retried inside the attempt** (§14.2 rule 6, §16.2; C164-25). A
  transport failure or a 5xx whatever its body is retried under the bounded read-only policy
  (at most three attempts, the waits capped at the grant's deadline), then surfaced; a 429 or any
  4xx is never retried inside the poll, so the 429 wait is the loop's and is never waited twice.
  `WithRetryDisabled` gives one attempt. Before, `DevicePoll` sent once and `DeviceLogin` spent a
  full interval on each 5xx.
- **The device-grant deadline is wall-clock** (§14.2 rule 4; C164-05). It runs from the
  authorization response, so the time spent in `OnUserCode` and in each request counts; before it
  was `expires_in` minus the sum of the waits, and a slow server could be polled past the deadline.
- **The JWKS fetch carries no session cookie** (§12.1 rule 3, 1.63; C164-02). The C163-16 fix gave
  the fetch the SDK's client with its cookie jar, so after `Login` it sent `axiam_access` and
  `axiam_csrf` to `/oauth2/jwks`. It now uses a jar-less copy that keeps the CA, the client
  certificate and the timeout.
- **`CibaAwait` honours a 429's `Retry-After`** (§33.7 rule 5; C164-23): it waits at least that
  long, counted as one interval, the interval unchanged. `OAuthProtocolError.RetryAfter` is also
  set on the CIBA, registration and SSF paths that map through the same helper.
- **C163-19: `/oauth2/` is matched under the client's base path**, not anywhere in the path. The
  federation routes under `/api/v1/auth/federation/oauth2/` now take the session cookie and the
  CSRF header like any other management route (they did not before; harmless, but wrong). A root
  `/oauth2/*` URL under a prefixed base (a discovery document's, or a prefix-stripping proxy's) is
  still recognised (C164-24).

### Added

- `OAuthProtocolError.RetryAfter` (`time.Duration`, zero when absent).
- Tests (`contract_164_test.go`, `contract_163_test.go`, `oidc_jwks_client_test.go`,
  `oidc_ciba_test.go`): the §14.6 contract 1.64 cases
  (`TestDeviceLoginWaitsOutA429RetryAfterAndKeepsTheInterval`,
  `TestDeviceLoginCapsA429RetryAfterAtTheDeadline`,
  `TestDeviceLoginA429SlowDownBodyDoesNotRaiseTheInterval`,
  `TestDeviceLoginABodilessA429HonoursRetryAfterAsAFloor`); the 500 `server_error` poll
  (`TestDeviceLoginA500ServerErrorBodyMidPollIsNotTerminal`); the wall-clock deadline
  (`TestDeviceLoginDeadlineIsWallClockNotASumOfWaits`); the in-poll §16 retry
  (`TestDeviceLoginRetriesA5xxInsideThePollNotAFullInterval`,
  `TestDevicePollRetriesA5xxUnderTheBudgetThenSurfaces`,
  `TestDevicePollRetriesATransportFailureUnderTheBudget` (C164-38: a connection reset, twice
  then tokens, three times then `*NetworkError`, retry disabled one request),
  `TestDeviceLoginInPollRetryIsCappedAtTheDeadline` (C164-41: on an injected clock, waits
  `[1s 29s]`, one request)); C163-08
  (`TestOAuth2RequestsAfterLoginCarryNoSessionAndAManagementPostCarriesBoth`); C163-09 (a stated
  member, and nothing differing, for both open-enum members); C163-16
  (`TestOidcJWKSFetchPresentsTheClientsCertificate`, `TestOidcJWKSFetchHonoursTheClientsTimeout`),
  C164-02 (`TestOidcJWKSFetchAfterLoginCarriesNoSessionCookie`); C163-19
  (`TestIsOAuth2PathIsAnchoredToTheBasePath`); C164-23 (`TestCiba_AwaitWaitsOutA429RetryAfterAsAMinimum`).

### Changed

- C163-18: the 1.1.1 note on the manifest's refusal read "before any wire call"; it is *before any
  write* (the plan has read the profile by then). README: the pin is `@v1.1.2` and the
  conformance sentence says contract 1.64.

### Notes

- Contract 1.64 (c), the refusal naming the member and, where the SDK keeps it, the value, needs
  no change here: this SDK's `*ValidationError` already names both (D-15: the raw value is kept).
- Items (a), (d) to (j) of §34.8 are informative and change no code here.
- Round 3 of the 1.64 conformance review (C164-38, C164-41) changes tests only: the in-poll retry
  of a transport failure is now pinned (a mutant that stops retrying it fails), and the deadline
  test of the in-poll retry runs on an injected clock and fails by assertion, not by timeout,
  when the bound is lost. No code or behaviour changes.
- CI: the floor leg runs Go 1.26.10 (GO-2026-6809 in `crypto/x509`, found in 1.26.9, fails
  `govulncheck`); `go.mod` stays `go 1.26.0`, and the README and `version_policy_test.go` say
  1.26.10.

## [1.1.1] - Unreleased

Contract 1.63 (axiam `d919ba0cc`): `CONTRACT.md`, `openapi.json`, `management-registry.json` and
`proto/` are vendored from that commit, byte for byte; the §27 surface is regenerated (202
operations across 29 namespaces, unchanged; only doc comments moved). No public type changes, so
this is a patch.

### Fixed

- **No session cookie and no `X-CSRF-Token` on `/oauth2/*`** (§6.1 rule 11, §12.1 rule 3; §14.6).
  A Client whose jar held session cookies from `Login` used to send them, and the captured CSRF
  token, to the device-authorization, token, introspection and revocation endpoints. Every
  `/oauth2/*` request now goes out with neither; the jar itself is untouched.
- **C162-07 (#99): an unknown open-enum value is no longer re-sent on a manifest update.** When
  a profile read returns a `termination_action` or `service_type` this SDK does not know, on a
  member the manifest does not state, `Plan` and `Apply` refuse with a `*ValidationError` naming
  the member and the value, before any wire call (§27.6.2 item 4 as amended in 1.62).

### Notes

- Contract 1.63 (c), the local refusal of a reserved `tenants.` / `gdpr.` audit action, has no
  code here: this SDK ships an AMQP consumer (HMAC verification, reactors) and no producer for
  `axiam.audit.events`; it ships no helper that builds or signs an `AuditEventMessage`, so there
  is no publish to guard.
- `DeviceAuthorizationRequest.client_id` is now optional in `openapi.json`; this SDK builds that
  form from the Client's configuration and models no such type, so nothing changes.
- This SDK generates no DPoP proof (`internal/dpop` verifies only), so the §21.7.4 key-lifetime
  rule does not apply.

## [1.1.0] - 2026-10-16

Contract 1.62 (axiam `d25413506`, the 1.1.0 release): the contract 1.61 fields that were
to ship as 1.0.1, which was never tagged and is folded in here, and everything contract 1.62
adds. `CONTRACT.md`, `openapi.json`, `management-registry.json` and `proto/` are vendored from
that commit, byte for byte. §27 is now 202 operations across 29 namespaces (190 across 28 at
1.0.0), and eleven `replace` operations (§34.6 item o).

### Added

- **The `network` namespace** (§36, §34.6 l): `client.Network()` with twelve operations —
  `ListSegments`/`ListSegmentsAll`, `CreateSegment`, `GetSegment`, `ReplaceSegment`,
  `DeleteSegment`, `ListProfiles`/`ListProfilesAll`, `CreateProfile`, `GetProfile`,
  `ReplaceProfile`, `DeleteProfile`, `GetPolicy`, `ReplacePolicy` — and the models
  `NetworkSegmentResponse`, `NetworkReplyProfile`, `NetworkReplyProfileInput`,
  `NetworkPolicyResponse` and the create and replace requests. Every write is conditional on
  the version you read and is never retried; `DeleteSegment` and `DeleteProfile` take it as an
  `int64`. `POST /api/v1/network/decide` is FreeRADIUS's route and is not SDK work.
- **`ConflictError.ReasonCode`** (§36.3 rule 2, §36.4): the `reason_code` of a `409`
  (`stale_version`, `strands_profile`, `has_children`, `site_gone`, `duplicate_name`,
  `duplicate_vlan`, `duplicate_rank`, `profile_exists`, `other`); an unknown value is surfaced
  verbatim, an absent one is empty. A management `403` now also carries `AuthzError.Action` and
  `ResourceID` (§2), which the management path had not been reading out of the body.
- **`network` in the manifest** (§27.6.2, §34.6 n, u, v, w): `ManagementManifest.Network`
  (`NetworkSpec`, `NetworkSegmentSpec`, `NetworkProfileSpec`, `NetworkPolicySpec`), planned and
  applied policy, segments, profiles after everything else. A segment is keyed by site + kind +
  name with `kind` in the wire spelling (`access` or `quarantine`), a profile by its segment, the
  policy a singleton; `filter_ids` compare as a set and a repeat is refused at `Plan` with zero
  wire calls; every member is judged on the value as the read returns it, so a stated
  `session_timeout_secs` above the cap plans an `Update` whose `Apply` the server refuses with
  `403`, reported as the step's failure. A `409` fails its step; `StepOutcome.ReasonCode` and
  `ManifestFailure.ReasonCode` carry the reason. There is no pruning, here as for every other
  namespace of this SDK's manifest.
- **`SsfStream.ToInputWith(SsfStreamChanges)`** (§32.2, §34.6 e): the change-taking
  read-modify-write form. It sends `EventsRequested` and `ExpectedUpdatedAt` as read (the
  server's own string; an empty list as `[]`) and cuts `EventsRequested` to a lowered
  `EventsAllowed`. `ToInput()` remains, and its documentation now names the caller's duty.
- **`Certificate.UserID`** (§27.11 rule 5): `*uuid.UUID`, optional and nullable, on
  `Certificate` and `GeneratedCertificate` — a UUID decodes, `null` and an absent member
  both give `nil`, never synthesised from `Metadata` — and an optional request member on
  `CreateCertificateRequest` and `SignCertificateCSRRequest`, sent exactly as given and
  absent when nil.
- **`SsfStreamInput.ExpectedUpdatedAt`** (§32.2, §32.3 rule 4): `*string`, sent exactly as
  the stream's `UpdatedAt` was read and absent when nil. A `409` on the update is
  `ErrConflict` and is not retried.

### Changed

- **BREAKING (source): the request `UserID` is a `*string`** (§27.11 rule 5, §34.6 i).
  `CreateCertificateRequest.UserID` and `SignCertificateCSRRequest.UserID`, which this release's
  1.61 fields introduced as `*uuid.UUID`, are plain optional strings: a value that is not a
  UUID is no longer unrepresentable, it reaches the server, and the server's `400` is surfaced.
  A caller that assigned a `*uuid.UUID` passes `ptr(id.String())` instead. The response member
  `Certificate.UserID` stays `*uuid.UUID`.
- **The device grant authenticates its client at both endpoints** (§14.1, §34.6 m and t). A
  client built with `WithOidcClientSecret` now sends the secret as `client_secret` in the
  form body at `DeviceAuthorize` as well as at every `DevicePoll` (it had sent it at neither,
  on 1.60's "MUST NOT"), never `Authorization: Basic`; a public client still sends none at
  either and is not refused; an mTLS client presents its certificate at both; the poll sends
  `client_id` on every poll. A `401 invalid_client` is an `*OAuthProtocolError` after one
  request. A deployment whose device clients are confidential must configure the secret.
- **`SsfStream.ToInput()` sends `ExpectedUpdatedAt`** — the read's `UpdatedAt` — so an
  update built from a read of a stream written since (a receiver's pause or narrowing)
  answers `409` instead of putting the old value back; set it to nil for the previous
  last-writer-wins.
- **`SsfAPI.UpdateStream`'s documentation states the three meanings of `EventsRequested`**
  (§32.2, §34.6 h): nil resets the stream to every allowed event, an empty non-nil slice is
  the receiver's "none", a list is stored as given.
- The generator types a required integer query parameter as `int64` (the `version` of the two
  network deletes) rather than a string; no earlier operation had one.

### Fixed

- **`SsfStreamInput.EventsRequested` can be sent as `[]`** (§32.2, contract 1.61): it was
  generated with `omitempty`, which dropped an empty list, so a receiver's "none" went back
  on an update as an absent member — and the server resets an absent one to every allowed
  event. It is now `omitzero`: a nil slice is absent, a non-nil empty slice is `[]`.
  `SsfStream.ToInput()` returns a non-nil empty list for an empty read, so the
  read-modify-write form keeps the narrowing (this also answers ilpanich/axiam#631).
- **Contract 1.62 corrections re-vendored** (axiam `d25413506`): `CONTRACT.md`, `openapi.json`
  (version 1.1.0) and `management-registry.json` byte for byte, `proto/` unchanged; the README's
  conformance statement now names §36 and states that manifest pruning is not offered in any
  namespace (§27.10); a wire test pins that no adopted credential is sent as `Authorization` to
  either device endpoint or a token request (§14.6, §12.1 rule 3; C162-05, C162-11, C162-12).
- **`openapi.json` and `management-registry.json` re-vendored from axiam `e8722b668`** (release PR
  #716, the atomicity-race fixes): the spec documents the `409` responses (and `403`/`404` on the
  account-deletion cancel) the server gained; digest
  `sha256:7c3a5091d9d515b1aa3e157e74d342faf64a2c88e735f3c873b66951b3fac8a1`. `CONTRACT.md` and
  `proto/` are unchanged, the generated management surface is unchanged
  (`go run ./internal/cmd/genmanagement -check` is clean) and no source changed.

### Notes

- `CibaPendingList.total_pending` and `truncated` (§33.3 rule 16) are not modelled: the type
  belongs to a console route no operation returns and no SDK drives (§34.6 d: "not modelled"
  is conformant).
- Items (f) and (g) of §34.6 already held in this SDK: a request member that can be unset is a
  pointer with `omitempty`, so an assigned `nil` is omitted and `null` is never sent, and
  `SsfStream.UpdatedAt` and `SCIMTargetResponse.UpdatedAt` are the server's own strings. Tests
  now pin both.
- The README's SemVer sentence now says that a contract record may add a member or widen a type
  in a minor release and that a removal waits for 2.0.0.
- This SDK generates no `private_key_jwt` client assertion (§21.8, optional) and no DPoP proof
  (it implements the resource-server half of DPoP only), so a device-grant client that needs
  either is refused `invalid_client`.

## [1.0.0] - 2026-10-10

The 1.0.0 release of the Go SDK: the first stable version, from which the module
follows semantic versioning. It ships one `*axiam.Client` over REST (login, MFA,
refresh, logout, the acting tenant, the mTLS device login, authorization checks, the
§27 management API — 190 operations across 28 namespaces, generated from the vendored
registry — and the OAuth2/OIDC relying-party, device, token-exchange, UMA, PAR, CIBA
and RFC 7592 helpers), a gRPC client (authorization, `GetUserInfo`, token validation
and introspection), an AMQP consumer with HMAC verification and the reactor runtime,
local JWKS verification with `net/http` middleware, the webhook-signature verifier, the
OPAQUE login path and the SSF receiver helper. It conforms to **contract 1.60**
(`axiam` `8df0e11`): CONTRACT.md §1–§13 and §12.7, §14, §15, §17, §19, §20, §21, §22,
§23, §24, §25, §26, §27, §28, §28.12, §29, §30, §31, §32 and §33, with §32.7 and §33.2
signed (including §6.1 mTLS), the §34.2 clarifications and the §34.4 rows contract 1.60
assigns this SDK. `CONTRACT.md`, `openapi.json`, `management-registry.json` and `proto/`
are vendored from that commit.

### Breaking changes

Since `v1.0.0-beta17`:

- **SSF replay store** (§32.7 step 9, §34.2 P4; contract 1.60 B1). `SsfReplayStore.CheckAndRecord`
  returns `(bool, error)` instead of a bare `bool`. A store that cannot answer returns an
  `error` and gives **no verdict**: `VerifySet` returns a `*NetworkError` with no
  `SetFailureReason` and the store's error as its cause (answer a push endpoint with a
  `5xx`, so the transmitter retries); `Poll` leaves the SET **unjudged** — in neither
  `Events` nor `Refused`, its `jti` not recorded — lists it in the new
  `SsfPollResult.Unjudged`, and asks the store nothing more in that poll. The 1.59 advice
  to return `false` when the store cannot answer is withdrawn: it turned an outage into
  a `replayed` refusal the caller acknowledges, losing an event that was never processed.
  *Migration:* give a custom store the signature
  `CheckAndRecord(jti string, window time.Duration) (bool, error)` — `(true, nil)` for a
  new `jti`, `(false, nil)` for one already held, `(false, err)` when it cannot answer.
  `MemorySsfReplayStore` never fails.
- **Federation configuration updates** (§27.15 note 8). The ten nullable members of
  `UpdateFederationConfigRequest` — `MetadataURL`, `IdpSigningCertPEM`,
  `IdpMetadataSigningCertPEM`, `ProviderSlug`, `AuthorizationEndpoint`, `TokenEndpoint`,
  `UserinfoEndpoint`, `AppleTeamID`, `AppleKeyID`, `ButtonIcon` — are `Nullable[string]`
  instead of `*string`, because an explicit `null` now clears each one and a pointer
  cannot send `null`. *Migration:* replace `ptr(v)` with `axiam.ValueOf(v)`; use
  `axiam.NullOf[string]()` to clear; leave the field unset to keep the stored value.

### Added

- **Contract 1.60 model members**, from the regenerated §27 surface:
  `SCIMTargetInput.ExpectedUpdatedAt` (§31.3 rule 4 — sent exactly as given; a stale one
  is `409`, surfaced as `*ConflictError`); `WindowMinutes` on
  `CreateNotificationRuleRequest`, `UpdateNotificationRuleRequest` and
  `NotificationRuleResponse` (§27.15 note 1 — passed through, never clamped);
  `AllowSha1Signatures` and `IdpMetadataSigningCertPEM` on the three federation
  configuration models (§27.15 notes 6 and 7 — sent only when set; an older server's
  response decodes as `false` / `nil`).
- **`SsfUnjudgedEvent`** (§19.1 `ssf_unjudged`, contract 1.60): emitted to a telemetry
  hook when `SsfReceiver.Poll` returns normally leaving SETs unjudged, with the count
  and the category (`SsfUnjudgedReplayStore`, `SsfUnjudgedKeyFetch`) and never a `jti`.
- **Discovery**: `OidcConfiguration` decodes `revocation_endpoint_auth_methods_supported`,
  `introspection_endpoint_auth_methods_supported` and their two signing-algorithm lists
  (§21.5), optional — nil from a server before 1.0.0, and informational either way.
- **RFC 7592 client configuration** (§28.12, contract 1.53):
  `Client.ReadClientRegistration`, `UpdateClientRegistration` and
  `DeleteClientRegistration`, and `ClientRegistration` (tolerant decoding; unknown
  members kept in `Extra` so a read round-trips through an update;
  `RegistrationAccessToken` and `ClientSecret` `Sensitive`). The URI is used only at the
  client's own origin (a local `*ValidationError` otherwise); the bearer travels on a bare
  transport with no cookie jar and no redirects; neither write is retried, the read never
  on a `4xx` other than `408` / `429`.
- **Management namespaces** `Directory()` (§30), `SAML()` (§29), `SCIMTargets()` (§31)
  and `Ssf()` (§32), generated, with the contract's call-site warnings in their doc
  comments. `Nullable[T]` (`ValueOf`, `NullOf`) for the members where `null` is not absent
  (`UpdateDirectoryConfig.GroupBaseDn` / `GroupFilter`, `SAMLIdpInfo.ActiveCredentialID` /
  `NextCredentialID`, and the federation update members above).
  `ParseSAMLSpMetadataFromURL` / `FromXML`, with a local exactly-one check on
  `SAML().ParseSpMetadata`. Read-modify-write helpers: `DirectoryConfig.ToInput`,
  `SAMLServiceProvider.ToInput`, `SCIMTargetResponse.ToInput`, `SsfStream.ToInput`.
- **SSF receiver helper** (§32.7): `NewSsfReceiver`, `SsfReceiver.VerifySet` (the
  nine-step verification, refusals readable with `SetFailureReasonOf`),
  `SsfReceiver.Poll` (RFC 8936, nothing acknowledged on the caller's behalf),
  `SetFailureReason.PushErrorCode`, `NewSetErr`, a pluggable `SsfReplayStore` with
  `MemorySsfReplayStore` (bounded in time, unbounded in count),
  `SsfEventTypeVerification` and `SsfEventTypeStreamUpdated`.
- **CIBA** (§33): `Client.CibaInitiate` (never retried), `CibaPoll`, `CibaAwait`
  (injectable `CibaClock`, `slow_down` cumulative, local `expired_token` at the deadline)
  and `CibaHandlePing` (no I/O, constant-time bearer check); `CibaRequestSigner` for the
  §33.2 signed form (PS256, ES256, EdDSA — the caller's `crypto.Signer` or PEM and
  algorithm, signed with the standard library). `ErrAccessDenied` and `ErrExpiredToken`,
  matched through the new `OAuthProtocolError.Is` (which still matches `ErrAuth`).
- **Discovery for CIBA**: the four CIBA members on `OidcConfiguration`, and
  `MtlsEndpointAliases.BackchannelAuthenticationEndpoint` — the seventh alias of the
  amended §21.3.1 vector A, which the tests pin from the vendored `CONTRACT.md`.

- The four revocation and introspection discovery members, optional (contract 1.60 §21.5)

- A failed key fetch counts toward the minute; ssf_unjudged telemetry (contract 1.60 P6, C-4)

- Federation update clears with an explicit null; the contract 1.60 model tests

- A replay store that cannot answer gives no verdict (contract 1.60 B1)

- CIBA initiation, polling and ping helpers, signed form (CONTRACT §33, §21.3.1)

- SSF stream management tests and the receiver helper (CONTRACT §32, §32.7)

- Directory namespace semantics and generator infra (CONTRACT §30)

- RFC 7592 client configuration operations (CONTRACT §28.12)

### Changed

- **`SCIMTargetResponse.ToInput` sets `ExpectedUpdatedAt`** to the read's `UpdatedAt`, as
  §31.3 rule 4 asks of a composed read-modify-write: an update built from a read lands
  only if nobody wrote the target since, and is `409` otherwise — reload and retry. Set
  it to `nil` for the server's own read-time check (last writer wins).
- **SSF key fetches** (§34.2 P6). The once-a-minute limit now counts every failed fill or
  expiry refresh as well as the unknown-`kid` refetch, and never a successful fill: a JWKS
  outage costs one fetch a minute, and inside the minute after a failed fetch the SET gets
  no verdict (`*NetworkError`; `Poll` raises having recorded nothing). The cache expires
  300 s after the fetch that filled it, inside P6's ten-minute bound.
- **`SsfReceiver.Poll` judges the whole batch** (steps 1 – 8) before it records any `jti`
  (§34.2 P1, first form): a JWKS or discovery failure mid-batch aborts the poll having
  recorded nothing.
- **Generated code**: `PATCH` support; the implicit `{tenant_id}` for `directory`, `saml`
  and `ssf`; URI-valued enum constants named by their last path segment
  (`SsfEventTypeSessionRevoked`); an encoding refusal for an unknown `ScimTargetAuth` /
  `ScimTargetScope` type (decoded, rendered for a log line, never sent). Replacement
  operations no longer say every field is required — they name the constructor and say an
  omitted optional member takes its default — and only a sparse update body is called
  sparse. `federation.update_config` carries the §27.15 note 8 null rule in its doc comment.
- **Sparse updates send an empty list** (§27.4 rule 5, §30.2): a list member of a sparse
  update body is `omitzero`, so `nil` is absent and `[]T{}` is sent as `[]` —
  `Directory().Update` can clear `TrustAnchorsPEM` or `GroupMappings`.
- **Documentation**: the actor token of a token exchange comes from the same client's
  `LoginClientCredentials` (§15.2 rule 9; `TokenExchangeParams.ActorToken`, the README and
  `examples/token-exchange`), and any other is answered `400 invalid_request`, surfaced
  unchanged; the README says a broker confirm is not evidence that AXIAM saw a message,
  and that a minimal-profile server reads no AMQP queue (§8); the README's `Poll`
  sample acknowledges a `replayed` SET in `ack` instead of reporting it in `SetErrs`
  (§34.2 P2); operation counts read 190
  across 28 namespaces, and seven aliasable mTLS endpoints.
- **Toolchain**: the CI floor moves from Go 1.26.7 to 1.26.9, and `golang.org/x/net`
  from v0.58.0 to v0.60.0 (with `x/crypto` v0.57.0, `x/sys` v0.48.0, `x/text` v0.42.0).
  These modules declare `go 1.26.0`, so `go.mod` now reads `go 1.26.0`; every 1.26.x
  toolchain satisfies it and `MinGoVersion` stays `"1.26"`.

- re-vendor at axiam 8df0e11 (the R1W1 tls_client_auth note, the spec digest)

- README at contract 1.60; the 1.0.0 changelog

- re-vendor contract 1.60, the spec and the registry (axiam 3ed6547)

- Actor token from the same client's client_credentials, AMQP minimal-profile note (contract 1.60)

- re-vendor CONTRACT.md at 1.60 (draft)

- golang.org/x/net v0.60.0 for the govulncheck advisories

- Raise the floor toolchain to go1.26.9 for the stdlib advisories

- Contract 1.59 conformance statement and changelog

- The generated docs agree with the types (R-28, F-GO-08)

- The replay store fails closed when it cannot answer (R-4, F-GO-09)

- re-vendor CONTRACT.md at contract 1.59 (axiam fe369eb)

- Lint clean-ups on the contract 1.58 code

- Contract 1.58 conformance statement, usage, changelog

- scim_targets namespace required tests (CONTRACT §31)

- Saml namespace required tests (CONTRACT §29)

- re-vendor contract 1.58 artifacts and regenerate §27 surface

- Bump dtolnay/rust-toolchain

- re-vendor openapi.json + management-registry.json after utoipa 6

- Bump bufbuild/buf-action from 1.5.0 to 1.6.0

### Fixed

- **SSF replay store errors** (§34.2 P3, contract 1.60 C-1). One of this SDK's own §2
  errors returned by a store now passes through unchanged, and a §32.7 refusal returned
  as a store failure no longer answers `SetFailureReasonOf` (`Poll` could have read it as
  a refusal): no store failure surfaces carrying a reason code.
- **SSF `Poll` no longer records a `jti` it does not return** (§34.2 P1, R-1): a JWKS
  fetch failing on a later SET used to leave the earlier SETs recorded and unreturned, so
  re-offered they read `replayed` and were lost.
- **RFC 7592 update body** (§28.12.2 rule 4, §34.2 P12.4; A2, R-23).
  `UpdateClientRegistration` no longer sends `redirect_uris`, `grant_types` or
  `response_types` as `[]` when the read lacked them, keeps a member of unexpected shape
  as read, and drops no non-string item: a list with a non-string item stays in
  `ClientRegistration.Extra` verbatim and its field is nil.
- **CIBA deadline** (§33.7 rules 4 and 5, §34.2 P10; B3, R-14). A §16 retry inside a
  `CibaAwait` poll never waits past the request's deadline (`ReceivedAt + ExpiresIn`): its
  wait, `Retry-After` included, is capped at the time left and served on the injected
  `CibaClock`, and when it ends at the deadline no request follows and the local
  `expired_token` is raised. A bare `CibaPoll` keeps §16's bounded budget.
- **CIBA `5xx`** (§33.4, §33.7 rule 5, P8; R-11). A `5xx` on `CibaPoll` is a
  `*NetworkError` whatever its body, so AXIAM's `500 {"error":"server_error"}` is retried
  under §16 instead of ending `CibaAwait` as an `OAuthProtocolError`.
- **SCIM targets** (§31.2, §7 rule 1, P12.2; R-21). `json.Marshal` of a response carrying
  an unknown `auth` / `scope` type no longer fails; the refusal is on the request path,
  which still refuses it locally with nothing sent.

- A store's own section 2 error passes through; a refusal from the store has no reason (contract 1.60 C-1)

- A section 16 retry inside ciba_await never waits past the deadline (contract 1.60 B3)

- The RFC 7592 update body is built from what the read carried (contract 1.60 A2)

- A sparse update can send an empty list (R-26, F-GO-03)

- An unknown union arm renders for a log line, refused only on send (R-21, F-GO-07)

- Poll records no jti before the whole batch is judged (R-1, F-GO-02)

- A 5xx on ciba_poll is transient whatever its body (R-11, F-GO-01)

### Security

- **No store outage loses an event.** The replay-store change above closes the path by
  which a shared cache that was down turned unprocessed SETs into acknowledged
  `replayed` refusals.
- **A JWKS outage is not amplified**: one key fetch a minute, not one per SET; and a key
  the transmitter removes from its JWKS stops verifying SETs within 300 s, when the
  cache expires (§34.2 P6).
- **`govulncheck`**: the toolchain and `golang.org/x/*` moves above clear eleven
  standard-library advisories (`net/http`, `net/textproto`, `crypto/tls`,
  `html/template`, GO-2026-6599 … GO-2026-6617) and four reached through the gRPC/http2
  path.

## [1.0.0-beta17] - 2026-09-25
Contract 1.51 (the `axiam-domo-demo` dogfooding remediation). Re-vendors
`CONTRACT.md`, `openapi.json` and `management-registry.json` from `axiam`
commit `56fbe44`; `proto/` was already identical.

### Added

- Metadata, two-shape role bindings, service accounts (CONTRACT §27.6.1, contract 1.51)

- Validate_token / introspect_token (CONTRACT §1.1.1, §10.3, contract 1.51)

- Authenticate_device(), the mTLS device login (CONTRACT §6.1 rules 6-10)

- Acting tenant, X-Axiam-Tenant (CONTRACT §5.2 rule 1, contract 1.51)

- Re-vendor contract 1.51 and regenerate the §27 surface

- **Acting tenant** (CONTRACT.md §5.2 rule 1). `axiam.WithActingTenant(uuid.UUID)`
  at construction and `Client.ActingTenant(uuid.UUID) (*Client, error)` /
  `Client.ClearActingTenant() *Client` on a live client set `X-Axiam-Tenant` on
  every same-origin REST request — management, `CheckAccess`/`BatchCheck`,
  refresh, logout, and the self-service account and WebAuthn posts (the
  server decides which ones ignore it). `ActingTenant` returns a NEW handle
  sharing the caller's session but never its acting-tenant field, so two
  goroutines acting on two tenants over one login cannot race each other's
  header. Gated client-side on `OrganizationLevel`/`ReachableTenantIDs` once a
  login result has reported them; a session holding none sends the header and
  lets the server's `403` answer. REST-only — no gRPC metadata is invented.
  The §17 decision memo is now keyed on the acting tenant too, so a cached
  answer for one tenant cannot be returned for another. `*Client`'s internal
  mutable state moved onto a new `clientSession` reached by pointer to make
  this per-handle sharing possible — no externally visible change on its own.

- **`Client.AuthenticateDevice(ctx)`** — the mTLS device login (CONTRACT.md
  §6.1 rules 6–10). Reachable only on a client built with
  `WithClientCertificate` (`*AuthError`, zero wire calls, otherwise). Returns
  `DeviceToken{AccessToken Sensitive, TokenType, ExpiresIn}` and adopts the
  token as the client's credential — an Authorization: Bearer header, since
  the server sets no cookie on this route — for the management surface and
  `CheckAccess`/`BatchCheck`. A cookie left over from an earlier `Login()` on
  the same `Client` is withheld on every subsequent request while a device
  credential is adopted. No refresh token: a later `401` is returned as-is; a
  `429` is a `*NetworkError`, not an authentication failure, and the login is
  attempted exactly once. New example `examples/device-mtls-login`;
  `examples/device-mtls-provisioning`'s `run` subcommand now actually calls
  `AuthenticateDevice` before `CheckAccess` (it previously never
  authenticated at all — this SDK had nothing to adopt until now).

- **`grpc.TokenGrpcClient`** wraps `axiam.v1.TokenService/ValidateToken` and
  `/IntrospectToken` (CONTRACT.md §1.1.1, §10.3). `ValidateToken`/
  `IntrospectToken` take the inspected token as an explicit `axiam.Sensitive`
  argument, separate from the caller's own credential; with no caller token,
  both fail client-side with `*axiam.AuthError` and make zero wire calls.
  Every response field is modeled, including `Cnf`, `Permissions`, `Scope`,
  `ClientID` and `ExtExchangeIss`. `TokenValidation`/`TokenIntrospection.Status()`
  and `.VerifyPossession(PresentedProofs)` apply §10.1 rule 9 against the
  CALLER's own connection — `Valid`/`Active` alone is never "usable as
  presented". A present-but-empty `Cnf` is refused, never read as unbound.

- **`ResourceSpec.Metadata`**, two-shape **`RoleBinding`** (`RoleKey`,
  `ScopedRole`, `NonInheritedRole`) replacing `GroupSpec.Roles`/
  `UserSpec.Roles`' `[]string`, and **`ServiceAccountSpec`** in the
  declarative manifest (CONTRACT.md §27.6.1). `ManifestBuilder` gains
  `ResourceMetadata`, `GroupRole`, `UserRole`, `ServiceAccountRole`,
  `ServiceAccount`; existing `.Group(...)`/`.AssignRole(...)` calls keep
  compiling unchanged (they wrap plain role keys internally). A resource's
  metadata is sent on Create and, when stated, on Update — drift is
  whole-object JSON equality, never a merge. A binding's `inherit` reaches
  the wire only as `false`; changing a binding's resource is an unassign
  then assign, with the server's `tenant_scope` carried across and the
  previous binding restored (and both outcomes reported, via new
  `StatusRestored`/`StatusRestoreFailed`) if the re-assign fails. A role
  bound twice to one subject, or a global role bound non-inheriting, is
  refused before any request. `ApplyReport.CreatedServiceAccounts()` — a
  service account `Create`'s one-time `client_secret`, kept even when a
  later action of the same `Apply` fails; a re-run is `NoChange` and never
  calls `RotateSecret`.

### Changed

- Re-vendor CONTRACT.md at contract 1.52

- Cover the contract-1.51 additions (coverage.yml floor 94.4 %)

- Pin the 1.51 generated DTOs — SubjectAltName wire shape, inherit defaults, open CertificateType

- README conformance at contract 1.51, CHANGELOG

- Bump the minor-patch group with 2 updates

- Bump dtolnay/rust-toolchain

- **CONTRACT.md re-vendored at contract 1.52.** Copied byte for byte from axiam `80bc7aa`
  (sha256 `c7954eec…`), the merge of the C-12 cross-SDK conformance review
  (ilpanich/axiam#500). 1.52 changes no wire behaviour: it writes rules N1–N6, which
  this SDK's C-12 fixes (#88) already implement. The README's conformance line
  moves to 1.52.

- `CertificateType` gains `"Server"`; `certificates.generate`/`sign_csr`
  gain `SubjectAltNames`; the settings DTOs gain `ServerCertAllowedNames`
  (CONTRACT.md §27.13 S-7). `roles.assign_to_*` gain `Inherit`, and the
  three role-side listings (`RoleUserAssignment`, `RoleGroupAssignment`,
  `RoleServiceAccountAssignment`) gain a required-on-the-wire `Inherit
  *bool` with a new `Inherits() bool` helper reading `nil` as `true` — a
  plain Go `bool` would have silently decoded a pre-1.51 server's omission
  as `false` (§27.13 S-10 rule 3). The subject-side `RoleAssignment` gets
  the same helper. `internal/cmd/genmanagement` (the §27 generator) gained
  `externallyTaggedUnion`/`emitExternallyTaggedUnion` to render
  `SubjectAltName` — a `oneOf` with no shared discriminator — as one
  optional pointer field per branch plus `NewSubjectAltNameDNS`/
  `NewSubjectAltNameIP` constructors; the generator previously produced a
  struct with **no fields at all** for this shape, which compiled and
  serialized as `{}` (the server refuses `{}` on every `Server`-certificate
  request).

### Fixed

- SubjectAltName refuses neither/both branches, client-side

- Client-credentials and device-grant adoption reset the §5.2 gate

- Hold the §6.1 device credential until replaced, not shadowed forever

- A federation completion resets the §5.2 gate and the decision memo

- Default token-verify entry point enforces §10.1 rule 9 (contract 1.51)

- **`SubjectAltName` now refuses a value naming neither or both branches,
  client-side, before any request** (CONTRACT.md 1.52 N3, C-12 question 3).
  `SubjectAltName` is `{DNS *string; IP *string}` — Go has no sum type — and
  the two `New<Type><Tag>` constructors always built a value naming exactly
  one branch, but nothing stopped a struct literal from setting neither
  (`SubjectAltName{}`, encoding as `{}`) or both (encoding as
  `{"dns":...,"ip":...}`), silently sending a shape §27.13 says is exactly
  one of `{"dns": …}` or `{"ip": …}`. A new `SubjectAltName.MarshalJSON`
  (hand-written, not generated — `internal/cmd/genmanagement -check` stays
  green because the generated files are unchanged) now refuses both cases
  with an error `sendManagementOnce`'s existing `json.Marshal(call.body)`
  call already turns into this SDK's ordinary client-side `*NetworkError`,
  with the request never reaching the wire.

- **Client-credentials and device-grant adoption reset the acting-tenant
  gate and the §6.1 device credential** (CONTRACT.md 1.52 N5.5/N4.4, C-12).
  `LoginClientCredentials(AdoptAsCredential: true)` and `DeviceLogin`'s
  §14 device-grant adoption establish a session that carries no
  `LoginUserInfo`, but skipped `resetScopeUnknown()` — so a stale
  `organization_level`/`reachable_tenant_ids` gate left by an earlier
  login on the same `Client` survived the adoption, and `ActingTenant`
  kept refusing (or wrongly allowing) on the OLD principal's report
  instead of sending the header and letting the server decide, exactly
  as the mTLS device login and a WebAuthn/SSO completion already do.
  They also now clear any adopted §6.1 device credential, matching
  N4.4's "client-credentials adoption" in the list of calls that
  replace it.

- **The §6.1 device credential is now held until replaced** (CONTRACT.md 1.52
  N4.4, C-12). `adoptDeviceCredential` (set by `AuthenticateDevice` on
  success) was the only setter, so a device credential adopted on a
  `Client`, once set, silently outlived every later `Login`, `VerifyMfa`,
  `LoginOpaque`, `MfaSetupConfirm`, WebAuthn ceremony or SSO completion on
  that same `Client`: `decorateRequest` kept preferring the stale device
  bearer over the new session's cookie, and `doRequest` kept suppressing the
  new session's cookie outright, so the new session was shadowed rather than
  taking over. `Logout` had the same gap — it reset the §17 memo and the
  §5.2 gate but left the device credential adopted, so it kept being sent
  after `Logout` returned. Every session-establishing call now also clears
  the device credential before establishing its own; `Refresh` is
  unaffected — rule 4 is explicit that refresh must not clear it.

- **An SSO completion resets the acting-tenant gate** (CONTRACT.md §5.2 rule 1,
  C-12 question 5). `SsoComplete`, `SsoCompleteOauth2` and `SsoCompleteHandoff`
  establish a new session, possibly as a different principal, and carry no
  `LoginUserInfo`, but left the previous login's `OrganizationLevel` /
  `ReachableTenantIDs` in place. After a non-organization-level login followed
  by a federation sign-in, `ActingTenant` therefore still refused client-side
  on the previous principal's report. Each completion now clears the §17
  decision memo and resets the gate to unknown on success, as WebAuthn
  authentication and the device login already did. A refused completion
  changes nothing.

- **`axiam.JWKSVerifier.VerifyAccessToken` now enforces CONTRACT.md §10.1 rule
  9.** See "Breaking" below.

- `management_request.go`'s `requireSession` (the gate on every §27
  management call) now also accepts a live `AuthenticateDevice` credential,
  not only a cookie-jar session — CONTRACT.md §6.1 rule 10 requires a
  device token to reach the §27.13 S-9 management operations, and the
  cookie-only gate would have refused all of them client-side regardless of
  what the server was willing to answer.

### Breaking

- **`axiam.JWKSVerifier.VerifyAccessToken` — and therefore `middleware.Middleware`,
  this SDK's net/http route guard — now refuses a token carrying `cnf`
  unless the caller supplies evidence that satisfies it.** Before this
  release, `VerifyAccessToken` applied CONTRACT.md §10.1 rules 1–8 and never
  looked at `cnf` at all, so a certificate-bound token (every
  `AuthenticateDevice` token by default) or a DPoP-bound token was accepted
  as an ordinary bearer credential by every guard this SDK ships — a token
  lifted off a device opened any route. `VerifyAccessToken`'s signature is
  unchanged and it still applies rules 1–8 identically; it now additionally
  refuses ANY `cnf`-bearing token, with no evidence to weigh. A NEW method,
  `VerifyAccessTokenWithProofs(ctx, token, opts, proofs)`, applies rule 9 in
  full: a certificate-bound token is accepted when
  `proofs.CertificateThumbprint` matches, refused otherwise; a DPoP-bound
  token is accepted when `proofs.DPoPThumbprint` — the "jkt" of an ALREADY
  VERIFIED DPoP proof (`VerifyDPoPProof`/`dpop.VerifyProof` performs the
  §21.7.2 checks) — matches, refused otherwise; an unbound token
  is unaffected either way. `middleware.Middleware` now calls
  `VerifyAccessTokenWithProofs`, building `proofs` from
  `r.TLS.PeerCertificates[0]` when present — a resource server that
  terminates mutual TLS itself needs no code change to keep accepting device
  tokens. A resource server that intends to accept bound tokens through a
  hand-rolled guard (not `Middleware`) must switch from `VerifyAccessToken`
  to `VerifyAccessTokenWithProofs` and supply evidence, or such tokens are
  now refused where they were previously (incorrectly) accepted.

- **`GroupSpec.Roles` and `UserSpec.Roles` changed type from `[]string` to
  `[]RoleBinding`** (CONTRACT.md §27.6.1 item 2). A struct literal built
  with `Roles: []string{"editor"}` no longer compiles; use `Roles:
  []axiam.RoleBinding{axiam.RoleKey("editor")}`. `ManifestBuilder.Group(...)`
  and `.AssignRole(...)` are unaffected — they still take plain role-key
  strings and build the `RoleKey(...)` form internally.

## [1.0.0-beta16] - 2026-09-19

### Added

- MCP resource-server helpers (CONTRACT.md §28, contract 1.48)

- **MCP resource-server helpers** (CONTRACT.md §28, RFC 9728, contract 1.48,
  T21.9 T9c). The resource-server half of the Model Context Protocol
  authorization handshake: `axiam.ProtectedResourceMetadata` builds and
  validates the RFC 9728 protected-resource metadata document;
  `axiam.BearerChallenge` builds the `WWW-Authenticate` challenge value;
  `middleware.ServeProtectedResourceMetadata` registers the one `GET` route
  that serves the document, unauthenticated, on an `*http.ServeMux`. All
  three are pure local computation — no network I/O, so §16's retry policy
  and §9's single-flight refresh guard do not apply.

  One new guard option turns §28 on: `middleware.WithResourceMetadataURL`
  (on `Middleware`) and `middleware.WithRequireResourceMetadataURL` (on
  `RequireAccess`/`RequireAuth`, named distinctly per the existing
  `WithLogger`/`WithRequireLogger` precedent since both are exported from
  the same package). **Off by default and fully additive**: with
  `ResourceMetadataURL` unset, every guard's behaviour is byte-for-byte
  identical to what it was before §28 existed — no `WWW-Authenticate` header
  on any response, no status changed, no path exempted — asserted by a
  regression that checks the header's *absence* explicitly rather than the
  status. `RequireAuth`'s signature widened from no parameters to
  `opts ...RequireOption`, which is source- and binary-compatible with every
  existing `RequireAuth()` call.

  `WithExpectedAudience` becomes mandatory on the same `Middleware` call once
  `WithResourceMetadataURL` is set — `Middleware` panics at construction,
  naming both options, if it is not (§28.5 rule 2: a resource server that
  publishes "tokens for me carry this `aud`" and does not check `aud` is
  opened by a token minted for a different resource server). `Middleware`
  and `RequireAccess`/`RequireAuth` predate §28 by several contract versions
  and return a bare `func(http.Handler) http.Handler` with no error channel,
  so — unlike the TypeScript reference implementation (T9b), which throws
  synchronously from the guard factory — this SDK panics: the direct Go
  equivalent of a synchronous throw raised once, at setup, before a single
  request is served, chosen over widening those return signatures for one
  opt-in feature and breaking every existing caller.

  `RequireAccess`'s own `insufficient_scope` 403 (§28.5 rule 5, only on a
  `no_grant` denial of a route that also named a scope) requires the
  configured checker to additionally satisfy the new
  `middleware.AccessDecisionChecker` interface (satisfied by
  `*axiam.Client`'s existing `CheckAccessDecision`) — read via a type
  assertion rather than by widening `AccessChecker` itself, so every
  existing `AccessChecker` fake keeps compiling and keeps behaving exactly
  as before; one lacking the richer interface simply emits no challenge,
  which §28.5 rule 5 already defines as correct for an unrecognised
  `reason_code`.

  Two documented T9b-vs-Go divergences, detailed in the PR: `RequireRole`
  does not gain a `resourceMetadataURL` option (its `roles ...string`
  already spends the one variadic parameter Go allows per function), and
  neither the gRPC nor the AMQP guard is wired to `BearerChallenge` — AMQP
  because §28.5 rule 8 itself forbids an equivalent there, gRPC because this
  SDK's `grpc/` package is exclusively an outbound client for AXIAM's own
  APIs with no server-side interceptor to attach anything to.

  The five §28.9 required tests are ported verbatim against the contract's
  fixture (`mcp_test.go`, `middleware/mcp_test.go`), plus a Go-specific test
  for `*http.ServeMux`'s trailing-slash subtree-vs-exact-match semantics on
  the metadata route.

- **`middleware.RequireRoleWith(roles []string, opts ...RequireOption)`**
  (CONTRACT.md §28.5 rule 4, §28.11 row R-9, T21.9 T9d). `RequireRole`'s
  missing-identity 401 can now carry the RFC 6750 challenge.
  `RequireRole(roles ...string)` cannot take the option — Go permits one
  variadic parameter per function and `roles` already is it — so the roles
  move to a slice in a companion constructor, and `RequireRole` delegates to
  it with no options. §28.5 rule 4 names "§11's
  `require_auth`/`authentication_failed` 401" without qualifying which helper
  emits it, and this SDK's T9c port left `RequireRole`'s as a declared gap;
  the cross-SDK review closed it. **Additive and breaking nothing**: every
  existing `RequireRole(roles...)` call site compiles and behaves exactly as
  before, asserted by a test that drives both constructors and compares them.
  A role denial's 403 still carries no challenge, here as everywhere — §28.5
  rule 5 admits exactly one class of 403 and a role failure is not it.

### Changed

- F-28-01 — re-sync CONTRACT.md 1.49, openapi.json and management-registry.json from axiam main @ e4c62180e

- Re-vendored `CONTRACT.md` (1.48) and `openapi.json` from
  `ilpanich/axiam`'s `claude/t21-2a-public-clients` branch — ahead of
  `ilpanich/axiam@main` until that phase lands, per T21.9's instructions.
  `proto/` is unchanged (byte-identical to the vendored copy). Regenerated
  the §27 management surface against the new `openapi.json` (160 operations,
  unchanged) to keep `management_models.go` in sync with the newer spec's
  additive schema changes from other in-flight phases on that branch
  (`allowed_resources`, `managed_by`, a public `token_endpoint_auth_method:
  none`); none of this is §28-related, and none of it is a breaking change.
  **Superseded in part by F-28-01 below**: re-syncing from a phase branch is
  what contract 1.49 now forbids, and both artefacts are re-synced once,
  from `main`, after Phase 21 lands.

- **Contract conformance statement corrected** (CONTRACT.md Closing Notes,
  §28.11 row R-3, T21.9 T9d). The README claimed *contract 1.42* and did not
  name §28, while the vendored `CONTRACT.md` was already at 1.48 and this
  SDK's §28 support shipped with it. The statement follows the code, which is
  the contract's own rule; it now reads *contract 1.48* and names §28.

- **F-28-01 — `CONTRACT.md` (1.49), `openapi.json` and
  `management-registry.json` re-synced from a merged `main`** (CONTRACT.md
  §28.11 row R-1, contract 1.49's vendoring rule). The phase-branch re-sync
  above left this repository matching neither `ilpanich/axiam`'s tree nor the
  other ten SDKs. All three artefacts are now byte-copies of
  `ilpanich/axiam` `main` @ `e4c62180e`, after Phase 21 landed there:

  | Artefact | Git blob |
  |----------|----------|
  | `CONTRACT.md` (contract 1.49) | `2493348c32852fd1972696d3c1672021cb8f878c` |
  | `openapi.json` | `b75e30eaa3597d2e1063bb50e7c0e469634ba60b` |
  | `management-registry.json` | `4619f441aac0b1f4ed18da7ad45178ca14a3f449` |

  `proto/` is unchanged (byte-identical to `main`). The §27 management
  surface is regenerated in the same commit with
  `go run ./internal/cmd/genmanagement`, nothing hand-edited: **160 → 162
  operations across the same 24 namespaces**. `OAuth2Clients()` gains
  `CreateRegistrationToken` (`POST /api/v1/oauth2-clients/registration-tokens`)
  and `ListRegistrationTokens` (`GET` on the same path) — the T21.4
  initial-access tokens for RFC 7591 dynamic client registration. New models:
  `CreateRegistrationTokenRequest`, `CreateRegistrationTokenResponse` (carries
  the one-time `InitialAccessToken`), `RegistrationTokenResponse`, and
  `CimdPolicy` (T21.5 client ID metadata documents), which appears as an
  optional `Cimd` field on `OidcPolicy`, `SetOrgSettings` and
  `TenantSettingsOverride`. The `Dcr*` field docs now say "externally
  registered" and record T21.8's per-mechanism counting. Every change is
  additive; no existing field or signature moves. The README's conformance
  statement now reads *contract 1.49*, and its operation counts read 162.

### Fixed

- 1.50 — InitialAccessToken becomes Sensitive (#480)

- RequireRoleWith, so require_role's 401 can carry the §28 challenge

### Breaking

- **`CreateRegistrationTokenResponse.InitialAccessToken` is now
  `axiam.Sensitive`, was `string`** (CONTRACT.md §27.5, contract 1.50, #480).
  The RFC 7591 §1.2 initial access token is returned exactly once and never
  retrievable, but it was missing from the registry's curated `(schema, field)`
  table, so the generator emitted a bare `string` and the credential appeared
  in every `fmt` verb, log line and JSON rendering of the model — the leak §7
  rule 1 and §27.5 exist to prevent.
  `management-registry.json` now publishes
  `sensitive_response_fields: ["initial_access_token"]` for
  `oauth2_clients.create_registration_token`, making it the **fifteenth**
  §27.5 operation, and `internal/cmd/genmanagement` wraps the field like the
  fourteen before it.

  Migration — read the token through the explicit reveal:

  ```go
  resp, err := client.Management().OAuth2Clients().CreateRegistrationToken(ctx, body)
  // before: token := resp.InitialAccessToken
  token := resp.InitialAccessToken.Expose()
  ```

  There is deliberately **no** plain-string accessor kept alongside it: the
  plain accessor is precisely the leak (contract 1.50). The wire shape does not
  change — `Sensitive` marshals and unmarshals as the same JSON string — so
  `openapi.json` and `proto/` did not move.
  `TestGeneratedSecretFieldsAreSensitive` now covers the field.

- **`CONTRACT.md` (1.50) and `management-registry.json` re-synced from a merged
  `main`** — byte-copies of `ilpanich/axiam` `main` @ `da94e1d04`:

  | Artefact | Git blob |
  |----------|----------|
  | `CONTRACT.md` (contract 1.50) | `28c163e32d253edca01f3040540e01212c5460f2` |
  | `management-registry.json` | `aab87fd799101457ebd92223643cb2ad10a6bbe7` |

  `openapi.json` (`b75e30eaa3597d2e1063bb50e7c0e469634ba60b`) and `proto/` are
  unchanged and were not touched. The §27 surface is regenerated in the same
  commit with `go run ./internal/cmd/genmanagement`, nothing hand-edited —
  still **162 operations across 24 namespaces**, the one field above being the
  only generated change. The README's conformance statement now reads
  *contract 1.50*.

## [1.0.0-beta15] - 2026-09-15

### Added

- **`Certificates().SignCSR` — a certificate for a key AXIAM never sees**
  (CONTRACT.md §27.5, contract 1.45, AXIAM C-1). `POST
  /api/v1/certificates/sign-csr`: hand it a PEM PKCS#10 request and the CA to
  sign under, and it returns a `Certificate` — the same type
  `certificates.get` returns, not `GeneratedCertificate` — because there is no
  key to hand back. The signing CA proves the caller holds the private key
  before it signs anything; a CSR whose key is weaker than Ed25519 or RSA-4096,
  or that asks for a SAN, a key usage or an extended key usage AXIAM has not
  decided itself, is refused rather than honoured or silently stripped. A
  model round-trip test pins that `Certificate` carries no private-key field at
  all, so this stays true structurally rather than by an empty string a server
  could still satisfy.

- **`WebauthnSetupRegisterStart` / `WebauthnSetupRegisterFinish` — a passkey or
  security key as the first factor at forced enrolment** (CONTRACT.md §24.1,
  §25.2 rule 2, contract 1.45, AXIAM M-3). The setup-token twins of
  `WebauthnRegisterStart`/`Finish`, reached exactly like `MfaSetupEnroll`/
  `MfaSetupConfirm`: `Login` answered `MFASetupRequired` because the tenant
  requires MFA and the account has none, and a caller who would rather enrol a
  passkey than type a TOTP secret into an authenticator app now can.

  Unlike every other WebAuthn operation in this SDK, the pair takes **no
  session at all** — the setup token in the body is the only credential — and
  neither call attaches this client's session cookie or an adopted bearer
  credential, however the client is otherwise configured. A test asserts this
  on the transport: with both a cookie session and an adopted credential
  configured, neither request carries a `Cookie` or an `Authorization` header.
  `WebauthnSetupRegisterFinish` adopts the resulting session exactly as
  `MfaSetupConfirm` does — the client is authenticated when it returns, and
  the CSRF token is captured — so a caller's next request behaves identically
  whichever factor the user chose. A `403` from the tenant's attestation
  policy surfaces the server's message verbatim, exactly as on
  `WebauthnRegisterFinish`.

### Changed

- Re-vendor CONTRACT.md at 1.46

- Bump github.com/lestrrat-go/jwx/v3 in the minor-patch group

- Contract 1.45: setup-token passkey enrolment and CSR-signed certificates (#78)

- Re-vendored `CONTRACT.md` (1.45), `openapi.json`, `management-registry.json`
  and `proto/` from `ilpanich/axiam@3d5b279`, and regenerated the §27
  management surface (159 → 160 operations: `certificates.sign_csr`).

## [1.0.0-beta14] - 2026-09-13

### Added

- §10.4 revocation feed, §21.3.1 alias refusal, §16 T-262 tests

- **CONTRACT.md §10.4 — an optional session-revocation feed poller (contract
  1.44).** `axiam.NewRevocationFeed`, attached with
  `JWKSVerifier.WithRevocationFeed`, plus `axiam.RevocationEntryFor` and the
  three bounds the contract names.

  Local verification proves a token was issued and has not expired, never that
  the session behind it still exists — so a logout or a role removal does not
  reach a token already in a caller's hands until it expires, up to fifteen
  minutes. A deployment that publishes `GET /oauth2/revocations` lets a guard
  close that to **one poll interval**, for one cacheable fetch per interval
  rather than the round trip per request gRPC introspection costs.

  Nothing changes unless you attach one. It never fetches on the request path
  after the first call — `VerifyAccessToken` reads a cached set. And it never
  fails closed: an unreachable feed, a non-`200`, an unparseable body or an
  unknown `alg` all behave exactly as no feed at all, and specifically not as
  an empty list, which would assert that nothing has been revoked. A token with
  no `sid` is never matched against it, and there is no fallback to `jti`.
  A `*RevocationFeed` is safe for concurrent use, so one instance can serve
  several guards.

- `Claims.SessionID`, parsed from the OIDC Core `sid` claim; empty when the
  token carries none, which keeps "no session behind this token" distinct from
  "a session named the empty string".

- `jwks.ErrSessionRevoked`, reported when an attached feed lists a token's
  session. Deliberately its own sentinel: "the session behind this token is
  gone" is not the same report as "this credential was never valid", and a
  guard that conflated them would tell a logged-out user their token expired.

- Two tests pinning CONTRACT.md §16 against the server's new answer for a
  contended write — `503` with `Retry-After: 1` (AXIAM T-262). No behaviour
  changed: §16.3 already retried `5xx` on an eligible operation and this SDK
  already parsed `Retry-After` into `NetworkError.RetryAfter` and honoured it as
  a floor. Both halves are asserted through the public surface with a wire
  count, because a retry policy nobody exercises that way is the failure §16.7
  exists for.

### Changed

- Re-vendor the final CONTRACT.md (1.44) from the axiam branch

- **A malformed `mtls_endpoint_aliases` entry now returns an error instead of
  falling back to the top-level endpoint** (CONTRACT.md §21.3.1 vector C,
  contract 1.43).

  Falling back looks like the safe answer and is the dangerous one: the caller
  asked to authenticate with a certificate, the operator published something
  unusable, and sending the certificate to the front-channel host authenticates
  nothing while appearing to work.

  "Malformed" means not an absolute URL, or a scheme weaker than the top-level
  endpoint the alias replaces — comparing like with like, so an `http` alias
  for an `http` endpoint (a development deployment) is still accepted.

  The refusal is an `*AuthError`, not a `*NetworkError`: nothing failed in
  transport, and §16.3 retries `*NetworkError` and only `*NetworkError`, so the
  other choice would have retried a permanent misconfiguration three times and
  reported it as a transient one. It is per endpoint, so one malformed alias
  leaves every other endpoint working, and a client built without
  `WithClientCertificate` never reads the member at all.

- Re-vendored `CONTRACT.md` (1.44), `openapi.json` and
  `management-registry.json` from `axiam`, and regenerated the §27 management
  surface. The surface gains `SessionResponse`, whose T-254 replay fields were
  published server-side at 1.0.0-beta13.

## [1.0.0-beta13] - 2026-09-12

### Added

- Accept a caller-supplied dpop_jkt on pushed authorization requests

- Model the two discovery members added in contract 1.42

- Prefer RFC 8705 §5 mtls_endpoint_aliases on mTLS calls

- **RFC 8705 §5 `mtls_endpoint_aliases` (SDK contract 1.40, CONTRACT.md §21.3
  rule 2).** `OidcConfiguration` gains an optional `MtlsEndpointAliases` field
  (the new `MtlsEndpointAliases` type), and the §12 helpers now prefer an alias
  over the top-level entry of the same name on any call made over mutual TLS —
  that is, from a client built with `WithClientCertificate`. Six operations
  reach the token endpoint (`OidcExchange`, `OidcRefresh`,
  `LoginClientCredentials`, `DevicePoll`, `TokenExchange`,
  `UmaExchangeTicket`), plus `Introspect`, `Revoke`, `DeviceAuthorize` and
  `OidcPar`.

  A nil field means "this deployment terminates mutual TLS on the issuer's own
  host", never "mTLS is unsupported": a client without it keeps using the
  conventional endpoints instead of failing. Every field of
  `MtlsEndpointAliases` is `omitempty`, so an endpoint a partial object does
  not name falls back rather than failing the whole document. No alias is
  synthesised for `authorization_endpoint`, `end_session_endpoint` or
  `jwks_uri`, which are front-channel or public. `Issuer` does not move, and
  §12.4 rule 3 still compares a token's `iss` against it by exact string —
  including for a token minted at an alias endpoint.

- **Two discovery members from contract 1.42 (CONTRACT.md §21.5, RFC 8414 §2).**
  `OidcConfiguration` gains `CodeChallengeMethodsSupported` and
  `TokenEndpointAuthSigningAlgValuesSupported`. AXIAM now advertises `["S256"]`
  and `["PS256", "ES256", "EdDSA"]` respectively; both were absent until the
  first OpenID Foundation conformance run reported them NOT FOUND.

  Both are modelled **optional (nil when absent)** even though `openapi.json`
  marks them required, and that is deliberate: §21.5 says RFC 8414 defines no
  default for `code_challenge_methods_supported`, so its absence does not mean
  `S256` — it means a conforming client cannot establish that PKCE is
  available at all. This type must keep parsing a discovery document from a
  non-AXIAM OP, and every conditionally-advertised member around it is
  modelled the same way. Informational only: `OidcBegin` and `OidcPar` send
  S256 unconditionally and no other method is implemented.

- **`dpop_jkt` on pushed authorization requests (RFC 9449 §10.1, §10).**
  `OidcParParams` gains an optional `DPoPJKT`, emitted in the
  `POST /oauth2/par` form only when non-empty. Binding the thumbprint at the
  push is the point: it travels over the authenticated back channel, so it
  cannot be stripped or swapped in the browser the way an inline `dpop_jkt` on
  `/oauth2/authorize` can.

  Caller-supplied, deliberately. This SDK implements the DPoP
  **resource-server** half only (`VerifyDPoPProof`, §21.7.2) and holds no
  client key it could thumbprint. An application that binds its own JOSE stack
  for the client role computes the thumbprint over that key's public JWK and
  passes it in; the SDK does not synthesise a proof generator to fill it.

  `request_uri` — the other new `PushedAuthorizationRequest` member — is
  **not** exposed. RFC 9126 §2.1 makes it the one authorization parameter a
  client MUST NOT push, and the server models it only so it can refuse it. A
  client able to push a `request_uri` is a client able to chain one pushed
  request into another. The other nine new PAR members (`acr_values`,
  `claims`, `claims_locales`, `display`, `id_token_hint`, `login_hint`,
  `max_age`, `prompt`, `ui_locales`) are additive 1.41 surface and are out of
  scope for a re-sync.

### Changed

- Record the 1.40 -> 1.42 re-sync in CHANGELOG and README

- Pin the contract-1.42 behaviours the Go SDK already gets right

- Re-vendor CONTRACT/openapi/registry at contract 1.42

- Re-vendored `CONTRACT.md`, `openapi.json` and `management-registry.json` from
  `ilpanich/axiam` at SDK contract **1.42**. This spans two revisions — the
  previous vendor was 1.40, not 1.41 — and the registry moves from **155 to
  158 operations across 24 namespaces**.

  The three new operations are all in the `privacy` namespace and all
  generated: `Privacy().ListConsents`, `Privacy().GrantScopeConsent` and
  `Privacy().WithdrawScopeConsent`, over `GET /api/v1/account/consents`,
  `POST /api/v1/account/consents/oidc-scopes` and
  `DELETE /api/v1/account/consents/oidc-scopes/{client_id}`. New generated
  models alongside them: `ConsentView`, `GrantScopeConsent`, `OIDCPolicy` and
  the `AuthnRequestParamsMode` enum.

  Generated schema changes: `ClientAuthMethod` gains `client_secret_basic`;
  `CreateOAuth2ClientRequest` / `UpdateOAuth2ClientRequest` /
  `OAuth2ClientResponse` gain `authn_request_params` and `browser_sso`;
  `SecuritySettings` gains a required `oidc` policy; `SetOrgSettings` and
  `TenantSettingsOverride` gain `default_locale` and
  `sensitive_scopes_enabled`.

  `client_secret_basic` appearing in the enum does **not** change this SDK's
  token-endpoint authentication. CONTRACT §5 rule 3 and the §21.5 row are
  explicit that the advertised list is a statement about the deployment, not
  an instruction to the client: the two methods carry the identical
  credential, and the header is the channel proxies and APM agents log by
  default. The SDK keeps sending `client_secret_post` in the form body, and
  still never sends an `Authorization: Basic` header to `/oauth2/*`.

### Breaking

- **The server's ID token no longer carries `tenant_id`, `org_id` or `email`
  (contract 1.42, OIDC Core §5.4).** No API of this SDK changes and nothing
  here needs recompiling: Go models none of the three as a typed ID-token
  claim — they only ever arrived in `IDTokenClaims`' open extras map, and
  unknown-claim passthrough still works for an OP that does send them.

  It is listed here because it is breaking for *consumers who read them out of
  that map*. `claims.Extra["tenant_id"]` against an AXIAM server now returns
  nothing where it used to return a UUID, and reads as "absent" rather than
  failing. Both identifiers still live in two places this SDK already
  surfaces: the **access-token claims** — `JWKSVerifier.VerifyAccessToken`, and
  `middleware.UserFromContext`, whose `User.TenantID` is populated from the
  token's asserted `tenant_id` — and **UserInfo**
  (`grpc.UserInfoClient.GetUserInfo`, §1.1), which carries `tenant_id` and
  `org_id` as always-present members.

## [1.0.0-beta12] - 2026-09-06

### Changed

- Make the §27 drift-check gate the release

## [1.0.0-beta11] - 2026-09-04

### Fixed

- Regenerate the §27 surface for the WebAuthn policy fields

- Regenerated the §27 management surface from the vendored
  `management-registry.json` / `openapi.json`. The v1.0.0-beta09 re-vendor
  carried the WebAuthn user-verification policy — `SecuritySettings.webauthn`,
  and `webauthn_user_verification` on the organization and tenant settings
  requests — without regenerating the code emitted from it. This SDK's
  drift-check runs on pull requests only, so beta09 and beta10 both published a
  surface in which the new policy could be neither read nor set.
  `go run ./internal/cmd/genmanagement --check` is green again.

## [1.0.0-beta10] - 2026-09-03

### Changed

- Maintenance release — no notable changes since v1.0.0-beta09.

## [1.0.0-beta09] - 2026-09-02

### Changed

- Maintenance release — no notable changes since v1.0.0-beta08.

## [1.0.0-beta08] - 2026-09-02

### Added

- Contract 1.38 — the four public "Sign in with X" operations (#72)

- **Contract 1.38: the four public "Sign in with X" operations.** `SsoProviders`,
  `SsoStartOauth2`, `SsoCompleteOauth2` and `SsoCompleteHandoff`, under the exact
  CONTRACT.md §12.2 Go names, on the same `*axiam.Client` as the nine §12
  operations that came before. New exported types `FederationProvider` and
  `FederationProviderList`, matching the §12.1 SDK-type table, plus the
  `ProtocolOidcConnect`/`ProtocolOAuth2`/`ProtocolSaml` discriminants and the
  `HandoffQueryParam`/`HandoffCodeTTL` constants. Upstream: ilpanich/axiam#398.

  Four rules an implementation can satisfy by accident and break by accident, so
  each is stated in the code and carries a test:

  - **An empty provider list is a success** (§12.1 note 9). An unknown
    organization, a known one with nothing configured, and a request naming no
    workspace at all all answer `200 []`. `SsoProviders` returns each as an
    ordinary result and never synthesises a not-found: the endpoint is shaped so
    it cannot enumerate organization or tenant slugs, and distinguishing the
    three client-side would rebuild that oracle. It is therefore also the one
    federation operation that does *not* refuse client-side when no workspace
    resolves — a client-side refusal would be that same two-valued answer by
    another route.
  - **`Protocol` selects the start operation** (§12.1 note 10), never
    `ProviderKind`. It is the wire string rather than a Go enum, so a value added
    server-side cannot become a decode failure for the whole list.
  - **PKCE on the OAuth2 variant is server-side** (§12.1 note 11). Nothing here
    computes a verifier or sends a challenge, and a test asserts the absence
    rather than leaving it to be noticed.
  - **A `400` from a start call is a configuration refusal** (§12.1 rule 12a,
    new at 1.38): the deployment rejecting a `RedirectURI` whose origin is
    neither its own issuer nor listed in `AXIAM__AUTH__SSO_SPA_ORIGINS`. It
    surfaces as `*NetworkError` — §2's `400` row, the taxonomy's
    configuration/programming-error member, distinct from the `*AuthError` a
    `401` gets — and is not retried.

  A handoff `401` is terminal: `SsoCompleteHandoff` makes exactly one wire call,
  so it cannot become a retry by accident.

- `oidc_login_providers_test.go` — 30 tests. The wire-shape half reads the
  vendored `openapi.json` and asserts method, path, media type, the success
  schema names, that the `SsoProviders` identifiers are declared `in: query`, and
  that neither OAuth2 start schema carries PKCE material; the SDK half asserts
  what actually reaches the wire matches. The rule half covers note 9 (all three
  empty-list cases, plus that a workspace-less request is still *sent*), note 10
  (all three dispatch branches, with a `Saml` fixture whose `provider_kind` is
  `google` so a kind-based dispatch fails the recorded-path assertion), note 12
  (terminal `401`, exactly one request) and rule 12a (a `400` from either start
  operation is `*NetworkError` and unretried; a `401` from the same endpoint
  stays `*AuthError`). A third group walks the §5.1 context-resolution arms the
  happy paths do not — explicit UUID forms, `WithOrgID`, and an organization
  recovered from a prior login's `org_id` claim — plus each operation's non-2xx,
  decode-failure and transport-failure paths, so the repository's 94.4 %
  statement-coverage floor is met by testing the new code rather than by moving
  the floor.

### Changed

- Bump google.golang.org/grpc in the minor-patch group

- Re-vendored `CONTRACT.md` (1.29 → 1.38), `openapi.json` and
  `management-registry.json` byte-for-byte from `ilpanich/axiam@1c457f6`.
  `proto/axiam/v1/` and `opaque-test-vectors.json` did not change upstream and
  were re-verified as already identical rather than re-copied.
  `management-registry.json` moves only its `spec_digest`: `operation_count`
  stays at 155, so no §27 operation was added or removed.

- Regenerated the §27 management surface (`go run ./internal/cmd/genmanagement`),
  as §27.8 requires whenever the vendored artifacts move. `openapi.json` gains
  ten fields on the federation-config schemas (`allow_tenant_inheritance`,
  `allowed_issuer_tenants`, the two Apple identifiers, the OAuth2 endpoint trio,
  `provider_kind`/`provider_slug`, `button_icon`, `scopes`/`effective_scopes`,
  `has_bundled_mark`, `mints_client_secret`, `pkce_required`), so
  `management_models.go` and the generated surface test move with it. The
  operation surface itself is unchanged.

- The README's contract-conformance statement names **contract 1.38** and §12's
  thirteen operations, and its §12 section documents the four new ones, the
  protocol-dispatch table, the faithful `FederationProvider` shape, and the
  rule-12a taxonomy mapping.

## [1.0.0-beta07] - 2026-08-30

### Changed

- Re-vendor AXIAM contract 1.36

- **Documented contract 1.36, which this SDK already vendors.** `CONTRACT.md`,
  `openapi.json` and `management-registry.json` were re-vendored from the
  `sdks/` sources in [`ilpanich/axiam`](https://github.com/ilpanich/axiam)
  (ilpanich/axiam#396) as part of the 1.0.0-beta06 release, whose note recorded
  only "no notable changes". That understated it — the contract moved in that
  release — and v1.0.0-beta06 is tagged, so the correction is recorded here
  rather than by editing a released section. No SDK code changed with the
  artifacts; the three entries below are why not.

- **§5.2.2 rule 4 is new, and is an errata rather than a wire change.** The
  server now scopes every *self-service* endpoint to `principal_tenant_id`
  rather than to the acting tenant — `GET`/`PUT /users/{own id}`, that user's
  `mfa-methods`, `POST /users/{own id}/reset-mfa`, `POST /auth/mfa/enroll` and
  `/confirm`, `POST /auth/webauthn/register/start` and `/finish`, `POST
  /users/me/resend-verification`, the §25 account export and erasure for the
  caller's own id, and `GET /oauth2/userinfo`. Each of those answered `404` for
  an organization-level caller that had switched to another tenant and now
  succeeds. No request or response field is added, so nothing here is a wire
  change.

  The rule also forbids the obvious workaround: an SDK MUST NOT clear or rewrite
  the acting-tenant header for those calls, because that header is what makes
  the **administrative** form of the same endpoints reach the tenant the caller
  asked for — stripping it would break reading another tenant's user in order to
  fix reading your own. This SDK was audited for such a workaround and has none:
  `X-Tenant-ID` is set in one place, `decorateRequest` in `client.go`,
  unconditionally for every request; no endpoint is special-cased.

- **Issue #395 is settled: the acting-tenant header is `X-Axiam-Tenant`**, and
  §5.2, §5.2.2 and §5.2.3 now name it. The note under 1.0.0-beta05 below
  recorded the contract and the server disagreeing on it; they no longer do, and
  the name this SDK documents was already the server's. §5 rule 2's
  *unconditional* `X-Tenant-ID` is deliberately **not** renamed, and the
  contract now carries a note saying why it must not be: it names the client's
  *constructor* tenant, so folding it into `X-Axiam-Tenant` would override the
  acting tenant on every request an organization-level principal made after a
  switch. Every existing §5 rule 2 send is left exactly as it was.

- **`openapi.json` gained `/api/v1/auth/me`, `/api/v1/auth/password/change` and
  `/api/v1/admin/bootstrap`.** All three were always served and always normative
  in `CONTRACT.md`; they were missing from the generated document only because
  their handlers were never listed in its `paths(…)`. `management-registry.json`
  keeps `operation_count` at **155** — bootstrap is excluded on the §27.0
  boundary — so §27 code generation is unaffected and the generated surface is
  unchanged.

## [1.0.0-beta06] - 2026-08-30

### Changed

- Maintenance release — no notable changes since v1.0.0-beta05.

## [1.0.0-beta05] - 2026-08-30

### Added

- Contract 1.35, carrying 1.34 — service-account RBAC, principal tenant, tenant scope

- **Contract 1.35, which carries contract 1.34 with it.** Nothing had been
  fanned out since 1.33, so this re-vendors `CONTRACT.md`, `openapi.json` and
  `management-registry.json` across both revisions. The registry still holds
  155 operations across 24 namespaces — 1.35 changed only its `spec_digest` —
  so the eight §27 operations below arrived with 1.34 and are new here
  regardless.

- **§27: service accounts as RBAC principals** (contract 1.34) — eight
  generated operations across `management_roles.go`, `management_groups.go` and
  `management_service_accounts.go`. `UnassignFromServiceAccount` takes the same
  optional `resource_id` query parameter as the user and group unassign calls:
  omitting it removes the *global* grant specifically, not every grant of that
  role.

- **§5.2.2: the acting tenant and the principal tenant are different things**
  (contract 1.34). `LoginResult` gains `TenantID`, `PrincipalTenantID`,
  `PrincipalTenantSlug`, `OrgID` and (from §5.2.3) `ReachableTenantIDs`.
  Absent means equal — a server older than 1.34 omits them and cannot switch
  the acting tenant either, so `PrincipalTenantID` falls back to `TenantID`
  rather than to nil. Read `OrgID` from the session instead of resolving a slug
  through `GET /api/v1/organizations`, which is `super-admin`-only.

- **§5.2.3: tenant-scoped role assignments** (contract 1.35). `TenantScope`
  appears on the three assignment request bodies and on the assignment objects
  the read paths return. Omitted means unrestricted, which is what every
  assignment written before the field existed already meant.

### Fixed

- **A registration record for your own password was sealed against the wrong
  tenant.** CONTRACT.md §5.2.2 rule 2: the caller's credentials live in the
  tenant the *account* lives in, not whichever tenant the client is currently
  pointed at, and a record sealed against the acting tenant is refused with
  "the OPAQUE session was issued for a different tenant".

  `OpaqueEnrollment` had one behaviour for a method documented for three
  callers — user creation, change-password and reset completion — and only the
  first of those wants the acting tenant. It keeps that behaviour; the new
  `OpaqueEnrollmentForSelf` seals against `PrincipalTenantID` and is what a
  self-service password change must call.

  The two collapse to the same request for every ordinary principal, so this
  only bit an organization-level account that had switched tenant.

### Note on `X-Tenant-ID` vs `X-Axiam-Tenant`

CONTRACT.md §5.2.2 and §5.2.3 name the acting-tenant header `X-Tenant-ID`, but
the AXIAM server reads **`X-Axiam-Tenant`** (`ACTIVE_TENANT_HEADER` in
`crates/axiam-api-rest/src/extractors/auth.rs`), as do its own tests, the admin
UI, and the `openapi.json` vendored alongside that contract. The server never
reads `X-Tenant-ID` at all.

Documentation updated here names `X-Axiam-Tenant`, because a tenant switch sent
under the other name is not refused — it is ignored, and the request quietly
acts on the principal's own tenant instead. The discrepancy has been reported
upstream; this SDK's existing `X-Tenant-ID` sends are left as they are, being
out of scope for a contract re-vendor.

### Unchanged, deliberately

- **§5.2.3 rule 1 needed no code here.** `tenant_scope: []` is refused with
  `400`, and Go is the one language in this fan-out where the natural encoding
  already does the right thing: `encoding/json`'s `omitempty` drops a
  zero-length slice as readily as a nil one. `TestAnEmptyTenantScopeNeverReachesTheWire`
  pins that rather than proving a fix — switching the field to a pointer, or
  dropping `omitempty`, would silently put the refused shape back on the wire.

## [1.0.0-beta04] - 2026-08-28

### Changed

- Pin actions by digest, re-vendor contract 1.33, document the provenance posture

- **CONTRACT 1.32 — signing in an organization-level principal (§5.2.1).**
  `CONTRACT.md`, `openapi.json` and `management-registry.json` re-vendored from
  the AXIAM server, where the same bug class had made an organization-level
  administrator unable to sign in at all (ilpanich/axiam#388).

  Naming no tenant now resolves the organization's own reserved scope on
  `/auth/login`, `/auth/opaque/login/start`, `/auth/opaque/register/start` and
  `/auth/webauthn/authenticate/discoverable/start`. That reserved tenant's slug
  is `organization`, so this SDK reaches it through the ordinary constructor:

  ```go
  axiam.NewClient(baseURL, "organization", axiam.WithOrgSlug("globex"))
  ```

  Prefer that over omitting the tenant: §5 rule 2 still requires one on the
  `X-Tenant-ID` header of every request after the login.

### Fixed

- Pass toolchain: stable to the digest-pinned rust-toolchain action

- Refuse a whitespace-only tenantSlug, not just an empty one

- **`NewClient` now refuses a whitespace-only `tenantSlug`, not just an empty
  one** (CONTRACT.md §5, §5.2.1 rule 2). `tenantSlug == ""` let `"   "` through,
  and a slug of spaces is exactly as much of a tenant as none at all.

  It matters because nothing can carry a blank slug: the server resolves
  nothing, and on `/auth/opaque/login/start` it fails on the workspace *before*
  the tenant's OPAQUE mode is read — so the `404` of §23.4 rule 10 never
  arrives, this SDK has no fallback to take, and sign-in fails even against a
  tenant with OPAQUE **disabled**, answered as "invalid credentials".

## [1.0.0-beta02] - 2026-08-28

### Added

- Contract 1.31 — list search, the truthful resend, organization scope

- Implement CONTRACT §27 — the management API

- **CONTRACT 1.31 — the AXIAM server PR #383 surface.** `CONTRACT.md`,
  `openapi.json` and `management-registry.json` re-vendored, and the six things
  they describe implemented.

  - **`Search` on all twenty paginated management operations** (§27.4 rule 4).
    A third field on `PageRequest`, not a third argument on twenty generated
    `List` methods, plus an `axiam.Matching(n, term)` constructor beside
    `axiam.Limited(n)`:

    ```go
    page, err := client.Users().List(ctx, axiam.Matching(50, "ada"))
    all, err  := client.Users().ListAll(ctx, axiam.Matching(200, "ada"))
    ```

    Putting it on the page request is what makes `ListAll` carry the term across
    the whole walk. A walk that filtered its first request and not the rest
    returns the matches followed by the unfiltered tail, which from the caller's
    side looks like a server bug.

    The server applies it **before** `Offset`/`Limit`, so `Page.Total` counts
    matches rather than rows. A blank or whitespace-only term is treated as
    unset and sends no `search` parameter, so a box that fires on every
    keystroke does not ask a different question once it is cleared. The server's
    length cap is deliberately **not** copied here: a client-side truncation the
    server would not have made is a silently different query.

  - **`(*Client).ResendOwnVerification`** (§25.1, §25.7) —
    `POST /api/v1/users/me/resend-verification`, for a caller signed in to the
    account it is asking about. It takes no address, and reports what happened:
    `nil` for enqueued, an `*AuthzError` for already-verified-or-ineligible, a
    `*NetworkError` for the daily limit.

    `ResendVerification` still exists and still returns `nil` whatever happens,
    because it takes an address from an anonymous caller and a truthful answer
    there is an enumeration oracle. Use the new one whenever there is a
    session — a profile page wired to the old one reports success while doing
    nothing, which is the defect the pair exists to separate. This SDK does not
    fall back from one to the other in either direction (§25.7 rule 2).

  - **`LoginResult.OrganizationLevel`** (§5.2) — whether the account holds
    grants that apply in every tenant of its organization. Check it before
    offering a tenant switch: an ordinary tenant principal changing
    `X-Tenant-ID` gets a `403`. `false` against a server older than contract
    1.31, which is the safe reading of absent.

  - **`Tenant.Kind` and `TenantKind`** (§27.11) — ordinary tenant or the
    organization's own scope. `nil` on a row written before that scope existed.
    Read-only: it is not on `CreateTenantRequest` or `UpdateTenantRequest`.

  - **`MtlsTrustAnchorResponse.TrustedAnchors`** (§27.11) — how many CAs the
    live listener now trusts, when it was reloaded. `nil` is **not** zero: it
    means there was no listener to ask, which is the case
    `RestartRequired: true` already reports.

  - **`Certificate.BoundServiceAccountID`** (§27.11) — the service account a
    certificate authenticates, resolved for a whole page in one query by
    `Certificates().List` and `nil` on `Certificates().Get`. The SDK does not
    issue a second request to fill it in there.

- **CONTRACT.md §27 — the management API.** 146 administrative operations across
  24 namespaces, reached as `client.<Namespace>().<Operation>(ctx, ...)`. The
  namespace handles and their models are generated from the vendored
  `management-registry.json` and `openapi.json` by
  `go run ./internal/cmd/genmanagement`; a new CI job runs that generator with
  `-check`, so a registry that moves without a regeneration fails the build
  rather than shipping a client that disagrees with the contract. The generator
  is a Go program and formats its own output with `go/format`, so it needs no
  toolchain beyond Go itself.

  The semantics the section fixes are implemented rather than approximated:
  acquiring a handle performs no I/O; `{org_id}`/`{tenant_id}` default from the
  client and are overridable per handle with `InOrg`/`ForTenant`; `Page.Total` is
  the whole set and `ListAll` walks it; a sparse update body sends only the
  fields that were set; 404/409 map to `*NotFoundError`/`*ConflictError` (both
  still matching `ErrAuthz`) and 400/422 to `*ValidationError` (still matching
  `ErrNetwork`), so existing `errors.Is` checks keep working; only `GET` is
  retried; and one-time secrets come back as `Sensitive`.

  Every `{..._id}` on the surface is a `uuid.UUID`, so §27.9's "a non-UUID
  identifier fails client-side with zero wire calls" is enforced by the type
  system rather than by a runtime check.

- **Declarative management (§27.6/§27.7).** `client.Manifest().Plan(ctx, ...)`
  reports what reconciling a `ManagementManifest` would do without writing
  anything, and `Apply` runs it, stopping at the first failure and reporting
  every step including the ones it did not attempt. Two declarative spellings:
  plain struct literals, and a fluent `NewManifest()` builder that validates at
  `Build()` time.

- **`Sensitive.Expose`** — an exported accessor for the raw value.
  `Sensitive` had only a package-internal `expose()`, which left a caller no
  documented way to read a secret the SDK hands them. That was already a gap for
  §25.3's TOTP URI, which has to reach a QR renderer, and §27.5 rule 3 makes it
  unavoidable: a certificate's private key, a SCIM provisioning token and a
  service account's client secret are returned by exactly one call and never
  again. A `string(...)` conversion always worked — `Sensitive` is a defined
  string type — so this adds no capability, it makes "a secret becomes a plain
  string here" one greppable call. The type's doc comment, which claimed there
  was no public getter, is corrected.

- **`Client.ResolvedTenantID` / `Client.ResolvedOrgID`** — exported accessors for
  the identifiers a login resolved from the access token's claims. §27 routes
  where `{tenant_id}` names the object rather than the calling context (the
  signing CAs under `CACertificates`, and the `Tenants` namespace) take that UUID
  as an ordinary argument, so callers outside this package need to read the one
  the session already knows.

- **Examples**: `management-basics`, `management-manifest`, and
  `device-mtls-provisioning` — an end-to-end IoT flow that mints a device
  certificate from the tenant's signing CA, binds it to a service account, and
  then authenticates as that device over §6.1 mutual TLS.

### Changed

- Re-vendor openapi.json and management-registry.json from axiam main (#66)

- Re-vendor the contract artifacts: spec digest + §27.10 posture (#64)

- Re-vendor CONTRACT.md, openapi.json and the §27 registry

- **Generated enum constant blocks now say they are not exhaustive.** The types
  were always open — a Go `type X string` decodes any string — but the constant
  block reads like a closed set, and a `switch` written against it silently
  assumes one. Each now carries a comment saying a `default` arm is required,
  because the next `Kind` or `Status` the server adds will arrive as itself
  rather than failing the response (§27.11 rule 1).

- Coverage floor raised from 94% to 94.4% (measured 94.5%, up from 94.1%).

### Fixed

- **`internal/cmd/genmanagement` no longer drops a projected list element.** The
  server answers `GET /api/v1/certificates` with `Certificate` plus one resolved
  graph edge, expressed as an `allOf` of the `$ref` and an anonymous object.
  Read as a whole, that composition has no name, so the registry carried a page
  with no element type and the added field reached no model. The generator now
  takes the base name through the `allOf` and folds the projection's added
  fields onto the base struct as optional pointers. (The registry-side half of
  this is AXIAM PR #386.)

## [1.0.0-alpha44] - 2026-08-25

### Changed

- Re-vendor openapi.json at alpha43 for tenant signing CAs (axiam#379)

- **Re-vendor `openapi.json` at 1.0.0-alpha43** for AXIAM server PR #379, which
  adds **tenant signing CAs**: an intermediate CA created beneath one of the
  organization's CAs and scoped to a single tenant, so a tenant's user, service
  and device certificates chain through a CA that can be revoked, rotated or
  handed to a different operator without redistributing the anchor the rest of
  the estate trusts. `CONTRACT.md` and `proto/` were untouched by that PR and are
  already current.

  This is a specification re-sync with **no SDK surface change**. CA-certificate
  administration is not part of the SDK contract — `CONTRACT.md` §1 maps no
  method onto any `/api/v1/organizations/{org_id}/...` CA route — and this SDK
  models none of the schemas below, so nothing here gains, loses, or changes a
  symbol. The spec is vendored so what this SDK is written against keeps
  describing the server it talks to.

  What moved in the spec:

  - **`POST /api/v1/organizations/{org_id}/tenants/{tenant_id}/signing-cas`**
    (`generate_intermediate`) — create a tenant signing CA under an organization
    CA, with AXIAM generating the key. Returns `GeneratedCaCertificate`; the
    private key comes back exactly once, and not at all under `vault_pki`, where
    it was born inside Vault and no API exports it.
  - **`GET .../signing-cas`** (`list_intermediates`) — a paginated list of one
    tenant's signing CAs.
  - **`POST .../signing-cas/sign-csr`** (`sign_intermediate_csr`) — the BYOK
    counterpart: sign a PKCS#10 CSR produced elsewhere, so the private key never
    reaches AXIAM at all. The response carries no `private_key_pem` because there
    is none to carry.
  - **`CaCertificate` gains two nullable fields** — `tenant_id`, the tenant a CA
    signs for, and `parent_ca_id`, the CA in the organization that signed it.
    Both are absent for an organization-level CA, which is the trust anchor and
    the only kind that existed before this change.
  - **Four new schemas**: `CreateIntermediateCa`, `CreateIntermediateCaRequest`,
    `SignIntermediateCsr` and `SignIntermediateCsrRequest`.

  The spec version moves from **1.0.0-alpha40** to **1.0.0-alpha43**; the
  intervening alpha41 and alpha42 releases changed nothing in it but that string.

## [1.0.0-alpha43] - 2026-08-24

### Added

- Build Go 1.27 alongside the 1.26 floor (#60)

- **Go 1.27 is now a CI-built toolchain.** The gating matrix runs `build`,
  `vet` and the full test suite on the floor **and** on the current release,
  rather than on the floor alone. Go supports exactly the two most recent
  majors, so those two legs are the whole supported range.

- **`axiam.MinGoVersion`** — the minimum supported Go language version as a
  readable constant, mirroring the `go` directive in `go.mod`. The toolchain
  enforces that directive at build time, but a consumer has no way to read it
  back at run time: `debug.ReadBuildInfo` reports the toolchain that produced
  the binary and the module graph, never a dependency's declared language
  version. This is the equivalent of `engines.node` or `requires-python` in the
  sibling SDKs.

- **`version_policy_test.go`** — a conformance test for the support policy.
  `MinGoVersion`, the `go` directive and the CI matrix are three declarations of
  the same fact; this fails the build when they disagree, so the exported
  constant cannot go stale against the directive it mirrors.

- **`examples/version-compatibility`** — a runnable preflight reporting the
  running toolchain against the SDK's declared range. Its useful end is the
  upper one: the toolchain refuses a below-floor build already, but nothing
  otherwise surfaces "you are running past everything with a green build".

- **A "Supported Go versions" section in the README**, stating the two claims
  separately — built against the floor, runs on the newest — with the CI
  evidence for each.

### Changed

- Bump the minor-patch group with 2 updates

- **The gating CI matrix is floor + newest (`1.26.7`, `1.27.0`)** rather than a
  single pinned toolchain. `govulncheck` runs once, on the floor leg, since the
  floor is the oldest stdlib any consumer will be using.

  `go.mod` is **unchanged** at `go 1.26`, so no consumer loses a build they had
  before.

## [1.0.0-alpha41] - 2026-08-24

### Added

- Fall back to /auth/login under an optional tenant (§23.4 rule 7)

### Changed

- Re-vendor openapi.json for the vault_pki CA custodian (axiam#368)

- Gofmt three OPAQUE files

- **Re-vendor `openapi.json`** for AXIAM server PR #368, which adds a third CA
  key custodian, `vault_pki`, having HashiCorp Vault's PKI secrets engine
  generate the CA key inside Vault and sign on AXIAM's behalf. The spec version
  is unchanged at **1.0.0-alpha40**; `CONTRACT.md` and `proto/` are untouched by
  that PR and are already current.

  This is a specification re-sync with **no SDK surface change**. CA-certificate
  administration is not part of the SDK contract — `CONTRACT.md` §1 maps no
  method onto `/api/v1/organizations/{org_id}/ca-certificates`, and this SDK
  models none of the five schemas below — so nothing here gains, loses, or
  changes a symbol. It is vendored so the spec this SDK is written against keeps
  describing the server it talks to.

  What moved in the spec:

  - `CaCertificate` gains a nullable `chain_pem`: the issuers above
    `public_cert_pem`, concatenated PEM, nearest issuer first and the root last.
    Absent for a CA that is its own root, which is every CA AXIAM generated
    before this. Present for a `vault_pki` CA, where it is the only copy of the
    root certificate anything outside Vault will ever see.
  - `CaCertificate.public_cert_pem` is now documented as the certificate that
    *signs*, which under `vault_pki` custody is the intermediate rather than the
    root beneath which it was created. The field itself is unchanged.
  - `GeneratedCaCertificate.private_key_pem` is **no longer required**. Under
    `vault_pki` custody the key is born inside Vault and no API exports it, so
    there is nothing to return. The field is omitted rather than sent as `null`,
    which keeps a client that has always read it working unchanged against every
    custodian that does produce a key.
  - `GeneratedCertificate` gains a nullable `chain_pem`, present only when the
    signer returned one — the `vault_pki` case, where the root's certificate
    exists nowhere a client could fetch it from.
  - `CreateCaCertificate` and `CreateCaCertificateRequest` gain the optional
    `issue_from_root`, `intermediate_subject` and `intermediate_validity_days`.
    All three are `vault_pki`-only and ignored by every other custodian.
    `issue_from_root` defaults to off: a root that signs only one intermediate
    can have that intermediate revoked and replaced without redistributing the
    trust anchor, and a root that signs leaves directly cannot.

- Re-vendor `CONTRACT.md` at **1.29** and `openapi.json` at **1.0.0-alpha40**.

- **A failed OPAQUE exchange now falls back to `Login` under an `optional`
  tenant** — CONTRACT.md §23.4 rule 7. `POST /api/v1/auth/opaque/login/start`
  gained an optional `mode` field carrying the tenant's `opaque_mode`, and it
  is the only thing that decides what `LoginOpaque` does when it cannot open
  `KE2` — wrong password, unknown identity, an account with no registration
  record, or a hostile endpoint, which are indistinguishable by design.

  - `"optional"`: `LoginOpaque` retries the same username and password over
    `POST /api/v1/auth/login` before reporting anything, and returns that
    call's outcome — its success on success, its error on failure. Without
    this, enabling `optional` locked out every account that had not yet set a
    password since OPAQUE was turned on, which is every account in the tenant
    on day one and the entire population `optional` exists to serve.
  - `"required"`, an unrecognised value, and **any response with no `mode`
    field** (a server older than this field): unchanged — `*AuthError`, and
    `/auth/login` is never called. Fail closed.

  `KE3` is still never sent after a failed `KE2`, in every case. `404` from
  `/auth/opaque/*` is untouched and still reports a disabled tenant as
  `*NetworkError` rather than a credential failure.

  `mode` is **not** downgrade protection and is not documented as such: a
  hostile server that wanted the plaintext could answer `404` and get the
  caller's own fallback whatever it put there. `required` is what closes that,
  server-side, by refusing `/auth/login` before examining any credential.

  **Not breaking.** `LoginOpaque`'s signature and result type are unchanged;
  what changes is that one previously-terminal failure now has a second leg
  under one tenant configuration.

## [1.0.0-alpha40] - 2026-08-23

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha39.

## [1.0.0-alpha39] - 2026-08-23

### Changed

- Re-vendor CONTRACT.md for the §14.1 anchor repair
- Re-vendor openapi.json at 1.0.0-alpha38

## [1.0.0-alpha38] - 2026-08-22

### Added

- Add WebAuthn (§24), account lifecycle (§25) and PAR (§26)

- **WebAuthn and passkeys — CONTRACT.md §24.** Six relying-party operations:
  `WebauthnRegisterStart`/`Finish`, `WebauthnAuthenticateStart`/`Finish`,
  `WebauthnDiscoverableStart`/`Finish`. Go has no authenticator, so §24.6b's
  linked-API helper is deliberately absent — §24.6b rule 2 forbids emulating
  one in software.

- **The §24.6a JSON bridge.** `WebauthnChallenge.RequestJSON()` produces the
  exact string a platform authenticator API takes, and every `*Finish` accepts
  the platform's response JSON string directly — so a service driving an
  Android or iOS client passes both directions through untouched. Plus
  `ClassifyWebauthnError` / `WebauthnErrorMessage`, which give a server-side
  caller the same five outcomes a browser sees.

- **Account lifecycle and MFA enrolment — CONTRACT.md §25.** Nine operations:
  `MfaEnroll`/`MfaConfirm`, `MfaSetupEnroll`/`MfaSetupConfirm`, `VerifyEmail`,
  `ResendVerification`, `RequestPasswordReset`, `ConfirmPasswordReset`,
  `PasswordResetContext`.

- **Pushed authorization requests — CONTRACT.md §26 (RFC 9126).** `OidcPar`,
  plus `PushedAuthorizationRequestEndpoint` on `OidcConfiguration`.

- Examples: `examples/webauthn-relying-party`, `examples/account-lifecycle`,
  `examples/par-login`.

### Changed

- Cover the §24/§25/§26 refusal paths

- Re-vendor CONTRACT.md at 1.28

- Re-vendor `CONTRACT.md`. Repairs §14.1's link to the `device_login` heading,
  which dropped a hyphen the em dash leaves behind and so rendered as a link
  that went nowhere; the same heading's other two links were already correct.
  Link target only — no normative change and no contract-version bump.

- Re-vendor `openapi.json` at **1.0.0-alpha38**. The server registered the four
  GDPR data-subject endpoints (`POST /api/v1/account/export`,
  `GET /api/v1/account/export/{token}`, `POST /api/v1/account/delete`,
  `GET /api/v1/auth/account/delete/cancel`), taking the document to 181
  operations across 121 paths. Purely additive, and no SDK surface changes with
  it: nothing in this repo is generated from the spec, so the cross-repo
  artifact-drift gate was the only thing reporting `STALE`.

- **`LoginResult` gains `MFASetupRequired` and `SetupToken`** (§25.2 rule 1). A
  tenant that requires MFA answers `403 mfa_setup_required` with a setup token
  for an account that has none; that used to arrive as an `*AuthzError`, telling
  the caller they lacked permission to log in when what the server said was
  recoverable and came with the means to recover.

  **Not breaking in Go.** `LoginResult` has always been one struct with flags
  rather than a discriminated union, so nothing that reads `MFARequired` has to
  change. A genuine authorization refusal still returns `*AuthzError`: the
  branch is matched on the body's discriminant, not the status.

- A `403` from `WebauthnRegisterFinish` now carries the tenant's attestation
  policy message on the `*AuthzError` (§24.4 rule 1). This is the one place
  D-15's "never put a body in an error" bends, and it bends the way D-15 already
  permits — one **named** JSON field is decoded, exactly as `action` and
  `resource_id` already are. The raw body still never reaches an error, and no
  other status on no other endpoint gains a message this way.

## [1.0.0-alpha37] - 2026-08-21

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha34.

## [1.0.0-alpha34] - 2026-08-21

### Added

- Replace SRP-6a with OPAQUE (RFC 9807) — CONTRACT 1.26

- `opaque_interop_test.go` (build tag `interop`) and a CI job that runs it. It
  completes a full registration and login against the Rust implementation's
  server half, asserting every message width and that the envelope opens. This
  is the price of the §23.1 exception: the two implementations must agree on
  the key-stretching salt width and output length, neither of which is in
  RFC 9807, and "both implement the RFC" is not evidence that they do.

- `workspaceBody`, extracted from `loginRequestBody`, so the password path, the
  OPAQUE login path and OPAQUE enrolment resolve org/tenant through one
  function rather than three.

### Changed

- Link to the AXIAM platform documentation site

- Re-vendor openapi.json at alpha32 (#51)

- Cover the OPAQUE happy paths, restoring the 94% coverage floor

- Require Go 1.26, as bytemare/opaque does

- **BREAKING: `LoginSrp` becomes `LoginOpaque`** — CONTRACT.md §23 is now
  OPAQUE (RFC 9807), and SRP-6a is removed from AXIAM entirely.
  - `LoginSrp` → `LoginOpaque`, `SrpEnrollment` → `OpaqueEnrollment`,
    `SrpAvailable` → `OpaqueAvailable`.
  - `OpaqueEnrollment` takes a `context.Context` and only a password. The SRP
    version took four arguments including the account's canonical username,
    and passing an email produced a verifier no login could satisfy. A record
    binds to a credential identifier the server chooses, so that mistake is not
    expressible — and a later rename no longer invalidates a credential. It
    needs the context because OPAQUE's envelope is sealed under the server's
    oblivious PRF, so enrolment is a round trip rather than an offline
    computation.
  - The `OpaqueEnrollment` struct has two fields where `SrpEnrollment` had
    seven.

- **The protocol is no longer implemented here.** `srp.go` — ~470 lines of
  modular arithmetic, RFC 5054 group constants and a hand-rolled KDF — is
  replaced by a thin wrapper over `github.com/bytemare/opaque`. Go is the one
  SDK CONTRACT §23.1 permits a native implementation, because a vetted RFC 9807
  library exists for it and binding the shared C ABI would force cgo on every
  consumer, breaking `CGO_ENABLED=0` builds.

- **The minimum Go version is now 1.26** (was 1.25). Required by
  `github.com/bytemare/opaque`. The last release of that library compatible
  with Go 1.25 dates from 2023 and predates RFC 9807's publication, so pinning
  it to keep the older floor would mean shipping a draft-era wire format that
  is not known to interoperate with the AXIAM server. CI is pinned to 1.26.7.

- Re-vendor `openapi.json` at **1.0.0-alpha32**, matching the server. The
  content was already byte-identical in every path and schema; only
  `info.version` differed, which is what the cross-repo artifact-drift gate
  reports as `STALE`.

### Removed

- The server-proof check and the cookie-discard path that went with it. RFC
  9807's AKE authenticates the server during the handshake, so opening `KE2`
  *is* the proof it holds the record. §23.3 rule 6 had to mandate an `M2`
  comparison in capitals because skipping it kept only half the protocol; there
  is now nothing to skip.

- The group-restart loop. SRP had to guess a group before the server named one
  and re-run the exchange if it guessed wrong; `KE1` does not depend on the KSF,
  so a login is always one round trip.

- `srp-test-vectors.json`, replaced by the smaller `opaque-test-vectors.json` —
  see CONTRACT §23.7 for why the fixture shrank rather than being ported.

## [1.0.0-alpha31] - 2026-08-20

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha30.

## [1.0.0-alpha30] - 2026-08-20

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha29.

## [1.0.0-alpha29] - 2026-08-20

### Added

- SRP-6a login client (CONTRACT §23) (#49)

## [1.0.0-alpha28] - 2026-08-19

### Changed

- Re-vendor openapi.json at 1.0.0-alpha27 (#48)
- Bump google.golang.org/protobuf in the minor-patch group

## [1.0.0-alpha27] - 2026-08-17

### Added

- §22.14 declarative reactor handler binding — ReactorMux

### Changed

- Re-vendor CONTRACT.md 1.23, and fix a plaintext example default
- Re-vendor openapi.json for the SCIM provisioning-token endpoints
- Re-vendor CONTRACT.md 1.22 from the server repo

## [1.0.0-alpha25] - 2026-08-16

### Added

- Ship the §22 reactor runtime — ReactorServe (R2.5)
- Extend §10.1 rule 9 for DPoP and implement §21.7.2 (#40)
- Subject_token_type is required (contract 1.13)
- §15.7 — external-IdP subject tokens at the exchange (X4)
- §20.3 — emit a UMA challenge from the §11 guard (#34)
- §20 UMA 2.0 — Protection API and ticket grant (#33)
- Report clamped settings via §19 ConfigClampedEvent (contract 1.9)
- §16 retry, §17 memo, §18 Close(), §19 telemetry (D5)
- Device grant, token exchange, logout helpers; re-vendor (D6)
- **CONTRACT.md §22 — Reactors, the AMQP extension actors (contract 1.18/1.19).**

  New `amqp.ReactorServe` (§22.10's `reactor_serve`, spelled `ReactorServe` per that
  subsection's per-language table): connect, consume the server-declared queue, verify
  every delivery, dispatch to a handler, sign and publish the reply, reconnect, and drain
  in-flight events on shutdown.

  §8's HMAC now runs in **both directions** on one exchange — the server signs the event,
  the reactor signs the reply with the same tenant subkey — with one canonicalization
  difference that costs a day if it is not stated: `hmac_signature` is serialized as
  **`null`** inside a reactor body rather than omitted as it is in §8's own two message
  types. The §22.13 vectors ship beside the §8 vectors under the same master key, tenant
  and derived subkey; `amqp/testdata/reactor_v2_reference_vectors.json` is vendored and
  the sign direction is asserted byte-for-byte against `canonical_signed_json`, including
  the omission of `reason`/`patch` when absent and of `require_mfa` when false.

  Three rules are structural rather than documented. `ReactorAllow`/`ReactorAllowWithStepUp`
  take no patch, so `allow` + `patch` cannot be spelled. `ReactorTransport` has no declare
  or bind method, so §22.1's "actors consume, they never declare topology" has no seam to
  leak through — a reactor that could bind could bind itself to another tenant's routing
  key. And a handler that returns an error or panics publishes **nothing**: no synthesized
  `allow`, because that would override the operator's `fail_closed` from inside the
  library.

  A mutation is sent **unfiltered** (§22.4 rule 1) — one forbidden key rejects the whole
  patch server-side, and dropping the offender would leave the author believing a field
  was set when it was dropped.

  §22.7's hot-path exclusion is enforced with a test rather than a comment: the three
  hot-path decision operations appear in no constant, no slice and no doc example in the
  package, asserted by a source scan.

  Also new: `amqp.ReactorEvents()` and `amqp.ReactorDefaultFailurePolicy()` (the §22.5
  registry and §22.8's strictest-wins composition, which an SDK MUST NOT reduce to "take
  the first event's default"), `amqp.ReactorQueueName`/`ReactorRoutingKey`,
  `amqp.AMQPSDialer` (§8b: `amqps://` only, optional CA bundle, no verification-skip
  switch), and a reactor telemetry surface (§19) whose event interface is closed so no
  variant can carry a secret. New example: `examples/reactor`.

  Not breaking: nothing existing moved, and `amqp.Consume` is untouched.

- **CONTRACT.md §10.1 rule 9 extended for DPoP, and §21.7.2 proof verification
  implemented (contract 1.16/1.17).**

  `Confirmation` gains `Jkt` (RFC 9449 §6.1), and `VerifyTokenBinding` applies
  the full ten-row rule against a certificate thumbprint, a verified DPoP key
  thumbprint, or **both**. A `cnf` naming both methods is a **conjunction** —
  satisfying only the more convenient one is not compliance — and a `cnf`
  naming nothing this SDK can check (including an *empty* one, which is how
  proto3 delivers an empty `CnfClaim`) is refused rather than read as unbound.
  `VerifyCertificateBinding` remains for certificate-only transports and now
  **refuses** a DPoP-bound or both-bound token rather than ignoring the half it
  cannot check.

  New `internal/dpop`, re-exported as `VerifyDPoPProof`, implements all ten
  §21.7.2 checks and returns the proof key's RFC 7638 thumbprint, so a value
  passed to `PresentedProofs.DPoPThumbprint` could only have come from a proof
  that verified. `NewInMemoryDPoPJtiStore` covers check 8 for a single process;
  the `DPoPJtiStore` argument is required, not optional, because there is no
  safe default that skips replay tracking.

  The algorithm is derived from the embedded `jwk` rather than the header (the
  test runs the real public-key-as-HMAC-secret forgery), and the `jti` is
  claimed **last**, so a stream of invalid proofs cannot burn `jti` values out
  of the store and deny service to valid ones.

  New example: `examples/sender-constrained-guard`. Not a breaking change: an
  unbound token is still accepted with no certificate and no proof, asserted
  directly by the first test in the new group.

- **CONTRACT.md §10.1 rule 9 — sender-constrained (certificate-bound) access tokens**
  (contract 1.15, RFC 8705 §3 / RFC 7800). A token carrying `cnf` is **not** a bearer
  token; accepting one without proving the caller holds the named key converts it back
  into one.
  - `jwks.Claims.Confirmation` / `jwks.Confirmation` — the decoded `cnf` claim.
  - `jwks.VerifyCertificateBinding(claims, presentedThumbprint)` — the rule. Returns
    `ErrNoClientCertificate`, `ErrCertificateBindingMismatch`, or
    `ErrUnverifiableConfirmation`; classify with `errors.Is`.
  - `jwks.CertificateThumbprintS256(der)` — RFC 8705 §3.1 `x5t#S256`: base64url,
    **unpadded**, SHA-256 over the DER certificate. Under `crypto/tls`, feed it
    `conn.ConnectionState().PeerCertificates[0].Raw`.

  **Not a breaking change, and it does not make certificates mandatory.** An *unbound*
  token is still accepted with or without a certificate — asserted directly, because the
  likeliest wrong implementation of this rule is one that starts demanding certificates
  from every caller.

  `ValidateClaims` deliberately does **not** apply rule 9: it has no transport to ask for
  a peer certificate. The thumbprint must come from the transport, never from a
  caller-settable header. A `cnf` naming an unimplemented method is **rejected**, never
  read as "unconstrained".

- **CONTRACT.md §21** — the FAPI 2.0 posture as an SDK sees it. Only rule 9 is normative
  for this SDK.
- **§15.7 external-IdP subject tokens (X4).** `TokenExchange` can now exchange a token minted
  by a trusted external IdP — a partner's Entra, Okta or Keycloak — for an AXIAM token scoped
  to what the resolved AXIAM user may actually do. No new operation: the same method, plus
  `TokenExchangeParams.SubjectTokenType` and the `SubjectTokenTypeAccessToken` /
  `SubjectTokenTypeJWT` constants.

  **The type is the caller's to name, never the SDK's to guess.** §15.7 forbids inspecting the
  subject token to pick it, because which kind of token you hold is something only you know and
  a wrong guess is the difference between a request that is refused and one that is silently
  reinterpreted. A JWT-shaped subject token does **not** change what is sent, which is asserted
  by a test. (This shipped with an `…:access_token` default; contract 1.13 removed it — see
  *Changed* below.)

  Also asserted: an `actor_token` alongside an external subject token surfaces
  `invalid_request` with no retry and no request rewriting; a refused refresh or ID token type
  is never retried as a different type; the one normative description — `the subject token's
  issuer is not configured for token exchange`, meaning *fix the AXIAM trust config* rather
  than *fix your token* — reaches the caller intact; and nothing re-exchanges an exchanged
  token, which both server paths refuse because exchanges do not compose.

  New `examples/external-token-exchange` runs the partner-token → AXIAM-token exchange at an
  API gateway, including the one error branch worth telling apart.

  `CONTRACT.md` and `openapi.json` re-synced from `ilpanich/axiam@main` (contract 1.10 → 1.12
  plus §15.7), which also brings contract 1.11's lifted §12.6 deferral, contract 1.12's
  `/oauth2/*` error rows dispatching on the `error` field at any status, and the
  `TokenExchangeTrust` schemas behind the X4 provider configuration.

- **§20.3 challenge emission from the §11 guard.** `middleware.WithUmaChallenge(*UmaChallenger)`
  makes `RequireAccess` answer a denial with a freshly minted ticket in
  `WWW-Authenticate: UMA` instead of a bare 403. `UmaChallenger` carries the realm, the
  `as_uri`, the PAT and a `UmaTicketMinter` — an interface `*Client` already satisfies, kept
  narrow for the same reason `AccessChecker` is.

  **Opt-in**, because emitting a challenge means minting a credential: a guard that did it by
  default would put a Protection API call behind every unauthorized request, which is a
  denial-of-service amplifier aimed at your own authorization server. An allow mints nothing,
  and neither does a 401 or a fail-closed 503 — only a resource denial is answerable with a
  ticket. And a **minting failure is not an escalation**: the denial still surfaces as the
  plain 403, never a 503 and never an allow. Both are asserted by counting minter calls.

  The requested scope is the AXIAM *action*, so the ticket asks for exactly the authority just
  refused and the engine's deny rules keep applying to whatever RPT comes back.

  Paired with the new `examples/uma-resource-server` and `examples/uma-client`, which run both
  halves — including the trust decision §20.3 keeps in the caller's hands rather than
  auto-exchanging against whatever host a 403 named.

- **§20 UMA 2.0 — Protection API and ticket grant.** Nine entry points:
  `UmaRegisterResource`, `UmaReadResource`, `UmaUpdateResource`, `UmaDeleteResource`,
  `UmaListResources`, `UmaRequestTicket` and `UmaExchangeTicket` on `*Client`, plus the two
  package-level challenge helpers `UmaParseChallenge` / `UmaChallengeHeader`. New types
  `ResourceSet`, `RequestedPermission`, `RptPermission`, `RequestingPartyToken`,
  `UmaExchangeTicketParams` and `UmaChallenge`.

  The load-bearing rules, all asserted in `oidc_uma_test.go`:

  - **`UmaExchangeTicket` is never retried** — not on `5xx`, not on a transport failure, not
    on `invalid_grant`. This is the one documented exception to §16, and a security rule
    rather than a performance one: the ticket is consumed *before* the exchange is evaluated,
    so a retry is a second redemption — the concurrency case whose measured residual
    `ilpanich/axiam#302` records.
  - **`UmaParseChallenge` performs no exchange.** The `as_uri` names an authorization server
    the caller has not chosen to trust.
  - **The RPT is never adopted** as the client's credential (§20.2 rule 4), and
    `RequestingPartyToken` has no refresh-token field (rule 5).
  - **`UmaUpdateResource` replaces the scope list rather than merging it** (§20.2 rule 8) —
    no read-modify-write, so omitting a scope removes it.
  - **An absent PAT or `ClaimToken` is refused client-side**, with no wire call, so a request
    that could not have succeeded never spends a ticket.

- **§19 `ConfigClampedEvent` (contract 1.9).** A clamped setting is now reported at
  construction rather than applied silently — currently the §17.1 rule 2 memo TTL
  (`WithDecisionMemoTTL`). Clamping is right; clamping *silently* is not: an operator who set
  a 60-second TTL believes their staleness bound is 60 seconds, and it is five. Nothing is
  emitted for a value already within its limit, or for the disabled default.
- **§18 `Client.Close()`** — idempotent, satisfies `io.Closer`, clears the memo and closes
  idle connections. Use-after-close returns a `*NetworkError` rather than silently
  reconnecting. It does **not** log out and never reaches the network: the server-side session
  outlives the `Client` value, and a `Close` that logged out would end every user's session on
  each deploy.
- **§19 telemetry hooks** — `WithTelemetryHook`, the closed `TelemetryEvent` interface
  (`RequestStartEvent`, `RequestEndEvent`, `RetryEvent`, `RefreshEvent`) and
  `examples/telemetry-hook` with the OpenTelemetry mapping. A panicking hook is recovered, and
  no event payload can carry a token. One request pair per *attempt*.
- **§17 decision memo — opt-in, off by default** — `WithDecisionMemoTTL`, clamped to
  `MaxMemoTTL` (5 s), safe for concurrent use. Allows and denies memoized identically,
  failures never memoized, cleared on any credential change.
  **Reads-your-own-writes is not guaranteed.**
- `WithRetryDisabled` (§16.6). No option for the attempt cap, base or delay cap: §16.1 forbids
  raising them.
- `NetworkError.RetryAfter`, parsed from the `Retry-After` header. Both RFC 7231 forms are
  accepted — delta-seconds and HTTP-date, the latter being what CDNs and proxies commonly send
  on 429/503. The parsed *duration* is stored, never the raw header text, so the D-04/CR-04
  redaction invariant is untouched.

### Changed

- Cover the reactor runtime to the repo's 94% floor (R2.5)
- Re-vendor CONTRACT.md 1.19, openapi.json and proto/ from main (R5.8) (#42)
- Contract 1.15 — §10.1 rule 9, sender-constrained access tokens (#39)
- Retire the "measured residual" justification (contract 1.14)
- Raise the go directive to 1.25.13
- Bump the Go toolchain to 1.25.13 (govulncheck)
- Re-sync to contract 1.14 (#302 closed)
- Cover the D5 paths that dropped coverage below the 94% floor
- Re-vendor `openapi.json` at 1.0.0-alpha27 — the copy was pinned at alpha26 and
  failing the cross-repo artifact-drift gate
- **Re-sync vendored `CONTRACT.md` / `openapi.json` to contract 1.15.**
- **Re-sync vendored `CONTRACT.md` to contract 1.14** — documentation only, no code change.
  §20.2 rule 6 (a permission ticket MUST NOT be retried) cited a "measured residual
  (ilpanich/axiam#302) … roughly 1 in 640" as its second reason. That residual is closed: the
  server now decides the ticket race with a transaction its storage engine arbitrates plus a
  redemption nonce read back after the commit. **The rule is unchanged, and this SDK's
  behaviour is unchanged** — `uma_exchange_ticket` stays excluded from every automatic retry
  path. What changed is the reasoning: the first reason (a spent ticket makes the retry
  useless) always stood alone, and the second now rests on what an SDK can actually know —
  it is talking to a server whose storage engine it cannot attest, and the guarantee is
  conditional on that engine being persistent.
- **BREAKING (contract 1.13): `TokenExchangeParams.SubjectTokenType` is now required.** It
  shipped optional, defaulting to `…:access_token` when empty. That satisfied §15.7's "never
  inspect the subject token" while leaving the rule it serves unenforced: an optional field with
  a default *is* a default the SDK applies whenever the caller says nothing. The guess did not
  go away, it moved into the signature. §15.1 now makes the parameter required.

  Go cannot demand a struct field at compile time, so the demand lands at the call: an empty
  `SubjectTokenType` returns an `*AuthError` **client-side, with no wire call**, naming the
  field and both constants. A test pins that no request is sent.

  **Migration** — pass what you were previously getting by silence:

  ```go
  exchanged, err := client.TokenExchange(ctx, axiam.TokenExchangeParams{
      SubjectToken:     axiam.Sensitive(userToken),
      SubjectTokenType: axiam.SubjectTokenTypeAccessToken, // <- add this
      Scopes:           []string{"orders:read"},
  })
  ```

  This closes a gap rather than opening one: `subject_token_type` has always been required *on
  the wire*, and the SDK was covering for that with a constant which stopped being the only
  legal value when X4 landed. For a caller who actually held a refresh token, the old default
  traded the `invalid_request` that names the type for a generic `invalid_grant`.
- Re-vendored `CONTRACT.md` at **1.10** and `openapi.json` (the server's `/uma2/*` surface).
- The ticket grant maps its errors through `mapUmaGrantError`, which dispatches on the
  `error` field at *any* status. `access_denied` answers HTTP 403 here where RFC 8628's
  answers 400, and the shared `/oauth2` mapper gates its `OAuth2ErrorResponse` rows to
  400/401 — deliberately, so an ordinary REST 403 still maps to `*AuthzError`. Widening it
  there would have changed every other endpoint's behaviour to fix one grant, so the fix is
  contained to the grant. A body that is not an `OAuth2ErrorResponse` still falls through to
  the §2 status mapping.
- **§16: `retryReadOnly` replaced.** The old policy used a 100 ms base, `backoff *= 2` with
  **no cap and no jitter**, and ignored `Retry-After`. It now follows the contract table: 3
  attempts, 200 ms base, 5 s cap, full jitter over `[0, backoff]`, `Retry-After` as a floor.
  Uncapped, the old wait was bounded by nothing but the attempt count; unjittered, every client
  retried in lockstep — the thundering herd a backoff exists to prevent.
- The unexported `authzRetryMaxAttempts` constant is replaced by the exported `MaxAttempts`,
  alongside `BaseDelay` and `MaxDelay`.
- Re-vendored `CONTRACT.md` at **1.8.2**. `openapi.json` unchanged — docs-only contract revs.

### Fixed

- Close SDK-Q10 — reconcile reason/deny_reason on CheckAccess (CONTRACT.md §11.2 rule 9)
- R5.7 — F-14/F-15 conformance follow-ups (#41)

## [1.0.0-alpha24] - 2026-08-04

### Added

- Add HMAC-SHA256 webhook signature verifier (CONTRACT.md §13)
- Add `middleware.WithExpectedIssuer` and `middleware.WithExpectedAudience` —
  the CONTRACT.md §10.1 rule 5/rule 6 checks. Both are **conditional and
  default to unset**: with no expectation configured no check is performed,
  and once configured a mismatching (or absent) claim is rejected. No issuer
  or audience is hardcoded anywhere in this SDK; a guard fronting a
  user-facing resource server should generally expect `axiam:user`.
- Add `axiam.ClockSkewLeeway` — the named, bounded 60-second clock-skew
  constant applied to the `exp`/`nbf` checks (§10.1 rule 7). It is a constant
  and is deliberately not operator-configurable.
- Add `axiam.TokenValidationOptions` and
  `(*axiam.JWKSVerifier).VerifyAccessToken` — the full §10.1 verification
  entry point every guard in this SDK now routes through.
- Add the complete §10.1 required negative-test set against the real
  middleware and the real JWKS verifier (`middleware/contract_10_1_test.go`):
  expired; no `exp`; non-numeric `exp`; future `nbf`; different tenant; no
  `tenant_id`; unconfigured tenant; `alg: none`; an HS256 token bearing an
  EdDSA key id; plus issuer and audience mismatch cases.
- Add `webhook.Verify` — HMAC-SHA256 webhook-signature verification with a
  two-sided freshness window (CONTRACT.md §13, T-145)

### Changed

- Add the §10.1 rule-8 guardrail regression tests (#29)
- Device (mTLS) tokens now carry aud=axiam:m2m (#28)
- Service accounts can use login_client_credentials (#27)
- Cover the §10.1 validation path at package level
- Bump coverallsapp/github-action from 2.3.7 to 2.3.8
- Bump the minor-patch group with 2 updates
- **BREAKING (API).** `(*axiam.JWKSVerifier).Verify` is renamed
  `VerifySignatureOnlyUnchecked`. CONTRACT.md §10.1 permits a raw
  signature-only primitive but requires that its name "make the omission
  obvious at the call site" and that it not be the documented guard entry
  point. It checks no claim at all — an expired token, a token with no `exp`,
  and a token minted for a *different tenant* under the same org-wide JWKS all
  verify successfully. Callers wanting a guard should use `VerifyAccessToken`
  or `middleware.Middleware`.
- **BREAKING (API).** `jwks.Claims.Exp` is now `*int64` (was `int64`), and the
  struct gains `Nbf *int64`, `Issuer string` and `Audience []string`. The
  pointer is load-bearing: a plain `int64` cannot distinguish "no `exp`
  claim" from "`exp` is zero", and conflating those two is exactly what
  produced the accepted-permanent-credential bug above.
- Re-sync the vendored `CONTRACT.md` with the new normative §10.1.

### Fixed

- Raise the go directive to 1.25.12 to clear stdlib advisories (#26)
- Enforce the full CONTRACT §10.1 local-verification set

### Security

- **`go` directive raised 1.25.0 → 1.25.12 (§12.6.3).** `govulncheck` reported
  **26 standard-library advisories** against this module — reproduced firsthand,
  including reachable traces through `crypto/x509`, `crypto/tls` and
  `net/http` from `buildHTTPClient`, `doRequest` and `NewVerifierForURL`. The
  cause was the `go` directive, which sets the minimum toolchain a consumer may
  build this SDK with: at `1.25.0` a consumer on exactly that toolchain got the
  vulnerable stdlib. (CI was green because `setup-go` installs a newer toolchain
  that satisfies the directive, which is precisely why the floor itself needed
  raising rather than the CI pin.)

  **Correction to the finding as written:** it recorded these as "fixed in
  go1.25.3". That is incomplete — bumping to `1.25.3` clears only 7 of the 26;
  19 remain, in advisories published later. `1.25.12` — the version CI already
  installs — takes `govulncheck` to **0 affected vulnerabilities**, verified
  firsthand.

  Consumers now need Go 1.25.12 or newer to build this module.
- **BREAKING (acceptance tightened).** Align the `net/http` guard with the new
  normative CONTRACT.md §10.1 "minimum local-verification set". Three rules
  were previously unenforced by `middleware.Middleware`:
  - **`exp` is now REQUIRED.** A token carrying **no** `exp` was accepted —
    the check read `if claims.Exp != 0 && …`, so an absent `exp` (which
    decoded to the zero value) skipped the comparison entirely and the token
    was treated as having no expiry constraint. That is a permanent
    credential, and is the `SEC-080` defect verbatim. A non-numeric `exp`
    (e.g. the JSON string `"1700000000"`) is likewise rejected rather than
    coerced.
  - **`nbf` is now honoured.** The claim was not read at all; a token whose
    `nbf` is in the future was accepted before its validity window opened.
  - **A guard constructed with an empty tenant now fails closed** explicitly,
    rather than relying on the incidental behaviour of a string comparison.

  Tokens minted by the AXIAM server are unaffected — they always carry `exp`
  and never a future `nbf`. A guard fed tokens from **another signer sharing
  the organization-wide JWKS** may start rejecting what it previously
  accepted. That is the intent of the change.

## [1.0.0-alpha23] - 2026-08-02

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha21.

## [1.0.0-alpha21] - 2026-07-30

### Added

- Add OIDC/SSO relying-party helpers (CONTRACT.md §12)

### Changed

- Re-sync vendored CONTRACT.md to contract 1.6
- Re-sync vendored CONTRACT.md to contract 1.5
- Bump github.com/rabbitmq/amqp091-go
- Bump bufbuild/buf-action from 1.4.0 to 1.5.0
- Bump actions/checkout from 7.0.0 to 7.0.1

### Fixed

- Publish the discovery outcome before vacating the guard slot
- Publish the refresh outcome before vacating the guard slot
- `OidcRefresh`: publish the single flight's outcome before vacating the
  in-flight slot (CONTRACT.md §9 rules 2 and 3). The slot used to be cleared
  first, so a caller arriving in the gap found it empty with no outcome
  published and started a second `refresh_token` grant — which, against
  AXIAM's single-use rotating refresh tokens, replayed a consumed token and
  failed with `invalid_grant`.
- `OidcDiscover`: apply the same publish-before-vacate ordering to the
  discovery single-flight guard (CONTRACT.md §12.3 rule 6). The success path
  was already benign — the document cache is populated under the same lock
  that vacated the slot — but the error path caches nothing, so a caller
  arriving in the gap issued a second discovery fetch. Idempotent, hence a
  spurious extra request rather than a wrong result; now unreachable.

## [1.0.0-alpha18] - 2026-07-24

### Changed

- Bump actions/setup-go from 6.5.0 to 7.0.0 (#12)
- Bump google.golang.org/grpc in the minor-patch group (#13)
- Exclude generated gRPC code from the metric; ratchet floor 93->94 (#15)

## [1.0.0-alpha16] - 2026-07-22

### Added

- Add UserInfoClient.GetUserInfo (CONTRACT §1.1)

### Changed

- Vendor userinfo.proto + regenerate stubs, re-sync CONTRACT.md to 1.3

## [1.0.0-alpha15] - 2026-07-21

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha12.

## [1.0.0-alpha12] - 2026-07-19

### Fixed

- Supply organization context for login/refresh (CONTRACT §5.1) (#11)

## [1.0.0-alpha11] - 2026-07-18

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha10.

## [1.0.0-alpha10] - 2026-07-18

### Added

- OIDC / SSO relying-party helpers (CONTRACT.md §12, contract 1.4): the nine
  canonical operations — `OidcDiscover`, `OidcBegin`, `OidcExchange`,
  `OidcRefresh`, `LoginClientCredentials`, `Introspect`, `Revoke`, `SsoStart`,
  `SsoComplete` — as new methods on the existing `*Client`, configured via the
  new `WithOidcClientID`/`WithOidcClientSecret`/`WithOidcDiscoveryTTL`/
  `WithOidcClockSkew` options. Highlights:
  - `OidcDiscover` caches the discovery document per client instance with a
    5-minute-floor TTL and single-flight de-duplication of concurrent
    fetches (§12.3 rule 6).
  - `OidcBegin` is pure local computation (no network I/O): CSPRNG
    `state`/`nonce` (32 bytes, base64url-unpadded) and an **S256-only** PKCE
    `code_verifier`/`code_challenge` pair (RFC 7636; `plain` is not
    implemented anywhere in this SDK).
  - `OidcExchange`/`OidcRefresh` validate any `id_token` against the full
    CONTRACT.md §12.4 checklist — `alg` must be exactly `EdDSA`, signature
    verified via a JWKS verifier read from the discovery document's
    `jwks_uri` (extending `internal/jwks.Verifier` with a new
    `VerifyPayload`/`NewVerifierForURL` pair rather than forking it),
    `iss`/`aud`/`exp`/`iat`/`nbf`/`nonce` checked with ≤60s clock skew — and
    discard the WHOLE token set (access and refresh token included) on any
    single failing rule, raising `*AuthError` with a stable `Reason` code
    (`invalid_alg`, `unknown_kid`, `invalid_signature`, `invalid_issuer`,
    `invalid_audience`, `token_expired`, `nonce_mismatch`).
  - A new `*OAuthProtocolError` type (embeds `AuthError`, implements
    `Unwrap() *AuthError`) surfaces an `OAuth2ErrorResponse` body from
    `/oauth2/*` — `errors.Is(err, ErrAuth)` and `errors.As(err, &authErr)`
    against the existing `*AuthError` type keep matching it unchanged. A 401
    from `Introspect`/`Revoke` never enters the existing §9 refresh guard.
  - `OidcRefresh` runs under its own single-flight guard (a dedicated
    mutex+channel instance, kept separate from the cookie-session
    `Client.guard` — the two operate on unrelated token namespaces) so N
    concurrent callers collapse into exactly one token-endpoint request.
  - `OidcStateStore` interface plus `NewMemoryOidcStateStore` (TTL clamped to
    10 minutes, single-use `Consume`, lazy sweep, no background goroutine) —
    entirely optional; the core operations never touch a store themselves.
  - `middleware.OidcLoginHandler`/`middleware.OidcCallbackHandler`
    (`net/http`) wire `OidcBegin`/`OidcExchange` and an `OidcStateStore`
    together into a ready-to-mount two-route "Login with AXIAM" flow.
  - All five §12.5 secret fields (`AccessToken`, `RefreshToken`, `IDToken`,
    the configured `client_secret`, `CodeVerifier`) are held behind the
    existing `Sensitive` type; `state`/`nonce` are plain strings (not
    secrets, per §12.3 rule 2).
  - New example: [`examples/oidc-login`](./examples/oidc-login).
  - `CONTRACT.md` re-synced to contract 1.4; this SDK's conformance
    statement is now "§1–§12".

- gRPC `GetUserInfo` (CONTRACT.md §1.1, contract 1.3). The new
  `axiamgrpc.NewUserInfoClient(conn, refreshFn)` wraps the committed
  `axiam.v1.UserInfoService` stub and exposes `GetUserInfo(ctx) (UserInfo, error)`,
  the low-latency gRPC counterpart of the server's REST `GET /oauth2/userinfo`
  endpoint. It reuses the **same** gRPC channel and auth + `x-tenant-id`
  interceptor as `CheckAccess`, sends an empty request (identity is derived
  server-side from the bearer token), maps terminal gRPC statuses through the
  shared §2 taxonomy helper, and drives the same single-flight refresh with a
  one-shot retry on `UNAUTHENTICATED` (§9). The returned `UserInfo` carries the
  always-present `Sub`/`TenantID`/`OrgID` plus the scope-gated optional
  `Email`/`PreferredUsername` (`*string`, nil when absent). Vendored
  `proto/axiam/v1/userinfo.proto` and the committed
  `internal/gen/axiam/v1/userinfo*.pb.go` stubs were added; `CONTRACT.md` was
  re-synced to contract 1.3.

- Client-certificate / mutual-TLS (mTLS) support (CONTRACT.md §6.1). The new
  `axiam.WithClientCertificate(certPEM, keyPEM []byte)` option configures a
  PEM X.509 identity (cert chain + PKCS#8/PKCS#1 private key) that the SDK
  presents on **both** the REST transport and any gRPC channel of the same
  logical client. An invalid cert/key pair is a construction-time error from
  `NewClient`, matching `WithCustomCA`. The private key is held behind the
  `Sensitive` type and never logged/displayed, with no public getter.
  Presenting a client certificate never relaxes server verification (the
  TLS-1.3 floor and strict `RootCAs` behavior are unchanged). The gRPC entry
  point `axiamgrpc.NewTLSCredentials` now accepts the same client cert/key
  PEMs as additional (optional) arguments so the identity is applied over
  gRPC too.
- Declarative authorization helpers (CONTRACT.md §11): `middleware.RequireAuth`,
  `middleware.RequireAccess`, and `middleware.RequireRole` add a per-route
  authorization layer on top of the existing §10 `middleware.Middleware` guard,
  along with `middleware.ResourceFromPath`/`middleware.StaticResource` resource
  resolvers and the `middleware.AccessChecker` interface. `RequireAccess` fails
  closed (503) on any transport failure while calling the authz endpoint and
  never caches decisions.
- `Client.CheckAccessAs` — additive alongside the existing `CheckAccess`,
  performs an authorization check on behalf of an explicit subject id so the
  new middleware helpers can check the request's authenticated user rather
  than the application's own client session.
- Extended the `examples/middleware-guard` example with a `RequireAccess`-
  protected `GET /docs/{id}` route.

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha9.

## [1.0.0-alpha] - 2026-07-15

First alpha release of the official Go client SDK for AXIAM. This is an early,
pre-production preview published via the Go module proxy for evaluation and
feedback — the public API may still change before the beta and stable releases.

### Added

- REST client covering the AXIAM API surface (authentication, authorization
  checks, tenant/user/role/resource management).
- gRPC client for low-latency authorization checks (generated stubs committed
  and drift-checked against the protos).
- HTTP middleware guard for protecting application routes.
- Strict TLS by default with no certificate-verification bypass surface.
- Runnable examples, including the middleware-guard integration.

[1.0.0-alpha]: https://github.com/ilpanich/axiam-go-sdk/releases/tag/v1.0.0-alpha
