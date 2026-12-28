package jwks

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// ClockSkewLeeway is the single, named, bounded clock-skew allowance applied
// to the exp and nbf checks (CONTRACT.md §10.1 rule 7 — RECOMMENDED 60 s).
//
// It is deliberately a CONSTANT and not a ValidationOptions field: §10.1
// requires the leeway to be "a named constant, not an inline literal" and
// forbids it being "operator-configurable to an unbounded value". Exposing it
// as a knob is the whole failure mode the rule exists to prevent.
const ClockSkewLeeway = 60 * time.Second

// Sentinel errors returned by ValidateClaims. Callers classify with
// errors.Is rather than by parsing error strings; the net/http middleware
// collapses all of them onto a single opaque 401 body so a rejected caller
// learns nothing about WHICH claim failed.
var (
	// ErrNoConfiguredTenant reports that the guard itself has no tenant to
	// compare against. §10.1 rule 4 makes this a fail-closed condition: an
	// unconfigured guard MUST NOT accept an arbitrary tenant's token.
	ErrNoConfiguredTenant = errors.New("jwks: no configured tenant to validate tenant_id against")
	// ErrTenantMismatch reports an absent tenant_id claim, or one that does
	// not equal the configured tenant (§10.1 rule 4).
	ErrTenantMismatch = errors.New("jwks: token tenant_id does not match the configured tenant")
	// ErrMissingExp reports a token with no exp claim at all — a permanent
	// credential, which §10.1 rule 2 requires be rejected rather than treated
	// as "no expiry constraint". This is the SEC-080 defect.
	ErrMissingExp = errors.New("jwks: token has no exp claim")
	// ErrMissingSub reports a token whose sub claim is absent or empty: it
	// names no subject, so it authenticates nobody.
	ErrMissingSub = errors.New("jwks: token has no sub claim")
	// ErrExpired reports an exp claim in the past (beyond ClockSkewLeeway).
	ErrExpired = errors.New("jwks: token has expired")
	// ErrNotYetValid reports an nbf claim in the future (beyond
	// ClockSkewLeeway) — §10.1 rule 3.
	ErrNotYetValid = errors.New("jwks: token is not valid yet (nbf is in the future)")
	// ErrIssuerMismatch reports an iss claim that does not equal the
	// configured expected issuer (§10.1 rule 5).
	ErrIssuerMismatch = errors.New("jwks: token iss does not match the configured expected issuer")
	// ErrAudienceMismatch reports an aud claim that does not contain the
	// configured expected audience (§10.1 rule 6).
	ErrAudienceMismatch = errors.New("jwks: token aud does not contain the configured expected audience")
	// ErrGuardConfiguration reports a verification asked for with no audience
	// policy, or a contradictory one (§10.1 "Rule 6 at start-up", contract
	// 1.75). It says nothing about any token and is not an authentication
	// failure: the application's configuration must be fixed.
	ErrGuardConfiguration = errors.New("axiam: invalid audience configuration")
	// ErrPermissionToken reports a UMA permission token (an RPT: the payload
	// has a `permissions` member) that was not accepted (§10.1 rule 14).
	ErrPermissionToken = errors.New("jwks: token is a UMA permission token (RPT)")
	// ErrSessionRevoked reports a token whose "sid" the attached §10.4
	// revocation feed lists as revoked (contract 1.44).
	//
	// Distinct from every error above: those say the token was never valid,
	// this says the session behind an otherwise valid token is gone. A guard
	// that conflated them would report an expired credential for a logout.
	ErrSessionRevoked = errors.New("jwks: the session behind this token has been revoked")
)

// ValidationOptions carries the relying party's expectations for
// ValidateClaims.
//
// Tenant is REQUIRED (§10.1 rule 4). ExpectedIssuer is CONDITIONAL (rule 5):
// the empty string means "not configured, so not checked". An audience is
// REQUIRED (rule 6, contract 1.75): set ExpectedAudience or ExpectedAudiences,
// or opt out with AcceptAnyTenantAudience. No issuer or audience value is
// hardcoded or filled in anywhere in this SDK.
type ValidationOptions struct {
	// Tenant is the tenant this guard serves. Empty fails closed.
	Tenant string
	// ExpectedIssuer, when non-empty, is compared against the token's iss.
	ExpectedIssuer string
	// ExpectedAudience is the one-element form of ExpectedAudiences. A blank
	// value counts as not configured.
	ExpectedAudience string
	// ExpectedAudiences accepts a token whose aud contains at least one of
	// these, compared exactly. An empty list, or one with a blank member,
	// counts as not configured. Setting both fields is allowed only when they
	// name the same set.
	ExpectedAudiences []string
	// AcceptAnyTenantAudience skips the audience check: a token issued for any
	// audience of this tenant is accepted, including one minted for another
	// resource server or for a machine. Every other rule still applies.
	AcceptAnyTenantAudience bool
	// AcceptPermissionTokens admits a well-formed UMA permission token (RPT),
	// for a service that is itself a UMA resource server (§10.1 rule 14). The
	// caller must then look at Claims.Permissions: a genuine RPT proves no
	// authority beyond that list.
	AcceptPermissionTokens bool

	// now is a testing seam only; nil means time.Now. It is unexported so it
	// can never be reached from configuration.
	now func() time.Time
}

func (o ValidationOptions) currentTime() time.Time {
	if o.now != nil {
		return o.now()
	}
	return time.Now()
}

// audiences returns the configured audience set (nil when none is) and reports
// whether the two ways of stating it contradict each other.
func (o ValidationOptions) audiences() (set []string, conflict bool) {
	one := configuredAudiences([]string{o.ExpectedAudience})
	many := configuredAudiences(o.ExpectedAudiences)
	switch {
	case many == nil:
		return one, false
	case one == nil:
		return many, false
	}
	return many, slices.ContainsFunc(many, func(a string) bool { return a != one[0] })
}

func configuredAudiences(values []string) []string {
	if len(values) == 0 || slices.ContainsFunc(values, func(v string) bool { return strings.TrimSpace(v) == "" }) {
		return nil
	}
	return values
}

// CheckAudiencePolicy reports, as an ErrGuardConfiguration, options that name
// neither an expected audience nor the opt-out, or both.
func (o ValidationOptions) CheckAudiencePolicy() error {
	set, conflict := o.audiences()
	switch {
	case conflict:
		return fmt.Errorf("%w: ExpectedAudience and ExpectedAudiences name different sets; set one of them", ErrGuardConfiguration)
	case set == nil && !o.AcceptAnyTenantAudience:
		return fmt.Errorf("%w: set an expected audience (middleware.WithExpectedAudience, "+
			"TokenValidationOptions.ExpectedAudience) - \"axiam:user\" for a resource server that serves "+
			"people, \"axiam:m2m\" for one that serves machines - or opt out with "+
			"middleware.WithAcceptAnyTenantAudience() (AcceptAnyTenantAudience), which accepts any "+
			"audience of this tenant", ErrGuardConfiguration)
	case set != nil && o.AcceptAnyTenantAudience:
		return fmt.Errorf("%w: an expected audience (WithExpectedAudience) and the opt-out "+
			"(WithAcceptAnyTenantAudience) are both set; keep one", ErrGuardConfiguration)
	}
	return nil
}

// ValidateClaims applies CONTRACT.md §10.1 rules 2–7 to already
// signature-verified claims (rule 1 is enforced by the verifier's alg pin,
// before any key lookup).
//
// Every rule fails closed: a required claim that is absent, unparseable, or
// of the wrong JSON type is a rejection. "The claim was missing so there was
// nothing to check" is never success.
func ValidateClaims(claims Claims, opts ValidationOptions) error {
	// Rule 4 — tenant_id: REQUIRED and asserted. The JWKS trust anchor is
	// organization-wide, so a valid signature alone does not bound a token to
	// a tenant. An unconfigured guard has nothing to assert against and must
	// therefore reject rather than wave the token through.
	if opts.Tenant == "" {
		return ErrNoConfiguredTenant
	}
	if claims.TenantID == "" || claims.TenantID != opts.Tenant {
		return ErrTenantMismatch
	}

	// sub: REQUIRED and non-empty. It is who every later decision is made
	// for, so a token naming nobody authenticates nobody.
	if claims.Subject == "" {
		return ErrMissingSub
	}

	now := opts.currentTime()

	// Rule 2 — exp: REQUIRED. Absent (or non-numeric, already rejected at
	// parse time) is a permanent credential and is rejected outright.
	if claims.Exp == nil {
		return ErrMissingExp
	}
	if !now.Add(-ClockSkewLeeway).Before(time.Unix(*claims.Exp, 0)) {
		return ErrExpired
	}

	// Rule 3 — nbf: honoured when present; absent is valid.
	if claims.Nbf != nil && now.Add(ClockSkewLeeway).Before(time.Unix(*claims.Nbf, 0)) {
		return ErrNotYetValid
	}

	// Rule 5 — iss: checked only when an expected issuer is configured.
	if opts.ExpectedIssuer != "" && claims.Issuer != opts.ExpectedIssuer {
		return ErrIssuerMismatch
	}

	// Rule 6 — aud: must contain one of the expected audiences. An absent aud
	// can never contain one, so it fails closed here without a special case.
	// That an audience (or the opt-out) is configured at all is
	// CheckAudiencePolicy's, asked before a token is read.
	audiences, _ := opts.audiences()
	if audiences != nil && !slices.ContainsFunc(audiences, func(a string) bool { return containsString(claims.Audience, a) }) {
		return ErrAudienceMismatch
	}

	return nil
}

func containsString(haystack []string, needle string) bool { return slices.Contains(haystack, needle) }

// ErrUnverifiableConfirmation is returned when a token's "cnf" claim names a
// confirmation method this SDK cannot check.
//
// It is a REJECTION, not a pass. A cnf naming, say, a DPoP "jkt" is an
// unverifiable constraint — never an absent one. Read the other way, a
// sender-constrained token silently degrades to a bearer token the day a newer
// AXIAM issues a confirmation this SDK predates.
var ErrUnverifiableConfirmation = errors.New(
	"jwks: token carries a cnf confirmation naming a method this SDK cannot verify")

// ErrNoClientCertificate is returned when a certificate-bound token is
// presented on a connection carrying no client certificate.
var ErrNoClientCertificate = errors.New(
	"jwks: token is certificate-bound but no client certificate was presented")

// ErrCertificateBindingMismatch is returned when a certificate-bound token is
// presented with a certificate other than the one it was issued to.
// ErrNoDPoPProof is returned when a DPoP-bound token is presented without a
// verified proof (contract 1.16).
var ErrNoDPoPProof = errors.New(
	"jwks: token is DPoP-bound but no verified DPoP proof was presented")

// ErrDPoPBindingMismatch is returned when a DPoP-bound token is presented with
// a proof by a different key (contract 1.16).
var ErrDPoPBindingMismatch = errors.New(
	"jwks: token is bound to a different DPoP key than the one presented")

var ErrCertificateBindingMismatch = errors.New(
	"jwks: token is bound to a different client certificate than the one presented")

// VerifyCertificateBinding applies CONTRACT.md §10.1 rule 9 — the sender
// constraint (RFC 8705 §3 / RFC 7800, contract 1.15).
//
// presentedThumbprint is the RFC 8705 §3.1 "x5t#S256" of the peer certificate
// on THIS connection: base64url, unpadded, SHA-256 over the DER encoding.
// CertificateThumbprintS256 computes it; under crypto/tls it is
// CertificateThumbprintS256(conn.ConnectionState().PeerCertificates[0].Raw).
// Pass "" when the connection carries no client certificate.
//
// The four cases:
//
//	token's cnf              presentedThumbprint       result
//	absent                   anything                  nil (an ordinary bearer token)
//	x5t#S256                 equal                     nil
//	x5t#S256                 different, or ""          error
//	present, no x5t#S256     anything                  error
//
// The first row is why adopting this rule breaks nothing: an UNBOUND token is
// still accepted whether or not a certificate is present. Rule 9 constrains
// tokens that claim a constraint; it does not make certificates mandatory.
//
// The thumbprint must come from the transport — the TLS peer certificate, or a
// value a TRUSTED terminating proxy forwarded over a channel the application
// controls. Never from a caller-settable request header: a forgeable input
// makes the whole mechanism decorative.
func VerifyCertificateBinding(claims Claims, presentedThumbprint string) error {
	if claims.Confirmation == nil {
		return nil
	}
	if claims.Confirmation.X5tS256 == "" {
		// Includes the DPoP case: this entry point has no proof to check, so a
		// jkt-bound token is refused rather than silently downgraded.
		return ErrUnverifiableConfirmation
	}
	// A token naming BOTH methods is a conjunction (contract 1.16): this
	// function can establish one half and must not answer for the whole.
	// Refusing here is what stops "check whichever we can".
	if claims.Confirmation.Jkt != "" {
		return ErrUnverifiableConfirmation
	}
	if presentedThumbprint == "" {
		return ErrNoClientCertificate
	}
	// Constant-time. The thumbprint is usually public — it derives from a
	// certificate sent in the clear during the handshake — so this is defence
	// in depth. It matters most for a self-signed client, where the registered
	// thumbprint is the whole credential.
	if subtle.ConstantTimeCompare(
		[]byte(claims.Confirmation.X5tS256), []byte(presentedThumbprint)) != 1 {
		return ErrCertificateBindingMismatch
	}
	return nil
}

// CertificateThumbprintS256 computes the RFC 8705 §3.1 "x5t#S256" thumbprint
// of a DER client certificate: base64url-encoded SHA-256, WITHOUT padding.
//
// Unpadded is not a style choice — RFC 7515 §2 defines base64url in JOSE as
// omitting "=", and a padded value will not compare equal to what AXIAM put in
// the token.
func CertificateThumbprintS256(der []byte) string {
	sum := sha256.Sum256(der)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// PresentedProofs carries what the caller proved about THIS connection and
// THIS request, for VerifyTokenBinding.
//
// A struct rather than two string parameters on purpose: two same-typed
// optional thumbprints are exactly the pair a positional call transposes
// silently, and transposing them would check each proof against the wrong
// confirmation.
type PresentedProofs struct {
	// CertificateThumbprint is the peer certificate's RFC 8705 "x5t#S256",
	// taken from the TLS connection or from a trusted terminating proxy over a
	// channel the application controls — NEVER from a caller-settable header,
	// which would make the whole mechanism decorative.
	CertificateThumbprint string
	// DPoPThumbprint is the "jkt" of an ALREADY VERIFIED DPoP proof.
	//
	// Supply it only after checking the proof's signature, htm, htu, iat and
	// jti for this request — dpop.VerifyProof does all ten §21.7.2 checks and
	// returns exactly this value. A thumbprint lifted off an unverified proof
	// would let a proof captured from any other endpoint authorize this one.
	DPoPThumbprint string
}

// VerifyTokenBinding applies CONTRACT.md §10.1 rule 9 in full — the token's
// sender constraint against EVERY proof the caller presented (contract 1.16).
//
// This is the complete rule, and the one to use unless the transport genuinely
// cannot produce a DPoP thumbprint.
//
// The ten cases:
//
//	token's cnf             certificate     DPoP        result
//	absent                  anything        anything    nil
//	x5t#S256                equal           ignored     nil
//	x5t#S256                different       ignored     error
//	x5t#S256                missing         ignored     error
//	jkt                     ignored         equal       nil
//	jkt                     ignored         different   error
//	jkt                     ignored         missing     error
//	both                    equal           equal       nil
//	both                    wrong/missing   —           error
//	present, names neither  anything        anything    error
//
// Two rows carry the weight. BOTH NAMED IS A CONJUNCTION: an operator who
// turned on two constraints asked for two, and satisfying the more convenient
// one is not compliance. NAMES NEITHER IS A REFUSAL: a confirmation this SDK
// cannot interpret is an unverifiable constraint, and reading it as
// "unconstrained" is the exact downgrade rule 9 exists to prevent. That
// includes an EMPTY cnf — which is also how proto3 delivers an empty CnfClaim
// over gRPC (§10.3 rule 3).
func VerifyTokenBinding(claims Claims, proofs PresentedProofs) error {
	// The fast path, and the common one. First on purpose: an unbound token is
	// accepted with no proofs at all, which is what keeps existing deployments
	// working when a guard adopts this rule.
	if claims.Confirmation == nil {
		return nil
	}
	if claims.Confirmation.NamesNothingCheckable() {
		return ErrUnverifiableConfirmation
	}

	// Each arm that applies must pass. Two independent checks rather than a
	// switch on the pair, precisely so "both named" needs no case of its own —
	// it is simply where both run.
	if expected := claims.Confirmation.X5tS256; expected != "" {
		if proofs.CertificateThumbprint == "" {
			return ErrNoClientCertificate
		}
		if subtle.ConstantTimeCompare(
			[]byte(expected), []byte(proofs.CertificateThumbprint)) != 1 {
			return ErrCertificateBindingMismatch
		}
	}

	if expected := claims.Confirmation.Jkt; expected != "" {
		if proofs.DPoPThumbprint == "" {
			return ErrNoDPoPProof
		}
		if subtle.ConstantTimeCompare(
			[]byte(expected), []byte(proofs.DPoPThumbprint)) != 1 {
			return ErrDPoPBindingMismatch
		}
	}

	return nil
}
