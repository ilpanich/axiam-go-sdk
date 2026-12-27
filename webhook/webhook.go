// Package webhook implements the T-145 / CONTRACT.md §13 webhook-signature
// verifier for an inbound AXIAM webhook delivery, with signed-timestamp
// freshness checking.
//
// The header is "t=<unix_seconds>,v1=<hex>[,v1=<hex>],v2=<hex>[,v2=<hex>]":
//
//	v1 = HMAC-SHA256(secret, "<t>.<raw_body>")
//	v2 = HMAC-SHA-512(secret, "axiam-webhook-v2\n<t>\n<delivery id>\n<event type>\n<raw_body>")
//
// v2 (contract 1.75) covers the X-Axiam-Delivery and X-Axiam-Event headers; v1
// covers neither. A version occurs twice while a rotated secret is in its
// grace window.
package webhook

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	axiam "github.com/ilpanich/axiam-go-sdk"
)

// defaultTolerance is the default two-sided freshness window applied to the
// signature header's t= timestamp (CONTRACT.md §13.2/§13.3 rule 5): a
// delivery is accepted only when abs(now - t) <= defaultTolerance, unless
// overridden via WithTolerance.
const defaultTolerance = 300 * time.Second

// The longest delivery id and event type a v2 signature may cover, in bytes.
const (
	maxDeliveryID = 128
	maxEventType  = 255
)

// SignatureVersion names the signature a delivery was verified with.
type SignatureVersion string

const (
	// SignatureV1 covers the timestamp and the body only.
	SignatureV1 SignatureVersion = "v1"
	// SignatureV2 also covers the delivery id and the event type.
	SignatureV2 SignatureVersion = "v2"
)

// Event is the verified webhook delivery returned by Verify on success.
type Event struct {
	// Type is the event type. After v2 it is the signed X-Axiam-Event value;
	// after v1 it is the string member "event" of the (signed) JSON body, or
	// "" when the body has none, as AXIAM's user events do. Do not use the
	// unsigned X-Axiam-Event header in its place.
	Type string
	// Timestamp is the verified t= value from the signature header (unix
	// seconds). X-Axiam-Timestamp carries the same value redundantly
	// (CONTRACT.md §13.3 rule 2); Verify does not read that header at all,
	// so if a caller also received it and wants to enforce equality, compare
	// it to Timestamp themselves.
	Timestamp int64
	// Body is the exact raw bytes that were verified, unmodified.
	Body []byte
	// DeliveryID is the signed X-Axiam-Delivery value, set after v2 only; ""
	// after v1. It stays the same over retries, so (webhook, DeliveryID) is the
	// deduplication key. Done: answer 2xx. In progress: answer 503, so that the
	// server tries again. New: claim it atomically with a short lease (shorter
	// than the retry time that remains), do the work, mark it done for at least
	// 24 hours, and release it on failure. After v1 there is no safe key.
	DeliveryID string
	// SignatureVersion says which signature was checked.
	SignatureVersion SignatureVersion
}

// Reason is a stable, machine-readable code identifying why Verify rejected
// a delivery. It never carries the expected/computed signature or the
// secret (CONTRACT.md §13.3 rule 6).
type Reason string

const (
	// ReasonMalformedHeader covers a signature header that fails to parse:
	// empty, no "t=" pair, or more than one "t=" pair.
	ReasonMalformedHeader Reason = "malformed_header"
	// ReasonMissingV1 covers a header with a valid "t=" but no signature that
	// can be checked: neither "v1=" nor "v2=" (CONTRACT.md §13.3 rule 3), or
	// no "v1=" where "v2=" cannot be checked because WithDelivery was not
	// given.
	ReasonMissingV1 Reason = "missing_v1"
	// ReasonInvalidTimestamp covers a "t=" value that is not a base-10
	// integer.
	ReasonInvalidTimestamp Reason = "invalid_timestamp"
	// ReasonSignatureMismatch covers a syntactically well-formed header
	// whose signature(s) do not verify against secret and body — including
	// the case where every "v1=" value fails hex decoding, which fails
	// closed into a mismatch rather than falling back to any other
	// comparison.
	ReasonSignatureMismatch Reason = "signature_mismatch"
	// ReasonStale covers a signature that verified but whose t= is too far
	// in the past (now - t > tolerance).
	ReasonStale Reason = "timestamp_too_old"
	// ReasonFuture covers a signature that verified but whose t= is too far
	// in the future (t - now > tolerance) — clock-skew abuse protection
	// (CONTRACT.md §13.3 rule 5).
	ReasonFuture Reason = "timestamp_too_new"
)

// VerifyError is returned when webhook signature verification fails. It is
// deliberately narrow — the fact of failure plus a stable Reason code — and
// NEVER carries the expected/computed signature, the received signature, or
// the secret (CONTRACT.md §13.3 rule 6): logging or displaying a VerifyError
// is always safe.
type VerifyError struct {
	Reason Reason
}

func (e *VerifyError) Error() string {
	return fmt.Sprintf("axiam: webhook signature verification failed: %s", e.Reason)
}

// Is reports whether target is the ErrVerify sentinel, enabling
// errors.Is(err, ErrVerify) to match any *VerifyError, mirroring the root
// package's AuthError/AuthzError/NetworkError sentinel-matching convention.
func (e *VerifyError) Is(target error) bool {
	return target == ErrVerify
}

// ErrVerify is the sentinel error for errors.Is-based discrimination
// convenience. It is never returned directly — only *VerifyError values are,
// which implement Is(target) to match this sentinel.
var ErrVerify = fmt.Errorf("axiam: webhook signature verification failed")

// Option configures Verify's behavior beyond its required parameters.
type Option func(*config)

type config struct {
	tolerance time.Duration
	now       func() time.Time

	delivery   bool
	deliveryID string
	eventType  string
	requireV2  bool
}

// WithTolerance overrides the default ±300-second freshness window applied
// to the signature header's t= timestamp (CONTRACT.md §13.2). tolerance <= 0
// is ignored (the default is kept).
func WithTolerance(tolerance time.Duration) Option {
	return func(c *config) {
		if tolerance > 0 {
			c.tolerance = tolerance
		}
	}
}

// WithNow overrides the clock Verify uses to evaluate freshness. Intended
// for tests that need a fixed or synthetic "now" without sleeping past the
// tolerance window; defaults to time.Now. A nil now is ignored (the default
// is kept).
func WithNow(now func() time.Time) Option {
	return func(c *config) {
		if now != nil {
			c.now = now
		}
	}
}

// WithDelivery gives Verify the X-Axiam-Delivery and X-Axiam-Event headers
// exactly as received, so that it can check the v2 signature. With a v2 in the
// header, v2 alone decides: a mismatch is a failure even where v1 matches.
func WithDelivery(id, eventType string) Option {
	return func(c *config) {
		c.delivery, c.deliveryID, c.eventType = true, id, eventType
	}
}

// WithRequireV2 refuses a delivery that cannot be checked with v2. Switch it on
// when your server is AXIAM 1.8.0 or later: without it, somebody who captured a
// delivery can strip the new signature and replay the body for up to five
// minutes under another delivery id.
func WithRequireV2() Option {
	return func(c *config) {
		c.requireV2 = true
	}
}

// Verify checks an inbound AXIAM webhook delivery's X-Axiam-Signature header
// against body, keyed by secret, per CONTRACT.md §13. It returns the parsed
// Event on success, or a *VerifyError (matchable via errors.Is(err,
// ErrVerify)) on any failure — never a generic/untyped error, and never one
// whose message leaks the expected signature or the secret.
//
// body MUST be the exact raw bytes received off the wire. Never re-serialize
// parsed JSON before calling Verify: re-encoding changes key order and
// whitespace, which produces different bytes than the server signed and
// breaks the MAC (CONTRACT.md §13.3 rule 1).
//
// signatureHeader is the raw X-Axiam-Signature header value, of the form
// "t=<unix_seconds>,v1=<hex>[,v1=<hex>],v2=<hex>[,v2=<hex>]". Only the
// t= value actually covered by the MAC is trusted (CONTRACT.md §13.3 rule
// 2) — Verify does not read the separate, redundant X-Axiam-Timestamp
// header at all; a caller who also has that header and wants to enforce
// equality should compare it to the returned Event.Timestamp themselves.
// Unknown keys in the header are ignored for forward compatibility, but a
// header with neither v1 nor v2 is always a failure (CONTRACT.md §13.3 rule 3) —
// Verify never treats "nothing to check" as success.
//
// An empty secret is refused (ReasonSignatureMismatch) before anything else.
//
// The verification algorithm, in order:
//  1. Parse signatureHeader: exactly one "t" and every "v1" and "v2". Malformed
//     structure -> ReasonMalformedHeader; neither v1 nor v2 -> ReasonMissingV1.
//  2. t must be digits only -> ReasonInvalidTimestamp otherwise.
//  3. Freshness: reject when abs(now - t) > tolerance (default 300s,
//     overridable via WithTolerance) -> ReasonStale/ReasonFuture.
//  4. If the header has a v2 and WithDelivery was given: the delivery id must
//     be 1-128 and the event type 1-255 bytes of visible ASCII, and v2 alone
//     is checked. Otherwise v1 is checked, unless WithRequireV2 was given.
//     Comparisons are constant-time over decoded bytes; a value that does not
//     decode does not match and does not stop the others. No match ->
//     ReasonSignatureMismatch.
//  5. On success, return the Event, carrying only signed data.
func Verify(secret axiam.Sensitive, signatureHeader string, body []byte, opts ...Option) (Event, error) {
	cfg := config{tolerance: defaultTolerance, now: time.Now}
	for _, opt := range opts {
		opt(&cfg)
	}

	// A MAC under an empty key can be computed by anybody, so it verifies
	// nothing: refuse it rather than accept every delivery.
	if secret == "" {
		return Event{}, &VerifyError{Reason: ReasonSignatureMismatch}
	}

	tRaw, v1s, v2s, err := parseSignatureHeader(signatureHeader)
	if err != nil {
		return Event{}, err
	}

	tInt, err := strconv.ParseInt(tRaw, 10, 64)
	if err != nil || !isDigits(tRaw) {
		return Event{}, &VerifyError{Reason: ReasonInvalidTimestamp}
	}

	age := cfg.now().Unix() - tInt
	switch {
	case age > int64(cfg.tolerance.Seconds()):
		return Event{}, &VerifyError{Reason: ReasonStale}
	case age < -int64(cfg.tolerance.Seconds()):
		return Event{}, &VerifyError{Reason: ReasonFuture}
	}

	event := Event{Timestamp: tInt, Body: body}
	key := []byte(string(secret))

	if len(v2s) > 0 && cfg.delivery {
		if !isSignable(cfg.deliveryID, maxDeliveryID) || !isSignable(cfg.eventType, maxEventType) {
			return Event{}, &VerifyError{Reason: ReasonMalformedHeader}
		}
		mac := hmac.New(sha512.New, key)
		for _, field := range []string{"axiam-webhook-v2", tRaw, cfg.deliveryID, cfg.eventType} {
			mac.Write([]byte(field))
			mac.Write([]byte("\n"))
		}
		mac.Write(body)
		// A wrong v2 is final: falling back to v1 would let a good old v1 carry
		// a changed delivery id or event type.
		if !matchesAny(v2s, mac.Sum(nil)) {
			return Event{}, &VerifyError{Reason: ReasonSignatureMismatch}
		}
		event.Type, event.DeliveryID, event.SignatureVersion = cfg.eventType, cfg.deliveryID, SignatureV2
		return event, nil
	}

	if cfg.requireV2 {
		return Event{}, &VerifyError{Reason: ReasonSignatureMismatch}
	}
	if len(v1s) == 0 {
		return Event{}, &VerifyError{Reason: ReasonMissingV1}
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(tRaw))
	mac.Write([]byte("."))
	mac.Write(body)
	if !matchesAny(v1s, mac.Sum(nil)) {
		return Event{}, &VerifyError{Reason: ReasonSignatureMismatch}
	}
	event.Type, event.SignatureVersion = bestEffortEventType(body), SignatureV1
	return event, nil
}

// matchesAny compares every hex candidate with computed in constant time.
func matchesAny(candidates []string, computed []byte) bool {
	matched := false
	for _, candidate := range candidates {
		decoded, err := hex.DecodeString(candidate)
		if err != nil {
			// Never fall back to comparing hex strings.
			continue
		}
		if hmac.Equal(decoded, computed) {
			matched = true
		}
	}
	return matched
}

func isDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}

// isSignable reports whether s is 1 to limit bytes of visible ASCII.
func isSignable(s string, limit int) bool {
	if len(s) == 0 || len(s) > limit {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// parseSignatureHeader splits header at each comma, and each element at its
// first "=", and extracts exactly one "t" and every "v1" and "v2" (CONTRACT.md
// §13.3 rule 3). Spaces and tabs around an element, a key and a value are
// removed. An element without "=" is a key with an empty value. Unknown keys,
// the empty one included, are ignored for forward compatibility. Returns *VerifyError{ReasonMalformedHeader} for an empty
// header, a missing t, or more than one t; *VerifyError{ReasonMissingV1} for
// a header with a valid t but neither a v1 nor a v2.
func parseSignatureHeader(header string) (t string, v1s, v2s []string, err error) {
	haveT := false
	for _, part := range strings.Split(header, ",") {
		key, val, _ := strings.Cut(part, "=")
		key, val = strings.Trim(key, " \t"), strings.Trim(val, " \t")
		switch key {
		case "t":
			if haveT {
				// More than one t is ambiguous — fail closed rather than
				// picking one arbitrarily.
				return "", nil, nil, &VerifyError{Reason: ReasonMalformedHeader}
			}
			t = val
			haveT = true
		case "v1":
			v1s = append(v1s, val)
		case "v2":
			v2s = append(v2s, val)
		}
	}
	if !haveT {
		return "", nil, nil, &VerifyError{Reason: ReasonMalformedHeader}
	}
	if len(v1s) == 0 && len(v2s) == 0 {
		return "", nil, nil, &VerifyError{Reason: ReasonMissingV1}
	}
	return t, v1s, v2s, nil
}

// bestEffortEventType decodes body's top-level "event" string field for
// caller convenience. Any failure (non-JSON body, non-object body, missing
// or non-string "event" field) yields "" rather than an error: by the time
// this runs, Verify has already accepted body's raw bytes against the MAC,
// so a body that fails this best-effort decode is still a verified delivery.
func bestEffortEventType(body []byte) string {
	var envelope struct {
		Event string `json:"event"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return ""
	}
	return envelope.Event
}
