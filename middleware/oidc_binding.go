package middleware

// Browser binding for the "Login with AXIAM" glue (CONTRACT.md §12.8 rule 1,
// contract 1.68; audit finding C4). Kept in one place so the cookie's name,
// attributes and comparison cannot drift between the login route and the
// callback route.

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/url"
	"strings"
	"time"

	axiam "github.com/ilpanich/axiam-go-sdk"
)

const (
	// oidcBindCookieHost is the binding cookie's name wherever the browser
	// will store a Secure cookie (§12.8 rule 1a).
	oidcBindCookieHost = "__Host-axiam_oidc_bind"
	// oidcBindCookieLoopback is the name used on a plain-HTTP loopback
	// redirect_uri only (§12.8 rule 1b).
	oidcBindCookieLoopback = "axiam_oidc_bind"
)

// oidcBindCookieMaxAge is the cookie's lifetime: the state store's own
// maximum TTL (§12.8 rule 1a, at most 600 s).
const oidcBindCookieMaxAge = int(axiam.OidcStateTTL / time.Second)

// isHTTPLoopback reports whether redirectURI is http: on localhost,
// 127.0.0.1 or [::1].
func isHTTPLoopback(redirectURI string) bool {
	u, err := url.Parse(redirectURI)
	if err != nil || !strings.EqualFold(u.Scheme, "http") {
		return false
	}
	host := u.Hostname()
	return strings.EqualFold(host, "localhost") || host == "127.0.0.1" || host == "::1"
}

// oidcBindCookieName returns the one cookie name redirectURI selects. The
// fallback name is reachable only on an http loopback redirect_uri.
func oidcBindCookieName(redirectURI string) string {
	if isHTTPLoopback(redirectURI) {
		return oidcBindCookieLoopback
	}
	return oidcBindCookieHost
}

// newBindingValue draws 32 bytes from crypto/rand, base64url without padding
// (43 characters). A fresh value for every login.
func newBindingValue() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

// bindingDigest is the lower-case hex SHA-256 of the ASCII bytes of the
// cookie value: what the state entry stores.
func bindingDigest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

// bindingMatches compares, in constant time, the digest of the presented
// cookie value with the entry's digest. A missing cookie or an entry with no
// digest never matches.
func bindingMatches(entry axiam.OidcStateEntry, presented string) bool {
	if presented == "" || entry.BindingDigest == "" {
		return false
	}
	expected := []byte(entry.BindingDigest)
	actual := []byte(bindingDigest(presented))
	return subtle.ConstantTimeCompare(expected, actual) == 1
}

func bindingCookie(redirectURI, value string, maxAge int) *http.Cookie {
	return &http.Cookie{
		Name:     oidcBindCookieName(redirectURI),
		Value:    value,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   !isHTTPLoopback(redirectURI),
		SameSite: http.SameSiteLaxMode,
	}
}

func setBindingCookie(w http.ResponseWriter, redirectURI, value string) {
	http.SetCookie(w, bindingCookie(redirectURI, value, oidcBindCookieMaxAge))
}

// clearBindingCookie emits the clearing Set-Cookie (same name, Path and
// attributes, empty value, Max-Age=0).
func clearBindingCookie(w http.ResponseWriter, redirectURI string) {
	http.SetCookie(w, bindingCookie(redirectURI, "", -1))
}

// presentedBinding returns the value of the one cookie name redirectURI
// selects; any other name is no cookie.
func presentedBinding(r *http.Request, redirectURI string) string {
	c, err := r.Cookie(oidcBindCookieName(redirectURI))
	if err != nil {
		return ""
	}
	return c.Value
}
