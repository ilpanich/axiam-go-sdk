package axiam

// Contract 1.75 draft, group D: a time claim is a finite JSON number from 0 to 253402300799 on
// every path that verifies a signed token (§10.1 "Time claims"), and an ID or logout token
// names its subject with a non-empty string (§12.4 rule 8, §12.7.3 rule 5).

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

var badTimeClaims = []string{`-1`, `253402300800`, `1e300`, `1e400`, `"1700000000"`, `null`, `true`, `[1]`}

func rawPayload(t *testing.T, claims map[string]any, name, text string) []byte {
	t.Helper()
	copied := map[string]any{}
	for k, v := range claims {
		copied[k] = v
	}
	if name != "" {
		copied[name] = json.RawMessage(text)
	}
	return mustMarshal(t, copied)
}

func wantReason(t *testing.T, err error, reason IDTokenFailureReason, what string) {
	t.Helper()
	var authErr *AuthError
	if !errors.As(err, &authErr) || string(authErr.Reason) != string(reason) {
		t.Errorf("%s: want an AuthError with reason %q, got %v", what, reason, err)
	}
}

func TestIDTokenTimeClaimRange(t *testing.T) {
	now := time.Now()
	for _, claim := range []string{"exp", "nbf", "iat"} {
		for _, text := range badTimeClaims {
			_, err := validateIDToken(rawPayload(t, baseClaims(now), claim, text), baseExpectations(), now)
			wantReason(t, err, ReasonTokenExpired, claim+"="+text)
		}
	}
	claims := baseClaims(now)
	claims["exp"] = float64(now.Unix()) + 600.5
	claims["iat"] = float64(now.Unix()) - 5.5
	claims["nbf"] = float64(now.Unix()) - 5.5
	got, err := validateIDToken(mustMarshal(t, claims), baseExpectations(), now)
	if err != nil {
		t.Fatalf("fractions are accepted: %v", err)
	}
	if got.Exp != now.Unix()+600 || got.Iat != now.Unix()-5 || got.Nbf == nil || *got.Nbf != now.Unix()-5 {
		t.Errorf("exp rounds down, nbf and iat up: %+v", got)
	}
}

func TestIDTokenSubjectIsRequired(t *testing.T) {
	now := time.Now()
	for _, text := range []string{`""`, `7`, `null`, `["u"]`} {
		_, err := validateIDToken(rawPayload(t, baseClaims(now), "sub", text), baseExpectations(), now)
		wantReason(t, err, ReasonInvalidSignature, "sub="+text)
	}
	claims := baseClaims(now)
	delete(claims, "sub")
	_, err := validateIDToken(mustMarshal(t, claims), baseExpectations(), now)
	wantReason(t, err, ReasonInvalidSignature, "no sub")
}

func TestLogoutTokenTimeClaimsAndSubject(t *testing.T) {
	srv := newOidcTestServer(t)
	client := newLogoutClient(t, srv)
	verify := func(overrides map[string]any) error {
		token := signIDTokenEdDSA(t, srv.Priv, srv.Kid, logoutClaims(srv, overrides))
		_, err := client.VerifyLogoutToken(context.Background(), token, nil)
		return err
	}
	if err := verify(nil); err != nil {
		t.Fatalf("control: %v", err)
	}
	now := time.Now().Unix()
	if err := verify(map[string]any{"exp": float64(now) + 120.5, "iat": float64(now) - 1.5}); err != nil {
		t.Errorf("fractions are accepted: %v", err)
	}
	if err := verify(map[string]any{"nbf": now + 3600}); err == nil {
		t.Error("a logout token that is not yet valid was accepted")
	}
	for _, claim := range []string{"exp", "nbf", "iat"} {
		for _, text := range badTimeClaims {
			if text == `1e400` {
				continue // json.Marshal of the signing helper cannot carry it
			}
			var authErr *AuthError
			if err := verify(map[string]any{claim: json.RawMessage(text)}); !errors.As(err, &authErr) {
				t.Errorf("%s=%s: want an AuthError, got %v", claim, text, err)
			}
		}
	}
	for _, claim := range []string{"sid", "sub"} {
		for _, text := range []string{`""`, `7`, `null`} {
			if err := verify(map[string]any{claim: json.RawMessage(text)}); err == nil {
				t.Errorf("%s=%s beside a good other one was accepted", claim, text)
			}
		}
	}
}
