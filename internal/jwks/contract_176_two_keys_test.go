package jwks

import (
	"context"
	"testing"
	"time"
)

// CONTRACT.md §12.4 rule 2 (contract 1.76): a JWKS with two Ed25519 keys.
// Guards (VerifyAccessToken) and the ID, logout and security event tokens
// (VerifyPayload) select the key by kid through this one verifier.
func TestJWKS_TwoKeys(t *testing.T) {
	first, firstJWK := generateKey(t, "first")
	second, secondJWK := generateKey(t, "second")
	unlisted, _ := generateKey(t, "unlisted")
	srv := newMutableJWKSServer(t, marshalSet(t, firstJWK, secondJWK))
	verifier, err := NewVerifier(context.Background(), srv.URL, srv.Client())
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	claims := Claims{Subject: "u", TenantID: "t", Exp: secs(time.Now().Add(time.Hour).Unix())}
	opts := ValidationOptions{Tenant: "t", AcceptAnyTenantAudience: true}
	ctx := context.Background()

	tokens := map[string][]byte{
		"second": signEdDSA(t, second, "second", claims),
		"first":  signEdDSA(t, first, "first", claims),
	}
	for _, kid := range []string{"second", "first"} {
		if _, err := verifier.VerifyAccessToken(ctx, tokens[kid], opts); err != nil {
			t.Fatalf("access token of the %s key: %v", kid, err)
		}
		if _, err := verifier.VerifyPayload(ctx, tokens[kid]); err != nil {
			t.Fatalf("payload of the %s key: %v", kid, err)
		}
	}
	if hits := srv.Hits(); hits != 1 {
		t.Fatalf("fetches for listed keys = %d, want 1", hits)
	}
	stranger := signEdDSA(t, unlisted, "unlisted", claims)
	if _, err := verifier.VerifyAccessToken(ctx, stranger, opts); err == nil {
		t.Fatal("a token of an unlisted key was accepted")
	}
	if _, err := verifier.VerifyPayload(ctx, stranger); err == nil {
		t.Fatal("a payload of an unlisted key was accepted")
	}
	if hits := srv.Hits(); hits != 2 {
		t.Fatalf("fetches = %d, want the one re-fetch", hits)
	}
}
