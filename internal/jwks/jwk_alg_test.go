package jwks

// CONTRACT.md §12.4 rule 1 (contract 1.75): the JWK's own alg decides whether a
// key is usable, on every path; only an absent member means EdDSA.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jws"
)

func TestJWKAlgDecidesKeyUsability(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	x := base64.RawURLEncoding.EncodeToString(pub)
	payload := []byte(fmt.Sprintf(`{"sub":"u","tenant_id":"t","exp":%d}`, time.Now().Add(time.Hour).Unix()))
	headers := jws.NewHeaders()
	_ = headers.Set(jws.KeyIDKey, "k")
	token, err := jws.Sign(payload, jws.WithKey(jwa.EdDSA(), priv, jws.WithProtectedHeaders(headers)))
	if err != nil {
		t.Fatal(err)
	}
	unsupported := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ML-DSA-65","typ":"at+jwt","kid":"k"}`)) + ".e30.AAAA"

	const extra = `{"kty":"AKP","alg":"ML-DSA-65","kid":"pq","pub":"AAAA"},{"kty":"OKP","crv":"Ed25519","alg":null,"kid":"n","x":"AAAA"},{"kty":7}`
	for alg, usable := range map[string]bool{
		``: true, `,"alg":"EdDSA"`: true,
		`,"alg":"ES256"`: false, `,"alg":""`: false, `,"alg":null`: false, `,"alg":7`: false,
	} {
		var fetches atomic.Int32
		body := fmt.Sprintf(`{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"k","x":%q%s},%s]}`, x, alg, extra)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			fetches.Add(1)
			_, _ = w.Write([]byte(body))
		}))
		defer srv.Close()
		v, err := NewVerifierForURL(context.Background(), srv.URL, srv.Client())
		if err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()

		// Refused on the header alone: no key is looked up, nothing fetched.
		if _, err := v.VerifyPayload(ctx, []byte(unsupported)); err == nil {
			t.Error("ML-DSA-65 header was accepted")
		}
		if _, err := v.VerifySignatureOnlyUnchecked(ctx, []byte(unsupported)); err == nil {
			t.Error("ML-DSA-65 header was accepted")
		}
		if n := fetches.Load(); n != 0 {
			t.Errorf("%d JWKS fetches for an unsupported header alg", n)
		}

		_, accessErr := v.VerifyAccessToken(ctx, token, ValidationOptions{Tenant: "t", AcceptAnyTenantAudience: true})
		_, payloadErr := v.VerifyPayload(ctx, token)
		if (accessErr == nil) != usable || (payloadErr == nil) != usable {
			t.Errorf("JWK%s: access err %v, payload err %v, usable %v", alg, accessErr, payloadErr, usable)
		}
		if !json.Valid([]byte(body)) {
			t.Fatal("bad fixture")
		}
	}
}
