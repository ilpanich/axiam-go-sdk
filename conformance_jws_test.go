package axiam

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ilpanich/axiam-go-sdk/internal/conformance"
)

type jwsGroup struct {
	Now      int64             `json:"now"`
	Issuer   string            `json:"issuer"`
	Audience map[string]string `json:"audience"`
	Nonce    string            `json:"nonce"`
	Cases    []struct {
		Name   string          `json:"name"`
		Kind   string          `json:"kind"`
		JWKS   json.RawMessage `json:"jwks"`
		Token  string          `json:"token"`
		Expect string          `json:"expect"`
	} `json:"cases"`
}

// The id_token, logout_token and set cases of the "jws" group, through
// OidcExchange, VerifyLogoutToken and SsfReceiver.VerifySet. The access_token
// cases run in internal/jwks, which owns the verifier's clock.
func TestConformance_JWS(t *testing.T) {
	var group jwsGroup
	conformance.Group(t, "jws", &group)
	at := func() time.Time { return time.Unix(group.Now, 0) }
	ran := 0
	for _, tc := range group.Cases {
		switch tc.Kind {
		case "id_token", "logout_token", "set":
		case "access_token":
			continue
		default:
			t.Fatalf("%s: unknown kind %q", tc.Name, tc.Kind)
		}
		ran++
		t.Run(tc.Name, func(t *testing.T) {
			if tc.Expect != "accept" && tc.Expect != "refuse" {
				t.Fatalf("unknown expectation %q", tc.Expect)
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/token" {
					_ = json.NewEncoder(w).Encode(map[string]any{
						"access_token": "opaque", "token_type": "Bearer", "expires_in": 900, "id_token": tc.Token,
					})
					return
				}
				_, _ = io.WriteString(w, string(tc.JWKS))
			}))
			defer server.Close()
			client, err := NewClient(server.URL, "acme", WithOidcClientID(group.Audience["id_token"]))
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}
			defer func() { _ = client.Close() }()
			client.session.oidc.now = at
			configuration := &OidcConfiguration{Issuer: group.Issuer, TokenEndpoint: server.URL + "/token", JwksURI: server.URL + "/oauth2/jwks"}
			switch tc.Kind {
			case "id_token":
				_, err = client.OidcExchange(context.Background(), OidcExchangeParams{
					Code: "c", CodeVerifier: Sensitive("verifier"), RedirectURI: "https://rp.example.test/cb",
					Nonce: group.Nonce, Configuration: configuration,
					TenantID: "11111111-1111-1111-1111-111111111111",
				})
			case "logout_token":
				_, err = client.VerifyLogoutToken(context.Background(), tc.Token, configuration)
			case "set":
				receiver, cfgErr := NewSsfReceiver(client, SsfReceiverConfig{
					Issuer: group.Issuer, Audience: group.Audience["set"], JWKSURI: configuration.JwksURI,
				})
				if cfgErr != nil {
					t.Fatalf("NewSsfReceiver: %v", cfgErr)
				}
				receiver.now = at
				_, err = receiver.VerifySet(context.Background(), tc.Token)
			}
			if (err == nil) != (tc.Expect == "accept") {
				t.Fatalf("expect %s, got %v", tc.Expect, err)
			}
		})
	}
	if ran == 0 {
		t.Fatal("no case ran")
	}
}

func TestConformance_DPoPAlgorithms(t *testing.T) {
	var group struct {
		Now         int64  `json:"now"`
		Method      string `json:"method"`
		URL         string `json:"url"`
		AccessToken string `json:"access_token"`
		Cases       []struct {
			Name   string `json:"name"`
			Proof  string `json:"proof"`
			Jkt    string `json:"jkt"`
			Expect string `json:"expect"`
		} `json:"cases"`
	}
	conformance.Group(t, "dpop_algorithms", &group)
	for _, tc := range group.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			if tc.Expect != "accept" && tc.Expect != "refuse" {
				t.Fatalf("unknown expectation %q", tc.Expect)
			}
			jkt, err := VerifyDPoPProof(tc.Proof, DPoPRequest{
				Method: group.Method, URI: group.URL, AccessToken: group.AccessToken,
				Now: time.Unix(group.Now, 0),
			}, NewInMemoryDPoPJtiStore())
			if (err == nil) != (tc.Expect == "accept") {
				t.Fatalf("expect %s, got %v", tc.Expect, err)
			}
			if err == nil && jkt != tc.Jkt {
				t.Fatalf("jkt = %s, want %s", jkt, tc.Jkt)
			}
		})
	}
}
