package axiam

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/ilpanich/axiam-go-sdk/internal/conformance"
)

// signedInServer signs any caller in and answers every other request through
// handle, recording it as "METHOD path body".
func signedInServer(t *testing.T, seen *[]string, handle func(http.ResponseWriter, *http.Request)) *Client {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == loginPath {
			http.SetCookie(w, &http.Cookie{Name: accessCookie, Value: managementAccessToken(t), Path: "/"})
			_, _ = w.Write([]byte(`{"expires_in":900}`))
			return
		}
		body, _ := io.ReadAll(r.Body)
		*seen = append(*seen, r.Method+" "+r.URL.Path+" "+string(body))
		handle(w, r)
	}))
	t.Cleanup(server.Close)
	client, err := NewClient(server.URL, "acme")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Login(context.Background(), "admin@example.test", uuid.NewString()); err != nil {
		t.Fatal(err)
	}
	return client
}

// The "second_factor" group through each operation that takes a factor proof
// (CONTRACT.md §2, §5.2 rule 4, §38.1 rule 20).
func TestConformance_SecondFactor(t *testing.T) {
	var group struct {
		Cases []struct {
			Name   string          `json:"name"`
			Status int             `json:"status"`
			Body   json.RawMessage `json:"body"`
			Expect string          `json:"expect"`
		} `json:"cases"`
	}
	conformance.Group(t, "second_factor", &group)
	ctx := context.Background()
	calls := map[string]func(*Client) error{
		"MfaConfirm": func(c *Client) error { _, err := c.MfaConfirm(ctx, "123456"); return err },
		"ResetMFA":   func(c *Client) error { return c.Users().ResetMFA(ctx, uuid.New(), nil) },
		"WebauthnRegisterFinish": func(c *Client) error {
			_, err := c.WebauthnRegisterFinish(ctx, "state", "key", `{}`)
			return err
		},
		"UnlinkProvider": func(c *Client) error { return c.UnlinkProvider(ctx, uuid.New(), "pw") },
	}
	for _, tc := range group.Cases {
		for name, call := range calls {
			t.Run(tc.Name+"/"+name, func(t *testing.T) {
				var seen []string
				client := signedInServer(t, &seen, func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(tc.Status)
					_, _ = w.Write(tc.Body)
				})
				err := call(client)
				var missing *SecondFactorRequired
				var denied *AuthzError
				var auth *AuthError
				var got string
				switch {
				case errors.As(err, &missing):
					got = "SecondFactorRequired"
					if !errors.As(err, &denied) || !errors.Is(err, ErrAuthz) {
						t.Error("SecondFactorRequired must also be an authorization error")
					}
				case errors.As(err, &denied):
					got = "AuthzError"
				case errors.As(err, &auth):
					got = "AuthError"
				}
				if tc.Expect != "SecondFactorRequired" && tc.Expect != "AuthzError" && tc.Expect != "AuthError" {
					t.Fatalf("unknown expectation %q", tc.Expect)
				}
				if got != tc.Expect {
					t.Errorf("got %q (%v), want %s", got, err, tc.Expect)
				}
				if len(seen) != 1 || client.cookieValue(accessCookie) == "" {
					t.Errorf("requests = %v, signed in = %v", seen, client.cookieValue(accessCookie) != "")
				}
			})
		}
	}
}

func TestEachChangeSendsItsProofsAndOmitsWhatIsNotGiven(t *testing.T) {
	var seen []string
	client := signedInServer(t, &seen, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"challenge":{},"state_token":"s"}`))
	})
	ctx := context.Background()
	token := Sensitive("sut")
	passkey, err := WebauthnFactorProof("st", `{"id":"x"}`)
	if err != nil {
		t.Fatal(err)
	}
	totp := ChangeProof{StepUpToken: &token, FactorProof: TOTPFactorProof("654321")}
	_, _ = client.MfaConfirmWithProof(ctx, "123456", totp)
	_, _ = client.WebauthnRegisterFinishWithProof(ctx, "state", "key", `{}`, ChangeProof{FactorProof: passkey})
	_ = client.Users().ResetMFA(ctx, uuid.New(), nil, totp)
	_ = client.Users().DeleteMFAMethod(ctx, uuid.New(), "totp", nil)
	_ = client.UnlinkProviderWithProof(ctx, uuid.New(), LinkProofStepUpToken(token).WithFactor(passkey))
	_, _ = client.CompleteProviderLink(ctx, "s", "c", CallbackParams{CallbackConfigID: "id", Iss: "https://idp.example"})
	_, _ = client.CompleteProviderLink(ctx, "s2", "c")
	started, err := client.WebauthnStepUpStart(ctx)
	if err != nil || started.StateToken != "s" {
		t.Fatalf("step-up start: %v %v", started, err)
	}
	const both = `"factor_proof":{"totp_code":"654321"},"step_up_token":"sut"`
	const key = `"factor_proof":{"state_token":"st","response":{"id":"x"}}`
	wants := []string{both, key, both, "", key, `"callback_config_id":"id","iss":"https://idp.example"`, "", ""}
	if len(seen) != len(wants) {
		t.Fatalf("requests = %q", seen)
	}
	for i, want := range wants {
		if !strings.Contains(seen[i], want) || (want == "" && (strings.Contains(seen[i], "factor_proof") || strings.Contains(seen[i], "step_up_token") || strings.Contains(seen[i], "iss"))) {
			t.Errorf("request %d = %s, want %q", i, seen[i], want)
		}
	}
	if !strings.HasSuffix(seen[3], " ") || !strings.HasSuffix(seen[7], "/api/v1/auth/webauthn/step-up/start ") {
		t.Errorf("a body was sent: %q / %q", seen[3], seen[7])
	}
}
