package jwks

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"encoding/json"

	"github.com/ilpanich/axiam-go-sdk/internal/conformance"
)

// The access_token cases of the "jws" group; the root package runs the others.
func TestConformance_JWSAccessToken(t *testing.T) {
	var group struct {
		Now      int64             `json:"now"`
		Issuer   string            `json:"issuer"`
		TenantID string            `json:"tenant_id"`
		Audience map[string]string `json:"audience"`
		Cases    []struct {
			Name   string          `json:"name"`
			Kind   string          `json:"kind"`
			JWKS   json.RawMessage `json:"jwks"`
			Token  string          `json:"token"`
			Expect string          `json:"expect"`
		} `json:"cases"`
	}
	conformance.Group(t, "jws", &group)
	ran := 0
	for _, tc := range group.Cases {
		switch tc.Kind {
		case "access_token":
		case "id_token", "logout_token", "set":
			continue
		default:
			t.Fatalf("%s: unknown kind %q", tc.Name, tc.Kind)
		}
		ran++
		t.Run(tc.Name, func(t *testing.T) {
			if tc.Expect != "accept" && tc.Expect != "refuse" {
				t.Fatalf("unknown expectation %q", tc.Expect)
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, string(tc.JWKS))
			}))
			defer server.Close()
			verifier, err := NewVerifier(context.Background(), server.URL, server.Client())
			if err != nil {
				t.Fatalf("NewVerifier: %v", err)
			}
			_, err = verifier.VerifyAccessToken(context.Background(), []byte(tc.Token), ValidationOptions{
				Tenant: group.TenantID, ExpectedIssuer: group.Issuer, ExpectedAudience: group.Audience[tc.Kind],
				now: func() time.Time { return time.Unix(group.Now, 0) },
			})
			if (err == nil) != (tc.Expect == "accept") {
				t.Fatalf("expect %s, got %v", tc.Expect, err)
			}
		})
	}
	if ran == 0 {
		t.Fatal("no case ran")
	}
}
