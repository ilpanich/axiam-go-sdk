package axiam

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/ilpanich/axiam-go-sdk/internal/conformance"
)

// The "introspection" group through Introspect (CONTRACT.md §12.1).
func TestConformance_Introspection(t *testing.T) {
	var group struct {
		Cases []struct {
			Name    string                     `json:"name"`
			Body    json.RawMessage            `json:"body"`
			Present map[string]json.RawMessage `json:"present"`
			Absent  []string                   `json:"absent"`
		} `json:"cases"`
	}
	conformance.Group(t, "introspection", &group)
	for _, tc := range group.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write(tc.Body)
			}))
			defer server.Close()
			client, err := NewClient(server.URL, "acme", WithOidcClientID("portal"), WithOidcClientSecret("s"))
			if err != nil {
				t.Fatal(err)
			}
			result, err := client.Introspect(context.Background(), IntrospectParams{
				Token: "t", TenantID: "11111111-1111-1111-1111-111111111111",
				Configuration: &OidcConfiguration{IntrospectionEndpoint: server.URL + "/oauth2/introspect"},
			})
			if err != nil {
				t.Fatal(err)
			}
			got := map[string]any{"cnf": nil, "aud": nil, "permissions": nil}
			if c := result.Cnf; c != nil {
				members := map[string]any{}
				if c.X5tS256 != "" {
					members["x5t#S256"] = c.X5tS256
				}
				if c.Jkt != "" {
					members["jkt"] = c.Jkt
				}
				got["cnf"] = members
			}
			if result.Aud != nil {
				got["aud"] = *result.Aud
			}
			if result.Permissions != nil {
				entries := []any{}
				for _, p := range *result.Permissions {
					scopes := []any{}
					for _, s := range p.ResourceScopes {
						scopes = append(scopes, s)
					}
					entries = append(entries, map[string]any{"resource_id": p.ResourceID, "resource_scopes": scopes, "exp": float64(p.Exp)})
				}
				got["permissions"] = entries
			}
			for name, raw := range tc.Present {
				var want any
				if err := json.Unmarshal(raw, &want); err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(got[name], want) {
					t.Errorf("%s = %#v, want %#v", name, got[name], want)
				}
			}
			for _, name := range tc.Absent {
				if value, known := got[name]; !known || value != nil {
					t.Errorf("%s = %#v, want absent", name, value)
				}
			}
		})
	}
}
