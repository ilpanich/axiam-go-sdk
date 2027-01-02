package middleware

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	axiam "github.com/ilpanich/axiam-go-sdk"
	"github.com/ilpanich/axiam-go-sdk/internal/conformance"
)

type countingChecker struct{ calls int }

func (c *countingChecker) CheckAccessAs(context.Context, string, string, string, ...string) (bool, string, error) {
	c.calls++
	return true, "", nil
}

// The "guard_input" group through Middleware and RequireAccess (CONTRACT.md
// §11.2 rule 16).
func TestConformance_GuardInput(t *testing.T) {
	var group struct {
		Cases []struct {
			Name     string `json:"name"`
			Where    string `json:"where"`
			ValueB64 string `json:"value_b64"`
			Status   int    `json:"status"`
			Error    string `json:"error"`
		} `json:"cases"`
	}
	conformance.Group(t, "guard_input", &group)
	var jws struct {
		Cases []struct {
			JWKS json.RawMessage `json:"jwks"`
		} `json:"cases"`
	}
	conformance.Group(t, "jws", &jws)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(jws.Cases[0].JWKS)
	}))
	defer server.Close()
	verifier, err := axiam.NewJWKSVerifier(context.Background(), server.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	admitted := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	for _, tc := range group.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			value, err := base64.StdEncoding.DecodeString(tc.ValueB64)
			if err != nil {
				t.Fatal(err)
			}
			request := httptest.NewRequest(http.MethodGet, "/doc", nil)
			checker := &countingChecker{}
			guard := Middleware(verifier, "11111111-1111-1111-1111-111111111111", WithExpectedAudience("axiam:user"))(admitted)
			switch tc.Where {
			case "bearer_token":
				request.Header.Set("Authorization", "Bearer "+string(value))
			case "session_cookie":
				request.Header.Set("Cookie", "axiam_access="+string(value))
			case "resource_id":
				guard = RequireAccess(checker, "read", func(*http.Request) (string, error) {
					return string(value), nil
				})(admitted)
				request = request.WithContext(withUser(request.Context(), &User{UserID: "33333333-3333-4333-8333-333333333333"}))
			default:
				t.Fatalf("unknown place %q", tc.Where)
			}
			answer := httptest.NewRecorder()
			guard.ServeHTTP(answer, request)
			var body errorBody
			_ = json.Unmarshal(answer.Body.Bytes(), &body)
			if answer.Code != tc.Status || body.Error != tc.Error || checker.calls != 0 {
				t.Errorf("answered %d %q with %d checks, want %d %q", answer.Code, body.Error, checker.calls, tc.Status, tc.Error)
			}
		})
	}
}

// §11.2 rule 16 and §3: the method on the wire decides the CSRF check, not one
// the request claims for itself.
func TestMiddleware_CSRFFollowsTheRealMethod(t *testing.T) {
	admitted := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("admitted") })
	request := httptest.NewRequest(http.MethodPost, "/doc?_method=GET", nil)
	request.Header.Set("X-HTTP-Method-Override", "GET")
	request.Header.Set("Cookie", "axiam_access=token")
	answer := httptest.NewRecorder()
	Middleware(nil, "11111111-1111-1111-1111-111111111111", WithExpectedAudience("axiam:user"))(admitted).ServeHTTP(answer, request)
	if answer.Code != http.StatusForbidden {
		t.Fatalf("answered %d, want 403", answer.Code)
	}
}
