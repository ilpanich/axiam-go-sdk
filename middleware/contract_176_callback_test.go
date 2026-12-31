package middleware

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	axiam "github.com/ilpanich/axiam-go-sdk"

	"github.com/google/uuid"
)

// CONTRACT.md §12.8 rule 6: anybody can write a link to the callback, so the
// answer repeats nothing of the query but a registered error code.
func TestOidcCallbackRepeatsOnlyARegisteredErrorCode(t *testing.T) {
	description := "desc-" + uuid.NewString()
	unknown := "code-" + uuid.NewString()
	for _, tc := range []struct {
		code  string
		named bool
	}{
		{unknown, false},
		{"access_denied ", false},
		{"ACCESS_DENIED", false},
		{"access_denied", true},
		{"invalid_grant", true},
	} {
		var logged bytes.Buffer
		handler := OidcCallbackHandler(OidcLoginOptions{
			Client: &fakeOidcLoginClient{}, Store: axiam.NewMemoryOidcStateStore(0),
			RedirectURI: "https://app.test/callback",
			Logger:      slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelDebug})),
		})
		req := httptest.NewRequest(http.MethodGet, "/callback?"+url.Values{
			"error": {tc.code}, "error_description": {description + "\r\nforged"},
		}.Encode(), nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		body := rec.Body.String()
		if rec.Code != http.StatusUnauthorized || !strings.Contains(body, `"error":"authentication_failed"`) {
			t.Fatalf("%q: status = %d, body = %s", tc.code, rec.Code, body)
		}
		if strings.Contains(body, description) || strings.Contains(body, "forged") {
			t.Errorf("%q: the description is in the body", tc.code)
		}
		if strings.Contains(body, tc.code) != tc.named {
			t.Errorf("%q: named = %v, body = %s", tc.code, !tc.named, body)
		}
		if strings.Contains(logged.String(), `\r\n`) && !strings.Contains(logged.String(), `\\r\\n`) {
			t.Errorf("%q: the log holds an unescaped control character", tc.code)
		}
	}
}
