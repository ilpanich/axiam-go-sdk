package axiam

// Contract 1.75, final spec: revoking a registration token (H-063), the
// backend's statement of the end user's address on a token exchange (§15.2
// rule 11), the status an account had before a lock report, and the decoding of
// a body from a server up to 1.7.1.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"testing"
)

const registrationTokensPath = "/api/v1/oauth2-clients/registration-tokens"

func TestContract175_RevokeRegistrationToken(t *testing.T) {
	srv, c := managementServer(t)
	ctx := context.Background()
	path := registrationTokensPath + "/" + exampleID.String()

	route := srv.mount(http.MethodDelete, path, 204, "")
	if err := c.OAuth2Clients().RevokeRegistrationToken(ctx, exampleID); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if route.calls() != 1 {
		t.Fatalf("calls: %d", route.calls())
	}

	used := srv.mount(http.MethodDelete, path, 409,
		`{"error":"conflict","message":"The token has already been used"}`)
	var conflict *ConflictError
	if err := c.OAuth2Clients().RevokeRegistrationToken(ctx, exampleID); !errors.As(err, &conflict) {
		t.Fatalf("a used token: want *ConflictError, got %T: %v", err, err)
	}
	if used.calls() != 1 {
		t.Fatalf("a 409 is not repeated: %d", used.calls())
	}

	srv.mount(http.MethodGet, registrationTokensPath, 200, `[{"id":"`+exampleID.String()+
		`","tenant_id":"`+tenantID.String()+`","name":"ci","created_by":"`+exampleID.String()+
		`","expires_at":"2026-12-28T00:00:00Z","created_at":"2026-12-27T00:00:00Z",`+
		`"revoked_at":"2026-12-27T01:00:00Z"}]`)
	tokens, err := c.OAuth2Clients().ListRegistrationTokens(ctx)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(tokens) != 1 || tokens[0].RevokedAt == nil || *tokens[0].RevokedAt != "2026-12-27T01:00:00Z" {
		t.Fatalf("revoked_at: %+v", tokens)
	}
}

func TestContract175_ClientIPOnATokenExchange(t *testing.T) {
	srv := newOidcTestServer(t)
	var form url.Values
	srv.TokenHandler = func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		form = r.PostForm
		writeStatusJSON(w, http.StatusOK, exchangeBody(nil))
	}
	client := newExchangeClient(t, srv, true)
	params := TokenExchangeParams{
		SubjectToken:     Sensitive(testSubjectToken),
		SubjectTokenType: SubjectTokenTypeAccessToken,
		TenantID:         testTenantUUID,
	}

	if _, err := client.TokenExchange(context.Background(), params); err != nil {
		t.Fatalf("without: %v", err)
	}
	if _, has := form["axiam_client_ip"]; has {
		t.Fatalf("no client_ip sends no parameter: %v", form["axiam_client_ip"])
	}

	// Passed as given: the server judges it.
	params.ClientIP = "2001:db8::1"
	if _, err := client.TokenExchange(context.Background(), params); err != nil {
		t.Fatalf("with: %v", err)
	}
	if got := form["axiam_client_ip"]; len(got) != 1 || got[0] != "2001:db8::1" {
		t.Fatalf("axiam_client_ip: %v", got)
	}
}

func TestContract175_AccountLockReportPreviousStatus(t *testing.T) {
	var report AccountLockReport
	if err := json.Unmarshal([]byte(`{"previous_status":"PendingVerification"}`), &report); err != nil {
		t.Fatal(err)
	}
	if report.PreviousStatus == nil || *report.PreviousStatus != UserStatusPendingVerification {
		t.Fatalf("previous_status: %v", report.PreviousStatus)
	}
	report = AccountLockReport{}
	if err := json.Unmarshal([]byte(`{"previous_status":null}`), &report); err != nil {
		t.Fatal(err)
	}
	if report.PreviousStatus != nil {
		t.Fatalf("null: %v", report.PreviousStatus)
	}
}

// A server up to 1.7.1 sends neither `manages_accounts` nor, in the
// `token_exchange` block, `allowed_client_ids` and `single_use`.
func TestContract175_AFederationListingFromAnOlderServerDecodes(t *testing.T) {
	srv, c := managementServer(t)
	srv.mount(http.MethodGet, federationConfigsPath, 200, pageOf(json.RawMessage(federationConfigJSON(""))))

	page, err := c.Federation().ListConfigs(context.Background(), Limited(50))
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	got := page.Items[0]
	if got.ManagesAccounts || len(got.TokenExchange.AllowedClientIDs) != 0 || got.TokenExchange.SingleUse {
		t.Fatalf("absent decodes as false, [], false: %+v", got)
	}
}
