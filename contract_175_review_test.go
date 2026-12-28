package axiam

// Final review of contract 1.75: an empty list that means something is sent
// (G1), the auto-paging walk against a server that clamps (§27.9), and the
// remaining required cases.

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// `[]` for these members is not the same as leaving them out: the server keeps
// a stored allowed_client_ids when it is absent, and an absent allowed_aaguids
// admits every authenticator while `[]` admits none.
func TestContract175_AnEmptyListWithItsOwnMeaningIsSent(t *testing.T) {
	srv, c := managementServer(t)
	ctx := context.Background()

	configs := srv.mount(http.MethodPut, federationConfigsPath+"/"+exampleID.String(), 200, federationConfigJSON(""))
	for _, tc := range []struct {
		ids  []string
		want string
	}{{nil, ""}, {[]string{}, `"allowed_client_ids":[]`}} {
		_, err := c.Federation().UpdateConfig(ctx, exampleID, UpdateFederationConfigRequest{
			TokenExchange: &TokenExchangeTrustRequest{AllowedClientIDs: tc.ids},
		})
		if err != nil {
			t.Fatalf("update: %v", err)
		}
		body := string(configs.last(t).body)
		if tc.want == "" && strings.Contains(body, "allowed_client_ids") {
			t.Fatalf("nil is absent: %s", body)
		}
		if !strings.Contains(body, tc.want) {
			t.Fatalf("an empty list is sent: %s", body)
		}
	}

	policy := srv.mount(http.MethodPut, "/api/v1/tenants/"+tenantID.String()+"/webauthn/attestation-policy", 200,
		`{"mode":"none","block_revoked_status":true,"require_fido_certified":false}`)
	for _, tc := range []struct {
		ids  []uuid.UUID
		want string
	}{{nil, ""}, {[]uuid.UUID{}, `"allowed_aaguids":[]`}} {
		_, err := c.WebauthnPolicy().Set(ctx, WebauthnAttestationPolicy{AllowedAaguids: tc.ids})
		if err != nil {
			t.Fatalf("set: %v", err)
		}
		body := string(policy.last(t).body)
		if tc.want == "" && strings.Contains(body, "allowed_aaguids") {
			t.Fatalf("nil is absent: %s", body)
		}
		if !strings.Contains(body, tc.want) {
			t.Fatalf("an empty list is sent: %s", body)
		}
	}
}

// §27.9 (aq): a server that returns at most 200 rows of the 500 asked for. The
// walk advances by the rows received: offsets 0, 200 and 400, and 450 rows.
func TestContract175_TheWalkAdvancesByTheRowsReceived(t *testing.T) {
	srv, c := managementServer(t)
	const total, serverCap = 450, 200
	var offsets []string
	srv.mountFunc(http.MethodGet, "/api/v1/users", func(w http.ResponseWriter, r *http.Request) {
		offsets = append(offsets, r.URL.Query().Get("offset"))
		offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
		n := min(serverCap, max(total-offset, 0))
		items := make([]string, n)
		for i := range items {
			items[i] = userJSON(offset + i)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"items":[` + strings.Join(items, ",") + `],"total":450,"offset":` +
			strconv.Itoa(offset) + `,"limit":200}`))
	})
	rows, err := c.Users().ListAll(context.Background(), Limited(500))
	if err != nil {
		t.Fatalf("walk: %v", err)
	}
	if len(rows) != total || strings.Join(offsets, ",") != "0,200,400" {
		t.Fatalf("rows %d, offsets %v", len(rows), offsets)
	}
}

func userJSON(i int) string {
	return `{"id":"` + uuid.NewSHA1(uuid.Nil, []byte(strconv.Itoa(i))).String() + `","tenant_id":"` +
		tenantID.String() + `","username":"u","email":"u@example.test","status":"Active","mfa_enabled":false,` +
		`"created_at":"2026-12-27T00:00:00Z","updated_at":"2026-12-27T00:00:00Z"}`
}

// §27.1: a registration token the tenant does not have is a 404.
func TestContract175_AnUnknownRegistrationTokenIsNotFound(t *testing.T) {
	srv, c := managementServer(t)
	srv.mount(http.MethodDelete, registrationTokensPath+"/"+exampleID.String(), 404,
		`{"error":"not_found","message":"Resource not found"}`)
	var notFound *NotFoundError
	if err := c.OAuth2Clients().RevokeRegistrationToken(context.Background(), exampleID); !errors.As(err, &notFound) {
		t.Fatalf("want *NotFoundError, got %T: %v", err, err)
	}
}

// §5.2.3 rule 1: an empty tenant scope reaches no tenant. Sending it is refused by the server;
// leaving it out would assign the role for every tenant. It is refused before any request.
func TestAnEmptyTenantScopeIsRefusedNotDropped(t *testing.T) {
	srv, c := managementServer(t)
	_ = srv
	ctx := context.Background()
	empty := []uuid.UUID{}
	calls := map[string]error{
		"user":    c.Roles().AssignToUser(ctx, exampleID, AssignRoleToUserRequest{UserID: exampleID, TenantScope: empty}),
		"group":   c.Roles().AssignToGroup(ctx, exampleID, AssignRoleToGroupRequest{GroupID: exampleID, TenantScope: empty}),
		"account": c.Roles().AssignToServiceAccount(ctx, exampleID, AssignRoleToServiceAccountRequest{ServiceAccountID: exampleID, TenantScope: empty}),
	}
	for name, err := range calls {
		var refused *ValidationError
		if !errors.As(err, &refused) || len(refused.Fields) != 1 || refused.Fields[0].Field != "tenant_scope" {
			t.Errorf("%s: want a local refusal of tenant_scope, got %v", name, err)
		}
	}
}
