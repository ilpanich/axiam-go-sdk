package axiam

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/google/uuid"
)

// CONTRACT.md §34.20: the optional members of contract 1.76, and the eight
// mail-template operations.

func TestDirectoryLinkDeletionGraceDays(t *testing.T) {
	zero := 0
	sent := func(t *testing.T, body any) map[string]any {
		t.Helper()
		encoded, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		var members map[string]any
		if err := json.Unmarshal(encoded, &members); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		return members
	}
	if v, ok := sent(t, UpdateDirectoryConfig{LinkDeletionGraceDays: &zero}.toWire())["link_deletion_grace_days"]; !ok || v != float64(0) {
		t.Errorf("update with 0 must send the key, got %v (%v)", v, ok)
	}
	if _, ok := sent(t, SetDirectoryConfig{}.toWire())["link_deletion_grace_days"]; ok {
		t.Error("set without it must send no key")
	}
	var old DirectoryConfig
	if err := json.Unmarshal([]byte(`{"enabled":true}`), &old); err != nil || old.LinkDeletionGraceDays != nil {
		t.Errorf("a response without it: %v, %v", old.LinkDeletionGraceDays, err)
	}
	// A read-modify-write carries it, so the server does not reset it.
	seven := 7
	if got := (DirectoryConfig{LinkDeletionGraceDays: &seven}).ToInput().LinkDeletionGraceDays; got == nil || *got != 7 {
		t.Errorf("ToInput drops link_deletion_grace_days: %v", got)
	}
}

func TestContract176ResponseMembersAreOptionalAndOpen(t *testing.T) {
	var report AccountLockReport
	if err := json.Unmarshal([]byte(`{"status":"open"}`), &report); err != nil || len(report.AddressHistory) != 0 {
		t.Errorf("an absent address_history is empty: %v, %v", report.AddressHistory, err)
	}
	var account ServiceAccountResponse
	if err := json.Unmarshal([]byte(`{}`), &account); err != nil || account.TokensValidAfter != nil {
		t.Errorf("tokens_valid_after: %v, %v", account.TokensValidAfter, err)
	}
	var credential WebauthnCredential
	if err := json.Unmarshal([]byte(`{"algorithm":"ML-DSA-65"}`), &credential); err != nil || credential.Algorithm != "ML-DSA-65" {
		t.Errorf("an unknown algorithm must decode: %q, %v", credential.Algorithm, err)
	}
	var entry ComplianceReportEntry
	if err := json.Unmarshal([]byte(`{}`), &entry); err != nil || entry.Algorithm != nil {
		t.Errorf("an absent algorithm: %v, %v", entry.Algorithm, err)
	}
}

func TestOidcDiscoverWithoutTheSigningAlgMembers(t *testing.T) {
	srv, c := managementServer(t)
	srv.mount(http.MethodGet, oidcDiscoveryPath, http.StatusOK, `{"issuer":"`+srv.server.URL+`",
		"authorization_endpoint":"`+srv.server.URL+`/oauth2/authorize",
		"token_endpoint":"`+srv.server.URL+`/oauth2/token","jwks_uri":"`+srv.server.URL+`/oauth2/jwks"}`)
	configuration, err := c.OidcDiscover(context.Background())
	if err != nil {
		t.Fatalf("OidcDiscover: %v", err)
	}
	for _, list := range [][]string{
		configuration.TokenEndpointAuthSigningAlgValuesSupported,
		configuration.RevocationEndpointAuthSigningAlgValuesSupported,
		configuration.IntrospectionEndpointAuthSigningAlgValuesSupported,
		configuration.BackchannelAuthenticationRequestSigningAlgValuesSupported,
	} {
		if len(list) != 0 {
			t.Errorf("an absent list is empty, got %v", list)
		}
	}
}

func TestEmailTemplatesDecodeBareArraysAndUnknownValues(t *testing.T) {
	srv, c := managementServer(t)
	base := "/api/v1/tenants/" + tenantID.String() + "/email-templates"
	view := `{"kind":"a_later_kind","source":"a_later_source","subject":"s","html_body":"h","text_body":"t","placeholders":[],"required_placeholders":[]}`
	srv.mount(http.MethodGet, base, http.StatusOK, "["+view+"]")
	set := srv.mount(http.MethodPut, base+"/activation", http.StatusOK, view)
	ctx := context.Background()

	list, err := c.EmailTemplates().ListTenant(ctx, tenantID)
	if err != nil || len(list) != 1 || list[0].Kind != "a_later_kind" || list[0].Source != "a_later_source" || list[0].UpdatedAt != nil {
		t.Fatalf("list_tenant = %+v, %v", list, err)
	}
	if _, err := c.EmailTemplates().SetTenant(ctx, tenantID, string(TemplateKindActivation),
		NewSetEmailTemplateRequest("h", "s", "t")); err != nil {
		t.Fatalf("set_tenant: %v", err)
	}
	var body map[string]any
	if err := json.Unmarshal(set.requests[0].body, &body); err != nil || len(body) != 3 {
		t.Fatalf("set_* sends exactly the three texts, sent %v (%v)", body, err)
	}
}

func TestOidcConsentClientLeavesAnAbsentRedirectURIOut(t *testing.T) {
	srv, c := managementServer(t)
	route := srv.mount(http.MethodGet, "/api/v1/account/consents/oidc-client", http.StatusOK,
		`{"client_id":"oa_x","name":"App","redirect_origins":["https://app.example"],"verified":false}`)
	client := uuid.NewString()
	info, err := c.Privacy().GetOIDCConsentClient(context.Background(), client, "")
	if err != nil || info.Name != "App" || info.Verified {
		t.Fatalf("info = %+v, %v", info, err)
	}
	if q := route.requests[0].query; q.Get("client_id") != client || q.Has("redirect_uri") {
		t.Fatalf("query = %v", q)
	}
}

// §27.18 (a): an operator's list holds every organization; the SDK hands all of
// them over and picks none.
func TestOrganizationsListHoldsMoreThanOne(t *testing.T) {
	srv, c := managementServer(t)
	srv.mount(http.MethodGet, "/api/v1/organizations", http.StatusOK,
		`{"items":[{"id":"`+uuid.NewString()+`","slug":"first"},{"id":"`+orgID.String()+`","slug":"mine"}],"total":2,"offset":0,"limit":50}`)
	page, err := c.Organizations().List(context.Background(), PageRequest{})
	if err != nil || len(page.Items) != 2 || page.Total != 2 || page.Items[1].ID != orgID {
		t.Fatalf("page = %+v, %v", page, err)
	}
}
