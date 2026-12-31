package axiam

import (
	"context"
	"net/http"
	"testing"
)

// CONTRACT.md §27.4 rule 6 (contract 1.76): the path values that are text, not
// UUIDs, reach the wire, each as one segment.
func TestTotpAndAURLClientIDReachTheWire(t *testing.T) {
	srv, c := managementServer(t)
	factor := srv.mount(http.MethodDelete, "/api/v1/users/"+exampleID.String()+"/mfa-methods/totp", http.StatusNoContent, "")
	consent := srv.mount(http.MethodDelete, "/api/v1/account/consents/oidc-scopes/https://app.example/client", http.StatusNoContent, "")
	ctx := context.Background()

	if err := c.Users().DeleteMFAMethod(ctx, exampleID, "totp", nil); err != nil || len(factor.requests) != 1 {
		t.Fatalf("delete totp: %v", err)
	}
	if err := c.Privacy().WithdrawScopeConsent(ctx, "https://app.example/client"); err != nil || len(consent.requests) != 1 {
		t.Fatalf("withdraw consent: %v", err)
	}
}
