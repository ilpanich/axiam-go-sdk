package axiam

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/google/uuid"
)

// CONTRACT.md §12.1: the next management request after
// LoginClientCredentials{AdoptAsCredential} carries the adopted token, and after
// that account's secret is rotated there is no credential left to send.
func TestManagementUnderAnAdoptedClientCredentialsToken(t *testing.T) {
	srv, _ := managementServer(t)
	c, err := NewClient(srv.server.URL, "acme",
		WithOidcClientID("sa_x"), WithOidcClientSecret(uuid.NewString()))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	token := subjectToken(t, exampleID)
	srv.mount(http.MethodGet, oidcDiscoveryPath, http.StatusOK, `{"issuer":"`+srv.server.URL+`",
		"authorization_endpoint":"`+srv.server.URL+`/oauth2/authorize",
		"token_endpoint":"`+srv.server.URL+`/oauth2/token","jwks_uri":"`+srv.server.URL+`/oauth2/jwks"}`)
	srv.mount(http.MethodPost, "/oauth2/token", http.StatusOK,
		`{"access_token":"`+token.expose()+`","token_type":"Bearer","expires_in":900}`)
	listed := srv.mount(http.MethodGet, "/api/v1/service-accounts", http.StatusOK,
		`{"items":[],"total":0,"offset":0,"limit":50}`)
	rotate := srv.mount(http.MethodPost, "/api/v1/service-accounts/"+exampleID.String()+"/rotate-secret",
		http.StatusOK, `{"client_id":"sa_x","client_secret":"`+uuid.NewString()+`"}`)
	ctx := context.Background()

	if _, err := c.LoginClientCredentials(ctx, LoginClientCredentialsParams{
		TenantID: tenantID.String(), AdoptAsCredential: true,
	}); err != nil {
		t.Fatalf("LoginClientCredentials: %v", err)
	}
	if _, err := c.ServiceAccounts().List(ctx, PageRequest{}); err != nil {
		t.Fatalf("list under the adopted token: %v", err)
	}
	if got := listed.requests[0].header.Get("Authorization"); got != "Bearer "+token.expose() {
		t.Fatal("the adopted token was not sent")
	}
	if _, err := c.ServiceAccounts().RotateSecret(ctx, exampleID); err != nil {
		t.Fatalf("rotate the own secret: %v", err)
	}
	_, err = c.ServiceAccounts().List(ctx, PageRequest{})
	var auth *AuthError
	if !errors.As(err, &auth) || len(listed.requests) != 1 || len(rotate.requests) != 1 {
		t.Fatalf("after the rotation: err = %v, lists sent = %d", err, len(listed.requests))
	}
}
