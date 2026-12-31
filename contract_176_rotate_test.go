package axiam

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	"github.com/google/uuid"
)

// CONTRACT.md §12.1 (contract 1.76): a kept service-account token is dropped
// when this client rotates that account's secret.

// subjectToken is an unsigned JWT naming sub, unique per run.
func subjectToken(t *testing.T, sub uuid.UUID) Sensitive {
	t.Helper()
	claims, err := json.Marshal(map[string]any{"sub": sub.String(), "jti": uuid.NewString()})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	enc := base64.RawURLEncoding.EncodeToString
	return Sensitive(enc([]byte(`{"alg":"EdDSA"}`)) + "." + enc(claims) + ".c2ln")
}

// adoptDevice adopts token as AuthenticateDevice does.
func adoptDevice(t *testing.T, c *Client, token Sensitive) {
	t.Helper()
	if err := c.adoptBearer(c.beginSignIn(), func() {
		c.session.deviceMu.Lock()
		defer c.session.deviceMu.Unlock()
		c.session.deviceToken = token
	}); err != nil {
		t.Fatalf("adopt: %v", err)
	}
}

// rotating mounts the rotation of account and a list, holds token for
// exampleID, rotates and lists. It returns what the list call came to.
func rotating(t *testing.T, account uuid.UUID) (c *Client, listed *mountedRoute, token Sensitive, changed bool, listErr error) {
	t.Helper()
	srv, c := managementServer(t)
	rotate := srv.mount(http.MethodPost, "/api/v1/service-accounts/"+account.String()+"/rotate-secret",
		http.StatusOK, `{"client_id":"sa_x","client_secret":"`+uuid.NewString()+`"}`)
	listed = srv.mount(http.MethodGet, "/api/v1/service-accounts", http.StatusOK, `{"items":[],"total":0,"offset":0,"limit":50}`)
	token = subjectToken(t, exampleID)
	adoptDevice(t, c, token)
	before := c.SessionGeneration()
	if _, err := c.ServiceAccounts().RotateSecret(context.Background(), account); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if len(rotate.requests) != 1 || rotate.requests[0].header.Get("Authorization") != "Bearer "+token.expose() {
		t.Fatal("the rotation was not sent with the held token")
	}
	changed = c.SessionGeneration() != before
	_, listErr = c.ServiceAccounts().List(context.Background(), PageRequest{})
	return c, listed, token, changed, listErr
}

func TestRotatingTheHeldTokensAccountDropsIt(t *testing.T) {
	_, listed, _, changed, err := rotating(t, exampleID)
	if !changed {
		t.Error("dropping the token is a session change")
	}
	var auth *AuthError
	if !errors.As(err, &auth) || len(listed.requests) != 0 {
		t.Fatalf("after the rotation: err = %v, sent = %d; the dead token must not be sent", err, len(listed.requests))
	}
}

func TestRotatingAnotherAccountKeepsTheHeldToken(t *testing.T) {
	_, listed, token, changed, err := rotating(t, uuid.New())
	if err != nil || changed {
		t.Fatalf("list: %v, session changed: %v", err, changed)
	}
	if len(listed.requests) != 1 || listed.requests[0].header.Get("Authorization") != "Bearer "+token.expose() {
		t.Fatal("the held token was not kept")
	}
}

// The same holds for an adopted client-credentials token.
func TestDropTokenOfAnAdoptedClientCredentialsToken(t *testing.T) {
	_, c := managementServer(t)
	token := subjectToken(t, exampleID)
	if err := c.adoptBearer(c.beginSignIn(), func() { c.adoptAsBearer(token, sessionlessGrant) }); err != nil {
		t.Fatalf("adopt: %v", err)
	}
	c.dropTokenOf(uuid.New())
	if c.adoptedOidcCredential() != token {
		t.Fatal("another account's rotation dropped the token")
	}
	c.dropTokenOf(exampleID)
	if c.adoptedOidcCredential() != "" {
		t.Fatal("the rotated account's token is still held")
	}
}
