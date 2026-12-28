// Command uma-resource-server is the resource-server half of the UMA 2.0
// (CONTRACT.md §20) example pair.
//
// The situation: this service holds invoices that belong to *users*, not to
// itself. When someone asks for one, the useful answer is not just "no" — it
// is "not with what you're carrying, and here is where to go and get better".
// That actionable refusal is what UMA adds over plain RBAC.
//
// What this shows, in order:
//
//  1. Mint a PAT — a client-credentials token carrying `uma_protection`.
//     §20.2 rule 1 requires a *client* token: a minted ticket is bound to the
//     client_id that minted it, so a user token cannot stand in.
//  2. Register the resource this service guards. The returned id *is* the
//     AXIAM resource id — there is no parallel resource store to keep in sync.
//  3. Guard a route with middleware.RequireAccess(..., WithUmaChallenge(...)),
//     so a denial carries `WWW-Authenticate: UMA` with a fresh ticket.
//
// Set AXIAM_TENANT_ID (the tenant UUID), the OAuth2 client's
// AXIAM_OIDC_CLIENT_ID and _SECRET, and a service account's
// AXIAM_SERVICE_CLIENT_ID and _SECRET.
//
// Its counterpart is examples/uma-client, which consumes that header.
//
// This example is illustrative/compilable — it starts a real net/http server
// bound to AXIAM_LISTEN_ADDR (default 127.0.0.1:8081) and builds without a
// live AXIAM server (SC#1). Serving real traffic requires AXIAM_BASE_URL to
// be reachable, since the PAT, the registration, and every ticket are real
// calls against it.
//
// Run: go run ./examples/uma-resource-server
package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"

	axiam "github.com/ilpanich/axiam-go-sdk"
	"github.com/ilpanich/axiam-go-sdk/examples/internal/serviceaccount"
	"github.com/ilpanich/axiam-go-sdk/middleware"
)

func main() {
	ctx := context.Background()
	baseURL := getenv("AXIAM_BASE_URL", "https://localhost:8443")
	tenantSlug := getenv("AXIAM_TENANT_SLUG", "acme")
	// The guard and the token endpoint both need the tenant UUID.
	tenantID := os.Getenv("AXIAM_TENANT_ID")
	listenAddr := getenv("AXIAM_LISTEN_ADDR", "127.0.0.1:8081")

	client, err := axiam.NewClient(baseURL, tenantSlug,
		axiam.WithOidcClientID(getenv("AXIAM_OIDC_CLIENT_ID", "invoices-resource-server")),
		axiam.WithOidcClientSecret(getenv("AXIAM_OIDC_CLIENT_SECRET", "resource-server-secret")))
	if err != nil {
		log.Fatalf("failed to construct client: %v", err)
	}

	// Decisions about the caller are asked by a second client, signed in as a
	// service account whose role grants authz:check_as: an OAuth2 client's own
	// token, such as the PAT below, is not admitted on the authorization check.
	decisions, err := axiam.NewClient(baseURL, tenantSlug,
		axiam.WithOidcClientID(os.Getenv("AXIAM_SERVICE_CLIENT_ID")),
		axiam.WithOidcClientSecret(os.Getenv("AXIAM_SERVICE_CLIENT_SECRET")))
	if err != nil {
		log.Fatalf("failed to construct client: %v", err)
	}
	if err := serviceaccount.SignIn(ctx, decisions, tenantID, nil); err != nil {
		log.Fatalf("service account sign-in: %v", err)
	}

	verifier, err := axiam.NewJWKSVerifier(ctx, baseURL, nil)
	if err != nil {
		log.Fatalf("failed to construct JWKS verifier: %v", err)
	}

	// ---- 1. The PAT ----
	//
	// §20.2 rule 1: a client-credentials token carrying `uma_protection`. Not
	// a user token, and not this client's ambient session — the SDK will not
	// substitute either, and the Protection API would refuse them anyway.
	session, err := client.LoginClientCredentials(ctx, axiam.LoginClientCredentialsParams{
		Scope:    axiam.UmaProtectionScope,
		TenantID: tenantID,
	})
	if err != nil {
		log.Fatalf("failed to mint a PAT: %v", err)
	}
	// A long-running service mints a new PAT before this one expires; until
	// then a denial is still a 403, without a ticket.
	pat := session.AccessToken

	// ---- 2. Registration ----
	//
	// Registering the same name twice creates two resources, so a real service
	// registers once at provisioning time and stores the id, or reconciles by
	// listing. Inline here because it is the step that shows the returned id is
	// the AXIAM resource id.
	registered, err := client.UmaRegisterResource(ctx, pat, axiam.ResourceSet{
		Name: "invoice-7",
		Type: "invoice",
		// The declared scopes are the allow-list the permission endpoint
		// validates a ticket request against. A resource registered with none
		// can never appear in a ticket.
		ResourceScopes: []string{"invoices:read", "invoices:approve"},
	})
	if err != nil {
		log.Fatalf("failed to register the resource: %v", err)
	}

	// ---- 3. The challenger ----
	//
	// ASURI names where the caller should redeem the ticket. Read it from the
	// discovery document rather than assembling it by hand — a deployment is
	// free to move its endpoints, which is why §12.3 rule 6 forbids hardcoding
	// them.
	configuration, err := client.OidcDiscover(ctx)
	if err != nil {
		log.Fatalf("discovery failed: %v", err)
	}
	challenger := &middleware.UmaChallenger{
		Realm:  "invoices",
		ASURI:  configuration.Issuer,
		PAT:    pat,
		Minter: client,
	}

	mux := http.NewServeMux()
	// The load-bearing option is WithUmaChallenge. Without it this is an
	// ordinary §11 guard and a denial is a bare 403; with it, the denial
	// carries a ticket and the caller can act on it.
	mux.Handle("/invoices/{invoiceID}", middleware.RequireAccess(
		decisions, "invoices:read", middleware.ResourceFromPath("invoiceID"),
		middleware.WithUmaChallenge(challenger),
	)(http.HandlerFunc(invoiceHandler)))

	// The RPT a caller comes back with carries aud "axiam:user", and is refused
	// unless the guard opts in (§10.1 rule 14): this service is a UMA resource
	// server. RequireAccess then holds it to the permissions it names; a route
	// behind the guard alone would have to read User.Permissions itself.
	guarded := middleware.Middleware(verifier, tenantID,
		middleware.WithExpectedAudience("axiam:user"),
		middleware.WithAcceptPermissionTokens(),
	)(mux)

	fmt.Printf("registered invoice-7 as %s\n", registered.ID)
	fmt.Printf("try:  curl -i http://%s/invoices/%s\n", listenAddr, registered.ID)
	if err := http.ListenAndServe(listenAddr, guarded); err != nil {
		log.Fatalf("server exited: %v", err)
	}
}

// invoiceHandler runs only when the engine allowed the request — including
// honouring any deny rule, which UMA does not bypass: the ticket minted on a
// refusal asks for the same action this check just evaluated, so the same
// grants and denies apply to whatever RPT comes back.
func invoiceHandler(w http.ResponseWriter, r *http.Request) {
	user, ok := middleware.UserFromContext(r.Context())
	if !ok {
		http.Error(w, "no authenticated user in context", http.StatusInternalServerError)
		return
	}
	fmt.Fprintf(w, "invoice %s: 42.00 EUR — read by user %s\n", r.PathValue("invoiceID"), user.UserID)
}

func getenv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
