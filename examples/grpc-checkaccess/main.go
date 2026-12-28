// Command grpc-checkaccess demonstrates the gRPC authorization transport:
// CheckAccess and BatchCheck over a lazily-connected *grpc.ClientConn
// (CONTRACT.md §1, §5, §9).
//
// grpc.NewGRPCClient wraps grpc.NewClient (never the deprecated grpc.Dial)
// — per grpc-go 1.63+, NewClient performs no I/O at construction time; the
// actual TCP+TLS handshake happens lazily on the first RPC
// (RESEARCH.md Pitfall 5). This example builds its own
// grpc.UnaryClientInterceptor (the grpc package's own interceptor
// constructor is unexported) that injects the bearer token and tenant ID
// metadata on every outgoing call, with the token of a service account that
// signs in over REST. Set AXIAM_TENANT_ID (UUID), AXIAM_SERVICE_CLIENT_ID and
// AXIAM_SERVICE_CLIENT_SECRET.
//
// This example is illustrative/compilable — it reads connection details
// from environment variables and does not require a live AXIAM server to
// `go build ./examples/grpc-checkaccess/...`. Running it end-to-end
// requires a reachable AXIAM gRPC endpoint.
//
// Run: go run ./examples/grpc-checkaccess
package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"sync"

	grpclib "google.golang.org/grpc"
	"google.golang.org/grpc/metadata"

	axiam "github.com/ilpanich/axiam-go-sdk"
	"github.com/ilpanich/axiam-go-sdk/examples/internal/serviceaccount"
	axiamgrpc "github.com/ilpanich/axiam-go-sdk/grpc"
)

func main() {
	baseURL := getenv("AXIAM_BASE_URL", "https://localhost:8443")
	grpcTarget := getenv("AXIAM_GRPC_TARGET", "dns:///localhost:9443")
	tenantSlug := getenv("AXIAM_TENANT_SLUG", "acme")
	// The token endpoint and the x-tenant-id metadata take the tenant UUID.
	tenantID := os.Getenv("AXIAM_TENANT_ID")
	resourceID := getenv("AXIAM_RESOURCE_ID", "00000000-0000-0000-0000-000000000000")
	subjectID := getenv("AXIAM_SUBJECT_ID", "00000000-0000-0000-0000-000000000000")

	ctx := context.Background()
	tokenCache := newTokenCache()
	if err := signIn(ctx, baseURL, tenantSlug, tenantID, tokenCache); err != nil {
		log.Fatalf("service account sign-in: %v", err)
	}

	// §6: strict TLS is always on; no custom CA in this example (production
	// callers with a private CA would pass its PEM bytes as the first arg).
	// §6.1: to present a client certificate over gRPC (mTLS), pass the same
	// PEM cert chain + key given to axiam.WithClientCertificate as args 2/3;
	// nil/nil here keeps the default bearer-token behavior.
	creds, err := axiamgrpc.NewTLSCredentials(nil, nil, nil)
	if err != nil {
		log.Fatalf("failed to build TLS credentials: %v", err)
	}

	interceptor := authInterceptor(tokenCache, tenantID)

	conn, err := axiamgrpc.NewGRPCClient(grpcTarget, creds, interceptor)
	if err != nil {
		log.Fatalf("failed to construct gRPC client: %v", err)
	}
	defer conn.Close()

	authzClient := axiamgrpc.NewAuthzClient(conn, nil)

	// CheckAccess (CONTRACT.md §1).
	decision, denyReason, err := authzClient.CheckAccess(ctx, axiamgrpc.CheckAccessRequest{
		TenantID:   tenantID,
		SubjectID:  subjectID,
		Action:     "resource:read",
		ResourceID: resourceID,
	})
	if err != nil {
		log.Fatalf("gRPC CheckAccess failed: %v", err)
	}
	fmt.Printf("gRPC CheckAccess -> allowed: %v, deny_reason: %q\n", decision, denyReason)

	// BatchCheck — results preserve input order (CONTRACT.md §1).
	batch := []axiamgrpc.CheckAccessRequest{
		{TenantID: tenantID, SubjectID: subjectID, Action: "resource:read", ResourceID: resourceID},
		{TenantID: tenantID, SubjectID: subjectID, Action: "resource:delete", ResourceID: resourceID, Scope: "admin"},
	}
	results, err := authzClient.BatchCheck(ctx, batch)
	if err != nil {
		log.Fatalf("gRPC BatchCheck failed: %v", err)
	}
	for i, r := range results {
		fmt.Printf("gRPC BatchCheck[%d] -> allowed: %v\n", i, r.Allowed)
	}
}

// signIn signs in as a service account and keeps cache filled with its token.
// The checks in main ask about another subject, so the account's role must
// grant authz:check_as. This SDK does not hand a Client's session to the gRPC
// transport, hence the cache the interceptor reads.
func signIn(ctx context.Context, baseURL, tenantSlug, tenantID string, cache *tokenCache) error {
	client, err := axiam.NewClient(baseURL, tenantSlug,
		axiam.WithOidcClientID(os.Getenv("AXIAM_SERVICE_CLIENT_ID")),
		axiam.WithOidcClientSecret(os.Getenv("AXIAM_SERVICE_CLIENT_SECRET")))
	if err != nil {
		return err
	}
	return serviceaccount.SignIn(ctx, client, tenantID, func(token axiam.Sensitive) {
		cache.set(token.Expose())
	})
}

// tokenCache is a minimal thread-safe holder for the current access token,
// backing a axiamgrpc.TokenFunc closure (RESEARCH.md Pitfall 3 — the
// interceptor MUST read this non-blockingly on the hot RPC path).
type tokenCache struct {
	mu    sync.RWMutex
	token string
}

func newTokenCache() *tokenCache { return &tokenCache{} }

func (t *tokenCache) set(token string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.token = token
}

func (t *tokenCache) get() (string, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.token, t.token != ""
}

// authInterceptor injects "authorization: Bearer <token>" and
// "x-tenant-id: <tenantID>" metadata on every outgoing unary RPC
// (CONTRACT.md §5), mirroring the grpc package's own (unexported)
// interceptor. tokenCache.get is non-blocking, matching the requirement
// that this closure never acquire the async single-flight refresh mutex
// directly on the hot RPC path.
func authInterceptor(cache *tokenCache, tenantID string) grpclib.UnaryClientInterceptor {
	return func(ctx context.Context, method string, req, reply any, cc *grpclib.ClientConn, invoker grpclib.UnaryInvoker, opts ...grpclib.CallOption) error {
		if token, ok := cache.get(); ok {
			ctx = metadata.AppendToOutgoingContext(ctx,
				"authorization", "Bearer "+token,
				"x-tenant-id", tenantID,
			)
		}
		return invoker(ctx, method, req, reply, cc, opts...)
	}
}

func getenv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
