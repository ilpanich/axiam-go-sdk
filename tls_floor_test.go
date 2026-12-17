package axiam

// CONTRACT.md §6.3 (contract 1.72) required tests, REST transport: a local
// server capped at TLS 1.2 is refused and a TLS 1.3 server is accepted, with
// the test CA trusted only through WithCustomCA. The gRPC and AMQP transports
// have their own copies in their packages; the JWKS fetcher and the
// revocation-feed poller are covered in internal/jwks and internal/revocation.

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ilpanich/axiam-go-sdk/internal/pqkex/pqkextest"
)

func startTLSFloorServer(t *testing.T, cfg *tls.Config) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	srv.TLS = cfg
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func TestTLSFloor_REST(t *testing.T) {
	pki := pqkextest.NewPKI(t)
	tls12 := startTLSFloorServer(t, pki.TLS12OnlyServerConfig())
	tls13 := startTLSFloorServer(t, pki.ServerConfig(tls.X25519))

	// A caller client that would accept TLS 1.0 does not lower the floor: the
	// SDK installs its own TLS configuration (§6.3 rule 3, no opt-out).
	callerTLS := &tls.Config{MinVersion: tls.VersionTLS10}
	caller := &http.Client{Transport: &http.Transport{TLSClientConfig: callerTLS}}

	for name, opts := range map[string][]Option{
		"default":        {WithCustomCA(pki.CAPEM)},
		"WithHTTPClient": {WithCustomCA(pki.CAPEM), WithHTTPClient(caller)},
	} {
		t.Run(name, func(t *testing.T) {
			client, err := NewClient(tls13.URL, "acme", opts...)
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}
			if err := pqGet(client, tls12.URL); err == nil {
				t.Fatal("a TLS 1.2-only server was accepted")
			} else if !strings.Contains(err.Error(), "protocol version") {
				t.Fatalf("refusal does not name the protocol version: %v", err)
			}
			if err := pqGet(client, tls13.URL); err != nil {
				t.Fatalf("TLS 1.3 server refused: %v", err)
			}
		})
	}
	if callerTLS.MinVersion != tls.VersionTLS10 {
		t.Fatal("the caller's TLS configuration was modified")
	}
}
