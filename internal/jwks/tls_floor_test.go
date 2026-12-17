package jwks

// CONTRACT.md §6.3 (contract 1.72): the JWKS fetcher refuses a server capped
// at TLS 1.2 even when the client it was handed would accept TLS 1.2, and
// fetches from a TLS 1.3 server.

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ilpanich/axiam-go-sdk/internal/pqkex/pqkextest"
)

func TestTLSFloor_JWKSFetch(t *testing.T) {
	pki := pqkextest.NewPKI(t)
	start := func(cfg *tls.Config) string {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"k","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}`))
		}))
		srv.TLS = cfg
		srv.StartTLS()
		t.Cleanup(srv.Close)
		return srv.URL + "/oauth2/jwks"
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(pki.CAPEM)
	callerTLS := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: callerTLS}}

	for url, wantOK := range map[string]bool{
		start(pki.TLS12OnlyServerConfig()):  false,
		start(pki.ServerConfig(tls.X25519)): true,
	} {
		v, err := NewVerifierForURL(context.Background(), url, hc)
		if err != nil {
			t.Fatalf("NewVerifierForURL: %v", err)
		}
		_, _, _, _, err = v.fetch(context.Background(), nil, "")
		if wantOK && err != nil {
			t.Fatalf("TLS 1.3 JWKS fetch failed: %v", err)
		}
		if !wantOK && err == nil {
			t.Fatal("JWKS fetched from a TLS 1.2-only server")
		}
	}
	if callerTLS.MinVersion != tls.VersionTLS12 {
		t.Fatal("the caller's TLS configuration was modified")
	}
}
