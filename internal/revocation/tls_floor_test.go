package revocation

// CONTRACT.md §6.3 (contract 1.72): the feed poller's client refuses a server
// capped at TLS 1.2 even when the client it was handed would accept TLS 1.2.

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ilpanich/axiam-go-sdk/internal/pqkex/pqkextest"
)

func TestTLSFloor_FeedClient(t *testing.T) {
	pki := pqkextest.NewPKI(t)
	start := func(cfg *tls.Config) string {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		}))
		srv.TLS = cfg
		srv.StartTLS()
		t.Cleanup(srv.Close)
		return srv.URL
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(pki.CAPEM)
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}}

	for url, wantOK := range map[string]bool{
		start(pki.TLS12OnlyServerConfig()):  false,
		start(pki.ServerConfig(tls.X25519)): true,
	} {
		f, err := NewFeed(hc, url)
		if err != nil {
			t.Fatalf("NewFeed: %v", err)
		}
		resp, err := f.httpClient.Get(f.URL())
		if err == nil {
			_ = resp.Body.Close()
		}
		if wantOK != (err == nil) {
			t.Fatalf("wantOK=%v, err=%v", wantOK, err)
		}
	}
}
