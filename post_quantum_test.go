package axiam

// CONTRACT.md §6.2 (contract 1.70) required tests, REST transport. The
// servers are local TLS 1.3 crypto/tls listeners presenting a certificate
// from a CA minted at test time and trusted only through WithCustomCA.

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/ilpanich/axiam-go-sdk/internal/pqkex/pqkextest"
)

func startPQTestServer(t *testing.T, pki pqkextest.PKI, group tls.CurveID) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	srv.TLS = pki.ServerConfig(group)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func pqGet(client *Client, url string) error {
	resp, err := client.httpClient().Get(url)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

// Required test 1: a server that accepts ONLY X25519MLKEM768. The outcome is
// asserted against the capability query, so it holds in any runtime: true
// means the handshake succeeds on the hybrid group, false means it fails.
func TestPostQuantumKex_REST_HybridOnlyServer(t *testing.T) {
	pki := pqkextest.NewPKI(t)
	srv := startPQTestServer(t, pki, tls.X25519MLKEM768)

	client, err := NewClient(srv.URL, "acme", WithCustomCA(pki.CAPEM))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	available := client.PostQuantumKexAvailable().REST
	if available != PostQuantumKexAvailable().REST {
		t.Fatalf("client query (%v) disagrees with the package query for the default configuration", available)
	}
	if !available && !strings.Contains(os.Getenv("GODEBUG"), "tlsmlkem=0") {
		// go.mod's floor (Go 1.26) offers the group by default; a false here
		// without the GODEBUG opt-out means the SDK lost it.
		t.Fatal("PostQuantumKexAvailable().REST = false on a runtime whose default offers X25519MLKEM768")
	}

	err = pqGet(client, srv.URL)
	if available {
		if err != nil {
			t.Fatalf("query says REST offers X25519MLKEM768, but the hybrid-only handshake failed: %v", err)
		}
		if got := client.NegotiatedKeyExchangeGroup(); got != "X25519MLKEM768" {
			t.Fatalf("NegotiatedKeyExchangeGroup = %q, want X25519MLKEM768", got)
		}
	} else if err == nil {
		t.Fatal("query says REST does not offer X25519MLKEM768, but the hybrid-only handshake succeeded")
	}
}

// Required test 2: a server that accepts only X25519 — the handshake succeeds
// in every runtime (rule 2: never require the hybrid group by default).
func TestPostQuantumKex_REST_X25519OnlyServer(t *testing.T) {
	pki := pqkextest.NewPKI(t)
	srv := startPQTestServer(t, pki, tls.X25519)

	client, err := NewClient(srv.URL, "acme", WithCustomCA(pki.CAPEM))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if got := client.NegotiatedKeyExchangeGroup(); got != "" {
		t.Fatalf("NegotiatedKeyExchangeGroup before any handshake = %q, want empty", got)
	}
	if err := pqGet(client, srv.URL); err != nil {
		t.Fatalf("X25519-only handshake failed: %v", err)
	}
	if got := client.NegotiatedKeyExchangeGroup(); got != "x25519" {
		t.Fatalf("NegotiatedKeyExchangeGroup = %q, want x25519", got)
	}
}

// Required test 3: Go's process-global TLS state is http.DefaultTransport
// (and its TLSClientConfig) plus GODEBUG. Neither changes when the SDK builds
// a client — with and without a caller-supplied *http.Client — and completes
// handshake 1; the caller's client and transport are not modified either.
func TestPostQuantumKex_NoGlobalState(t *testing.T) {
	defaultTransport := http.DefaultTransport
	dt := http.DefaultTransport.(*http.Transport)
	dtTLS := dt.TLSClientConfig
	var dtCurves []tls.CurveID
	if dtTLS != nil {
		dtCurves = append(dtCurves, dtTLS.CurvePreferences...)
	}
	godebug, godebugSet := os.LookupEnv("GODEBUG")

	callerTLS := &tls.Config{MinVersion: tls.VersionTLS12}
	callerTransport := &http.Transport{TLSClientConfig: callerTLS}
	caller := &http.Client{Transport: callerTransport}

	pki := pqkextest.NewPKI(t)
	srv := startPQTestServer(t, pki, tls.X25519MLKEM768)
	for _, opts := range [][]Option{
		{WithCustomCA(pki.CAPEM)},
		{WithCustomCA(pki.CAPEM), WithHTTPClient(caller)},
	} {
		client, err := NewClient(srv.URL, "acme", opts...)
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		err = pqGet(client, srv.URL)
		if client.PostQuantumKexAvailable().REST && err != nil {
			t.Fatalf("hybrid-only handshake failed: %v", err)
		}
	}

	if http.DefaultTransport != defaultTransport || dt.TLSClientConfig != dtTLS {
		t.Fatal("http.DefaultTransport or its TLSClientConfig was replaced")
	}
	if dtTLS != nil && !equalCurves(dtTLS.CurvePreferences, dtCurves) {
		t.Fatal("http.DefaultTransport's CurvePreferences changed")
	}
	if g, ok := os.LookupEnv("GODEBUG"); g != godebug || ok != godebugSet {
		t.Fatalf("GODEBUG changed: %q -> %q", godebug, g)
	}
	if caller.Transport != callerTransport || callerTransport.TLSClientConfig != callerTLS ||
		len(callerTLS.CurvePreferences) != 0 || callerTLS.VerifyConnection != nil || callerTLS.RootCAs != nil {
		t.Fatal("the caller-supplied *http.Client, its transport or its TLS config was modified")
	}
}

func equalCurves(a, b []tls.CurveID) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// The query is derived from the stack, not hard-coded: whatever it answers,
// the ClientHello the SDK actually sends to a server agrees with it — with
// the runtime default, and with the process opted out via GODEBUG.
func TestPostQuantumKex_QueryMatchesClientHello(t *testing.T) {
	for _, tc := range []struct {
		name, godebug string
	}{{"runtime default", ""}, {"GODEBUG tlsmlkem=0", "tlsmlkem=0"}} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.godebug != "" {
				t.Setenv("GODEBUG", tc.godebug)
			}
			pki := pqkextest.NewPKI(t)
			raw := pqkextest.StartRawServer(t, pki.ServerConfig(tls.X25519))
			client, err := NewClient("https://"+raw.Addr, "acme", WithCustomCA(pki.CAPEM))
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}
			_ = pqGet(client, "https://"+raw.Addr) // the raw server speaks no HTTP
			hello := raw.Next(t)
			if hello.Err != nil {
				t.Fatalf("X25519 handshake failed: %v", hello.Err)
			}
			offersFirst := len(hello.OfferedGroups) > 0 && hello.OfferedGroups[0] == tls.X25519MLKEM768
			if got := client.PostQuantumKexAvailable().REST; got != offersFirst {
				t.Fatalf("query = %v, but the ClientHello offered %v", got, hello.OfferedGroups)
			}
			if tc.godebug != "" && offersFirst {
				t.Fatal("GODEBUG=tlsmlkem=0 still offered X25519MLKEM768")
			}
		})
	}
}
