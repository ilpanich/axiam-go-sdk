package pqkex

import (
	"crypto/tls"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

func godebugOptsOut() bool {
	return strings.Contains(os.Getenv("GODEBUG"), "tlsmlkem=0")
}

// The base configuration offers the hybrid group first on every Go release
// this module supports (go.mod's floor is past Go 1.24), unless the process
// opted out with GODEBUG — and the probe says so either way.
func TestOffersBaseConfig(t *testing.T) {
	got := Offers(NewClientConfig())
	if godebugOptsOut() {
		if got {
			t.Fatal("Offers = true under GODEBUG=tlsmlkem=0")
		}
		return
	}
	if !got {
		t.Fatal("Offers = false for the SDK's base config on a runtime that offers X25519MLKEM768 by default")
	}
}

// §6.2 rule 4: an answer derived from the stack, so the process-level opt-out
// flips it — nothing is hard-coded.
func TestOffersFollowsGODEBUG(t *testing.T) {
	t.Setenv("GODEBUG", "tlsmlkem=0")
	if Offers(NewClientConfig()) {
		t.Fatal("Offers = true under GODEBUG=tlsmlkem=0")
	}
}

func TestOffersReflectsConfig(t *testing.T) {
	if Offers(nil) {
		t.Fatal("Offers(nil) = true")
	}
	classical := NewClientConfig()
	classical.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256}
	if Offers(classical) {
		t.Fatal("Offers = true for a config that excludes X25519MLKEM768")
	}
	tls12 := &tls.Config{MaxVersion: tls.VersionTLS12}
	if Offers(tls12) {
		t.Fatal("Offers = true for a TLS 1.2-only config")
	}
}

func TestOffersDoesNotModifyConfig(t *testing.T) {
	cfg := NewClientConfig()
	var rec Recorder
	rec.Install(cfg)
	before := cfg.Clone()
	_ = Offers(cfg)
	if cfg.ServerName != before.ServerName || cfg.VerifyConnection == nil ||
		len(cfg.CurvePreferences) != 0 || cfg.ClientSessionCache != nil {
		t.Fatal("Offers modified the configuration it probed")
	}
	if rec.Last() != "" {
		t.Fatalf("probe ran the recorder: %q", rec.Last())
	}
}

func TestGroupName(t *testing.T) {
	for id, want := range map[tls.CurveID]string{
		0:                     "",
		tls.X25519MLKEM768:    "X25519MLKEM768",
		tls.X25519:            "x25519",
		tls.CurveP256:         "secp256r1",
		tls.CurveP384:         "secp384r1",
		tls.CurveP521:         "secp521r1",
		tls.SecP256r1MLKEM768: "SecP256r1MLKEM768",
	} {
		if got := GroupName(id); got != want {
			t.Errorf("GroupName(%d) = %q, want %q", id, got, want)
		}
	}
}

func TestRecorderChainsPreviousCallback(t *testing.T) {
	cfg := NewClientConfig()
	called := false
	cfg.VerifyConnection = func(tls.ConnectionState) error { called = true; return nil }
	var rec Recorder
	rec.Install(cfg)
	if err := cfg.VerifyConnection(tls.ConnectionState{CurveID: tls.X25519}); err != nil {
		t.Fatal(err)
	}
	if !called || rec.Last() != "x25519" {
		t.Fatalf("called=%v last=%q", called, rec.Last())
	}
}

// CONTRACT.md §6.3: FlooredHTTPClient raises, never lowers, and never mutates
// what it was given.
func TestFlooredHTTPClient(t *testing.T) {
	minOf := func(hc *http.Client) uint16 {
		tr, ok := hc.Transport.(*http.Transport)
		if !ok || tr.TLSClientConfig == nil {
			t.Fatalf("no *http.Transport TLS config on %#v", hc.Transport)
		}
		return tr.TLSClientConfig.MinVersion
	}

	if hc := FlooredHTTPClient(nil, 7*time.Second); minOf(hc) != tls.VersionTLS13 || hc.Timeout != 7*time.Second {
		t.Fatalf("nil client: MinVersion %x, Timeout %v", minOf(hc), hc.Timeout)
	}
	if hc := FlooredHTTPClient(&http.Client{}, 0); minOf(hc) != tls.VersionTLS13 {
		t.Fatal("default transport not floored")
	}

	callerTLS := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: "x"}
	callerTr := &http.Transport{TLSClientConfig: callerTLS}
	caller := &http.Client{Transport: callerTr}
	got := FlooredHTTPClient(caller, 0)
	if got == caller || minOf(got) != tls.VersionTLS13 || got.Transport.(*http.Transport).TLSClientConfig.ServerName != "x" {
		t.Fatal("caller transport not floored on a copy that keeps its settings")
	}
	if caller.Transport != callerTr || callerTLS.MinVersion != tls.VersionTLS12 {
		t.Fatal("caller's client or TLS configuration was modified")
	}

	floored := &http.Client{Transport: &http.Transport{TLSClientConfig: NewClientConfig()}}
	if FlooredHTTPClient(floored, 0) != floored {
		t.Fatal("an already-floored client was copied")
	}

	custom := &http.Client{Transport: roundTripperFunc(func(*http.Request) (*http.Response, error) { return nil, nil })}
	if FlooredHTTPClient(custom, 0) != custom {
		t.Fatal("a caller-owned RoundTripper was replaced")
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
