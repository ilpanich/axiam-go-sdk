package amqp

// CONTRACT.md §6.2 (contract 1.70) required tests, AMQP transport. The local
// server is a raw TLS 1.3 listener (no AMQP broker): it completes or fails
// the handshake AMQPSDialer starts and records the outcome, then hangs up,
// so the dial itself always ends in an error — the assertions are on what
// the server observed of the handshake.

import (
	"context"
	"crypto/tls"
	"os"
	"strings"
	"testing"
	"time"

	axiam "github.com/ilpanich/axiam-go-sdk"
	"github.com/ilpanich/axiam-go-sdk/internal/pqkex/pqkextest"
)

func dialPQ(t *testing.T, pki pqkextest.PKI, group tls.CurveID) pqkextest.Handshake {
	t.Helper()
	raw := pqkextest.StartRawServer(t, pki.ServerConfig(group))
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if tr, err := AMQPSDialer("amqps://"+raw.Addr+"/", WithReactorCABundle(pki.CAPEM))(ctx); err == nil {
		_ = tr.Close()
		t.Fatal("dial unexpectedly succeeded against a server that speaks no AMQP")
	}
	return raw.Next(t)
}

// Required test 1: hybrid-only server, asserted against the capability query.
func TestPostQuantumKex_AMQP_HybridOnlyServer(t *testing.T) {
	available := axiam.PostQuantumKexAvailable().AMQP
	if !available && !strings.Contains(os.Getenv("GODEBUG"), "tlsmlkem=0") {
		t.Fatal("AMQP query = false on a runtime whose default offers X25519MLKEM768")
	}
	h := dialPQ(t, pqkextest.NewPKI(t), tls.X25519MLKEM768)
	if available {
		if h.Err != nil {
			t.Fatalf("query says AMQP offers X25519MLKEM768, but the hybrid-only handshake failed: %v", h.Err)
		}
		if h.Group != tls.X25519MLKEM768 {
			t.Fatalf("negotiated %v, want X25519MLKEM768", h.Group)
		}
	} else if h.Err == nil {
		t.Fatal("query says AMQP does not offer X25519MLKEM768, but the hybrid-only handshake succeeded")
	}
}

// Required test 2: X25519-only server — succeeds in every runtime.
func TestPostQuantumKex_AMQP_X25519OnlyServer(t *testing.T) {
	h := dialPQ(t, pqkextest.NewPKI(t), tls.X25519)
	if h.Err != nil {
		t.Fatalf("X25519-only handshake failed: %v", h.Err)
	}
	if h.Group != tls.X25519 {
		t.Fatalf("negotiated %v, want X25519", h.Group)
	}
}

func TestPostQuantumKex_AMQP_NegotiatedGroupNilConnection(t *testing.T) {
	if got := NegotiatedKeyExchangeGroup(nil); got != "" {
		t.Fatalf("NegotiatedKeyExchangeGroup(nil) = %q", got)
	}
	if got := (&amqp091Transport{}).NegotiatedKeyExchangeGroup(); got != "" {
		t.Fatalf("transport without a TLS connection reported %q", got)
	}
}

// Required test 4 (contract 1.75): a server accepting only SecP256r1MLKEM768.
func TestPostQuantumKex_AMQP_FurtherHybridOnlyServer(t *testing.T) {
	h := dialPQ(t, pqkextest.NewPKI(t), tls.SecP256r1MLKEM768)
	if h.Err != nil || h.Group != tls.SecP256r1MLKEM768 {
		t.Fatalf("negotiated %v: %v", h.Group, h.Err)
	}
}
