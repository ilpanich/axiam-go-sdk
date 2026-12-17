package amqp

// CONTRACT.md §6.3 (contract 1.73) required tests, AMQP transport: the raw
// TLS listener (no broker) records whether the handshake AMQPSDialer starts
// completes — refused when the server is capped at TLS 1.2, completed at
// TLS 1.3 — with the test CA trusted only through WithReactorCABundle.

import (
	"context"
	"crypto/tls"
	"testing"
	"time"

	"github.com/ilpanich/axiam-go-sdk/internal/pqkex/pqkextest"
)

func dialTLSFloor(t *testing.T, pki pqkextest.PKI, cfg *tls.Config) pqkextest.Handshake {
	t.Helper()
	raw := pqkextest.StartRawServer(t, cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if tr, err := AMQPSDialer("amqps://"+raw.Addr+"/", WithReactorCABundle(pki.CAPEM))(ctx); err == nil {
		_ = tr.Close()
		t.Fatal("dial unexpectedly succeeded against a server that speaks no AMQP")
	}
	return raw.Next(t)
}

func TestTLSFloor_AMQP(t *testing.T) {
	pki := pqkextest.NewPKI(t)
	if h := dialTLSFloor(t, pki, pki.TLS12OnlyServerConfig()); h.Err == nil {
		t.Fatal("a TLS 1.2-only server completed the handshake")
	}
	if h := dialTLSFloor(t, pki, pki.ServerConfig(tls.X25519)); h.Err != nil {
		t.Fatalf("TLS 1.3 handshake failed: %v", h.Err)
	}
}
