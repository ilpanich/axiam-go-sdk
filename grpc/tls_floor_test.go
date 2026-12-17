package grpc

// CONTRACT.md §6.3 (contract 1.73) required tests, gRPC transport: a local
// server capped at TLS 1.2 is refused and a TLS 1.3 server is accepted, with
// the test CA trusted only through NewTLSCredentials' custom CA.

import (
	"crypto/tls"
	"net"
	"testing"

	grpclib "google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"github.com/ilpanich/axiam-go-sdk/internal/pqkex/pqkextest"
)

func startTLSFloorGRPCServer(t *testing.T, cfg *tls.Config) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := grpclib.NewServer(grpclib.Creds(credentials.NewTLS(cfg)))
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(srv.Stop)
	return ln.Addr().String()
}

func TestTLSFloor_GRPC(t *testing.T) {
	pki := pqkextest.NewPKI(t)
	creds, err := NewTLSCredentials(pki.CAPEM, nil, nil)
	if err != nil {
		t.Fatalf("NewTLSCredentials: %v", err)
	}
	if handshook, _ := pqInvoke(t, startTLSFloorGRPCServer(t, pki.TLS12OnlyServerConfig()), creds); handshook {
		t.Fatal("a TLS 1.2-only server was accepted")
	}
	if handshook, _ := pqInvoke(t, startTLSFloorGRPCServer(t, pki.ServerConfig(tls.X25519)), creds); !handshook {
		t.Fatal("TLS 1.3 server refused")
	}
}
