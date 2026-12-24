package grpc

// CONTRACT.md §6.2 (contract 1.70) required tests, gRPC transport, against a
// local TLS 1.3 gRPC server whose CA is minted at test time and trusted only
// through NewTLSCredentials' custom CA. The server registers no service: an
// RPC answered Unimplemented is an RPC whose handshake completed.

import (
	"context"
	"crypto/tls"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	grpclib "google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	axiam "github.com/ilpanich/axiam-go-sdk"
	axiamv1 "github.com/ilpanich/axiam-go-sdk/internal/gen/axiam/v1"
	"github.com/ilpanich/axiam-go-sdk/internal/pqkex/pqkextest"
)

func startPQGRPCServer(t *testing.T, pki pqkextest.PKI, group tls.CurveID) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := grpclib.NewServer(grpclib.Creds(credentials.NewTLS(pki.ServerConfig(group))))
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(srv.Stop)
	return ln.Addr().String()
}

// passThrough stands for an application interceptor that attaches a token: a
// call without one is never sent.
func passThrough(ctx context.Context, method string, req, reply any, cc *grpclib.ClientConn, invoker grpclib.UnaryInvoker, opts ...grpclib.CallOption) error {
	ctx = metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer probe-token")
	return invoker(ctx, method, req, reply, cc, opts...)
}

// pqInvoke makes one RPC over an SDK-built channel and reports whether the
// TLS handshake completed, and the group the peer negotiated.
func pqInvoke(t *testing.T, addr string, creds credentials.TransportCredentials) (handshook bool, group string) {
	t.Helper()
	conn, err := NewGRPCClient(addr, creds, passThrough)
	if err != nil {
		t.Fatalf("NewGRPCClient: %v", err)
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var p peer.Peer
	err = conn.Invoke(ctx, axiamv1.AuthorizationService_CheckAccess_FullMethodName,
		&axiamv1.CheckAccessRequest{}, &axiamv1.CheckAccessResponse{}, grpclib.Peer(&p))
	switch status.Code(err) {
	case codes.Unimplemented:
		return true, NegotiatedKeyExchangeGroup(p.AuthInfo)
	case codes.Unavailable:
		return false, ""
	default:
		t.Fatalf("unexpected RPC outcome: %v", err)
		return false, ""
	}
}

// Required test 1: hybrid-only server, asserted against the capability query.
func TestPostQuantumKex_GRPC_HybridOnlyServer(t *testing.T) {
	pki := pqkextest.NewPKI(t)
	addr := startPQGRPCServer(t, pki, tls.X25519MLKEM768)
	creds, err := NewTLSCredentials(pki.CAPEM, nil, nil)
	if err != nil {
		t.Fatalf("NewTLSCredentials: %v", err)
	}
	available := PostQuantumKexAvailable(creds)
	if available != axiam.PostQuantumKexAvailable().GRPC {
		t.Fatalf("grpc.PostQuantumKexAvailable(creds) = %v disagrees with axiam.PostQuantumKexAvailable().GRPC", available)
	}
	if !available && !strings.Contains(os.Getenv("GODEBUG"), "tlsmlkem=0") {
		t.Fatal("gRPC query = false on a runtime whose default offers X25519MLKEM768")
	}

	handshook, group := pqInvoke(t, addr, creds)
	if available {
		if !handshook {
			t.Fatal("query says gRPC offers X25519MLKEM768, but the hybrid-only handshake failed")
		}
		if group != "X25519MLKEM768" {
			t.Fatalf("NegotiatedKeyExchangeGroup = %q, want X25519MLKEM768", group)
		}
	} else if handshook {
		t.Fatal("query says gRPC does not offer X25519MLKEM768, but the hybrid-only handshake succeeded")
	}
}

// Required test 2: X25519-only server — succeeds in every runtime.
func TestPostQuantumKex_GRPC_X25519OnlyServer(t *testing.T) {
	pki := pqkextest.NewPKI(t)
	addr := startPQGRPCServer(t, pki, tls.X25519)
	creds, err := NewTLSCredentials(pki.CAPEM, nil, nil)
	if err != nil {
		t.Fatalf("NewTLSCredentials: %v", err)
	}
	handshook, group := pqInvoke(t, addr, creds)
	if !handshook {
		t.Fatal("X25519-only handshake failed")
	}
	if group != "x25519" {
		t.Fatalf("NegotiatedKeyExchangeGroup = %q, want x25519", group)
	}
}

// A caller's own credentials are reported on honestly, and not modified.
func TestPostQuantumKex_GRPC_CallerCredentials(t *testing.T) {
	classicalCfg := &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519}}
	if PostQuantumKexAvailable(credentials.NewTLS(classicalCfg)) {
		t.Fatal("caller credentials that exclude X25519MLKEM768 reported true")
	}
	if len(classicalCfg.CurvePreferences) != 1 || classicalCfg.ServerName != "" {
		t.Fatal("the caller's tls.Config was modified")
	}
	if PostQuantumKexAvailable(nil) {
		t.Fatal("nil credentials reported true")
	}
}

// Required test 4 (contract 1.75): a server accepting only SecP256r1MLKEM768.
func TestPostQuantumKex_GRPC_FurtherHybridOnlyServer(t *testing.T) {
	pki := pqkextest.NewPKI(t)
	addr := startPQGRPCServer(t, pki, tls.SecP256r1MLKEM768)
	creds, err := NewTLSCredentials(pki.CAPEM, nil, nil)
	if err != nil {
		t.Fatalf("NewTLSCredentials: %v", err)
	}
	if handshook, group := pqInvoke(t, addr, creds); !handshook || group != "SecP256r1MLKEM768" {
		t.Fatalf("handshook %v, group %q", handshook, group)
	}
}
