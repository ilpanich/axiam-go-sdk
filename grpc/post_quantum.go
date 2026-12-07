package grpc

import (
	"context"
	"net"

	"google.golang.org/grpc/credentials"

	"github.com/ilpanich/axiam-go-sdk/internal/pqkex"
)

// probeAuthority is the :authority handed to the in-memory probe handshake;
// it only feeds SNI when the credentials name no ServerName. Nothing dials it.
const probeAuthority = "pq-probe.axiam.invalid:443"

// PostQuantumKexAvailable reports whether gRPC channels built with creds will
// offer X25519MLKEM768 as their first TLS 1.3 key-exchange preference in this
// runtime, as configured (CONTRACT.md §6.2 rule 4, gRPC transport).
//
// creds may be the SDK's own (NewTLSCredentials) or a caller's: the answer is
// derived by running creds' client handshake against an in-memory peer that
// reads the ClientHello and aborts — no socket, no network I/O — so a
// caller-built credentials value is reported on honestly. creds is cloned
// first and never modified. nil, or credentials that are not TLS, report
// false.
func PostQuantumKexAvailable(creds credentials.TransportCredentials) bool {
	if creds == nil || creds.Info().SecurityProtocol != "tls" {
		return false
	}
	probe := creds.Clone()
	return pqkex.OffersHybridFirst(pqkex.ProbeClientHello(func(ctx context.Context, conn net.Conn) error {
		c, _, err := probe.ClientHandshake(ctx, probeAuthority, conn)
		if c != nil && c != conn {
			_ = c.Close()
		}
		return err
	}))
}

// NegotiatedKeyExchangeGroup returns the TLS NamedGroup name of the key
// exchange a gRPC connection negotiated ("X25519MLKEM768", "x25519", …), or
// "" when info is not TLS (CONTRACT.md §6.2 rule 5). Pass the AuthInfo of a
// peer.Peer captured with the grpc.Peer call option, or from
// peer.FromContext. Diagnostic, not a secret.
func NegotiatedKeyExchangeGroup(info credentials.AuthInfo) string {
	tlsInfo, ok := info.(credentials.TLSInfo)
	if !ok {
		return ""
	}
	return pqkex.GroupName(tlsInfo.State.CurveID)
}
