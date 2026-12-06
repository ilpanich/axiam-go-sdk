package axiam

import (
	"net/http"

	"github.com/ilpanich/axiam-go-sdk/internal/pqkex"
)

// PostQuantumKexSupport is CONTRACT.md §6.2 rule 4's capability record: one
// boolean per TLS transport this SDK ships, each true when that transport
// will offer X25519MLKEM768 as its first key-exchange preference in this
// runtime, as configured.
type PostQuantumKexSupport struct {
	// REST is the root Client's HTTPS transport.
	REST bool
	// GRPC is the grpc package's channel, built with grpc.NewTLSCredentials.
	// Credentials a caller builds itself are reported by
	// grpc.PostQuantumKexAvailable(creds).
	GRPC bool
	// AMQP is the connection amqp.AMQPSDialer opens. A *amqp091.Channel a
	// caller hands to amqp.Consume or amqp.NewAuthzRequester rides the
	// caller's own connection, which this record does not describe.
	AMQP bool
}

// PostQuantumKexAvailable reports, per transport, whether the TLS
// configuration the SDK builds offers X25519MLKEM768 first in this process
// (CONTRACT.md §6.2 rule 4, contract 1.70).
//
// The answer is derived, not hard-coded: each configuration is run through an
// in-memory handshake (a net.Pipe, no socket, no network I/O) whose peer reads
// the ClientHello and aborts, and the query reports what that ClientHello
// actually offered. It is therefore false when the process runs with
// GODEBUG=tlsmlkem=0 or under a crypto/tls that does not offer the group, in
// which case the handshake proceeds with classical key exchange (X25519 first)
// and nothing fails (§6.2 rule 2).
//
// All three transports start from the same base configuration
// (TLS 1.3 minimum, runtime-default key-exchange order), which is what is
// probed for gRPC and AMQP here. A constructed Client's own REST transport is
// reported by (*Client).PostQuantumKexAvailable.
func PostQuantumKexAvailable() PostQuantumKexSupport {
	base := pqkex.Offers(pqkex.NewClientConfig())
	return PostQuantumKexSupport{REST: base, GRPC: base, AMQP: base}
}

// PostQuantumKexAvailable is the package-level query with REST answered for
// this Client's own transport, as built (custom CA, §6.1 client certificate
// and WithHTTPClient included). WithHTTPClient never weakens this: the SDK
// always installs its own TLS configuration on a clone of the supplied
// transport and leaves the caller's client untouched, so the answer reflects
// the configuration that will actually be used.
func (c *Client) PostQuantumKexAvailable() PostQuantumKexSupport {
	out := PostQuantumKexAvailable()
	out.REST = false
	if c != nil && c.httpc != nil {
		if tr, ok := c.httpc.Transport.(*http.Transport); ok && tr != nil {
			out.REST = pqkex.Offers(tr.TLSClientConfig)
		}
	}
	return out
}

// NegotiatedKeyExchangeGroup returns the TLS NamedGroup name of the key
// exchange this Client's most recent REST handshake negotiated —
// "X25519MLKEM768" for the hybrid post-quantum group, "x25519",
// "secp256r1", … for classical ones — or "" before any handshake has
// completed. It is diagnostic and not a secret (CONTRACT.md §6.2 rule 5).
// Connections are pooled, so this is the most recent handshake, not
// necessarily the connection a given request reused.
func (c *Client) NegotiatedKeyExchangeGroup() string {
	if c == nil || c.kexGroups == nil {
		return ""
	}
	return c.kexGroups.Last()
}
