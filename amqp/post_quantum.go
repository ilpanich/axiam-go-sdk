package amqp

import (
	"crypto/tls"

	amqp091 "github.com/rabbitmq/amqp091-go"

	"github.com/ilpanich/axiam-go-sdk/internal/pqkex"
)

// NegotiatedKeyExchangeGroup returns the TLS NamedGroup name of the key
// exchange conn negotiated with the broker ("X25519MLKEM768", "x25519", …),
// or "" for a nil or non-TLS connection (CONTRACT.md §6.2 rule 5). Use it on
// the connection behind a channel handed to Consume or NewAuthzRequester.
// Diagnostic, not a secret.
func NegotiatedKeyExchangeGroup(conn *amqp091.Connection) string {
	if conn == nil {
		return ""
	}
	return pqkex.GroupName(conn.ConnectionState().CurveID)
}

// NegotiatedKeyExchangeGroup reports the key-exchange group of the session
// AMQPSDialer opened. A ReactorTransport from AMQPSDialer satisfies
// interface{ NegotiatedKeyExchangeGroup() string }; ReactorServe itself
// does not surface it.
func (t *amqp091Transport) NegotiatedKeyExchangeGroup() string {
	if cs, ok := t.conn.(interface{ ConnectionState() tls.ConnectionState }); ok {
		return pqkex.GroupName(cs.ConnectionState().CurveID)
	}
	return ""
}
