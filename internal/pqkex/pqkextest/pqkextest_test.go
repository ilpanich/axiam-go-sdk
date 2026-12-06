package pqkextest

import (
	"crypto/tls"
	"crypto/x509"
	"testing"
)

// The helper servers do what the §6.2 tests rely on: the X25519-only server
// completes a TLS 1.3 handshake on X25519 against a client trusting the
// test CA, and records the client's offered groups; a client that offers
// nothing the server accepts is recorded as a failed handshake.
func TestRawServerRecordsHandshakes(t *testing.T) {
	pki := NewPKI(t)
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pki.CAPEM) {
		t.Fatal("CA PEM did not parse")
	}
	srv := StartRawServer(t, pki.ServerConfig(tls.X25519))

	conn, err := tls.Dial("tcp", srv.Addr, &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	_ = conn.Close()
	h := srv.Next(t)
	if h.Err != nil || h.Group != tls.X25519 || len(h.OfferedGroups) == 0 {
		t.Fatalf("unexpected handshake record: %+v", h)
	}

	if c, err := tls.Dial("tcp", srv.Addr, &tls.Config{
		MinVersion: tls.VersionTLS13, RootCAs: pool, CurvePreferences: []tls.CurveID{tls.CurveP384},
	}); err == nil {
		_ = c.Close()
		t.Fatal("a P-384-only client completed a handshake with an X25519-only server")
	}
	if h := srv.Next(t); h.Err == nil {
		t.Fatal("failed handshake recorded as success")
	}
}
