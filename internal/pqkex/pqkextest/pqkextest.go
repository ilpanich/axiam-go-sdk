// Package pqkextest provides the local TLS test servers CONTRACT.md §6.2's
// and §6.3's required tests run against: TLS 1.3 servers that accept only
// X25519MLKEM768 or only X25519, and a TLS 1.2-only server, each presenting a
// certificate from a CA minted at test time (nothing is committed — no key
// material ever lands in the tree).
//
// It is test support only and is imported solely from _test.go files.
package pqkextest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"slices"
	"testing"
	"time"
)

// PKI is a CA and a server leaf valid for 127.0.0.1, ::1 and localhost.
type PKI struct {
	// CAPEM is the CA certificate to hand the SDK as its custom CA.
	CAPEM []byte
	// ServerCert is the leaf the test servers present.
	ServerCert tls.Certificate
}

// NewPKI mints a fresh in-memory PKI.
func NewPKI(t testing.TB) PKI {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "axiam-pq-kex-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
		DNSNames:     []string{"localhost"},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}
	return PKI{
		CAPEM:      pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		ServerCert: tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey},
	}
}

// ServerConfig returns a TLS 1.3-only server configuration that accepts only
// group (tls.X25519MLKEM768 for required test 1, tls.X25519 for test 2).
func (p PKI) ServerConfig(group tls.CurveID) *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		Certificates:     []tls.Certificate{p.ServerCert},
		CurvePreferences: []tls.CurveID{group},
	}
}

// TLS12OnlyServerConfig returns a server configuration capped at TLS 1.2,
// the peer CONTRACT.md §6.3 rule 5's required test expects every SDK
// transport to refuse.
func (p PKI) TLS12OnlyServerConfig() *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{p.ServerCert},
	}
}

// Handshake is what a raw test server observed for one accepted connection.
type Handshake struct {
	// Err is the server-side handshake error, nil when it succeeded.
	Err error
	// Group is the negotiated group (zero when the handshake failed).
	Group tls.CurveID
	// OfferedGroups is the client's supported_groups list, in its order.
	OfferedGroups []tls.CurveID
}

// RawServer is a TLS listener that completes (or fails) the handshake on
// each connection, records what it saw, and closes the connection. It speaks
// no application protocol, which is all the handshake tests need from a
// transport (AMQP, for example) whose own protocol would need a broker.
type RawServer struct {
	// Addr is the listener's host:port.
	Addr string

	ch chan Handshake
}

// StartRawServer listens on 127.0.0.1 with cfg; closed at test cleanup.
func StartRawServer(t testing.TB, cfg *tls.Config) *RawServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	s := &RawServer{Addr: ln.Addr().String(), ch: make(chan Handshake, 16)}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(raw, cfg)
		}
	}()
	return s
}

func (s *RawServer) serve(raw net.Conn, base *tls.Config) {
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
	var offered []tls.CurveID
	cfg := base.Clone()
	cfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		offered = slices.Clone(hello.SupportedCurves)
		return nil, nil
	}
	conn := tls.Server(raw, cfg)
	err := conn.Handshake()
	h := Handshake{Err: err, OfferedGroups: offered}
	if err == nil {
		h.Group = conn.ConnectionState().CurveID
	}
	select {
	case s.ch <- h:
	default:
	}
}

// Next waits for the next recorded handshake.
func (s *RawServer) Next(t testing.TB) Handshake {
	t.Helper()
	select {
	case h := <-s.ch:
		return h
	case <-time.After(15 * time.Second):
		t.Fatal("test TLS server observed no handshake")
		return Handshake{}
	}
}
