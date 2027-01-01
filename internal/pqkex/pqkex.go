// Package pqkex holds the SDK's CONTRACT.md §6.2 (contract 1.70) machinery:
// the base TLS client configuration every transport starts from (which also
// carries the §6.3 TLS 1.3 floor, contract 1.73), the
// capability probe behind PostQuantumKexAvailable, and the negotiated-group
// recorder behind NegotiatedKeyExchangeGroup.
//
// Go's crypto/tls has offered X25519MLKEM768 as its FIRST key-exchange
// preference, with an X25519 key share sent beside it, since Go 1.24
// (default Config.CurvePreferences). An explicit CurvePreferences cannot
// improve on that: since Go 1.24 crypto/tls ignores the ORDER of an explicit
// list and only filters its own default order by it. So the SDK leaves
// CurvePreferences nil and lets the runtime default stand — which also keeps
// the process's GODEBUG=tlsmlkem=0 opt-out (and FIPS 140-3 mode) in force —
// and the capability probe reports what that default actually does in this
// process, rather than assuming it.
package pqkex

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// HybridGroup is the canonical NamedGroup name of the hybrid group §6.2
// requires the SDK to offer first.
const HybridGroup = "X25519MLKEM768"

// NewClientConfig returns the base TLS client configuration every SDK
// transport (REST, gRPC, AMQP) starts from: TLS 1.3 minimum (the project-wide
// floor) and the runtime's default key-exchange preferences, which on every
// Go release this module supports put X25519MLKEM768 first (see the package
// doc for why CurvePreferences is deliberately left nil).
func NewClientConfig() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13}
}

// FlooredHTTPClient returns hc, or a shallow copy of it, whose TLS connections
// never negotiate below TLS 1.3 (CONTRACT.md §6.3, contract 1.73). It is how
// the JWKS fetcher and the revocation-feed poller apply the floor to an
// *http.Client they were handed or default to; the caller's client and
// transport are never mutated.
//
//   - nil: a new client with nilTimeout, on a clone of http.DefaultTransport
//     carrying NewClientConfig.
//   - an *http.Transport (or the default transport, when Transport is nil):
//     used as is when its MinVersion is already TLS 1.3, otherwise a clone
//     whose TLS configuration has MinVersion raised to TLS 1.3. There is no
//     way to lower it.
//   - any other http.RoundTripper: returned unchanged. Its TLS belongs to the
//     caller, who enforces the floor (§6.3 rule 4).
func FlooredHTTPClient(hc *http.Client, nilTimeout time.Duration) *http.Client {
	if hc == nil {
		hc = &http.Client{Timeout: nilTimeout}
	}
	rt := hc.Transport
	if rt == nil {
		rt = http.DefaultTransport
	}
	tr, ok := rt.(*http.Transport)
	if !ok || tr == nil {
		return hc
	}
	if tr.TLSClientConfig != nil && tr.TLSClientConfig.MinVersion >= tls.VersionTLS13 {
		return hc
	}
	tr = tr.Clone()
	if tr.TLSClientConfig == nil {
		tr.TLSClientConfig = NewClientConfig()
	} else {
		tr.TLSClientConfig.MinVersion = tls.VersionTLS13
	}
	out := *hc
	out.Transport = tr
	return &out
}

// GroupName maps a crypto/tls CurveID to its IANA TLS NamedGroup name, the
// form §6.2 rule 5 uses ("X25519MLKEM768", "x25519", "secp256r1", ...).
// Zero (no handshake, or a resumed session that did not report one) maps to
// "". An identifier this table does not know is rendered by crypto/tls.
func GroupName(id tls.CurveID) string {
	switch id {
	case 0:
		return ""
	case tls.X25519MLKEM768:
		return "X25519MLKEM768"
	case tls.SecP256r1MLKEM768:
		return "SecP256r1MLKEM768"
	case tls.SecP384r1MLKEM1024:
		return "SecP384r1MLKEM1024"
	case tls.X25519:
		return "x25519"
	case tls.CurveP256:
		return "secp256r1"
	case tls.CurveP384:
		return "secp384r1"
	case tls.CurveP521:
		return "secp521r1"
	default:
		return id.String()
	}
}

// errProbeDone aborts the probe's server half once the ClientHello is read.
var errProbeDone = errors.New("pqkex: probe complete")

// probeTimeout bounds the in-memory probe. It never touches the network, so
// this is a guard against a crypto/tls change wedging it, not a latency.
const probeTimeout = 5 * time.Second

// probeServerName is the SNI the probe's client half presents when the
// configuration under test names none. crypto/tls refuses to start a
// verifying handshake without one; nothing ever resolves or dials it.
const probeServerName = "pq-probe.axiam.invalid"

// ProbeClientHello runs handshake — the client half of a TLS handshake —
// against an in-memory net.Pipe peer that reads the ClientHello and aborts.
// It returns the supported_groups list the client sent, in its preference
// order, and whether it offered TLS 1.3. No socket is opened and no byte
// leaves the process: this is how the capability query derives its answer
// from the stack actually in use without network I/O (§6.2 rule 4).
func ProbeClientHello(handshake func(ctx context.Context, conn net.Conn) error) (groups []tls.CurveID, tls13 bool, ok bool) {
	clientConn, serverConn := net.Pipe()
	deadline := time.Now().Add(probeTimeout)
	_ = clientConn.SetDeadline(deadline)
	_ = serverConn.SetDeadline(deadline)

	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()

	var seen bool
	server := tls.Server(serverConn, &tls.Config{
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			groups = slices.Clone(hello.SupportedCurves)
			tls13 = slices.Contains(hello.SupportedVersions, tls.VersionTLS13)
			seen = true
			return nil, errProbeDone
		},
	})

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = handshake(ctx, clientConn)
	}()
	_ = server.Handshake()
	_ = serverConn.Close()
	_ = clientConn.Close()
	wg.Wait()
	return groups, tls13, seen
}

// OffersHybridFirst reports whether a ClientHello's group list puts
// X25519MLKEM768 first in a TLS 1.3 offer — §6.2 rule 1's "offer it, first".
func OffersHybridFirst(groups []tls.CurveID, tls13 bool, ok bool) bool {
	return ok && tls13 && len(groups) > 0 && groups[0] == tls.X25519MLKEM768
}

// Offers reports whether a crypto/tls client built from cfg offers
// X25519MLKEM768 as its first TLS 1.3 key-exchange preference in this
// process, as configured (GODEBUG, FIPS mode and cfg's own fields included).
// A nil cfg reports false. cfg is cloned, never modified, and the clone is
// stripped of its session cache, key log and certificate callbacks so the
// probe has no side effect on the caller's configuration.
func Offers(cfg *tls.Config) bool {
	if cfg == nil {
		return false
	}
	probe := cfg.Clone()
	if probe.ServerName == "" {
		probe.ServerName = probeServerName
	}
	probe.ClientSessionCache = nil
	probe.KeyLogWriter = nil
	probe.VerifyConnection = nil
	probe.VerifyPeerCertificate = nil
	probe.GetClientCertificate = nil
	return OffersHybridFirst(ProbeClientHello(func(ctx context.Context, conn net.Conn) error {
		return tls.Client(conn, probe).HandshakeContext(ctx)
	}))
}

// Recorder remembers the key-exchange group of the most recent handshake on
// the configurations it is installed on (§6.2 rule 5). Safe for concurrent
// use. The zero value is ready.
type Recorder struct {
	last atomic.Uint32
}

// Install chains a VerifyConnection callback onto cfg (the SDK's own,
// freshly built configuration — never a caller's) that records the
// negotiated group. crypto/tls calls VerifyConnection on every client
// handshake, resumptions included, after the key exchange has completed,
// so ConnectionState.CurveID is populated. A previously installed callback
// still runs, and its verdict stands.
func (r *Recorder) Install(cfg *tls.Config) {
	prev := cfg.VerifyConnection
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if cs.CurveID != 0 {
			r.last.Store(uint32(cs.CurveID))
		}
		if prev != nil {
			return prev(cs)
		}
		return nil
	}
}

// Last returns the NamedGroup name of the most recent recorded handshake,
// or "" when none has completed yet.
func (r *Recorder) Last() string {
	return GroupName(tls.CurveID(r.last.Load()))
}

// Roots returns the system roots with the PEM certificates of customCAPEM added
// (CONTRACT.md §6): a custom CA adds to what is trusted, it does not replace it.
func Roots(customCAPEM []byte) (*x509.CertPool, error) {
	pool, err := x509.SystemCertPool()
	if err != nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(customCAPEM) {
		return nil, errors.New("the custom CA holds no valid PEM certificate")
	}
	return pool, nil
}
