package axiam

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
)

// CONTRACT §34.15 (contract 1.71) — ECDSA P-384 and P-521 keys.
//
//   (b) key_algorithm decodes as an OPEN enumeration on Certificate,
//       CACertificate and the lists of them: EcdsaP384, EcdsaP521 and a value
//       this SDK does not know all decode, the unknown one verbatim.
//   (c) a request carries the two new values as they are.
//   (d) a PEM PKCS#8 P-384 and P-521 client identity load and are presented.
//   (e) a P-384 / P-521 server chain trusted through WithCustomCA verifies.
//
// The PKI is generated at test time (newECDSAPKI): no private key or
// certificate is committed (§6.1 test guidance).

func keyAlgCertificateJSON(keyAlgorithm string) string {
	return `{"cert_type":"Device","created_at":"2026-01-01T00:00:00Z",` +
		`"fingerprint":"aa:bb","id":"` + uuid.New().String() + `",` +
		`"issuer_ca_id":"` + exampleID.String() + `","key_algorithm":"` + keyAlgorithm + `",` +
		`"metadata":{},"not_after":"2027-01-01T00:00:00Z","not_before":"2026-01-01T00:00:00Z",` +
		`"public_cert_pem":"-----BEGIN CERTIFICATE-----","status":"Active",` +
		`"subject":"device-` + keyAlgorithm + `","tenant_id":"` + tenantID.String() + `"}`
}

func keyAlgCACertificateJSON(keyAlgorithm string) string {
	return `{"created_at":"2026-01-01T00:00:00Z","fingerprint":"aa:bb",` +
		`"id":"` + uuid.New().String() + `","key_algorithm":"` + keyAlgorithm + `",` +
		`"not_after":"2027-01-01T00:00:00Z","not_before":"2026-01-01T00:00:00Z",` +
		`"organization_id":"` + orgID.String() + `",` +
		`"public_cert_pem":"-----BEGIN CERTIFICATE-----","status":"Active",` +
		`"subject":"ca-` + keyAlgorithm + `"}`
}

func TestContract171_CertificateListDecodesNewAndUnknownKeyAlgorithms(t *testing.T) {
	srv, c := managementServer(t)
	body := `{"items":[` + keyAlgCertificateJSON("EcdsaP384") + `,` + keyAlgCertificateJSON("EcdsaP521") + `,` +
		keyAlgCertificateJSON("MlDsa65") + `],"total":3,"offset":0,"limit":200}`
	srv.mount(http.MethodGet, "/api/v1/certificates", http.StatusOK, body)

	page, err := c.Certificates().List(context.Background(), PageRequest{})
	if err != nil {
		t.Fatalf("List must not fail on an unrecognised key_algorithm, got %v", err)
	}
	want := []KeyAlgorithm{KeyAlgorithmEcdsaP384, KeyAlgorithmEcdsaP521, KeyAlgorithm("MlDsa65")}
	if len(page.Items) != len(want) {
		t.Fatalf("got %d items, want %d", len(page.Items), len(want))
	}
	for i, w := range want {
		if page.Items[i].KeyAlgorithm != w {
			t.Fatalf("item %d: KeyAlgorithm = %q, want %q (an unknown value is kept verbatim)", i, page.Items[i].KeyAlgorithm, w)
		}
	}
}

func TestContract171_CertificateGetDecodesEachKeyAlgorithm(t *testing.T) {
	for _, alg := range []string{"EcdsaP384", "EcdsaP521", "SomethingNew"} {
		t.Run(alg, func(t *testing.T) {
			srv, c := managementServer(t)
			id := uuid.New()
			srv.mount(http.MethodGet, "/api/v1/certificates/"+id.String(), http.StatusOK, keyAlgCertificateJSON(alg))
			cert, err := c.Certificates().Get(context.Background(), id)
			if err != nil {
				t.Fatalf("Get: %v", err)
			}
			if cert.KeyAlgorithm != KeyAlgorithm(alg) {
				t.Fatalf("KeyAlgorithm = %q, want %q", cert.KeyAlgorithm, alg)
			}
		})
	}
}

func TestContract171_CACertificateListDecodesNewAndUnknownKeyAlgorithms(t *testing.T) {
	srv, c := managementServer(t)
	body := `{"items":[` + keyAlgCACertificateJSON("EcdsaP384") + `,` + keyAlgCACertificateJSON("EcdsaP521") + `,` +
		keyAlgCACertificateJSON("MlDsa87") + `],"total":3,"offset":0,"limit":200}`
	srv.mount(http.MethodGet, "/api/v1/organizations/"+orgID.String()+"/ca-certificates", http.StatusOK, body)

	page, err := c.CACertificates().InOrg(orgID).List(context.Background(), PageRequest{})
	if err != nil {
		t.Fatalf("List must not fail on an unrecognised key_algorithm, got %v", err)
	}
	want := []KeyAlgorithm{KeyAlgorithmEcdsaP384, KeyAlgorithmEcdsaP521, KeyAlgorithm("MlDsa87")}
	if len(page.Items) != len(want) {
		t.Fatalf("got %d items, want %d", len(page.Items), len(want))
	}
	for i, w := range want {
		if page.Items[i].KeyAlgorithm != w {
			t.Fatalf("item %d: KeyAlgorithm = %q, want %q", i, page.Items[i].KeyAlgorithm, w)
		}
	}
}

// (c): the builder neither refuses nor rewrites the new values.
func TestContract171_GenerateSendsNewKeyAlgorithmsVerbatim(t *testing.T) {
	for _, alg := range []KeyAlgorithm{KeyAlgorithmEcdsaP384, KeyAlgorithmEcdsaP521} {
		t.Run(string(alg), func(t *testing.T) {
			srv, c := managementServer(t)
			route := srv.mount(http.MethodPost, "/api/v1/certificates", http.StatusCreated, keyAlgCertificateJSON(string(alg)))
			_, err := c.Certificates().Generate(context.Background(), CreateCertificateRequest{
				CertType: CertificateTypeServer, IssuerCAID: exampleID, KeyAlgorithm: alg,
				Subject: "api.example.internal", ValidityDays: 365,
			})
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			var sent map[string]any
			if err := json.Unmarshal(route.last(t).body, &sent); err != nil {
				t.Fatalf("request body: %v", err)
			}
			if sent["key_algorithm"] != string(alg) {
				t.Fatalf("key_algorithm sent = %v, want %q", sent["key_algorithm"], alg)
			}
		})
	}
}

// ecdsaPKI is an in-process test PKI on one curve: a CA, a server leaf for
// 127.0.0.1 and a client leaf, all PEM-encoded, keys as PKCS#8.
type ecdsaPKI struct {
	caCertPEM     []byte
	serverCertPEM []byte
	serverKeyPEM  []byte
	clientCertPEM []byte
	clientKeyPEM  []byte
}

// newECDSAPKI mints the PKI on curve, signing with SHA-384 for P-384 and
// SHA-512 for P-521 (the hashes AXIAM's own CAs of those kinds use).
func newECDSAPKI(t *testing.T, curve elliptic.Curve) ecdsaPKI {
	t.Helper()
	sigAlg := x509.ECDSAWithSHA384
	if curve == elliptic.P521() {
		sigAlg = x509.ECDSAWithSHA512
	}
	name := curve.Params().Name

	caKey, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "axiam-sdk-test-ca " + name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SignatureAlgorithm:    sigAlg,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}

	leaf := func(serial int64, cn string, eku x509.ExtKeyUsage, server bool) (certPEM, keyPEM []byte) {
		key, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			t.Fatalf("generate %s key: %v", cn, err)
		}
		tmpl := &x509.Certificate{
			SerialNumber:       big.NewInt(serial),
			Subject:            pkix.Name{CommonName: cn},
			NotBefore:          time.Now().Add(-time.Hour),
			NotAfter:           time.Now().Add(time.Hour),
			KeyUsage:           x509.KeyUsageDigitalSignature,
			ExtKeyUsage:        []x509.ExtKeyUsage{eku},
			SignatureAlgorithm: sigAlg,
		}
		if server {
			tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
			tmpl.DNSNames = []string{"localhost"}
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
		if err != nil {
			t.Fatalf("create %s cert: %v", cn, err)
		}
		keyDER, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatalf("marshal %s key: %v", cn, err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
			pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	}

	pki := ecdsaPKI{caCertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})}
	pki.serverCertPEM, pki.serverKeyPEM = leaf(2, "axiam-sdk-test-server "+name, x509.ExtKeyUsageServerAuth, true)
	pki.clientCertPEM, pki.clientKeyPEM = leaf(3, "axiam-sdk-test-client "+name, x509.ExtKeyUsageClientAuth, false)
	return pki
}

// (d): a PEM PKCS#8 P-384 and P-521 key load at construction and become the
// identity the transport presents.
func TestContract171_ECDSAClientIdentityLoads(t *testing.T) {
	for _, tc := range []struct {
		curve string
		want  elliptic.Curve
	}{{"p384", elliptic.P384()}, {"p521", elliptic.P521()}} {
		t.Run(tc.curve, func(t *testing.T) {
			pki := newECDSAPKI(t, tc.want)
			client, err := NewClient("https://example.test", "acme",
				WithClientCertificate(pki.clientCertPEM, pki.clientKeyPEM),
			)
			if err != nil {
				t.Fatalf("NewClient with a %s client identity: %v", tc.curve, err)
			}
			transport, ok := client.httpClient().Transport.(*http.Transport)
			if !ok || transport.TLSClientConfig == nil || len(transport.TLSClientConfig.Certificates) != 1 {
				t.Fatalf("expected exactly one configured client certificate")
			}
			key, ok := transport.TLSClientConfig.Certificates[0].PrivateKey.(*ecdsa.PrivateKey)
			if !ok {
				t.Fatalf("private key is %T, want *ecdsa.PrivateKey", transport.TLSClientConfig.Certificates[0].PrivateKey)
			}
			if key.Curve != tc.want {
				t.Fatalf("curve = %s, want %s", key.Curve.Params().Name, tc.want.Params().Name)
			}
		})
	}
}

// (d) and (e) end to end: a TLS 1.3 server presenting a P-384 / P-521 leaf
// under a CA of the same curve, trusted only through WithCustomCA, that
// REQUIRES a client certificate from that CA. The handshake completes and the
// server sees the client's key on the expected curve.
func TestContract171_ECDSAMutualTLSHandshake(t *testing.T) {
	for _, tc := range []struct {
		curve string
		want  elliptic.Curve
	}{{"p384", elliptic.P384()}, {"p521", elliptic.P521()}} {
		t.Run(tc.curve, func(t *testing.T) {
			pki := newECDSAPKI(t, tc.want)
			caPEM := pki.caCertPEM
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(caPEM) {
				t.Fatal("CA fixture is not PEM")
			}
			serverCert, err := tls.X509KeyPair(pki.serverCertPEM, pki.serverKeyPEM)
			if err != nil {
				t.Fatalf("server identity: %v", err)
			}

			seen := make(chan string, 1)
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				name := ""
				if len(r.TLS.PeerCertificates) > 0 {
					if pub, ok := r.TLS.PeerCertificates[0].PublicKey.(*ecdsa.PublicKey); ok {
						name = pub.Curve.Params().Name
					}
				}
				seen <- name
				w.WriteHeader(http.StatusOK)
			}))
			srv.TLS = &tls.Config{
				MinVersion:   tls.VersionTLS13,
				Certificates: []tls.Certificate{serverCert},
				ClientAuth:   tls.RequireAndVerifyClientCert,
				ClientCAs:    pool,
			}
			srv.StartTLS()
			defer srv.Close()

			client, err := NewClient(srv.URL, "acme",
				WithCustomCA(caPEM),
				WithClientCertificate(pki.clientCertPEM, pki.clientKeyPEM),
			)
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}
			resp, err := client.doRequest(newTestRequest(t, http.MethodGet, srv.URL+"/", nil))
			if err != nil {
				t.Fatalf("mTLS request over a %s chain should succeed, got %v", tc.curve, err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("expected 200, got %d", resp.StatusCode)
			}
			if got := <-seen; got != tc.want.Params().Name {
				t.Fatalf("server saw a client key on %q, want %q", got, tc.want.Params().Name)
			}
		})
	}
}
