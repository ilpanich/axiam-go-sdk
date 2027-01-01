package axiam_test

import (
	"context"
	"testing"

	axiam "github.com/ilpanich/axiam-go-sdk"
	axiamgrpc "github.com/ilpanich/axiam-go-sdk/grpc"
	"github.com/ilpanich/axiam-go-sdk/internal/conformance"
)

// The "url_policy" group against every public option that takes an address:
// the base URL, the JWKS verifier, the revocation feed, the SSF receiver and
// the gRPC target (CONTRACT.md §6).
func TestConformance_URLPolicy(t *testing.T) {
	var group struct {
		Cases []struct {
			URL        string `json:"url"`
			SchemeLess bool   `json:"scheme_less"`
			Expect     string `json:"expect"`
		} `json:"cases"`
	}
	conformance.Group(t, "url_policy", &group)
	client, err := axiam.NewClient("https://iam.example.test", "acme")
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer func() { _ = client.Close() }()
	creds, err := axiamgrpc.NewTLSCredentials(nil, nil, nil)
	if err != nil {
		t.Fatalf("NewTLSCredentials: %v", err)
	}
	options := map[string]func(string) error{
		"NewClient": func(u string) error { _, err := axiam.NewClient(u, "acme"); return err },
		"NewJWKSVerifier": func(u string) error {
			_, err := axiam.NewJWKSVerifier(context.Background(), u, nil)
			return err
		},
		"NewRevocationFeed": func(u string) error { _, err := axiam.NewRevocationFeed(nil, u); return err },
		"SsfReceiverConfig.JWKSURI": func(u string) error {
			_, err := axiam.NewSsfReceiver(client, axiam.SsfReceiverConfig{
				Issuer: "https://iam.example.test", Audience: "a", JWKSURI: u,
			})
			return err
		},
	}
	for _, tc := range group.Cases {
		if tc.Expect != "accept" && tc.Expect != "refuse" {
			t.Fatalf("%q: unknown expectation %q", tc.URL, tc.Expect)
		}
		// A value without a scheme is no URL. As a gRPC target it is opened
		// with TLS (the credentials here) or refused, so both are right.
		if !tc.SchemeLess {
			conn, err := axiamgrpc.NewGRPCClient(tc.URL, creds, nil)
			if err == nil {
				_ = conn.Close()
			}
			if (err == nil) != (tc.Expect == "accept") {
				t.Errorf("NewGRPCClient(%q): expect %s, got %v", tc.URL, tc.Expect, err)
			}
		}
		for name, build := range options {
			// An empty JWKSURI means "not configured".
			if name == "SsfReceiverConfig.JWKSURI" && tc.URL == "" {
				continue
			}
			if err := build(tc.URL); (err == nil) != (tc.Expect == "accept") {
				t.Errorf("%s(%q): expect %s, got %v", name, tc.URL, tc.Expect, err)
			}
		}
	}
}
