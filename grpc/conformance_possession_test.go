package grpc_test

import (
	"testing"

	axiam "github.com/ilpanich/axiam-go-sdk"
	axiamgrpc "github.com/ilpanich/axiam-go-sdk/grpc"
	"github.com/ilpanich/axiam-go-sdk/internal/conformance"
)

// The "possession" group through both VerifyPossession entry points
// (CONTRACT.md §10.3 rule 5).
func TestConformance_Possession(t *testing.T) {
	type members struct {
		X5t string `json:"x5t#S256"`
		Jkt string `json:"jkt"`
	}
	var group struct {
		Cases []struct {
			Name    string `json:"name"`
			Verdict *struct {
				Valid bool     `json:"valid"`
				Cnf   *members `json:"cnf"`
			} `json:"verdict"`
			Proofs members `json:"proofs"`
			Expect string  `json:"expect"`
		} `json:"cases"`
	}
	conformance.Group(t, "possession", &group)
	for _, tc := range group.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			if tc.Expect != "accept" && tc.Expect != "refuse" {
				t.Fatalf("unknown expectation %q", tc.Expect)
			}
			var validation axiamgrpc.TokenValidation // "no verdict" is the zero value
			if v := tc.Verdict; v != nil {
				validation.Valid = v.Valid
				if v.Cnf != nil {
					validation.Cnf = &axiam.Confirmation{X5tS256: v.Cnf.X5t, Jkt: v.Cnf.Jkt}
				}
			}
			introspection := axiamgrpc.TokenIntrospection{Active: validation.Valid, Cnf: validation.Cnf}
			proofs := axiam.PresentedProofs{CertificateThumbprint: tc.Proofs.X5t, DPoPThumbprint: tc.Proofs.Jkt}
			for name, err := range map[string]error{
				"TokenValidation":    validation.VerifyPossession(proofs),
				"TokenIntrospection": introspection.VerifyPossession(proofs),
			} {
				if (err == nil) != (tc.Expect == "accept") {
					t.Errorf("%s: expect %s, got %v", name, tc.Expect, err)
				}
			}
		})
	}
}
