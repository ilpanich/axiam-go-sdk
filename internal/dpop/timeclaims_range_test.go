package dpop

import (
	"errors"
	"testing"
	"time"
)

// §10.1 "Time claims" (contract 1.75) covers a proof too.
func TestVerifyProofTimeClaimRange(t *testing.T) {
	k := newKey(t)
	for name, override := range map[string]map[string]any{
		"negative nbf":  {"nbf": -1},
		"exp past 9999": {"exp": 253402300800},
		"huge exp":      {"exp": 1e300},
		"string nbf":    {"nbf": "1"},
		"string iat":    {"iat": "1700000000"},
		"huge iat":      {"iat": 1e300},
	} {
		proof := signProof(t, k.priv, header(k, nil), claimsWith(override))
		if _, err := VerifyProof(proof, req(), NewInMemoryJtiStore()); !errors.Is(err, ErrMalformedProof) {
			t.Errorf("%s: want ErrMalformedProof, got %v", name, err)
		}
	}
	proof := signProof(t, k.priv, header(k, nil), claimsWith(map[string]any{"iat": float64(time.Now().Unix()) - 0.5}))
	if _, err := VerifyProof(proof, req(), NewInMemoryJtiStore()); err != nil {
		t.Errorf("a fractional iat is accepted: %v", err)
	}
}
