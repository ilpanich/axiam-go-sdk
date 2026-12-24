package dpop

import (
	"testing"
	"time"
)

type recordingStore struct{ until time.Time }

func (s *recordingStore) Claim(_ string, expiresAt time.Time) bool {
	s.until = expiresAt
	return true
}

// A jti is kept past the last instant its proof would be accepted, iat+leeway included.
func TestJtiIsKeptPastTheLastAcceptedInstant(t *testing.T) {
	iat := time.Now().Unix()
	k := newKey(t)
	proof := signProof(t, k.priv, header(k, nil), claimsWith(map[string]any{"iat": iat}))
	store := &recordingStore{}
	if _, err := VerifyProof(proof, req(), store); err != nil {
		t.Fatalf("verify: %v", err)
	}
	if last := time.Unix(iat, 0).Add(IatLeeway); !store.until.After(last) {
		t.Fatalf("kept until %v, a proof is accepted up to %v", store.until, last)
	}
}
