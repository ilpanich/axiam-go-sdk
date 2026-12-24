package axiam

import (
	"context"
	"testing"
)

// §10.1 "Time claims" (contract 1.75) covers a SET too.
func TestSsfReceiverTimeClaimRange(t *testing.T) {
	key := newSetKey(t)
	r, _ := newReceiver(t, newSsfServer(t, key))
	for _, nbf := range []any{-1, 253402300800, "1700000000", nil} {
		set := key.signSet(t, with(setClaims(), "nbf", nbf))
		if reason := refusalReason(t, r, set); reason != SetFailureInvalidRequest {
			t.Errorf("nbf=%v: reason %q", nbf, reason)
		}
	}
	event, err := r.VerifySet(context.Background(), key.signSet(t, with(setClaims(), "iat", float64(setIat)-0.5)))
	if err != nil || event.Iat != setIat {
		t.Errorf("a fractional iat is accepted and rounded up: %v %d", err, event.Iat)
	}
}
