package amqp

import (
	"testing"
	"time"
)

// A nonce is still held at the last instant its message would be accepted: seen first
// at issued_at-skew, presented again at issued_at+skew.
func TestNonceIsKeptThroughTheLastAcceptedInstant(t *testing.T) {
	issued := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	guard := newReplayGuard(time.Minute)
	meta := replayMeta{KeyVersion: minKeyVersion, IssuedAt: issued.Format(time.RFC3339), Nonce: "n-1"}

	guard.now = func() time.Time { return issued.Add(-time.Minute) }
	if err := guard.check(meta); err != nil {
		t.Fatalf("first delivery: %v", err)
	}
	guard.now = func() time.Time { return issued.Add(time.Minute) }
	if err := guard.check(meta); err == nil {
		t.Fatal("the same message was accepted again at the boundary")
	}

	if !guard.claimReactorNonce("n-2", issued.Add(-time.Minute)) {
		t.Fatal("first reactor claim refused")
	}
	if guard.claimReactorNonce("n-2", issued.Add(time.Minute)) {
		t.Fatal("the reactor nonce was forgotten at the boundary")
	}
}
