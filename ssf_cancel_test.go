package axiam

import (
	"context"
	"net/http"
	"testing"
	"time"
)

// CONTRACT §32.7, "Cancellation": a caller that cancels verify_set is not a
// failed fetch, and the fetch others wait for goes on (F-11).

// abortedPushes verifies set n times under a context that ends during the key
// fetch.
func abortedPushes(r *SsfReceiver, set string, n int) {
	done := make(chan struct{})
	for range n {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
			defer cancel()
			_, _ = r.VerifySet(ctx, set)
			done <- struct{}{}
		}()
	}
	for range n {
		<-done
	}
}

func TestSsfReceiver_AbortedPushesDoNotStopTheKeyFetch(t *testing.T) {
	key := newSetKey(t)
	for _, cache := range []string{"empty", "expired", "valid"} {
		t.Run(cache, func(t *testing.T) {
			other := newSetKey(t)
			other.kid = "other"
			s := newSsfServer(t, key)
			slow := s.Config.Handler
			s.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				time.Sleep(150 * time.Millisecond)
				slow.ServeHTTP(w, r)
			})
			receiver, _ := newReceiver(t, s)
			clock := time.Now()
			receiver.now = func() time.Time { return clock }
			unknown := other.signSet(t, setClaims())
			switch cache {
			case "expired":
				_, _ = receiver.VerifySet(context.Background(), unknown)
				clock = clock.Add(ssfJWKSMaxAge + time.Second)
			case "valid":
				if _, err := receiver.VerifySet(context.Background(), key.signSet(t, with(setClaims(), "jti", "first"))); err != nil {
					t.Fatalf("VerifySet: %v", err)
				}
			}
			before := s.jwksHits.Load()
			aborted := key.signSet(t, setClaims())
			if cache == "valid" {
				aborted = unknown // an unknown kid makes the refetch
			}
			abortedPushes(receiver, aborted, 10)
			genuine := key.signSet(t, with(setClaims(), "jti", "genuine"))
			if _, err := receiver.VerifySet(context.Background(), genuine); err != nil {
				t.Fatalf("the genuine SET after the aborted pushes: %v", err)
			}
			time.Sleep(200 * time.Millisecond)
			if got := s.jwksHits.Load() - before; got != 1 {
				t.Errorf("fetches = %d, want 1", got)
			}
		})
	}
}
