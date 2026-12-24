package refreshguard

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
)

// held runs a leader whose doRefresh stays on the wire until release is
// closed, then joins one waiter. No sleeps: join is signalled by the guard.
func held(t *testing.T, result error, leaderCtx, waiterCtx context.Context) (g *Guard, calls *int64, release chan struct{}, leader, waiter chan error) {
	t.Helper()
	g, calls = &Guard{}, new(int64)
	arrived, joined := make(chan struct{}), make(chan struct{}, 1)
	release = make(chan struct{})
	g.onJoin = func() { joined <- struct{}{} }
	do := func(ctx context.Context) (RefreshedTokens, error) {
		if atomic.AddInt64(calls, 1) == 1 {
			close(arrived)
			<-release
		}
		if ctx.Err() != nil {
			return RefreshedTokens{}, ctx.Err()
		}
		return RefreshedTokens{Access: "new"}, result
	}
	leader, waiter = make(chan error, 1), make(chan error, 1)
	go func() { _, err := g.RefreshIfNeeded(leaderCtx, "old", do); leader <- err }()
	<-arrived
	go func() { _, err := g.RefreshIfNeeded(waiterCtx, "old", do); waiter <- err }()
	<-joined
	return
}

func TestWaiterSharesAFailure(t *testing.T) {
	boom := errors.New("boom")
	_, calls, release, leader, waiter := held(t, boom, context.Background(), context.Background())
	close(release)
	if e1, e2 := <-leader, <-waiter; !errors.Is(e1, boom) || !errors.Is(e2, boom) {
		t.Fatalf("leader %v, waiter %v", e1, e2)
	}
	if n := atomic.LoadInt64(calls); n != 1 {
		t.Fatalf("%d wire calls", n)
	}
}

func TestCancelledCallerDoesNotDecideTheOutcome(t *testing.T) {
	for _, cancelLeader := range []bool{true, false} {
		ctx, cancel := context.WithCancel(context.Background())
		lctx, wctx := context.Background(), context.Background()
		if cancelLeader {
			lctx = ctx
		} else {
			wctx = ctx
		}
		g, calls, release, leader, waiter := held(t, nil, lctx, wctx)
		cancel()
		cancelled, other := leader, waiter
		if !cancelLeader {
			cancelled, other = waiter, leader
		}
		if err := <-cancelled; !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled caller got %v", err)
		}
		close(release)
		if err := <-other; err != nil {
			t.Fatalf("other caller got %v", err)
		}
		if n := atomic.LoadInt64(calls); n != 1 {
			t.Fatalf("%d wire calls", n)
		}
		if _, err := g.RefreshIfNeeded(context.Background(), "new", func(context.Context) (RefreshedTokens, error) {
			return RefreshedTokens{Access: "newer"}, nil
		}); err != nil {
			t.Fatal(err)
		}
	}
}
