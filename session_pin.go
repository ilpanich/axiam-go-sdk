package axiam

import (
	"context"
	"sync"
)

// sessionPin holds an operation of several requests (auto-paging, manifest plan
// and apply, a poll loop) to the session of its first one (CONTRACT.md §9
// rule 10).
type sessionPin struct {
	mu         sync.Mutex
	set        bool
	generation uint64
}

type sessionPinKey struct{}

// pinSession returns ctx carrying a pin, the one it already has if any.
func pinSession(ctx context.Context) context.Context {
	if _, ok := ctx.Value(sessionPinKey{}).(*sessionPin); ok {
		return ctx
	}
	return context.WithValue(ctx, sessionPinKey{}, &sessionPin{})
}

// checkPin fails once the session is no longer the one ctx's operation began
// under. The first check fixes it. send checks again, together with binding the
// request to its session.
func (c *Client) checkPin(ctx context.Context) error {
	return checkPinUnder(ctx, c.SessionGeneration())
}

func checkPinUnder(ctx context.Context, current uint64) error {
	pin, ok := ctx.Value(sessionPinKey{}).(*sessionPin)
	if !ok {
		return nil
	}
	pin.mu.Lock()
	defer pin.mu.Unlock()
	if !pin.set {
		pin.set, pin.generation = true, current
	}
	if pin.generation != current {
		return errSessionChanged()
	}
	return nil
}
