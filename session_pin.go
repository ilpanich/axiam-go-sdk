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

// pinTo is pinSession for a request that carries an id taken from the session
// of generation: nothing is sent once that session is gone (CONTRACT.md §27.4
// rule 3). A nil generation, an id the caller or the configuration named, pins
// nothing. It also makes the check of checkPin.
func (c *Client) pinTo(ctx context.Context, generation *uint64) (context.Context, error) {
	if generation != nil {
		ctx = pinSession(ctx)
		if err := checkPinUnder(ctx, *generation); err != nil {
			return ctx, err
		}
	}
	return ctx, c.checkPin(ctx)
}

// readSession runs read and returns the generation of the session it read.
func (c *Client) readSession(read func()) *uint64 {
	c.session.credMu.Lock()
	defer c.session.credMu.Unlock()
	read()
	generation := c.session.credEpoch
	return &generation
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
