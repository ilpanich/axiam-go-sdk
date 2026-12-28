// Package sendmark carries, from a transport that may repeat a request to the
// Client that refreshes for it, the moment that request was first sent
// (CONTRACT.md §9 rule 8). It imports nothing of the SDK.
package sendmark

import (
	"context"
	"sync/atomic"
)

var clock atomic.Uint64

// Tick advances the process-wide logical clock and returns the new value.
func Tick() uint64 { return clock.Add(1) }

// Mark is taken before the first send.
type Mark struct {
	// SentAt is the clock when the request was first sent.
	SentAt uint64
	// Still, set by the refresh, reports whether the session is unchanged.
	Still func() error
}

type key struct{}

// With returns ctx carrying a new Mark stamped now.
func With(ctx context.Context) (context.Context, *Mark) {
	m := &Mark{SentAt: Tick()}
	return context.WithValue(ctx, key{}, m), m
}

// From returns the Mark ctx carries, if any.
func From(ctx context.Context) (*Mark, bool) {
	m, ok := ctx.Value(key{}).(*Mark)
	return m, ok
}
