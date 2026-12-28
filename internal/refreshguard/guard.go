// Package refreshguard implements the sync.Mutex single-flight refresh
// guard required by CONTRACT.md §9: exactly one in-flight
// POST /api/v1/auth/refresh call across any number of concurrent callers
// observing the same expired access token, with a double-check-after-lock
// pattern and no retry loop on failure (§9.3).
//
// This package lives at internal/refreshguard so it can be shared
// by the REST 401 path (client.go) and, later, a caller-supplied closure
// driving the gRPC interceptor's UNAUTHENTICATED path — both share exactly
// one in-flight refresh per session (D-05).
package refreshguard

import (
	"context"
	"fmt"
	"sync"
)

// Sensitive mirrors the root package's axiam.Sensitive type (a string that
// redacts itself from fmt/JSON output). It is redefined here — rather than
// imported from the module root — because the root package imports this
// package to build *Client, and Go forbids import cycles; this alias is
// documented as intentionally mirroring the root type's wire-level shape
// (a plain string at the type level) so the root package can freely
// convert between axiam.Sensitive and refreshguard.Sensitive at the call
// boundary without any lossy behavior.
type Sensitive string

// RefreshedTokens is the shape of a successful refresh outcome, decoupled
// from any particular transport response type so this package has no HTTP
// dependency of its own beyond what the caller-supplied doRefresh closure
// requires.
type RefreshedTokens struct {
	Access  Sensitive
	Refresh Sensitive
	Exp     int64
}

// Guard is the sync.Mutex single-flight refresh guard (§9). The zero value
// is ready to use.
type Guard struct {
	mu      sync.Mutex
	access  Sensitive
	refresh Sensitive
	exp     int64
	hasAny  bool
	// inflight is the one refresh on the wire, nil when there is none.
	inflight *flight
	// onJoin, set by tests only, runs when a caller joins a flight.
	onJoin func()
}

// flight is one shared refresh; access and err are written before done closes.
type flight struct {
	done   chan struct{}
	access Sensitive
	err    error
}

// RefreshIfNeeded performs at most one underlying refresh call across any
// number of concurrent callers that observed the same expired
// observedAccess token.
//
// The first caller starts the refresh and every caller that arrives while it
// is on the wire joins it: all receive that one call's outcome, success or
// failure (§9 rule 2), with no retry (§9.3). A caller arriving after it
// settled starts a new one (rule 6d). If the cached access token already
// differs from observedAccess it is returned without a call.
//
// The refresh runs detached from the callers' contexts (§9 rule 8): a caller
// whose ctx ends stops waiting and gets ctx.Err(), while the refresh goes on
// for the others. doRefresh is therefore handed a context that is never
// cancelled and must bound itself (the SDK's request timeout does).
func (g *Guard) RefreshIfNeeded(ctx context.Context, observedAccess string, doRefresh func(ctx context.Context) (RefreshedTokens, error)) (Sensitive, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	g.mu.Lock()
	if g.hasAny && string(g.access) != observedAccess {
		access := g.access
		g.mu.Unlock()
		return access, nil
	}
	f := g.inflight
	if f == nil {
		f = &flight{done: make(chan struct{})}
		g.inflight = f
		go g.run(context.WithoutCancel(ctx), f, doRefresh)
	} else if g.onJoin != nil {
		g.onJoin()
	}
	g.mu.Unlock()

	select {
	case <-f.done:
		return f.access, f.err
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

// run performs one flight and publishes its outcome before vacating the slot.
func (g *Guard) run(ctx context.Context, f *flight, doRefresh func(ctx context.Context) (RefreshedTokens, error)) {
	var tokens RefreshedTokens
	var err error
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("refresh panicked: %v", r)
		}
		g.mu.Lock()
		defer g.mu.Unlock()
		if err == nil {
			g.access = tokens.Access
			if tokens.Refresh != "" {
				g.refresh = tokens.Refresh
			}
			g.exp = tokens.Exp
			g.hasAny = true
			f.access = g.access
		}
		f.err = err
		g.inflight = nil
		close(f.done)
	}()
	tokens, err = doRefresh(ctx)
}

// CachedAccessToken is a non-blocking read of the most recently cached
// access token, used by the future gRPC interceptor (which must never
// synchronously acquire the refresh mutex on the hot RPC path — RESEARCH.md
// Pitfall 3 carried forward from the Rust reference). Returns ok=false if
// no token has been cached yet.
func (g *Guard) CachedAccessToken() (Sensitive, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.access, g.hasAny
}

// CachedRefreshToken is a non-blocking read of the most recently cached
// refresh token. Returns ok=false if no token has been cached yet.
func (g *Guard) CachedRefreshToken() (Sensitive, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.refresh, g.hasAny
}

// CachedExp is a non-blocking read of the most recently cached access token
// expiry (unix seconds). Returns ok=false if no token has been cached yet.
func (g *Guard) CachedExp() (int64, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.exp, g.hasAny
}

// Seed primes the guard's cache with an already-known token triple (used
// by the client after a successful Login/VerifyMfa, before any refresh has
// ever run, so a subsequent 401 sees the correct observedAccess baseline).
func (g *Guard) Seed(access, refresh Sensitive, exp int64) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.access = access
	if refresh != "" {
		g.refresh = refresh
	}
	g.exp = exp
	g.hasAny = true
}

// SetOnJoinForTest sets a function run, under the guard's lock, by each caller
// that joins a refresh in flight. For tests only.
func (g *Guard) SetOnJoinForTest(f func()) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.onJoin = f
}
