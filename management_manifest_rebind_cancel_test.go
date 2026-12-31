package axiam

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// applyRebind binds alice to editor, then applies the same manifest with
// inherit flipped under a context that hook may cancel. writes counts the role
// writes of one method seen before this one. It returns the fake, the client
// and the context.
func applyRebind(t *testing.T,
	hook func(base http.RoundTripper, r *http.Request, seen int, cancel func()) (*http.Response, error),
) (*faketenant, context.Context, ApplyReport) {
	t.Helper()
	f := newFaketenant()
	f.seedRole("editor", false)
	f.seedUser("alice")
	_, c := f.server(t)

	m, err := NewManifest().Resource("docs", "documents", "collection").Build()
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	m.Roles = []RoleSpec{{Key: "editor", Name: "editor", Description: "editor"}}
	m.Users = []UserSpec{{Key: "alice", Username: "alice", Email: "alice@example.test",
		Roles: []RoleBinding{ScopedRole("editor", "docs")}}}
	if _, err := c.Manifest().Apply(context.Background(), m); err != nil {
		t.Fatalf("apply (initial bind): %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	base := c.httpc.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	seen := map[string]int{}
	c.httpc.Timeout = 2 * time.Second
	c.httpc.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodGet || !strings.HasPrefix(r.URL.Path, "/api/v1/roles/") {
			return base.RoundTrip(r)
		}
		n := seen[r.Method]
		seen[r.Method]++
		return hook(base, r, n, cancel)
	})

	m.Users[0].Roles = []RoleBinding{NonInheritedRole("editor", "docs")}
	report, err := c.Manifest().Apply(ctx, m)
	if err != nil {
		t.Fatalf("apply (rebind): %v", err)
	}
	return f, ctx, report
}

// assertPreviousBinding fails unless the previous (inherited) binding, and only
// it, is held, and the caller's context was cancelled.
func assertPreviousBinding(t *testing.T, f *faketenant, ctx context.Context) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	held := f.userBindings[f.roles[0].ID]
	if len(held) != 1 || !held[0].inherit {
		t.Fatalf("expected the previous binding to be held, got %+v", held)
	}
	if ctx.Err() == nil {
		t.Fatal("the hook did not cancel")
	}
}

func TestRebindCancelledWhileTheUnassignIsInFlightRestores(t *testing.T) {
	f, ctx, _ := applyRebind(t, func(base http.RoundTripper, r *http.Request, _ int, cancel func()) (*http.Response, error) {
		if r.Method != http.MethodDelete {
			return base.RoundTrip(r)
		}
		res, err := base.RoundTrip(r) // the server carries it out
		if err != nil {
			return nil, err
		}
		_ = res.Body.Close()
		cancel()
		return nil, r.Context().Err()
	})
	assertPreviousBinding(t, f, ctx)
}

func TestRebindCancelledAfterTheRemovalRestores(t *testing.T) {
	f, ctx, report := applyRebind(t, func(base http.RoundTripper, r *http.Request, seen int, cancel func()) (*http.Response, error) {
		if r.Method == http.MethodPost && seen == 0 {
			cancel()
			return nil, r.Context().Err() // the new assignment never reaches the server
		}
		return base.RoundTrip(r)
	})
	assertPreviousBinding(t, f, ctx)
	failure, ok := report.Failure()
	if !ok || !strings.Contains(failure.Message, context.Canceled.Error()) {
		t.Fatalf("expected the cancellation to be reported, got %+v", failure)
	}
}

func TestRebindCancelledWhileTheRestoreRunsStillRestores(t *testing.T) {
	f, ctx, _ := applyRebind(t, func(base http.RoundTripper, r *http.Request, seen int, cancel func()) (*http.Response, error) {
		switch {
		case r.Method == http.MethodPost && seen == 0:
			return &http.Response{StatusCode: http.StatusInternalServerError, Header: http.Header{},
				Body: http.NoBody, Request: r}, nil
		case r.Method == http.MethodPost:
			cancel()
		}
		return base.RoundTrip(r)
	})
	assertPreviousBinding(t, f, ctx)
}

func TestRebindRestoreThatNeverAnswersIsGivenUp(t *testing.T) {
	_, _, report := applyRebind(t, func(base http.RoundTripper, r *http.Request, seen int, cancel func()) (*http.Response, error) {
		switch {
		case r.Method == http.MethodPost && seen == 0:
			cancel()
			return nil, r.Context().Err()
		case r.Method == http.MethodPost:
			select {
			case <-r.Context().Done():
				return nil, r.Context().Err()
			case <-time.After(20 * time.Second):
				t.Error("the restore was not given up")
				return nil, context.DeadlineExceeded
			}
		}
		return base.RoundTrip(r)
	})
	for _, s := range report.Steps {
		if s.Outcome.Status == StatusRestoreFailed {
			return
		}
	}
	t.Fatalf("expected a failed restore, got %+v", report.Steps)
}
