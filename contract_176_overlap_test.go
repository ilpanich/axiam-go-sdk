package axiam

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// CONTRACT.md §27.6.1, "Two runs on one client": a second plan or apply waits
// for the first, so it never reads the gap between unassign and assign.
func TestASecondRunWaitsForTheRebindOfTheFirst(t *testing.T) {
	rc := newRebindCase(t, "user")
	release := make(chan struct{})
	gap := make(chan struct{})
	var held atomic.Bool
	var other atomic.Int32
	rc.intercept(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
		if roleWrite(r) && r.Method == http.MethodDelete && held.CompareAndSwap(false, true) {
			carried := httptest.NewRecorder()
			next.ServeHTTP(carried, r) // the binding is gone, the answer is not out
			close(gap)
			<-release
			held.Store(false)
			w.WriteHeader(carried.Code)
			return
		}
		if held.Load() {
			other.Add(1)
		}
		next.ServeHTTP(w, r)
	})

	first := make(chan error, 1)
	go func() {
		_, err := rc.c.Manifest().Apply(context.Background(), *rc.m)
		first <- err
	}()
	<-gap

	// The wait ends with the caller's context, having sent nothing.
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := rc.c.Manifest().Plan(ctx, *rc.m); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("plan while another run holds the gap: %v", err)
	}

	second := make(chan error, 1)
	go func() {
		_, err := rc.c.Manifest().Apply(context.Background(), *rc.m)
		second <- err
	}()
	select {
	case err := <-second:
		t.Errorf("the second apply did not wait: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	close(release)
	for _, done := range []chan error{first, second} {
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("apply: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("an apply did not return")
		}
	}
	if n := other.Load(); n != 0 {
		t.Errorf("%d requests were sent inside the gap", n)
	}
	// Released on every path: a refused manifest and the run after it.
	if _, err := rc.c.Manifest().Plan(context.Background(), *rc.m); err != nil {
		t.Fatalf("plan after both: %v", err)
	}
	rc.f.mu.Lock()
	defer rc.f.mu.Unlock()
	for _, row := range rc.rows[rc.role] {
		if len(row.tenantScope) != 1 || row.tenantScope[0] != rc.scope {
			t.Fatalf("the binding lost its tenant_scope: %+v", row)
		}
	}
	if len(rc.rows[rc.role]) != 1 {
		t.Fatalf("bindings = %+v", rc.rows[rc.role])
	}
}
