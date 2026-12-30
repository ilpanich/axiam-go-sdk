package axiam

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
)

// CONTRACT.md §27.6.1 and §27.9 (contract 1.76): a rebind whose caller is
// cancelled, for each subject kind. The server holds the request; nothing here
// sleeps.

// rebindCase is one subject, bound to "editor" at "docs" with a tenant_scope,
// and the manifest that flips that binding's inherit.
type rebindCase struct {
	f     *faketenant
	c     *Client
	m     *ManagementManifest
	role  uuid.UUID
	scope uuid.UUID
	rows  map[uuid.UUID][]bindingRecord
}

var rebindSubjects = []string{"user", "group", "service account"}

func newRebindCase(t *testing.T, subject string) *rebindCase {
	t.Helper()
	f := newFaketenant()
	role := f.seedRole("editor", false)
	f.seedUser("alice")
	f.seedGroup("ops")
	_, c := f.server(t)

	m, err := NewManifest().Resource("docs", "documents", "collection").Build()
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	m.Roles = []RoleSpec{{Key: "editor", Name: "editor", Description: "editor"}}
	bindings := []RoleBinding{ScopedRole("editor", "docs")}
	rc := &rebindCase{f: f, c: c, role: role.ID, scope: uuid.New()}
	switch subject {
	case "user":
		m.Users = []UserSpec{{Key: "alice", Username: "alice", Email: "alice@example.test", Roles: bindings}}
		rc.rows = f.userBindings
	case "group":
		m.Groups = []GroupSpec{{Key: "ops", Name: "ops", Description: "ops", Roles: bindings}}
		rc.rows = f.groupBindings
	default:
		m.ServiceAccounts = []ServiceAccountSpec{{Key: "ci", Name: "ci", Roles: bindings}}
		rc.rows = f.accountBindings
	}
	rc.m = &m
	if _, err := c.Manifest().Apply(context.Background(), m); err != nil {
		t.Fatalf("apply (initial bind): %v", err)
	}
	f.mu.Lock()
	rc.rows[rc.role][0].tenantScope = []uuid.UUID{rc.scope}
	f.mu.Unlock()
	flipped := []RoleBinding{NonInheritedRole("editor", "docs")}
	switch subject {
	case "user":
		m.Users[0].Roles = flipped
	case "group":
		m.Groups[0].Roles = flipped
	default:
		m.ServiceAccounts[0].Roles = flipped
	}
	return rc
}

// roleWrite reports whether r is an assignment or an unassignment.
func roleWrite(r *http.Request) bool {
	return r.Method != http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/v1/roles/")
}

// writeLog counts the role writes of each method that reached the server.
type writeLog struct {
	mu   sync.Mutex
	seen map[string]int
}

func (l *writeLog) next(method string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.seen == nil {
		l.seen = map[string]int{}
	}
	n := l.seen[method]
	l.seen[method]++
	return n
}

func (l *writeLog) count(method string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.seen[method]
}

func (rc *rebindCase) intercept(hook func(w http.ResponseWriter, r *http.Request, next http.Handler)) {
	rc.f.intercept.Store(&hook)
}

// holdUntil keeps a request unanswered until the client gives it up or the
// test releases it. The body is read first: the server notices a closed
// connection only then.
func holdUntil(r *http.Request, release <-chan struct{}) {
	body, _ := io.ReadAll(r.Body)
	r.Body = io.NopCloser(strings.NewReader(string(body)))
	select {
	case <-r.Context().Done():
	case <-release:
	}
}

// apply runs the manifest under ctx.
func (rc *rebindCase) apply(t *testing.T, ctx context.Context) ApplyReport {
	t.Helper()
	report, err := rc.c.Manifest().Apply(ctx, *rc.m)
	if err != nil {
		t.Fatalf("apply (rebind): %v", err)
	}
	return report
}

// assertPrevious fails unless the previous binding, with its resource, inherit
// and tenant_scope, and only it, is held.
func (rc *rebindCase) assertPrevious(t *testing.T) {
	t.Helper()
	rc.f.mu.Lock()
	defer rc.f.mu.Unlock()
	held := rc.rows[rc.role]
	if len(held) != 1 || !held[0].inherit || held[0].resourceID == nil ||
		len(held[0].tenantScope) != 1 || held[0].tenantScope[0] != rc.scope {
		t.Fatalf("expected the previous binding to be held, got %+v", held)
	}
}

func restoreStep(report ApplyReport) (AppliedStep, bool) {
	for _, s := range report.Steps {
		if s.Outcome.Status == StatusRestored || s.Outcome.Status == StatusRestoreFailed {
			return s, true
		}
	}
	return AppliedStep{}, false
}

func TestRebindCancelledWhileTheAssignIsHeld(t *testing.T) {
	for _, subject := range rebindSubjects {
		t.Run(subject, func(t *testing.T) {
			rc := newRebindCase(t, subject)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var log writeLog
			release := make(chan struct{})
			rc.intercept(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
				if roleWrite(r) && log.next(r.Method) == 0 && r.Method == http.MethodPost {
					cancel()
					holdUntil(r, release)
					return // never carried out
				}
				next.ServeHTTP(w, r)
			})
			report := rc.apply(t, ctx)
			close(release)
			rc.assertPrevious(t)
			failure, ok := report.Failure()
			if !ok || !strings.Contains(failure.Message, context.Canceled.Error()) {
				t.Fatalf("expected the cancellation to be reported, got %+v", failure)
			}
		})
	}
}

// The caller gives up while the unassign is held: nothing else is sent until
// it is answered, and then the previous binding is put back.
func TestRebindCancelledWhileTheUnassignIsHeld(t *testing.T) {
	for _, subject := range rebindSubjects {
		t.Run(subject, func(t *testing.T) {
			rc := newRebindCase(t, subject)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var log writeLog
			var held atomic.Bool
			other := make(chan string, 16)
			rc.intercept(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
				if roleWrite(r) {
					log.next(r.Method)
				}
				switch {
				case roleWrite(r) && r.Method == http.MethodDelete:
					held.Store(true)
					cancel()
					select {
					case sent := <-other:
						t.Errorf("sent while the unassign was unanswered: %s", sent)
					case <-time.After(300 * time.Millisecond):
					}
					held.Store(false)
				case held.Load():
					other <- r.Method + " " + r.URL.Path
				}
				next.ServeHTTP(w, r)
			})
			report := rc.apply(t, ctx)
			rc.assertPrevious(t)
			if n := log.count(http.MethodPost); n != 1 {
				t.Fatalf("expected one restore, got %d assignments", n)
			}
			if step, ok := restoreStep(report); ok && step.Outcome.Status == StatusRestoreFailed {
				t.Fatalf("expected no failed restore, got %+v", step)
			}
		})
	}
}

// No answer within the request deadline: the restore is attempted without
// knowing. "Already assigned" to it says nothing about what follows, so it is
// reported.
func TestRebindRestoreAfterAnUnassignPastItsDeadline(t *testing.T) {
	for _, carriedOut := range []bool{true, false} {
		t.Run(fmt.Sprintf("carried out %v", carriedOut), func(t *testing.T) {
			rc := newRebindCase(t, "user")
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			rc.c.httpc.Timeout = 300 * time.Millisecond
			release := make(chan struct{})
			t.Cleanup(func() { close(release) })
			rc.intercept(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
				if !roleWrite(r) || r.Method != http.MethodDelete {
					next.ServeHTTP(w, r)
					return
				}
				if carriedOut {
					next.ServeHTTP(httptest.NewRecorder(), r)
				}
				cancel()
				holdUntil(r, release)
			})
			report := rc.apply(t, ctx)
			rc.assertPrevious(t)
			step, ok := restoreStep(report)
			failed := ok && step.Outcome.Status == StatusRestoreFailed
			if carriedOut && failed {
				t.Fatalf("expected the restore to succeed, got %+v", step)
			}
			if !carriedOut && (!failed || !strings.Contains(step.Outcome.Message, "not known")) {
				t.Fatalf("expected the refused restore to be reported, got %+v", report.Steps)
			}
		})
	}
}

func TestRebindRestoreAfterAnUnansweredUnassignThatFailsIsReported(t *testing.T) {
	rc := newRebindCase(t, "user")
	rc.c.httpc.Timeout = 300 * time.Millisecond // the request deadline
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	release := make(chan struct{})
	rc.intercept(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
		switch {
		case roleWrite(r) && r.Method == http.MethodDelete:
			next.ServeHTTP(httptest.NewRecorder(), r)
			cancel()
			holdUntil(r, release)
		case roleWrite(r):
			w.WriteHeader(http.StatusInternalServerError)
		default:
			next.ServeHTTP(w, r)
		}
	})
	report := rc.apply(t, ctx)
	close(release)
	step, ok := restoreStep(report)
	if !ok || step.Outcome.Status != StatusRestoreFailed || step.Outcome.Message == "" {
		t.Fatalf("expected a failed restore, got %+v", report.Steps)
	}
	failure, ok := report.Failure()
	if !ok || failure.Message == step.Outcome.Message {
		t.Fatalf("expected both errors, each in its own place, got %+v", report.Steps)
	}
}

// A definite refusal of the unassign removed nothing: nothing is restored,
// cancelled or not.
func TestRebindCancelledAfterARefusedUnassignRestoresNothing(t *testing.T) {
	for _, status := range []int{
		http.StatusBadRequest, http.StatusForbidden, http.StatusConflict, http.StatusTooManyRequests,
	} {
		rc := newRebindCase(t, "user")
		ctx, cancel := context.WithCancel(context.Background())
		var log writeLog
		rc.intercept(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
			if !roleWrite(r) {
				next.ServeHTTP(w, r)
				return
			}
			log.next(r.Method)
			if r.Method == http.MethodDelete {
				w.WriteHeader(status)
				return
			}
			next.ServeHTTP(w, r)
		})
		base := rc.c.httpc.Transport
		rc.c.httpc.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
			res, err := base.RoundTrip(r)
			if err == nil && roleWrite(r) && r.Method == http.MethodDelete {
				cancel() // the caller stops once the refusal has arrived
			}
			return res, err
		})
		rc.apply(t, ctx)
		cancel()
		if n := log.count(http.MethodPost); n != 0 {
			t.Errorf("%d: a refused unassign was followed by %d assignments", status, n)
		}
		rc.assertPrevious(t)
	}
}

func TestRebindWithACancelledCallerSendsNothing(t *testing.T) {
	rc := newRebindCase(t, "user")
	var log writeLog
	rc.intercept(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
		if roleWrite(r) {
			log.next(r.Method)
		}
		next.ServeHTTP(w, r)
	})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res := newResolved()
	err := rc.c.Manifest().runBinding(ctx, stepBindRoleToUser, bindingChange{
		roleKey: "editor", subjectKey: "alice", previous: &bindingInfo{inherit: true},
	}, res)
	if !errors.Is(err, context.Canceled) || log.count(http.MethodDelete)+log.count(http.MethodPost) != 0 {
		t.Fatalf("err = %v, writes = %v", err, log.seen)
	}
}

// A sign-in as somebody else, or a logout, ends the pair: what is left of it
// is refused locally and not sent under the new session.
func TestRebindIsNotFinishedUnderAnotherSession(t *testing.T) {
	ends := map[string]func(*Client) error{
		"sign-in": func(c *Client) error {
			_, err := c.Login(context.Background(), "other@example.test", uuid.NewString())
			return err
		},
		"close": func(c *Client) error { return c.Close() },
	}
	for name, end := range ends {
		for _, held := range []string{http.MethodDelete, http.MethodPost} {
			t.Run(name+" while "+held+" is held", func(t *testing.T) {
				rc := newRebindCase(t, "user")
				var log writeLog
				rc.intercept(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
					if !roleWrite(r) {
						next.ServeHTTP(w, r)
						return
					}
					log.next(r.Method)
					if r.Method != held || log.count(r.Method) != 1 {
						next.ServeHTTP(w, r)
						return
					}
					if err := end(rc.c); err != nil {
						t.Errorf("%s: %v", name, err)
					}
					if held == http.MethodDelete {
						next.ServeHTTP(w, r)
						return
					}
					w.WriteHeader(http.StatusInternalServerError)
				})
				rc.apply(t, context.Background())
				want := 0
				if held == http.MethodPost {
					want = 1 // the assignment that was held, and no restore
				}
				if n := log.count(http.MethodPost); n != want {
					t.Fatalf("assignments sent = %d, want %d", n, want)
				}
			})
		}
	}
}

func TestRebindRestoreTheServerNeverAnswersIsGivenUp(t *testing.T) {
	for _, subject := range rebindSubjects {
		t.Run(subject, func(t *testing.T) {
			rc := newRebindCase(t, subject)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			rc.c.httpc.Timeout = 300 * time.Millisecond // the request deadline
			release := make(chan struct{})
			t.Cleanup(func() { close(release) })
			rc.intercept(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
				if roleWrite(r) && r.Method == http.MethodPost {
					cancel()
					holdUntil(r, release)
					return
				}
				next.ServeHTTP(w, r)
			})
			report := rc.apply(t, ctx)
			step, ok := restoreStep(report)
			if !ok || step.Outcome.Status != StatusRestoreFailed {
				t.Fatalf("expected a failed restore, got %+v", report.Steps)
			}
		})
	}
}

// Which failures of a write leave its outcome unknown.
func TestOutcomeUnknown(t *testing.T) {
	closed := &Client{session: &clientSession{}}
	closed.session.closed.Store(true)
	answered := func(status int) error {
		return &NetworkError{status: status, Message: "answer"}
	}
	for name, tc := range map[string]struct {
		err  error
		want bool
	}{
		"no answer":          {newNetworkError("request failed", nil, context.Canceled), true},
		"408":                {answered(http.StatusRequestTimeout), true},
		"500":                {answered(http.StatusInternalServerError), true},
		"unreadable success": {answered(http.StatusNoContent), true},
		"429":                {answered(http.StatusTooManyRequests), false},
		"closed client":      {closed.ensureOpen(), false},
		"refused redirect":   {newNetworkError("answered 302", nil, nil), false},
		"forbidden":          {&AuthzError{}, false},
	} {
		if got := outcomeUnknown(tc.err); got != tc.want {
			t.Errorf("%s: outcomeUnknown = %v, want %v", name, got, tc.want)
		}
	}
}

// close() while the unassign is unanswered, and the caller gives up: nothing
// further is sent, and the report says the restore was not made.
func TestRebindClosedDuringAHeldUnassignSendsNothingMore(t *testing.T) {
	rc := newRebindCase(t, "user")
	rc.c.httpc.Timeout = 300 * time.Millisecond // the request deadline
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	release := make(chan struct{})
	defer close(release)
	var log writeLog
	rc.intercept(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
		if !roleWrite(r) {
			next.ServeHTTP(w, r)
			return
		}
		log.next(r.Method)
		if err := rc.c.Close(); err != nil {
			t.Errorf("close: %v", err)
		}
		cancel()
		holdUntil(r, release)
	})
	report := rc.apply(t, ctx)
	if n := log.count(http.MethodPost); n != 0 {
		t.Errorf("a closed client sent %d assignments", n)
	}
	if step, ok := restoreStep(report); !ok || step.Outcome.Status != StatusRestoreFailed {
		t.Errorf("expected the unmade restore to be reported, got %+v", step)
	}
}
