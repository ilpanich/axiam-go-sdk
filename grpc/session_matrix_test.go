package grpc_test

// The session test matrix over gRPC (CONTRACT.md §9). The transport takes the
// application's interceptor and RefreshFunc; with Client.Refresh as that
// function, the rows below are those that can occur on it. Row 4 is in
// replay_test.go; rows 2, 6, 8 to 14 and 17 have no gRPC request of their own.

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	grpclib "google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	axiam "github.com/ilpanich/axiam-go-sdk"
	axiamgrpc "github.com/ilpanich/axiam-go-sdk/grpc"
)

const matrixOrg = "44444444-4444-4444-4444-444444444444"

// restServer signs in, refreshes and logs out, counting the refreshes.
type restServer struct {
	mu        sync.Mutex
	issued    int
	refreshes int
	refused   bool          // refresh answers 401
	hold      chan struct{} // when set, a refresh waits for it
	arrived   chan struct{}
}

func (s *restServer) token() string {
	s.issued++
	claims := `{"org_id":"` + matrixOrg + `","tenant_id":"22222222-2222-2222-2222-222222222222","exp":9999999999,"jti":"33333333-3333-3333-3333-333333333333","n":` + strconv.Itoa(s.issued) + `}`
	return "e30." + base64.RawURLEncoding.EncodeToString([]byte(claims)) + ".c2ln"
}

func (s *restServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/api/v1/auth/refresh" {
		s.mu.Lock()
		s.refreshes++
		hold, refused := s.hold, s.refused
		s.hold = nil
		s.mu.Unlock()
		if hold != nil {
			s.arrived <- struct{}{}
			<-hold
		}
		if refused {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
	}
	if r.URL.Path == "/api/v1/auth/logout" {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	s.mu.Lock()
	token := s.token()
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: "axiam_access", Value: token, Path: "/"})
	http.SetCookie(w, &http.Cookie{Name: "axiam_refresh", Value: "r", Path: "/api/v1/auth"})
	_, _ = w.Write([]byte(`{"user":{"id":"11111111-1111-1111-1111-111111111111","username":"a","email":"a@example.test"},"session_id":"33333333-3333-3333-3333-333333333333","expires_in":900}`))
}

func (s *restServer) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.refreshes
}

func matrixClient(t *testing.T) (*restServer, *axiam.Client) {
	t.Helper()
	s := &restServer{arrived: make(chan struct{}, 1)}
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	client, err := axiam.NewClient(srv.URL, "acme", axiam.WithOrgID(uuid.MustParse(matrixOrg)))
	if err != nil {
		t.Fatal(err)
	}
	signIn(t, client)
	return s, client
}

func signIn(t *testing.T, client *axiam.Client) {
	t.Helper()
	if _, err := client.Login(context.Background(), "a@example.test", "pw"); err != nil {
		t.Fatal(err)
	}
}

// scriptConn answers each RPC by its ordinal.
type scriptConn struct {
	mu     sync.Mutex
	calls  int
	answer func(n int) error
}

func (c *scriptConn) Invoke(context.Context, string, any, any, ...grpclib.CallOption) error {
	c.mu.Lock()
	c.calls++
	n := c.calls
	c.mu.Unlock()
	return c.answer(n)
}

func (c *scriptConn) NewStream(context.Context, *grpclib.StreamDesc, string, ...grpclib.CallOption) (grpclib.ClientStream, error) {
	return nil, errors.New("unused")
}

func (c *scriptConn) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls
}

func unauthenticated() error { return status.Error(codes.Unauthenticated, "expired") }

// expiredFirst refuses the first n RPCs and answers the rest.
func expiredFirst(n int) *scriptConn {
	return &scriptConn{answer: func(i int) error {
		if i <= n {
			return unauthenticated()
		}
		return nil
	}}
}

func checkOnce(ctx context.Context, authz *axiamgrpc.AuthzClient) error {
	_, _, err := authz.CheckAccess(ctx, axiamgrpc.CheckAccessRequest{Action: "read"})
	return err
}

func wantAuthError(t *testing.T, err error) {
	t.Helper()
	var auth *axiam.AuthError
	if !errors.As(err, &auth) {
		t.Fatalf("want *AuthError, got %v", err)
	}
}

// Rows 1, 3 and 5: the session changes while the refresh for a refused RPC
// runs, or between it and the replay. The RPC is not repeated.
func TestGRPCNoReplayAfterASessionChange(t *testing.T) {
	during := map[string]func(*testing.T, *axiam.Client){
		"row 1: login": signIn,
		"row 3: logout": func(t *testing.T, c *axiam.Client) {
			generation := c.SessionGeneration()
			go func() { _ = c.Logout(context.Background()) }()
			// The logout waits for the refresh; the session is gone at its start.
			for c.SessionGeneration() == generation {
				time.Sleep(time.Millisecond)
			}
		},
		"row 3: close": func(_ *testing.T, c *axiam.Client) { _ = c.Close() },
	}
	for name, change := range during {
		t.Run(name, func(t *testing.T) {
			s, client := matrixClient(t)
			release := make(chan struct{})
			s.hold = release
			conn := expiredFirst(1)
			authz := axiamgrpc.NewAuthzClient(conn, client.Refresh)
			done := make(chan error, 1)
			go func() { done <- checkOnce(context.Background(), authz) }()
			<-s.arrived
			change(t, client)
			close(release)
			if err := <-done; err == nil {
				t.Fatal("the call succeeded")
			}
			if conn.count() != 1 {
				t.Fatalf("%d RPCs", conn.count())
			}
		})
	}
	t.Run("row 5: login between the refresh and the replay", func(t *testing.T) {
		_, client := matrixClient(t)
		conn := expiredFirst(1)
		authz := axiamgrpc.NewAuthzClient(conn, func(ctx context.Context) error {
			err := client.Refresh(ctx)
			signIn(t, client)
			return err
		})
		wantAuthError(t, checkOnce(context.Background(), authz))
		if conn.count() != 1 {
			t.Fatalf("%d RPCs", conn.count())
		}
	})
}

// Row 7: after a logout a refused RPC is neither refreshed nor repeated.
func TestGRPCNoRefreshAfterLogout(t *testing.T) {
	s, client := matrixClient(t)
	if err := client.Logout(context.Background()); err != nil {
		t.Fatal(err)
	}
	conn := expiredFirst(9)
	wantAuthError(t, checkOnce(context.Background(), axiamgrpc.NewAuthzClient(conn, client.Refresh)))
	if conn.count() != 1 || s.count() != 0 {
		t.Fatalf("%d RPCs, %d refreshes", conn.count(), s.count())
	}
}

// A refusal that arrives after the token was renewed is answered by one replay
// and no second refresh.
func TestGRPCLate401DoesNotRefreshAgain(t *testing.T) {
	s, client := matrixClient(t)
	arrived, release := make(chan struct{}), make(chan struct{})
	conn := &scriptConn{answer: func(n int) error {
		switch n {
		case 1: // request 1, refused late
			close(arrived)
			<-release
			return unauthenticated()
		case 2: // request 2, refused at once
			return unauthenticated()
		}
		return nil
	}}
	authz := axiamgrpc.NewAuthzClient(conn, client.Refresh)
	done := make(chan error, 1)
	go func() { done <- checkOnce(context.Background(), authz) }()
	<-arrived
	if err := checkOnce(context.Background(), authz); err != nil {
		t.Fatal(err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if s.count() != 1 || conn.count() != 4 {
		t.Fatalf("%d refreshes, %d RPCs", s.count(), conn.count())
	}
}

// Row 15: a caller that gives up leaves the shared refresh running.
func TestGRPCCancelledCallerLeavesTheRefreshRunning(t *testing.T) {
	s, client := matrixClient(t)
	release := make(chan struct{})
	s.hold = release
	conn := expiredFirst(2)
	authz := axiamgrpc.NewAuthzClient(conn, client.Refresh)
	ctx, cancel := context.WithCancel(context.Background())
	gone := make(chan error, 1)
	go func() { gone <- checkOnce(ctx, authz) }()
	<-s.arrived
	stays := make(chan error, 1)
	go func() { stays <- checkOnce(context.Background(), authz) }()
	for conn.count() < 2 {
		time.Sleep(time.Millisecond)
	}
	cancel()
	if err := <-gone; !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled caller: %v", err)
	}
	close(release)
	if err := <-stays; err != nil {
		t.Fatal(err)
	}
	if s.count() != 1 {
		t.Fatalf("%d refreshes", s.count())
	}
}

// Row 16: a refused refresh is neither retried nor reused.
func TestGRPCRefusedRefreshIsNotReused(t *testing.T) {
	s, client := matrixClient(t)
	s.refused = true
	conn := expiredFirst(9)
	authz := axiamgrpc.NewAuthzClient(conn, client.Refresh)
	for i := 1; i <= 2; i++ {
		wantAuthError(t, checkOnce(context.Background(), authz))
		if s.count() != i || conn.count() != i {
			t.Fatalf("call %d: %d refreshes, %d RPCs", i, s.count(), conn.count())
		}
	}
}

// A call for which the interceptor finds no access token is refused locally:
// not sent, and not refreshed for.
func TestGRPCACallWithoutATokenIsNotSent(t *testing.T) {
	creds, err := axiamgrpc.NewTLSCredentials(nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	// What an application's interceptor does when its token function has none.
	none := func(ctx context.Context, method string, req, reply any, cc *grpclib.ClientConn, invoker grpclib.UnaryInvoker, opts ...grpclib.CallOption) error {
		return invoker(ctx, method, req, reply, cc, opts...)
	}
	for name, interceptor := range map[string]grpclib.UnaryClientInterceptor{"no metadata": none, "no interceptor": nil} {
		t.Run(name, func(t *testing.T) {
			conn, err := axiamgrpc.NewGRPCClient("127.0.0.1:1", creds, interceptor)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close() }()
			refreshes := 0
			authz := axiamgrpc.NewAuthzClient(conn, func(context.Context) error { refreshes++; return nil })
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			wantAuthError(t, checkOnce(ctx, authz))
			if refreshes != 0 {
				t.Fatalf("%d refreshes", refreshes)
			}
		})
	}
}
