package grpc_test

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
	grpclib "google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	axiam "github.com/ilpanich/axiam-go-sdk"
	axiamgrpc "github.com/ilpanich/axiam-go-sdk/grpc"
)

// heldConn holds every RPC until told, then answers UNAUTHENTICATED.
type heldConn struct {
	calls   int
	arrived chan struct{}
	release chan struct{}
}

func (h *heldConn) Invoke(context.Context, string, any, any, ...grpclib.CallOption) error {
	h.calls++
	if h.calls == 1 {
		h.arrived <- struct{}{}
		<-h.release
	}
	return status.Error(codes.Unauthenticated, "expired")
}

func (h *heldConn) NewStream(context.Context, *grpclib.StreamDesc, string, ...grpclib.CallOption) (grpclib.ClientStream, error) {
	return nil, errors.New("unused")
}

// CONTRACT.md §9 rule 8: A's RPC is held, B logs in, A's RPC is answered
// UNAUTHENTICATED. It is sent exactly once and B's session is not refreshed.
func TestLate401IsNotReplayedUnderTheNewSession(t *testing.T) {
	const org = "44444444-4444-4444-4444-444444444444"
	token := "e30." + base64.RawURLEncoding.EncodeToString([]byte(`{"org_id":"`+org+`","tenant_id":"22222222-2222-2222-2222-222222222222","exp":9999999999}`)) + ".c2ln"
	refreshes := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/auth/refresh" {
			refreshes++
		}
		http.SetCookie(w, &http.Cookie{Name: "axiam_access", Value: token, Path: "/"})
		_, _ = w.Write([]byte(`{"user":{"id":"11111111-1111-1111-1111-111111111111","username":"a","email":"a@example.test"},"session_id":"33333333-3333-3333-3333-333333333333","expires_in":900}`))
	}))
	defer srv.Close()
	client, err := axiam.NewClient(srv.URL, "acme", axiam.WithOrgID(uuid.MustParse(org)))
	if err != nil {
		t.Fatal(err)
	}
	login := func() {
		if _, err := client.Login(context.Background(), "a@example.test", "pw"); err != nil {
			t.Fatal(err)
		}
	}
	login()
	conn := &heldConn{arrived: make(chan struct{}), release: make(chan struct{})}
	authz := axiamgrpc.NewAuthzClient(conn, client.Refresh)
	done := make(chan error, 1)
	go func() {
		_, _, err := authz.CheckAccess(context.Background(), axiamgrpc.CheckAccessRequest{Action: "read"})
		done <- err
	}()
	<-conn.arrived
	login()
	close(conn.release)

	var authErr *axiam.AuthError
	if err := <-done; !errors.As(err, &authErr) {
		t.Fatalf("want *AuthError, got %v", err)
	}
	if conn.calls != 1 || refreshes != 0 {
		t.Fatalf("%d RPCs, %d refreshes", conn.calls, refreshes)
	}
}
