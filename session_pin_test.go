package axiam

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// The session can change between an operation's own check and the moment its
// request is bound to a session (CONTRACT.md §9 rule 10).
func TestSendRefusesAPinnedRequestOfAnotherSession(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	c, err := NewClient(server.URL, "acme")
	if err != nil {
		t.Fatal(err)
	}

	ctx := pinSession(context.Background())
	if err := c.checkPin(ctx); err != nil {
		t.Fatal(err)
	}
	c.session.credMu.Lock()
	c.session.credEpoch++ // another sign-in, just after the check
	c.session.credMu.Unlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+"/api/v1/users", nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp, err := c.doRequest(req); err == nil {
		_ = resp.Body.Close()
		t.Error("the request went out as the new session")
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("the server saw %d requests, want 0", n)
	}
}
