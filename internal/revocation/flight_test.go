package revocation

import (
	"bytes"
	"context"
	"encoding/pem"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// CONTRACT.md §10.4 rule 2: the feed polls in the background, in one flight.

func listing(w http.ResponseWriter, ttl int) {
	_, _ = fmt.Fprintf(w, `{"alg":"SHA-256","ttl":%d,"revoked":[%q]}`, ttl, EntryFor(aSessionID))
}

// guards runs n concurrent checks and counts those that found the session
// revoked.
func guards(ctx context.Context, f *Feed, n int) int {
	var wg sync.WaitGroup
	var mu sync.Mutex
	revoked := 0
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if f.IsRevoked(ctx, aSessionID) {
				mu.Lock()
				revoked++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return revoked
}

func TestFlight_GuardsOnAStaleSetDoNotWaitAndMakeOneRequest(t *testing.T) {
	release := make(chan struct{})
	s := newFeedServer(t, func(w http.ResponseWriter, fetch int32) {
		if fetch > 1 {
			<-release
		}
		listing(w, 900)
	})
	t.Cleanup(func() { close(release) })
	f := newTestFeed(t, s)
	clock := time.Now()
	f.now = func() time.Time { return clock }
	f.IsRevoked(context.Background(), aSessionID)
	clock = clock.Add(DefaultPollInterval + time.Second)

	answered := make(chan int, 1)
	go func() { answered <- guards(context.Background(), f, 20) }()
	select {
	case got := <-answered:
		if got != 20 {
			t.Errorf("%d of 20 guards answered from the held set", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a guard waited for the poll")
	}
	time.Sleep(50 * time.Millisecond)
	if got := s.Fetches(); got != 2 {
		t.Errorf("fetches = %d, want the first one and one more", got)
	}
}

func TestFlight_GuardsBeforeTheFirstAnswerShareOneRequest(t *testing.T) {
	s := newFeedServer(t, func(w http.ResponseWriter, _ int32) {
		time.Sleep(100 * time.Millisecond)
		listing(w, 900)
	})
	f := newTestFeed(t, s)
	if got := guards(context.Background(), f, 20); got != 20 {
		t.Errorf("%d of 20 guards got the first result", got)
	}
	if got := s.Fetches(); got != 1 {
		t.Errorf("fetches = %d, want 1", got)
	}
}

// F-23: a cancelled first caller neither stops the fetch nor stamps a failed
// attempt that would admit the revoked session until the next interval.
func TestFlight_ACancelledCallerDoesNotStopTheFetch(t *testing.T) {
	s := newFeedServer(t, func(w http.ResponseWriter, _ int32) {
		time.Sleep(100 * time.Millisecond)
		listing(w, 900)
	})
	f := newTestFeed(t, s)
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(20 * time.Millisecond)
		cancel()
	}()
	f.IsRevoked(ctx, aSessionID)
	if !f.IsRevoked(context.Background(), aSessionID) {
		t.Fatal("the revoked session was admitted")
	}
	if got := s.Fetches(); got != 1 {
		t.Errorf("fetches = %d, want 1", got)
	}
}

func TestFlight_TheHeldSetAgesOut(t *testing.T) {
	s := newFeedServer(t, func(w http.ResponseWriter, fetch int32) {
		if fetch > 1 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		listing(w, 900)
	})
	f := newTestFeed(t, s)
	clock := time.Now()
	f.now = func() time.Time { return clock }
	if !f.IsRevoked(context.Background(), aSessionID) {
		t.Fatal("the listed session is not revoked")
	}
	clock = clock.Add(899 * time.Second)
	f.Refresh(context.Background())
	if !f.IsRevoked(context.Background(), aSessionID) {
		t.Fatal("a failed poll dropped the set before its ttl")
	}
	clock = clock.Add(2 * time.Second)
	if f.IsRevoked(context.Background(), aSessionID) {
		t.Fatal("the set is still held after its ttl")
	}
}

func TestFlight_ASilentServerHoldsNoGuardPastTheTimeout(t *testing.T) {
	release := make(chan struct{})
	s := newFeedServer(t, func(http.ResponseWriter, int32) { <-release })
	t.Cleanup(func() { close(release) })
	f := newTestFeed(t, s)
	f.timeout = 100 * time.Millisecond
	started := time.Now()
	if f.IsRevoked(context.Background(), aSessionID) {
		t.Fatal("revoked with no document")
	}
	if took := time.Since(started); took > 2*time.Second {
		t.Fatalf("the guard waited %s", took)
	}
}

func TestFlight_APrivateCAIsTrustedWhenGiven(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { listing(w, 900) }))
	defer server.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	f, err := NewFeed(nil, server.URL)
	if err != nil {
		t.Fatalf("NewFeed: %v", err)
	}
	if _, err := f.WithCustomCA(ca); err != nil {
		t.Fatalf("WithCustomCA: %v", err)
	}
	if !f.IsRevoked(context.Background(), aSessionID) {
		t.Fatal("the feed did not load through the custom CA")
	}
	if _, err := f.WithCustomCA([]byte("not a certificate")); err == nil {
		t.Fatal("a CA with no certificate was accepted")
	}
}

func TestFlight_ThreeFailuresAreReportedOnceAndSoIsTheRecovery(t *testing.T) {
	s := newFeedServer(t, func(w http.ResponseWriter, fetch int32) {
		if fetch <= 4 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		listing(w, 900)
	})
	var buffer bytes.Buffer
	var mu sync.Mutex
	f := newTestFeed(t, s).WithLogger(slog.New(slog.NewTextHandler(&lockedWriter{&mu, &buffer}, nil)))
	for range 5 {
		f.Refresh(context.Background())
	}
	time.Sleep(20 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if got := strings.Count(buffer.String(), "failed three times"); got != 1 {
		t.Errorf("failure reports = %d: %s", got, buffer.String())
	}
	if !strings.Contains(buffer.String(), "reachable again") || !strings.Contains(buffer.String(), "HTTP 500") {
		t.Errorf("missing the recovery or the reason: %s", buffer.String())
	}
}

type lockedWriter struct {
	mu *sync.Mutex
	b  *bytes.Buffer
}

func (w *lockedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.Write(p)
}

// §10.4 rule 5: Retry-After, Cache-Control and ETag are honoured.
func TestFlight_HonoursTheCachingHeaders(t *testing.T) {
	var conditional []string
	var mu sync.Mutex
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		conditional = append(conditional, r.Header.Get("If-None-Match"))
		switch len(conditional) {
		case 1:
			w.Header().Set("ETag", `"v1"`)
			w.Header().Set("Cache-Control", "max-age=120")
			listing(w, 900)
		case 2:
			w.WriteHeader(http.StatusNotModified)
		default:
			w.Header().Set("Retry-After", "90")
			w.WriteHeader(http.StatusTooManyRequests)
		}
	}))
	defer server.Close()
	f, err := NewFeed(server.Client(), server.URL)
	if err != nil {
		t.Fatalf("NewFeed: %v", err)
	}
	clock := time.Now()
	f.now = func() time.Time { return clock }
	check := func(want int) {
		t.Helper()
		if !f.IsRevoked(context.Background(), aSessionID) {
			t.Fatal("the session is not revoked")
		}
		f.mu.Lock()
		flight := f.flight
		f.mu.Unlock()
		if flight != nil {
			<-flight
		}
		mu.Lock()
		defer mu.Unlock()
		if len(conditional) != want {
			t.Fatalf("requests = %d, want %d", len(conditional), want)
		}
	}
	check(1)
	clock = clock.Add(100 * time.Second) // inside max-age
	check(1)
	clock = clock.Add(30 * time.Second)
	check(2)
	clock = clock.Add(DefaultPollInterval + time.Second)
	check(3)
	clock = clock.Add(60 * time.Second) // inside Retry-After
	check(3)
	if conditional[1] != `"v1"` {
		t.Errorf("If-None-Match = %q", conditional[1])
	}
}
