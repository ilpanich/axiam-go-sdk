package axiam

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/ilpanich/axiam-go-sdk/internal/conformance"
)

// checkServer answers check and batch_check, recording the action names of
// every request. A decision's reason is its action, so order can be checked.
func checkServer(t *testing.T, requests *[][]string, failFrom int) *Client {
	t.Helper()
	var mu sync.Mutex
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Action string        `json:"action"`
			Checks []AccessCheck `json:"checks"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		defer mu.Unlock()
		if r.URL.Path != batchCheckPath {
			*requests = append(*requests, []string{body.Action})
			_ = json.NewEncoder(w).Encode(AccessResult{Allowed: true})
			return
		}
		names, results := []string{}, []AccessResult{}
		for _, check := range body.Checks {
			names = append(names, check.Action)
			results = append(results, AccessResult{Allowed: true, Reason: check.Action})
		}
		*requests = append(*requests, names)
		if failFrom > 0 && len(*requests) >= failFrom {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	}))
	t.Cleanup(server.Close)
	client, err := NewClient(server.URL, "acme")
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func numbered(n int) []AccessCheck {
	checks := make([]AccessCheck, n)
	for i := range checks {
		checks[i] = AccessCheck{Action: fmt.Sprintf("a%d", i), ResourceID: "r"}
	}
	return checks
}

// The "authz_limits" group through BatchCheck and CheckAccess (§11.2 rule 15).
// This SDK splits a longer batch.
func TestConformance_AuthzLimits(t *testing.T) {
	var group struct {
		Batches []struct {
			Items     int   `json:"items"`
			SplitInto []int `json:"split_into"`
		} `json:"batches"`
		Cases []struct {
			Name   string `json:"name"`
			Value  string `json:"value"`
			Expect string `json:"expect"`
		} `json:"cases"`
	}
	conformance.Group(t, "authz_limits", &group)
	for _, batch := range group.Batches {
		var requests [][]string
		results, err := checkServer(t, &requests, 0).BatchCheck(context.Background(), numbered(batch.Items))
		if err != nil || len(results) != batch.Items {
			t.Fatalf("%d items: %d results, %v", batch.Items, len(results), err)
		}
		for i, result := range results {
			if result.Reason != fmt.Sprintf("a%d", i) {
				t.Fatalf("%d items: result %d is %q", batch.Items, i, result.Reason)
			}
		}
		sizes := []int{}
		for _, names := range requests {
			sizes = append(sizes, len(names))
		}
		if fmt.Sprint(sizes) != fmt.Sprint(batch.SplitInto) {
			t.Errorf("%d items: split into %v, want %v", batch.Items, sizes, batch.SplitInto)
		}
	}
	for _, tc := range group.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			if tc.Expect != "accept" && tc.Expect != "refuse" {
				t.Fatalf("unknown expectation %q", tc.Expect)
			}
			var requests [][]string
			client := checkServer(t, &requests, 0)
			ctx := context.Background()
			_, _, asAction := client.CheckAccess(ctx, tc.Value, "r")
			_, _, asScope := client.CheckAccess(ctx, "read", "r", tc.Value)
			_, inBatch := client.BatchCheck(ctx, []AccessCheck{{Action: tc.Value, ResourceID: "r"}})
			for name, err := range map[string]error{"action": asAction, "scope": asScope, "batch": inBatch} {
				var invalid *ValidationError
				if (err == nil) != (tc.Expect == "accept") || (err != nil && !errors.As(err, &invalid)) {
					t.Errorf("%s: expect %s, got %v", name, tc.Expect, err)
				}
			}
			if tc.Expect == "refuse" && len(requests) != 0 {
				t.Errorf("%d requests were sent", len(requests))
			}
		})
	}
}

func TestBatchCheckIsNeverShorterThanAsked(t *testing.T) {
	var requests [][]string
	client := checkServer(t, &requests, 2)
	if results, err := client.BatchCheck(context.Background(), numbered(150)); err == nil || results != nil {
		t.Fatalf("one failed request must fail the call, got %d results, %v", len(results), err)
	}
	short := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"results":[{"allowed":true}]}`))
	}))
	defer short.Close()
	client, err := NewClient(short.URL, "acme")
	if err != nil {
		t.Fatal(err)
	}
	results, err := client.BatchCheck(context.Background(), numbered(2))
	if err == nil || results != nil || !strings.Contains(err.Error(), "results") {
		t.Fatalf("a short answer: %d results, %v", len(results), err)
	}
}

// The "management_ids" group through the id parameters this SDK takes as text:
// the UMA resource set id. Every generated management id is a uuid.UUID.
func TestConformance_ManagementIDs(t *testing.T) {
	var group struct {
		Cases []struct {
			Value  string `json:"value"`
			Expect string `json:"expect"`
		} `json:"cases"`
	}
	conformance.Group(t, "management_ids", &group)
	var calls int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	defer server.Close()
	client, err := NewClient(server.URL, "acme")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, tc := range group.Cases {
		if tc.Expect != "accept" && tc.Expect != "refuse" {
			t.Fatalf("%q: unknown expectation %q", tc.Value, tc.Expect)
		}
		for name, call := range map[string]func() error{
			"UmaReadResource": func() error { _, err := client.UmaReadResource(ctx, "pat", tc.Value); return err },
			"UmaUpdateResource": func() error {
				_, err := client.UmaUpdateResource(ctx, "pat", tc.Value, ResourceSet{})
				return err
			},
			"UmaDeleteResource": func() error { return client.UmaDeleteResource(ctx, "pat", tc.Value) },
		} {
			before := calls
			err := call()
			if (err == nil) != (tc.Expect == "accept") || (calls > before) != (tc.Expect == "accept") {
				t.Errorf("%s(%q): expect %s, got %v", name, tc.Value, tc.Expect, err)
			}
			var network *NetworkError
			if err != nil && !errors.As(err, &network) {
				t.Errorf("%s(%q): got %T, want a *NetworkError", name, tc.Value, err)
			}
		}
	}
}
