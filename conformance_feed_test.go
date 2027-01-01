package axiam

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ilpanich/axiam-go-sdk/internal/conformance"
)

func TestConformance_RevocationFeed(t *testing.T) {
	var group struct {
		HeldSID string `json:"held_sid"`
		Cases   []struct {
			Name     string   `json:"name"`
			Status   int      `json:"status"`
			Body     string   `json:"body"`
			Set      string   `json:"set"`
			Revoked  []string `json:"revoked"`
			Admitted []string `json:"admitted"`
		} `json:"cases"`
	}
	conformance.Group(t, "revocation_feed", &group)
	for _, tc := range group.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			if tc.Set != "replaced" && tc.Set != "kept" {
				t.Fatalf("unknown expectation %q", tc.Set)
			}
			fetches := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if fetches++; fetches == 1 {
					_, _ = fmt.Fprintf(w, `{"alg":"SHA-256","ttl":900,"revoked":[%q]}`, RevocationEntryFor(group.HeldSID))
					return
				}
				w.WriteHeader(tc.Status)
				_, _ = io.WriteString(w, tc.Body)
			}))
			defer server.Close()
			feed, err := NewRevocationFeed(server.Client(), server.URL)
			if err != nil {
				t.Fatalf("NewRevocationFeed: %v", err)
			}
			feed.Refresh(context.Background())
			feed.Refresh(context.Background())
			for _, sid := range tc.Revoked {
				if !feed.IsRevoked(context.Background(), sid) {
					t.Errorf("%s is admitted", sid)
				}
			}
			for _, sid := range tc.Admitted {
				if feed.IsRevoked(context.Background(), sid) {
					t.Errorf("%s is revoked", sid)
				}
			}
		})
	}
}
