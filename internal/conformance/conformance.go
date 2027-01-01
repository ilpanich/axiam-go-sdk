// Package conformance loads testdata/conformance-vectors.json, the shared
// conformance vectors of CONTRACT.md, for the tests of the packages that run its
// groups. Only test files import it.
package conformance

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// Groups names every group of the vector file and the package whose tests run
// it. A group that is not listed fails this package's own test.
var Groups = map[string]string{
	"dpop_algorithms": "axiam",
	"jws":             "axiam and internal/jwks",
	"manifest_grants": "axiam",
	"introspection":   "axiam",
	"guard_input":     "middleware",
	"authz_limits":    "axiam",
	"management_ids":  "axiam",
	"second_factor":   "axiam",
	"mailed_links":    "none: this SDK parses no mailed link (the README says how an application reads one)",
	"possession":      "grpc",
	"url_policy":      "axiam",
	"reactor_events":  "amqp",
	"revocation_feed": "axiam",
}

// Load returns every group of the vector file.
func Load(t testing.TB) map[string]json.RawMessage {
	t.Helper()
	_, self, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate the conformance vectors")
	}
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(self), "..", "..", "testdata", "conformance-vectors.json"))
	if err != nil {
		t.Fatalf("read conformance vectors: %v", err)
	}
	var file struct {
		Groups map[string]json.RawMessage `json:"groups"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatalf("decode conformance vectors: %v", err)
	}
	return file.Groups
}

// Group decodes the group name into v.
func Group(t testing.TB, name string, v any) {
	t.Helper()
	raw, ok := Load(t)[name]
	if !ok {
		t.Fatalf("the vector file has no group %q", name)
	}
	if err := json.Unmarshal(raw, v); err != nil {
		t.Fatalf("decode group %q: %v", name, err)
	}
}
