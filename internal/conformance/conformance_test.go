package conformance

import "testing"

// Every group of the vector file has a runner. A new group fails here until one
// is written.
func TestEveryGroupIsKnown(t *testing.T) {
	groups := Load(t)
	for name := range groups {
		if Groups[name] == "" {
			t.Errorf("unknown vector group %q", name)
		}
	}
	for name := range Groups {
		if _, ok := groups[name]; !ok {
			t.Errorf("listed group %q is not in the vector file", name)
		}
	}
}
