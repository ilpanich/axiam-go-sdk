package redirect

import (
	"net/url"
	"testing"
)

func TestAllowed(t *testing.T) {
	for _, tc := range []struct {
		from, to string
		want     bool
	}{
		{"https://a.test/x", "https://A.test:443/y", true},
		{"http://a.test/x", "https://a.test/y", true},
		{"http://a.test:80/x", "https://a.test:443/y", true},
		{"https://a.test/x", "http://a.test/y", false},
		{"https://a.test/x", "https://a.test:8443/y", false},
		{"http://a.test:8080/x", "https://a.test/y", false},
		{"https://a.test/x", "https://b.test/y", false},
	} {
		from, _ := url.Parse(tc.from)
		to, _ := url.Parse(tc.to)
		if got := allowed(from, to); got != tc.want {
			t.Errorf("%s -> %s: %v", tc.from, tc.to, got)
		}
	}
}
