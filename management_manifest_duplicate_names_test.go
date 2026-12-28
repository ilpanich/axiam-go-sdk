package axiam

import (
	"context"
	"strings"
	"testing"
)

// Two specs with one natural name would plan two writes for one object (RS-1): refused in
// validation, with zero requests, naming both keys.
func TestManifest_TwoSpecsWithOneNaturalNameAreRefused(t *testing.T) {
	cases := map[string]ManagementManifest{
		"role":            {Roles: []RoleSpec{{Key: "first", Name: "Same"}, {Key: "second", Name: "Same"}}},
		"group":           {Groups: []GroupSpec{{Key: "first", Name: "Same"}, {Key: "second", Name: "Same"}}},
		"user":            {Users: []UserSpec{{Key: "first", Username: "Same"}, {Key: "second", Username: "Same"}}},
		"service account": {ServiceAccounts: []ServiceAccountSpec{{Key: "first", Name: "Same"}, {Key: "second", Name: "Same"}}},
	}
	for kind, m := range cases {
		t.Run(kind, func(t *testing.T) {
			srv, c := managementServer(t)
			before := srv.totalCalls()
			_, planErr := c.Manifest().Plan(context.Background(), m)
			_, applyErr := c.Manifest().Apply(context.Background(), m)
			for _, err := range []error{planErr, applyErr} {
				if err == nil || !strings.Contains(err.Error(), `"first"`) || !strings.Contains(err.Error(), `"second"`) {
					t.Errorf("want a refusal naming both keys, got %v", err)
				}
			}
			if srv.totalCalls() != before {
				t.Errorf("a refusal makes zero requests, made %d", srv.totalCalls()-before)
			}
		})
	}
}
