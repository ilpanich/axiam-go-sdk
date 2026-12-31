package axiam

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// driftServer holds one permission, group, user and service account whose
// stated fields differ from the manifest below. A PUT succeeds and is recorded,
// a POST is refused.
type driftServer struct {
	*faketenant
	ids  map[string]uuid.UUID
	puts map[string]map[string]any
}

const (
	driftPermissions = "/api/v1/permissions"
	driftGroups      = "/api/v1/groups"
	driftUsers       = "/api/v1/users"
	driftAccounts    = "/api/v1/service-accounts"
)

func newDriftServer(t *testing.T) (*driftServer, *Client) {
	t.Helper()
	d := &driftServer{
		faketenant: newFaketenant(),
		ids: map[string]uuid.UUID{
			driftPermissions: uuid.New(), driftGroups: uuid.New(),
			driftUsers: uuid.New(), driftAccounts: uuid.New(),
		},
		puts: map[string]map[string]any{},
	}
	rows := map[string]any{
		driftPermissions: []Permission{{ID: d.ids[driftPermissions], Action: "docs:read", Description: "old"}},
		driftGroups:      []Group{{ID: d.ids[driftGroups], Name: "staff", Description: "old"}},
		driftUsers:       []UserResponse{{ID: d.ids[driftUsers], Username: "alice", Email: "old@example.test"}},
		driftAccounts:    []ServiceAccountResponse{{ID: d.ids[driftAccounts], Name: "fleet"}},
	}
	hook := func(w http.ResponseWriter, r *http.Request, next http.Handler) {
		if items, ok := rows[r.URL.Path]; ok && r.Method == http.MethodGet {
			fakeWriteJSON(w, http.StatusOK, map[string]any{"items": items, "total": 1, "offset": 0, "limit": 100})
			return
		}
		if r.Method != http.MethodPut {
			next.ServeHTTP(w, r)
			return
		}
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("PUT %s: %v", r.URL.Path, err)
		}
		d.mu.Lock()
		d.puts[r.URL.Path] = body
		d.mu.Unlock()
		fakeWriteJSON(w, http.StatusOK, map[string]any{})
	}
	_, c := d.server(t)
	d.intercept.Store(&hook)
	return d, c
}

func driftManifest() ManagementManifest {
	return ManagementManifest{
		Permissions:     []PermissionSpec{{Key: "read", Action: "docs:read", Description: "new"}},
		Groups:          []GroupSpec{{Key: "staff", Name: "staff", Description: "new"}},
		Users:           []UserSpec{{Key: "alice", Username: "alice", Email: "new@example.test"}},
		ServiceAccounts: []ServiceAccountSpec{{Key: "fleet", Name: "fleet", Description: "new"}},
	}
}

// Each drifted entity is updated in place, under its own id, with the stated
// field and no other.
func TestManifest_ApplyUpdatesADriftedEntityOfEveryKind(t *testing.T) {
	d, c := newDriftServer(t)
	report, err := c.Manifest().Apply(context.Background(), driftManifest())
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if failure, failed := report.Failure(); failed {
		t.Fatalf("apply stopped at %+v", failure)
	}
	for _, s := range report.Steps {
		if s.Outcome.Status != StatusUpdated {
			t.Errorf("%+v: status %q, want updated", s.Action, s.Outcome.Status)
		}
	}
	if len(d.puts) != 4 {
		t.Fatalf("%d updates sent, want 4: %v", len(d.puts), d.puts)
	}
	for path, want := range map[string][2]string{
		driftPermissions: {"description", "new"},
		driftGroups:      {"description", "new"},
		driftUsers:       {"email", "new@example.test"},
		driftAccounts:    {"description", "new"},
	} {
		body := d.puts[path+"/"+d.ids[path].String()]
		if len(body) != 1 || body[want[0]] != want[1] {
			t.Errorf("PUT %s sent %v, want only %s=%s", path, body, want[0], want[1])
		}
	}
}

// A refused create stops the apply at that step, whatever its kind.
func TestManifest_ARefusedCreateOfAnyKindStopsTheApply(t *testing.T) {
	for path, m := range map[string]ManagementManifest{
		"/api/v1/resources": {Resources: []ResourceSpec{{Key: "docs", Name: "documents", ResourceType: "collection"}}},
		driftPermissions:    {Permissions: []PermissionSpec{{Key: "write", Action: "docs:write", Description: "d"}}},
		"/api/v1/roles":     {Roles: []RoleSpec{{Key: "editor", Name: "editor", Description: "d"}}},
		driftGroups:         {Groups: []GroupSpec{{Key: "guests", Name: "guests", Description: "d"}}},
		driftUsers: {Users: []UserSpec{{Key: "bob", Username: "bob", Email: "bob@example.test",
			InitialPassword: Sensitive(uuid.NewString())}}},
		driftAccounts: {ServiceAccounts: []ServiceAccountSpec{{Key: "probe", Name: "probe", Description: "d"}}},
	} {
		t.Run(strings.TrimPrefix(path, "/api/v1/"), func(t *testing.T) {
			f := newFaketenant()
			_, c := f.server(t)
			hook := func(w http.ResponseWriter, r *http.Request, next http.Handler) {
				if r.Method == http.MethodPost && r.URL.Path == path {
					fakeWriteJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden", "message": "refused"})
					return
				}
				next.ServeHTTP(w, r)
			}
			f.intercept.Store(&hook)
			report, err := c.Manifest().Apply(context.Background(), m)
			if err != nil {
				t.Fatalf("apply: %v", err)
			}
			if len(report.Steps) == 0 || report.Steps[0].Outcome.Status != StatusFailed {
				t.Fatalf("the refused create is not the failed step: %+v", report)
			}
		})
	}
}

// An answer that is not the expected JSON is an error, never a zero value.
func TestManagement_AnUnreadableAnswerIsAnError(t *testing.T) {
	f := newFaketenant()
	_, c := f.server(t)
	hook := func(w http.ResponseWriter, _ *http.Request, _ http.Handler) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<html>"))
	}
	f.intercept.Store(&hook)
	_, err := c.Groups().Get(context.Background(), uuid.New())
	var netErr *NetworkError
	if !errors.As(err, &netErr) {
		t.Fatalf("got %v, want a NetworkError", err)
	}
}
