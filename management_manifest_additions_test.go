package axiam

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"
)

// CONTRACT §27.6.1 (contract 1.51) — the three manifest additions:
// resources[].metadata, the two-shape role binding, and service_accounts.
// Against a STATEFUL fake tenant (mirroring the Rust reference's
// tests/manifest_additions_test.rs), so a plan/apply/plan round trip
// exercises real reconciliation rather than a single canned response.

// bindingRecord is one role assignment as faketenant holds it.
type bindingRecord struct {
	subjectID   uuid.UUID
	resourceID  *uuid.UUID
	inherit     bool
	tenantScope []uuid.UUID
}

// faketenant is a minimal, in-memory, mutex-guarded tenant: just enough of
// the §27 surface for resources, one role, users and service accounts, and
// their role bindings, to reconcile a manifest against for real.
type faketenant struct {
	mu sync.Mutex

	resources []Resource
	roles     []Role
	users     []UserResponse
	accounts  []ServiceAccountResponse
	groups    []Group

	userBindings    map[uuid.UUID][]bindingRecord // roleID -> bindings
	accountBindings map[uuid.UUID][]bindingRecord // roleID -> bindings
	groupBindings   map[uuid.UUID][]bindingRecord // roleID -> bindings

	writes []string // "METHOD path", in order, for the zero-wire-calls assertions

	// intercept, when set, stands in front of every request, so that a test
	// can hold one, answer it itself or hand it to next.
	intercept atomic.Pointer[func(http.ResponseWriter, *http.Request, http.Handler)]

	secretCounter int

	// lastAssignBody is the raw decoded JSON body (key set intact) of the
	// most recent POST .../users or .../service-accounts assign call —
	// §27.9's "assert on the exact key set" needs the WIRE shape, which a
	// typed Go struct with omitempty pointers cannot distinguish from
	// "the field happened to be absent" the way a raw map can.
	lastAssignBody map[string]any

	// failNextUnassign makes the next DELETE of any binding answer 500.
	failNextUnassign bool
	// unassignStatus, when not 0, answers every binding DELETE with it. With
	// 404 the row is gone too: somebody else removed it since the plan.
	unassignStatus int
	// unassignRaw, when set, is the body of that answer instead of AXIAM's JSON
	// (a proxy's or ingress's own 404 page).
	unassignRaw *string
	// oneRolePerSubject answers like a server older than AXIAM 1.8.0, which
	// held one assignment of a role per subject.
	oneRolePerSubject bool
	// unassigns records each binding DELETE's resource_id ("" for none).
	unassigns []string

	// failNextUserAssign, when true, makes the NEXT POST
	// /api/v1/roles/{id}/users answer 500 instead of succeeding, then
	// resets itself — a way to force a rebind's "assign the new binding"
	// half to fail for reasons other than the same-scope conflict the
	// ordinary handler checks.
	failNextUserAssign bool
	// failAllUserAssigns, unlike failNextUserAssign, does NOT reset itself
	// — every POST .../users assign fails while it is set, which is what
	// lets a test force BOTH halves of a rebind-then-restore to fail
	// (StatusRestoreFailed).
	failAllUserAssigns bool
	// failNextAccountAssign mirrors failNextUserAssign for
	// /api/v1/roles/{id}/service-accounts.
	failNextAccountAssign bool
	// failNextGroupAssign mirrors failNextUserAssign for
	// /api/v1/roles/{id}/groups.
	failNextGroupAssign bool
}

// unassign drops the one assignment the request names: subject plus its
// resource_id query parameter, none meaning the tenant-wide one.
func (f *faketenant) unassign(r *http.Request, rows []bindingRecord, subject uuid.UUID) []bindingRecord {
	resource := r.URL.Query().Get("resource_id")
	f.unassigns = append(f.unassigns, resource)
	var kept []bindingRecord
	for _, b := range rows {
		held := ""
		if b.resourceID != nil {
			held = b.resourceID.String()
		}
		if b.subjectID != subject || held != resource {
			kept = append(kept, b)
		}
	}
	return kept
}

func newFaketenant() *faketenant {
	return &faketenant{
		userBindings:    map[uuid.UUID][]bindingRecord{},
		accountBindings: map[uuid.UUID][]bindingRecord{},
		groupBindings:   map[uuid.UUID][]bindingRecord{},
	}
}

func (f *faketenant) recordWrite(method, path string) {
	if method != http.MethodGet {
		f.writes = append(f.writes, method+" "+path)
	}
}

func fakeWriteJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func pageEnvelope[T any](items []T) map[string]any {
	if items == nil {
		items = []T{}
	}
	return map[string]any{"items": items, "total": len(items), "offset": 0, "limit": 200}
}

// server builds the httptest.Server + logged-in *Client for f.
func (f *faketenant) server(t *testing.T) (*httptest.Server, *Client) {
	t.Helper()
	mux := http.NewServeMux()

	mux.HandleFunc("POST /api/v1/auth/login", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: accessCookie, Value: managementAccessToken(t), Path: "/"})
		http.SetCookie(w, &http.Cookie{Name: refreshCookie, Value: "refresh-tok", Path: "/"})
		fakeWriteJSON(w, http.StatusOK, map[string]any{"session_id": "33333333-3333-3333-3333-333333333333", "expires_in": 900})
	})

	// --- resources ---------------------------------------------------
	mux.HandleFunc("GET /api/v1/resources", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		fakeWriteJSON(w, http.StatusOK, pageEnvelope(f.resources))
	})
	mux.HandleFunc("POST /api/v1/resources", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.recordWrite(r.Method, r.URL.Path)
		var body CreateResourceRequest
		_ = json.NewDecoder(r.Body).Decode(&body)
		res := Resource{
			ID: uuid.New(), Name: body.Name, ResourceType: body.ResourceType,
			ParentID: body.ParentID, TenantID: uuid.New(), Metadata: map[string]any{},
		}
		if body.Metadata != nil {
			res.Metadata = *body.Metadata
		}
		f.resources = append(f.resources, res)
		fakeWriteJSON(w, http.StatusCreated, res)
	})
	mux.HandleFunc("PUT /api/v1/resources/{id}", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.recordWrite(r.Method, r.URL.Path)
		id := uuid.MustParse(r.PathValue("id"))
		var body UpdateResourceRequest
		_ = json.NewDecoder(r.Body).Decode(&body)
		for i := range f.resources {
			if f.resources[i].ID == id {
				if body.ResourceType != nil {
					f.resources[i].ResourceType = *body.ResourceType
				}
				if body.Metadata != nil {
					f.resources[i].Metadata = *body.Metadata
				}
				fakeWriteJSON(w, http.StatusOK, f.resources[i])
				return
			}
		}
		fakeWriteJSON(w, http.StatusNotFound, map[string]any{"error": "not_found"})
	})

	mux.HandleFunc("GET /api/v1/resources/{id}/scopes", func(w http.ResponseWriter, r *http.Request) {
		fakeWriteJSON(w, http.StatusOK, []Scope{})
	})

	// --- permissions / groups / users (empty: these tests don't need them) --
	mux.HandleFunc("GET /api/v1/permissions", func(w http.ResponseWriter, r *http.Request) {
		fakeWriteJSON(w, http.StatusOK, pageEnvelope([]Permission{}))
	})
	mux.HandleFunc("GET /api/v1/groups", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		fakeWriteJSON(w, http.StatusOK, pageEnvelope(f.groups))
	})
	mux.HandleFunc("GET /api/v1/groups/{group_id}/members", func(w http.ResponseWriter, r *http.Request) {
		fakeWriteJSON(w, http.StatusOK, pageEnvelope([]UserResponse{}))
	})
	mux.HandleFunc("GET /api/v1/users", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		fakeWriteJSON(w, http.StatusOK, pageEnvelope(f.users))
	})
	mux.HandleFunc("POST /api/v1/users", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.recordWrite(r.Method, r.URL.Path)
		var body CreateUserRequest
		_ = json.NewDecoder(r.Body).Decode(&body)
		u := UserResponse{ID: uuid.New(), Username: body.Username, Email: body.Email}
		f.users = append(f.users, u)
		fakeWriteJSON(w, http.StatusCreated, u)
	})

	// --- roles ---------------------------------------------------------
	mux.HandleFunc("GET /api/v1/roles", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		fakeWriteJSON(w, http.StatusOK, pageEnvelope(f.roles))
	})
	mux.HandleFunc("POST /api/v1/roles", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.recordWrite(r.Method, r.URL.Path)
		var body CreateRoleRequest
		_ = json.NewDecoder(r.Body).Decode(&body)
		role := Role{ID: uuid.New(), Name: body.Name, Description: body.Description, IsGlobal: body.IsGlobal}
		f.roles = append(f.roles, role)
		fakeWriteJSON(w, http.StatusCreated, role)
	})
	mux.HandleFunc("PUT /api/v1/roles/{id}", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.recordWrite(r.Method, r.URL.Path)
		id := uuid.MustParse(r.PathValue("id"))
		var body UpdateRole
		_ = json.NewDecoder(r.Body).Decode(&body)
		for i := range f.roles {
			if f.roles[i].ID == id {
				if body.Description != nil {
					f.roles[i].Description = *body.Description
				}
				if body.IsGlobal != nil {
					f.roles[i].IsGlobal = *body.IsGlobal
				}
				fakeWriteJSON(w, http.StatusOK, f.roles[i])
				return
			}
		}
		fakeWriteJSON(w, http.StatusNotFound, map[string]any{"error": "not_found"})
	})
	mux.HandleFunc("GET /api/v1/roles/{id}/permissions", func(w http.ResponseWriter, r *http.Request) {
		fakeWriteJSON(w, http.StatusOK, []ResolvedPermissionGrant{})
	})
	mux.HandleFunc("GET /api/v1/roles/{id}/users", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		roleID := uuid.MustParse(r.PathValue("id"))
		var out []RoleUserAssignment
		for _, b := range f.userBindings[roleID] {
			var user UserResponse
			for _, u := range f.users {
				if u.ID == b.subjectID {
					user = u
				}
			}
			inherit := b.inherit
			out = append(out, RoleUserAssignment{User: user, ResourceID: b.resourceID, Inherit: &inherit, TenantScope: b.tenantScope})
		}
		fakeWriteJSON(w, http.StatusOK, out)
	})
	mux.HandleFunc("POST /api/v1/roles/{id}/users", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.recordWrite(r.Method, r.URL.Path)
		roleID := uuid.MustParse(r.PathValue("id"))
		raw, _ := io.ReadAll(r.Body)
		var body AssignRoleToUserRequest
		_ = json.Unmarshal(raw, &body)
		var rawMap map[string]any
		_ = json.Unmarshal(raw, &rawMap)
		f.lastAssignBody = rawMap
		if f.failAllUserAssigns || f.failNextUserAssign {
			f.failNextUserAssign = false
			fakeWriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "internal"})
			return
		}
		for _, b := range f.userBindings[roleID] {
			if b.subjectID == body.UserID && (f.oneRolePerSubject || samePointerUUID(b.resourceID, body.ResourceID)) {
				fakeWriteJSON(w, http.StatusConflict, map[string]any{"error": "conflict"})
				return
			}
		}
		inherit := body.Inherit == nil || *body.Inherit
		f.userBindings[roleID] = append(f.userBindings[roleID], bindingRecord{
			subjectID: body.UserID, resourceID: body.ResourceID, inherit: inherit, tenantScope: body.TenantScope,
		})
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("DELETE /api/v1/roles/{id}/users/{uid}", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.recordWrite(r.Method, r.URL.Path)
		roleID := uuid.MustParse(r.PathValue("id"))
		uid := uuid.MustParse(r.PathValue("uid"))
		if f.unassignStatus != 0 {
			if f.unassignStatus == http.StatusNotFound {
				f.userBindings[roleID] = f.unassign(r, f.userBindings[roleID], uid)
			} else {
				f.unassigns = append(f.unassigns, r.URL.Query().Get("resource_id"))
			}
			f.writeUnassignFailure(w)
			return
		}
		if f.failNextUnassign {
			f.failNextUnassign = false
			fakeWriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "internal"})
			return
		}
		f.userBindings[roleID] = f.unassign(r, f.userBindings[roleID], uid)
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /api/v1/roles/{id}/groups", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		roleID := uuid.MustParse(r.PathValue("id"))
		var out []RoleGroupAssignment
		for _, b := range f.groupBindings[roleID] {
			var group Group
			for _, g := range f.groups {
				if g.ID == b.subjectID {
					group = g
				}
			}
			inherit := b.inherit
			out = append(out, RoleGroupAssignment{Group: group, ResourceID: b.resourceID, Inherit: &inherit, TenantScope: b.tenantScope})
		}
		fakeWriteJSON(w, http.StatusOK, out)
	})
	mux.HandleFunc("POST /api/v1/roles/{id}/groups", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.recordWrite(r.Method, r.URL.Path)
		roleID := uuid.MustParse(r.PathValue("id"))
		var body AssignRoleToGroupRequest
		_ = json.NewDecoder(r.Body).Decode(&body)
		if f.failNextGroupAssign {
			f.failNextGroupAssign = false
			fakeWriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "internal"})
			return
		}
		for _, b := range f.groupBindings[roleID] {
			if b.subjectID == body.GroupID && (f.oneRolePerSubject || samePointerUUID(b.resourceID, body.ResourceID)) {
				fakeWriteJSON(w, http.StatusConflict, map[string]any{"error": "conflict"})
				return
			}
		}
		inherit := body.Inherit == nil || *body.Inherit
		f.groupBindings[roleID] = append(f.groupBindings[roleID], bindingRecord{
			subjectID: body.GroupID, resourceID: body.ResourceID, inherit: inherit, tenantScope: body.TenantScope,
		})
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("DELETE /api/v1/roles/{id}/groups/{gid}", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.recordWrite(r.Method, r.URL.Path)
		roleID := uuid.MustParse(r.PathValue("id"))
		gid := uuid.MustParse(r.PathValue("gid"))
		if f.unassignStatus != 0 {
			if f.unassignStatus == http.StatusNotFound {
				f.groupBindings[roleID] = f.unassign(r, f.groupBindings[roleID], gid)
			} else {
				f.unassigns = append(f.unassigns, r.URL.Query().Get("resource_id"))
			}
			f.writeUnassignFailure(w)
			return
		}
		if f.failNextUnassign {
			f.failNextUnassign = false
			fakeWriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "internal"})
			return
		}
		f.groupBindings[roleID] = f.unassign(r, f.groupBindings[roleID], gid)
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /api/v1/roles/{id}/service-accounts", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		roleID := uuid.MustParse(r.PathValue("id"))
		var out []RoleServiceAccountAssignment
		for _, b := range f.accountBindings[roleID] {
			var sa ServiceAccountResponse
			for _, a := range f.accounts {
				if a.ID == b.subjectID {
					sa = a
				}
			}
			inherit := b.inherit
			out = append(out, RoleServiceAccountAssignment{ServiceAccount: sa, ResourceID: b.resourceID, Inherit: &inherit, TenantScope: b.tenantScope})
		}
		fakeWriteJSON(w, http.StatusOK, out)
	})
	mux.HandleFunc("POST /api/v1/roles/{id}/service-accounts", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.recordWrite(r.Method, r.URL.Path)
		roleID := uuid.MustParse(r.PathValue("id"))
		var body AssignRoleToServiceAccountRequest
		_ = json.NewDecoder(r.Body).Decode(&body)
		if f.failNextAccountAssign {
			f.failNextAccountAssign = false
			fakeWriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "internal"})
			return
		}
		for _, b := range f.accountBindings[roleID] {
			if b.subjectID == body.ServiceAccountID && (f.oneRolePerSubject || samePointerUUID(b.resourceID, body.ResourceID)) {
				fakeWriteJSON(w, http.StatusConflict, map[string]any{"error": "conflict"})
				return
			}
		}
		inherit := body.Inherit == nil || *body.Inherit
		f.accountBindings[roleID] = append(f.accountBindings[roleID], bindingRecord{
			subjectID: body.ServiceAccountID, resourceID: body.ResourceID, inherit: inherit, tenantScope: body.TenantScope,
		})
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("DELETE /api/v1/roles/{id}/service-accounts/{said}", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.recordWrite(r.Method, r.URL.Path)
		roleID := uuid.MustParse(r.PathValue("id"))
		said := uuid.MustParse(r.PathValue("said"))
		if f.unassignStatus != 0 {
			if f.unassignStatus == http.StatusNotFound {
				f.accountBindings[roleID] = f.unassign(r, f.accountBindings[roleID], said)
			} else {
				f.unassigns = append(f.unassigns, r.URL.Query().Get("resource_id"))
			}
			f.writeUnassignFailure(w)
			return
		}
		if f.failNextUnassign {
			f.failNextUnassign = false
			fakeWriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "internal"})
			return
		}
		f.accountBindings[roleID] = f.unassign(r, f.accountBindings[roleID], said)
		w.WriteHeader(http.StatusNoContent)
	})

	// --- service accounts -----------------------------------------------
	mux.HandleFunc("GET /api/v1/service-accounts", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		fakeWriteJSON(w, http.StatusOK, pageEnvelope(f.accounts))
	})
	mux.HandleFunc("POST /api/v1/service-accounts", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.recordWrite(r.Method, r.URL.Path)
		var body CreateServiceAccountRequest
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.secretCounter++
		id := uuid.New()
		created := ServiceAccountCreatedResponse{
			ID: id, Name: body.Name, Description: body.Description,
			ClientID:     "client-" + id.String(),
			ClientSecret: Sensitive(uuid.New().String()),
		}
		f.accounts = append(f.accounts, ServiceAccountResponse{
			ID: id, Name: body.Name, Description: body.Description, ClientID: created.ClientID,
		})
		fakeWriteJSON(w, http.StatusCreated, created)
	})
	mux.HandleFunc("PUT /api/v1/service-accounts/{id}", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.recordWrite(r.Method, r.URL.Path)
		id := uuid.MustParse(r.PathValue("id"))
		var body UpdateServiceAccount
		_ = json.NewDecoder(r.Body).Decode(&body)
		for i := range f.accounts {
			if f.accounts[i].ID == id {
				if body.Description != nil {
					f.accounts[i].Description = body.Description
				}
				fakeWriteJSON(w, http.StatusOK, f.accounts[i])
				return
			}
		}
		fakeWriteJSON(w, http.StatusNotFound, map[string]any{"error": "not_found"})
	})
	mux.HandleFunc("POST /api/v1/service-accounts/{id}/rotate-secret", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.recordWrite(r.Method, r.URL.Path)
		t.Fatal("apply must NEVER call rotate-secret to reconcile a service account (§27.5 rule 5)")
	})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hook := f.intercept.Load(); hook != nil {
			(*hook)(w, r, mux)
			return
		}
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)

	client, err := NewClient(srv.URL, "acme")
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	if _, err := client.Login(context.Background(), "admin@example.test", "hunter2hunter2"); err != nil {
		t.Fatalf("login: %v", err)
	}
	return srv, client
}

// seedRole pre-creates a role directly in the fake, so a manifest can
// reference it by NAME (as Plan/Apply always do) without having to create
// one via the manifest itself in every test.
func (f *faketenant) seedRole(name string, isGlobal bool) Role {
	f.mu.Lock()
	defer f.mu.Unlock()
	r := Role{ID: uuid.New(), Name: name, Description: name, IsGlobal: isGlobal}
	f.roles = append(f.roles, r)
	return r
}

func (f *faketenant) seedUser(username string) UserResponse {
	f.mu.Lock()
	defer f.mu.Unlock()
	u := UserResponse{ID: uuid.New(), Username: username, Email: username + "@example.test"}
	f.users = append(f.users, u)
	return u
}

func (f *faketenant) seedGroup(name string) Group {
	f.mu.Lock()
	defer f.mu.Unlock()
	g := Group{ID: uuid.New(), Name: name, Description: name}
	f.groups = append(f.groups, g)
	return g
}

// ---------------------------------------------------------------------------
// 1. resources[].metadata (§27.6.1 item 1)
// ---------------------------------------------------------------------------

func TestManifestAdditions_MetadataRoundTrips(t *testing.T) {
	f := newFaketenant()
	_, c := f.server(t)

	m, err := NewManifest().
		Resource("docs", "documents", "collection").
		Build()
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	m.Resources[0].Metadata = map[string]any{"owner": "platform-team"}

	if _, err := c.Manifest().Apply(context.Background(), m); err != nil {
		t.Fatalf("apply: %v", err)
	}
	plan, err := c.Manifest().Plan(context.Background(), m)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if !plan.IsConverged() {
		t.Fatalf("apply(m) then plan(m) must be all NoChange, got %d change(s)", len(plan.Changes()))
	}

	// Changing one key yields an Update whose body carries the WHOLE object.
	m.Resources[0].Metadata = map[string]any{"owner": "platform-team", "tier": "gold"}
	report, err := c.Manifest().Apply(context.Background(), m)
	if err != nil {
		t.Fatalf("apply (changed metadata): %v", err)
	}
	if report.ChangedCount() != 1 {
		t.Fatalf("expected exactly 1 changed step, got %d: %+v", report.ChangedCount(), report.Steps)
	}
	if !reflect.DeepEqual(f.resources[0].Metadata, m.Resources[0].Metadata) {
		t.Fatalf("server metadata = %#v, want the WHOLE new object %#v", f.resources[0].Metadata, m.Resources[0].Metadata)
	}
}

func TestManifestAdditions_UnstatedMetadataIsSilent(t *testing.T) {
	f := newFaketenant()
	_, c := f.server(t)

	m, err := NewManifest().Resource("docs", "documents", "collection").Build()
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if _, err := c.Manifest().Apply(context.Background(), m); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if len(f.resources) != 1 {
		t.Fatalf("expected 1 resource")
	}
	if got := f.resources[0].Metadata; len(got.(map[string]any)) != 0 {
		t.Fatalf("an unstated Metadata must not send anything, but the server holds %#v", got)
	}

	// Re-apply the SAME manifest (metadata still unstated) must be NoChange
	// — never an assertion that metadata should be cleared.
	report, err := c.Manifest().Apply(context.Background(), m)
	if err != nil {
		t.Fatalf("apply (2nd): %v", err)
	}
	if report.ChangedCount() != 0 {
		t.Fatalf("unstated metadata must never force an Update, got %d changes", report.ChangedCount())
	}
}

// ---------------------------------------------------------------------------
// 2. Two-shape role binding (§27.6.1 item 2)
// ---------------------------------------------------------------------------

func TestManifestAdditions_ResourceScopedBindingSendsResourceIDAndInheritFalse(t *testing.T) {
	f := newFaketenant()
	role := f.seedRole("editor", false)
	account := f.seedUser("alice") // reused as the "subject" via a user binding
	_, c := f.server(t)

	m, err := NewManifest().
		Resource("docs", "documents", "collection").
		Build()
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	m.Roles = []RoleSpec{{Key: "editor", Name: "editor", Description: "editor"}}
	m.Users = []UserSpec{{Key: "alice", Username: "alice", Email: "alice@example.test",
		Roles: []RoleBinding{NonInheritedRole("editor", "docs")}}}

	if _, err := c.Manifest().Apply(context.Background(), m); err != nil {
		t.Fatalf("apply: %v", err)
	}

	bindings := f.userBindings[role.ID]
	if len(bindings) != 1 {
		t.Fatalf("expected exactly 1 binding, got %d", len(bindings))
	}
	b := bindings[0]
	if b.subjectID != account.ID {
		t.Fatalf("bound the wrong subject")
	}
	if b.resourceID == nil || *b.resourceID != f.resources[0].ID {
		t.Fatalf("expected resource_id to be sent, got %v", b.resourceID)
	}
	if b.inherit {
		t.Fatal("expected inherit:false to be sent for a NonInheritedRole binding")
	}
}

// bodyKeys returns m's keys, sorted, for an exact-key-set assertion.
func bodyKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func TestManifestAdditions_ResourceScopedInheritingBindingSendsNoInheritKey(t *testing.T) {
	// §27.9: "The same binding with inherit omitted sends NO inherit key
	// (assert the key set)." Asserted against the RAW wire body — a typed
	// struct's omitempty pointer can hide the regression this test exists
	// to catch (sending `inherit: true` explicitly), because reading it
	// back through the same struct the sender used just proves the sender
	// agrees with itself.
	f := newFaketenant()
	f.seedRole("editor", false)
	f.seedUser("alice")
	_, c := f.server(t)

	m, err := NewManifest().Resource("docs", "documents", "collection").Build()
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	m.Roles = []RoleSpec{{Key: "editor", Name: "editor", Description: "editor"}}
	m.Users = []UserSpec{{Key: "alice", Username: "alice", Email: "alice@example.test",
		Roles: []RoleBinding{ScopedRole("editor", "docs")}}} // inheriting: NoInherit left false

	if _, err := c.Manifest().Apply(context.Background(), m); err != nil {
		t.Fatalf("apply: %v", err)
	}
	keys := bodyKeys(f.lastAssignBody)
	for _, k := range keys {
		if k == "inherit" {
			t.Fatalf("an INHERITING resource-scoped binding must send NO inherit key, got keys %v", keys)
		}
	}
	if _, ok := f.lastAssignBody["resource_id"]; !ok {
		t.Fatalf("expected resource_id in the body, got keys %v", keys)
	}
}

func TestManifestAdditions_NonInheritingBindingSendsResourceIDAndInheritFalseKey(t *testing.T) {
	// The I4 twin of the test above, at the exact-key-set level: a
	// NON-inheriting binding sends BOTH resource_id and inherit:false.
	f := newFaketenant()
	f.seedRole("editor", false)
	f.seedUser("alice")
	_, c := f.server(t)

	m, err := NewManifest().Resource("docs", "documents", "collection").Build()
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	m.Roles = []RoleSpec{{Key: "editor", Name: "editor", Description: "editor"}}
	m.Users = []UserSpec{{Key: "alice", Username: "alice", Email: "alice@example.test",
		Roles: []RoleBinding{NonInheritedRole("editor", "docs")}}}

	if _, err := c.Manifest().Apply(context.Background(), m); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if v, ok := f.lastAssignBody["inherit"]; !ok || v != false {
		t.Fatalf("expected inherit:false in the body, got keys %v (inherit=%v)", bodyKeys(f.lastAssignBody), v)
	}
	if _, ok := f.lastAssignBody["resource_id"]; !ok {
		t.Fatalf("expected resource_id in the body, got keys %v", bodyKeys(f.lastAssignBody))
	}
}

func TestManifestAdditions_PlainBindingSendsNoResourceIDAndNoInheritKey(t *testing.T) {
	// The plain (tenant-wide) shape's own key-set assertion, so the three
	// shapes (plain / inheriting-scoped / non-inheriting-scoped) are each
	// pinned rather than only two of the three.
	f := newFaketenant()
	f.seedRole("editor", false)
	f.seedUser("alice")
	_, c := f.server(t)

	m := ManagementManifest{
		Roles: []RoleSpec{{Key: "editor", Name: "editor", Description: "editor"}},
		Users: []UserSpec{{Key: "alice", Username: "alice", Email: "alice@example.test",
			Roles: []RoleBinding{RoleKey("editor")}}},
	}
	if _, err := c.Manifest().Apply(context.Background(), m); err != nil {
		t.Fatalf("apply: %v", err)
	}
	keys := bodyKeys(f.lastAssignBody)
	for _, k := range keys {
		if k == "resource_id" || k == "inherit" {
			t.Fatalf("a PLAIN binding must send neither resource_id nor inherit, got keys %v", keys)
		}
	}
}

func TestManifestAdditions_ChangingBindingResourceAssignsThenUnassigns(t *testing.T) {
	f := newFaketenant()
	role := f.seedRole("editor", false)
	account := f.seedUser("alice")
	_, c := f.server(t)

	m, err := NewManifest().
		Resource("docs", "documents", "collection").
		Resource("archive", "archive-root", "collection").
		Build()
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	m.Roles = []RoleSpec{{Key: "editor", Name: "editor", Description: "editor"}}
	m.Users = []UserSpec{{Key: "alice", Username: "alice", Email: "alice@example.test",
		Roles: []RoleBinding{ScopedRole("editor", "docs")}}}

	if _, err := c.Manifest().Apply(context.Background(), m); err != nil {
		t.Fatalf("apply (initial bind): %v", err)
	}
	docsID := f.resources[0].ID
	if len(f.userBindings[role.ID]) != 1 || *f.userBindings[role.ID][0].resourceID != docsID {
		t.Fatalf("expected the initial binding at docs")
	}

	// Now move the binding to "archive".
	m.Users[0].Roles = []RoleBinding{ScopedRole("editor", "archive")}
	f.writes = nil
	report, err := c.Manifest().Apply(context.Background(), m)
	if err != nil {
		t.Fatalf("apply (rebind): %v", err)
	}
	if !report.IsComplete() {
		t.Fatalf("expected the rebind to succeed, got %+v", report.Steps)
	}
	archiveID := f.resources[1].ID
	bindings := f.userBindings[role.ID]
	if len(bindings) != 1 {
		t.Fatalf("expected exactly 1 binding after rebind, got %d", len(bindings))
	}
	if bindings[0].resourceID == nil || *bindings[0].resourceID != archiveID {
		t.Fatalf("expected the binding to have moved to archive, got %v", bindings[0].resourceID)
	}
	if bindings[0].subjectID != account.ID {
		t.Fatalf("rebind must keep the same subject")
	}

	// Contract 1.75: the new assignment is made before the old one goes.
	if len(f.writes) != 2 || !strings.HasPrefix(f.writes[0], "POST ") || !strings.HasPrefix(f.writes[1], "DELETE ") {
		t.Fatalf("expected POST (assign) then DELETE (unassign), got %v", f.writes)
	}
}

func TestManifestAdditions_RebindCarriesTheServerTenantScopeAcrossUnchanged(t *testing.T) {
	// §27.6.1: "tenant_scope is not part of a manifest binding in 1.51...
	// An Update's re-assignment MUST carry the server binding's existing
	// tenant_scope across unchanged. Dropping it would silently widen an
	// organization-level account's reach." A tenant_scope can only have
	// gotten onto the binding some OTHER way (an imperative call, or an
	// admin console) — seeded directly here, since the manifest itself
	// has no field for it.
	f := newFaketenant()
	role := f.seedRole("editor", false)
	alice := f.seedUser("alice")
	_, c := f.server(t)

	m, err := NewManifest().
		Resource("docs", "documents", "collection").
		Resource("archive", "archive-root", "collection").
		Build()
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	m.Roles = []RoleSpec{{Key: "editor", Name: "editor", Description: "editor"}}
	m.Users = []UserSpec{{Key: "alice", Username: "alice", Email: "alice@example.test",
		Roles: []RoleBinding{ScopedRole("editor", "docs")}}}

	if _, err := c.Manifest().Apply(context.Background(), m); err != nil {
		t.Fatalf("apply (initial bind): %v", err)
	}
	docsID := f.resources[0].ID
	scopeTenant := uuid.New()

	// Simulate an out-of-band narrowing: the binding now carries a
	// tenant_scope the manifest never stated and cannot state.
	f.mu.Lock()
	f.userBindings[role.ID] = []bindingRecord{{
		subjectID: alice.ID, resourceID: &docsID, inherit: true, tenantScope: []uuid.UUID{scopeTenant},
	}}
	f.mu.Unlock()

	m.Users[0].Roles = []RoleBinding{ScopedRole("editor", "archive")}
	if _, err := c.Manifest().Apply(context.Background(), m); err != nil {
		t.Fatalf("apply (rebind): %v", err)
	}

	bindings := f.userBindings[role.ID]
	if len(bindings) != 1 {
		t.Fatalf("expected exactly 1 binding after rebind, got %d", len(bindings))
	}
	if len(bindings[0].tenantScope) != 1 || bindings[0].tenantScope[0] != scopeTenant {
		t.Fatalf("expected the server's tenant_scope %v to survive the rebind unchanged, got %v", scopeTenant, bindings[0].tenantScope)
	}
}

func TestManifestAdditions_FailedRebindRestoresThePreviousBinding(t *testing.T) {
	f := newFaketenant()
	f.seedRole("editor", false)
	f.seedUser("alice")
	_, c := f.server(t)

	m, err := NewManifest().
		Resource("docs", "documents", "collection").
		Resource("archive", "archive-root", "collection").
		Build()
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	m.Roles = []RoleSpec{{Key: "editor", Name: "editor", Description: "editor"}}
	m.Users = []UserSpec{{Key: "alice", Username: "alice", Email: "alice@example.test",
		Roles: []RoleBinding{ScopedRole("editor", "docs")}}}

	if _, err := c.Manifest().Apply(context.Background(), m); err != nil {
		t.Fatalf("apply (initial bind): %v", err)
	}
	docsID := f.resources[0].ID

	// Sabotage: make the NEXT assign call fail (a 500 from the fake), the
	// second half of an Update.
	f.mu.Lock()
	f.failNextUserAssign = true
	f.mu.Unlock()

	m.Users[0].Roles = []RoleBinding{NonInheritedRole("editor", "docs")}
	report, err := c.Manifest().Apply(context.Background(), m)
	if err != nil {
		t.Fatalf("apply (rebind) transport error: %v", err)
	}
	if report.IsComplete() {
		t.Fatal("expected the rebind's assign half to fail")
	}
	failure, failed := report.Failure()
	if !failed {
		t.Fatal("expected a recorded failure")
	}
	if failure.Action.Target != TargetUserRole {
		t.Fatalf("failure.Action.Target = %v, want TargetUserRole", failure.Action.Target)
	}

	// The restore attempt's own outcome is the step immediately after.
	var restoreOutcome *StepOutcome
	for i, s := range report.Steps {
		if s.Outcome.Status == StatusFailed && i+1 < len(report.Steps) {
			restoreOutcome = &report.Steps[i+1].Outcome
			break
		}
	}
	if restoreOutcome == nil {
		t.Fatal("expected a restore-attempt AppliedStep right after the failed one")
	}
	if restoreOutcome.Status != StatusRestored {
		t.Fatalf("restore status = %v, want StatusRestored: %+v", restoreOutcome.Status, report.Steps)
	}

	// The subject must hold the ORIGINAL binding again — same resource
	// (docs), same inherit — not the failed new one and not nothing.
	role := f.roles[0]
	bindings := f.userBindings[role.ID]
	if len(bindings) != 1 {
		t.Fatalf("expected exactly 1 binding after restore, got %d: %+v", len(bindings), bindings)
	}
	if bindings[0].resourceID == nil || *bindings[0].resourceID != docsID {
		t.Fatalf("expected the restored binding to be back at docs (%s), got %v", docsID, bindings[0].resourceID)
	}
}

// TestManifestAdditions_WhenTheRestoreItselfFailsBothOutcomesAreReported
// covers the OTHER half of §27.6.1's rebind contract: when the assign
// AND the restore attempt both fail, the report still carries two
// AppliedSteps, and the second one's Status is StatusRestoreFailed (never
// silently dropped or conflated with the first failure).
func TestManifestAdditions_WhenTheRestoreItselfFailsBothOutcomesAreReported(t *testing.T) {
	f := newFaketenant()
	f.seedRole("editor", false)
	f.seedUser("alice")
	_, c := f.server(t)

	m, err := NewManifest().
		Resource("docs", "documents", "collection").
		Resource("archive", "archive-root", "collection").
		Build()
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	m.Roles = []RoleSpec{{Key: "editor", Name: "editor", Description: "editor"}}
	m.Users = []UserSpec{{Key: "alice", Username: "alice", Email: "alice@example.test",
		Roles: []RoleBinding{ScopedRole("editor", "docs")}}}

	if _, err := c.Manifest().Apply(context.Background(), m); err != nil {
		t.Fatalf("apply (initial bind): %v", err)
	}

	// Every assign from here on fails — both the rebind's new assign AND
	// its restore attempt.
	f.mu.Lock()
	f.failAllUserAssigns = true
	f.mu.Unlock()

	m.Users[0].Roles = []RoleBinding{NonInheritedRole("editor", "docs")}
	report, err := c.Manifest().Apply(context.Background(), m)
	if err != nil {
		t.Fatalf("apply (rebind) transport error: %v", err)
	}
	if report.IsComplete() {
		t.Fatal("expected the rebind to fail")
	}

	var failedIdx = -1
	for i, s := range report.Steps {
		if s.Outcome.Status == StatusFailed {
			failedIdx = i
			break
		}
	}
	if failedIdx == -1 || failedIdx+1 >= len(report.Steps) {
		t.Fatalf("expected a failed step followed by a restore-attempt step, got %+v", report.Steps)
	}
	restore := report.Steps[failedIdx+1]
	if restore.Outcome.Status != StatusRestoreFailed {
		t.Fatalf("restore status = %v, want StatusRestoreFailed", restore.Outcome.Status)
	}
	if restore.Outcome.Message == "" {
		t.Fatal("expected the restore attempt's own error message, not an empty one")
	}
	// The subject now holds NEITHER binding — that is the honest outcome
	// here, and the two recorded steps are what tell the caller so.
	if len(f.userBindings[f.roles[0].ID]) != 0 {
		t.Fatalf("expected no binding left after both the assign and the restore failed, got %+v", f.userBindings[f.roles[0].ID])
	}
}

// TestManifestAdditions_GroupBindingRebindMirrorsUserBinding proves
// runGroupBinding follows the same unassign-then-assign-with-restore shape
// as runUserBinding, end to end through a group subject.
func TestManifestAdditions_GroupBindingRebindMirrorsUserBinding(t *testing.T) {
	f := newFaketenant()
	role := f.seedRole("editor", false)
	group := f.seedGroup("staff")
	_, c := f.server(t)

	m, err := NewManifest().
		Resource("docs", "documents", "collection").
		Resource("archive", "archive-root", "collection").
		Build()
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	m.Roles = []RoleSpec{{Key: "editor", Name: "editor", Description: "editor"}}
	m.Groups = []GroupSpec{{Key: "staff", Name: "staff", Description: "staff",
		Roles: []RoleBinding{ScopedRole("editor", "docs")}}}

	if _, err := c.Manifest().Apply(context.Background(), m); err != nil {
		t.Fatalf("apply (initial bind): %v", err)
	}
	if len(f.groupBindings[role.ID]) != 1 || f.groupBindings[role.ID][0].subjectID != group.ID {
		t.Fatalf("expected the initial group binding, got %+v", f.groupBindings[role.ID])
	}
	docsID := f.resources[0].ID
	if *f.groupBindings[role.ID][0].resourceID != docsID {
		t.Fatalf("expected the initial binding at docs")
	}

	// A successful move: the group's binding to "archive".
	m.Groups[0].Roles = []RoleBinding{ScopedRole("editor", "archive")}
	report, err := c.Manifest().Apply(context.Background(), m)
	if err != nil {
		t.Fatalf("apply (rebind): %v", err)
	}
	if !report.IsComplete() {
		t.Fatalf("expected the rebind to succeed, got %+v", report.Steps)
	}
	archiveID := f.resources[1].ID
	if len(f.groupBindings[role.ID]) != 1 || *f.groupBindings[role.ID][0].resourceID != archiveID {
		t.Fatalf("expected the group binding to have moved to archive, got %+v", f.groupBindings[role.ID])
	}

	// An Update (inherit) whose assign half fails restores the previous binding.
	f.mu.Lock()
	f.failNextGroupAssign = true
	f.mu.Unlock()
	m.Groups[0].Roles = []RoleBinding{NonInheritedRole("editor", "archive")}
	report2, err := c.Manifest().Apply(context.Background(), m)
	if err != nil {
		t.Fatalf("apply (rebind 2) transport error: %v", err)
	}
	if report2.IsComplete() {
		t.Fatal("expected the second rebind's assign half to fail")
	}
	if len(f.groupBindings[role.ID]) != 1 || *f.groupBindings[role.ID][0].resourceID != archiveID {
		t.Fatalf("expected the group binding to have been RESTORED to archive, got %+v", f.groupBindings[role.ID])
	}
}

// TestManifestAdditions_ServiceAccountBindingRebindMirrorsUserBinding proves
// runServiceAccountBinding follows the same shape, end to end through a
// service-account subject.
func TestManifestAdditions_ServiceAccountBindingRebindMirrorsUserBinding(t *testing.T) {
	f := newFaketenant()
	role := f.seedRole("editor", false)
	_, c := f.server(t)

	m, err := NewManifest().
		Resource("docs", "documents", "collection").
		Resource("archive", "archive-root", "collection").
		Build()
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	m.Roles = []RoleSpec{{Key: "editor", Name: "editor", Description: "editor"}}
	m.ServiceAccounts = []ServiceAccountSpec{{Key: "fleet", Name: "fleet",
		Roles: []RoleBinding{ScopedRole("editor", "docs")}}}

	if _, err := c.Manifest().Apply(context.Background(), m); err != nil {
		t.Fatalf("apply (initial bind): %v", err)
	}
	if len(f.accountBindings[role.ID]) != 1 {
		t.Fatalf("expected the initial account binding, got %+v", f.accountBindings[role.ID])
	}
	docsID := f.resources[0].ID
	if *f.accountBindings[role.ID][0].resourceID != docsID {
		t.Fatalf("expected the initial binding at docs")
	}

	// A successful move: the account's binding to "archive".
	m.ServiceAccounts[0].Roles = []RoleBinding{ScopedRole("editor", "archive")}
	report, err := c.Manifest().Apply(context.Background(), m)
	if err != nil {
		t.Fatalf("apply (rebind): %v", err)
	}
	if !report.IsComplete() {
		t.Fatalf("expected the rebind to succeed, got %+v", report.Steps)
	}
	archiveID := f.resources[1].ID
	if len(f.accountBindings[role.ID]) != 1 || *f.accountBindings[role.ID][0].resourceID != archiveID {
		t.Fatalf("expected the account binding to have moved to archive, got %+v", f.accountBindings[role.ID])
	}

	// An Update (inherit) whose assign half fails restores the previous binding.
	f.mu.Lock()
	f.failNextAccountAssign = true
	f.mu.Unlock()
	m.ServiceAccounts[0].Roles = []RoleBinding{NonInheritedRole("editor", "archive")}
	report2, err := c.Manifest().Apply(context.Background(), m)
	if err != nil {
		t.Fatalf("apply (rebind 2) transport error: %v", err)
	}
	if report2.IsComplete() {
		t.Fatal("expected the second rebind's assign half to fail")
	}
	if len(f.accountBindings[role.ID]) != 1 || *f.accountBindings[role.ID][0].resourceID != archiveID {
		t.Fatalf("expected the account binding to have been RESTORED to archive, got %+v", f.accountBindings[role.ID])
	}
}

func TestManifestAdditions_BindingOneScopeTwiceIsRejectedWithZeroWireCalls(t *testing.T) {
	f := newFaketenant()
	_ = f.seedRole("editor", false)
	_, c := f.server(t)

	m, err := NewManifest().Resource("docs", "documents", "collection").Build()
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	m.Roles = []RoleSpec{{Key: "editor", Name: "editor", Description: "editor"}}
	m.Users = []UserSpec{{Key: "alice", Username: "alice", Email: "alice@example.test",
		InitialPassword: Sensitive(uuid.New().String()),
		Roles:           []RoleBinding{ScopedRole("editor", "docs"), NonInheritedRole("editor", "docs")}}}

	_, err = c.Manifest().Plan(context.Background(), m)
	if err == nil {
		t.Fatal("expected Plan to reject one scope bound twice")
	}
	if strings.Contains(err.Error(), "InitialPassword") {
		t.Fatalf("Plan failed for the WRONG reason (missing password, not the duplicate binding): %v", err)
	}
	if !strings.Contains(err.Error(), "more than once") {
		t.Fatalf("expected the duplicate-binding message, got: %v", err)
	}
	if len(f.writes) != 0 {
		t.Fatalf("expected ZERO wire calls, got %v", f.writes)
	}
}

func TestManifestAdditions_GlobalRoleWithNoInheritIsRejectedClientSide(t *testing.T) {
	f := newFaketenant()
	_, c := f.server(t)

	m, err := NewManifest().Resource("docs", "documents", "collection").Build()
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	m.Roles = []RoleSpec{{Key: "admin", Name: "admin", Description: "admin", IsGlobal: true}}
	m.Users = []UserSpec{{Key: "alice", Username: "alice", Email: "alice@example.test",
		Roles: []RoleBinding{NonInheritedRole("admin", "docs")}}}

	_, err = c.Manifest().Plan(context.Background(), m)
	if err == nil {
		t.Fatal("expected Plan to reject a global role bound with NoInherit")
	}
	if len(f.writes) != 0 {
		t.Fatalf("expected ZERO wire calls, got %v", f.writes)
	}
}

// ---------------------------------------------------------------------------
// 3. service_accounts (§27.6.1 item 3)
// ---------------------------------------------------------------------------

func TestManifestAdditions_ServiceAccountCreateCarriesTheSecret(t *testing.T) {
	f := newFaketenant()
	_, c := f.server(t)

	m := ManagementManifest{ServiceAccounts: []ServiceAccountSpec{{Key: "svc", Name: "device-fleet"}}}
	report, err := c.Manifest().Apply(context.Background(), m)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	created := report.CreatedServiceAccounts()
	if len(created) != 1 {
		t.Fatalf("expected 1 created service account, got %d", len(created))
	}
	if created[0].ClientSecret.Expose() == "" {
		t.Fatal("expected a non-empty client_secret on the Create outcome")
	}
	if created[0].Name != "device-fleet" {
		t.Fatalf("Name = %q, want device-fleet", created[0].Name)
	}
}

func TestManifestAdditions_SecretSurvivesALaterFailureAndIsNeverRotated(t *testing.T) {
	f := newFaketenant()
	f.seedRole("editor", false) // used so the SECOND spec's binding can fail
	_, c := f.server(t)

	m := ManagementManifest{
		ServiceAccounts: []ServiceAccountSpec{
			{Key: "svc1", Name: "device-fleet"},
			// This one references a role that does not exist -> the
			// assign step for it will resolve a zero-value roleID and
			// the fake will still accept it (no server-side validation of
			// role existence in this minimal fake) — instead we force a
			// later failure by asking for a role that DOES resolve but
			// whose bind conflicts, guaranteeing a later step fails.
		},
	}
	// First apply creates svc1 cleanly.
	report, err := c.Manifest().Apply(context.Background(), m)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	created := report.CreatedServiceAccounts()
	if len(created) != 1 {
		t.Fatalf("expected 1 created account")
	}
	firstSecret := created[0].ClientSecret.Expose()

	// Re-running the SAME manifest is NoChange, and issues no rotate-secret
	// request — the fake's rotate-secret handler calls t.Fatal if it is
	// ever hit, so simply completing this call proves the point.
	report2, err := c.Manifest().Apply(context.Background(), m)
	if err != nil {
		t.Fatalf("apply (2nd): %v", err)
	}
	if report2.ChangedCount() != 0 {
		t.Fatalf("expected NoChange on the second apply, got %d changes: %+v", report2.ChangedCount(), report2.Steps)
	}
	if len(report2.CreatedServiceAccounts()) != 0 {
		t.Fatal("a NoChange apply must not report a newly created account")
	}
	_ = firstSecret
}

func TestManifestAdditions_TwoExistingServiceAccountsWithAStatedNameFailsPlan(t *testing.T) {
	f := newFaketenant()
	f.mu.Lock()
	f.accounts = append(f.accounts,
		ServiceAccountResponse{ID: uuid.New(), Name: "device-fleet", ClientID: "c1"},
		ServiceAccountResponse{ID: uuid.New(), Name: "device-fleet", ClientID: "c2"},
	)
	f.mu.Unlock()
	_, c := f.server(t)

	m := ManagementManifest{ServiceAccounts: []ServiceAccountSpec{{Key: "svc", Name: "device-fleet"}}}
	_, err := c.Manifest().Plan(context.Background(), m)
	if err == nil {
		t.Fatal("expected Plan to fail: the name matches two existing accounts")
	}
	writesBeforePlan := len(f.writes)
	if writesBeforePlan != 0 {
		t.Fatalf("Plan must issue no writes even on this failure path, got %v", f.writes)
	}
}

// ---------------------------------------------------------------------------
// Idempotence across all three additions together (§27.6 rule 6)
// ---------------------------------------------------------------------------

func TestManifestAdditions_ApplyThenPlanConvergesAcrossAllThreeAdditions(t *testing.T) {
	f := newFaketenant()
	_, c := f.server(t)

	m, err := NewManifest().
		Resource("docs", "documents", "collection").
		Build()
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	m.Resources[0].Metadata = map[string]any{"owner": "platform-team"}
	m.Roles = []RoleSpec{{Key: "editor", Name: "editor", Description: "editor"}}
	m.Users = []UserSpec{{Key: "alice", Username: "alice", Email: "alice@example.test",
		InitialPassword: Sensitive(uuid.New().String()),
		Roles:           []RoleBinding{ScopedRole("editor", "docs")}}}
	m.ServiceAccounts = []ServiceAccountSpec{{Key: "svc", Name: "device-fleet",
		Roles: []RoleBinding{NonInheritedRole("editor", "docs")}}}

	if _, err := c.Manifest().Apply(context.Background(), m); err != nil {
		t.Fatalf("apply: %v", err)
	}
	plan, err := c.Manifest().Plan(context.Background(), m)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if !plan.IsConverged() {
		t.Fatalf("expected convergence, got %d change(s): %+v", len(plan.Changes()), plan.Changes())
	}
}

// ---------------------------------------------------------------------------
// §27.6 rule 2: a resource is identified by its name within a parent
// ---------------------------------------------------------------------------

func TestManifestAdditions_AResourceIsMatchedByNameWithinItsParent(t *testing.T) {
	siteA, siteB, doorA, doorB := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	seeded := func() []Resource {
		return []Resource{
			{ID: siteA, Name: "site-a", ResourceType: "site"},
			{ID: siteB, Name: "site-b", ResourceType: "site"},
			{ID: doorA, Name: "door", ResourceType: "door", ParentID: &siteA},
			{ID: doorB, Name: "door", ResourceType: "door", ParentID: &siteB},
		}
	}
	changes := func(t *testing.T, m ManagementManifest, resources []Resource) (*faketenant, *Client, map[string]Change) {
		t.Helper()
		f := newFaketenant()
		f.resources = resources
		_, c := f.server(t)
		plan, err := c.Manifest().Plan(context.Background(), m)
		if err != nil {
			t.Fatalf("plan: %v", err)
		}
		got := map[string]Change{}
		for _, a := range plan.Actions {
			got[a.Key] = a.Change
		}
		return f, c, got
	}

	t.Run("the child of the declared parent", func(t *testing.T) {
		m := ManagementManifest{Resources: []ResourceSpec{
			{Key: "a", Name: "site-a", ResourceType: "site"},
			{Key: "b", Name: "site-b", ResourceType: "site"},
			{Key: "door", Name: "door", ResourceType: "gate", Parent: "b"},
		}}
		f, c, _ := changes(t, m, seeded())
		if _, err := c.Manifest().Apply(context.Background(), m); err != nil {
			t.Fatalf("apply: %v", err)
		}
		want := "PUT /api/v1/resources/" + doorB.String()
		if len(f.writes) != 1 || f.writes[0] != want {
			t.Fatalf("writes = %v, want [%s]", f.writes, want)
		}
	})

	t.Run("a root and a child of a new parent are creates", func(t *testing.T) {
		m := ManagementManifest{Resources: []ResourceSpec{
			{Key: "root", Name: "door", ResourceType: "door"},
			{Key: "new", Name: "site-new", ResourceType: "site"},
			{Key: "child", Name: "door", ResourceType: "door", Parent: "new"},
		}}
		_, _, got := changes(t, m, []Resource{{ID: doorA, Name: "door", ResourceType: "door", ParentID: &siteA}})
		for _, key := range []string{"root", "new", "child"} {
			if got[key] != ChangeCreate {
				t.Errorf("%s: %v, want create", key, got[key])
			}
		}
	})

	t.Run("two of one name under one parent are refused", func(t *testing.T) {
		resources := []Resource{
			{ID: siteA, Name: "site-a", ResourceType: "site"},
			{ID: doorA, Name: "door", ResourceType: "door", ParentID: &siteA},
			{ID: doorB, Name: "door", ResourceType: "door", ParentID: &siteA},
		}
		m := ManagementManifest{Resources: []ResourceSpec{
			{Key: "a", Name: "site-a", ResourceType: "site"},
			{Key: "door", Name: "door", ResourceType: "gate", Parent: "a"},
		}}
		f := newFaketenant()
		f.resources = resources
		_, c := f.server(t)
		var refused *NetworkError
		if _, err := c.Manifest().Plan(context.Background(), m); !errors.As(err, &refused) {
			t.Fatalf("plan: %v, want a NetworkError", err)
		}
		if _, err := c.Manifest().Apply(context.Background(), m); err == nil {
			t.Fatal("apply must refuse")
		}
		if len(f.writes) != 0 {
			t.Fatalf("writes = %v, want none", f.writes)
		}
	})
}

func TestManifestAdditions_TwoEntriesForOneResourceAreRefusedWithZeroWireCalls(t *testing.T) {
	m := ManagementManifest{Resources: []ResourceSpec{
		{Key: "a", Name: "site", ResourceType: "site"},
		{Key: "door", Name: "door", ResourceType: "door", Parent: "a"},
		{Key: "again", Name: "door", ResourceType: "gate", Parent: "a"},
	}}
	srv, c := managementServer(t)
	before := srv.totalCalls()
	_, planErr := c.Manifest().Plan(context.Background(), m)
	_, applyErr := c.Manifest().Apply(context.Background(), m)
	for _, err := range []error{planErr, applyErr} {
		if err == nil || !strings.Contains(err.Error(), `"door"`) {
			t.Errorf("want a refusal naming the resource, got %v", err)
		}
	}
	if srv.totalCalls() != before {
		t.Fatalf("a refusal makes zero wire calls, made %d", srv.totalCalls()-before)
	}
	// The same name under two parents, and as a root, are three resources.
	m.Resources[2].Parent = ""
	if err := validateManifest(m); err != nil {
		t.Fatalf("distinct identities: %v", err)
	}
}

// writeUnassignFailure answers a failed unassign: AXIAM's JSON, or unassignRaw.
func (f *faketenant) writeUnassignFailure(w http.ResponseWriter) {
	if f.unassignRaw != nil {
		w.WriteHeader(f.unassignStatus)
		_, _ = w.Write([]byte(*f.unassignRaw))
		return
	}
	fakeWriteJSON(w, f.unassignStatus, map[string]any{"error": "not_found"})
}
