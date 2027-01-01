package axiam

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/ilpanich/axiam-go-sdk/internal/conformance"
)

type grantVector struct {
	EffectValue string   `json:"effect"`
	ScopeIDs    []string `json:"scope_ids"`
}

type grantRequest struct {
	Method string         `json:"method"`
	Path   string         `json:"path"`
	Body   map[string]any `json:"body"`
	Answer int            `json:"answer"`
}

type grantCase struct {
	Name   string       `json:"name"`
	Held   *grantVector `json:"held"`
	Stated struct {
		Effect string   `json:"effect"`
		Scopes []string `json:"scopes"`
	} `json:"stated"`
	Plan      string         `json:"plan"`
	Requests  []grantRequest `json:"requests"`
	RoleHolds string         `json:"role_holds"`
}

// normaliseGrantBody is the vector file's rule for comparing a grant request:
// scope_ids as a set, omitted is empty, an omitted effect is allow.
func normaliseGrantBody(body map[string]any) map[string]any {
	effect, _ := body["effect"].(string)
	if effect == "" {
		effect = "allow"
	}
	ids := []string{}
	list, _ := body["scope_ids"].([]any)
	for _, id := range list {
		ids = append(ids, id.(string))
	}
	slices.Sort(ids)
	return map[string]any{"permission_id": body["permission_id"], "effect": effect, "scope_ids": ids}
}

func TestConformance_ManifestGrants(t *testing.T) {
	var group struct {
		RoleID       string            `json:"role_id"`
		PermissionID string            `json:"permission_id"`
		Scopes       map[string]string `json:"scopes"`
		Cases        []grantCase       `json:"cases"`
	}
	conformance.Group(t, "manifest_grants", &group)
	const resourceID = "55555555-5555-4555-8555-555555555555"
	roleID := uuid.MustParse(group.RoleID)

	for _, tc := range group.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			if tc.Plan != "NoChange" && tc.Plan != "Update" && tc.Plan != "Create" {
				t.Fatalf("unknown expectation %q", tc.Plan)
			}
			if tc.RoleHolds != "held" && tc.RoleHolds != "stated" && tc.RoleHolds != "neither" {
				t.Fatalf("unknown role_holds %q", tc.RoleHolds)
			}
			srv, client := managementServer(t)
			page := func(items ...any) string {
				raw, _ := json.Marshal(map[string]any{"items": items, "total": len(items), "offset": 0, "limit": 200})
				return string(raw)
			}
			srv.mount("GET", "/api/v1/resources", 200, page(map[string]any{"id": resourceID, "name": "docs", "resource_type": "folder"}))
			scopes := []any{}
			for name, id := range group.Scopes {
				scopes = append(scopes, map[string]any{"id": id, "name": name, "description": name, "resource_id": resourceID})
			}
			rawScopes, _ := json.Marshal(scopes)
			srv.mount("GET", "/api/v1/resources/"+resourceID+"/scopes", 200, string(rawScopes))
			srv.mount("GET", "/api/v1/permissions", 200, page(map[string]any{"id": group.PermissionID, "action": "doc:read", "description": "read"}))
			srv.mount("GET", "/api/v1/roles", 200, page(map[string]any{"id": group.RoleID, "name": "reader", "description": "reader"}))
			srv.mount("GET", "/api/v1/groups", 200, page())
			srv.mount("GET", "/api/v1/users", 200, page())
			base := "/api/v1/roles/" + roleID.String()
			held := []any{}
			if tc.Held != nil {
				held = append(held, map[string]any{
					"effect": tc.Held.EffectValue, "scope_ids": tc.Held.ScopeIDs, "scopes": []any{},
					"permission": map[string]any{"id": group.PermissionID, "action": "doc:read", "description": "read"},
				})
			}
			rawHeld, _ := json.Marshal(held)
			srv.mount("GET", base+"/users", 200, "[]")
			srv.mount("GET", base+"/groups", 200, "[]")

			var sent []grantRequest
			record := func(want grantRequest) {
				var route *mountedRoute
				route = srv.mountFunc(want.Method, want.Path, func(w http.ResponseWriter, r *http.Request) {
					got := grantRequest{Method: r.Method, Path: r.URL.Path}
					if raw := route.requests[len(route.requests)-1].body; len(raw) > 0 {
						_ = json.Unmarshal(raw, &got.Body)
					}
					sent = append(sent, got)
					if want.Answer >= 400 {
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(want.Answer)
						body := `{"error":"authorization_denied"}`
						if want.Answer == 404 {
							body = `{"error":"not_found"}`
						}
						_, _ = io.WriteString(w, body)
						return
					}
					w.WriteHeader(want.Answer)
				})
			}
			for _, want := range tc.Requests {
				record(want)
			}
			srv.mountFunc("GET", base+"/permissions", func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write(rawHeld)
			})

			var stated []string
			if tc.Stated.Scopes != nil {
				stated = []string{}
				stated = append(stated, tc.Stated.Scopes...)
			}
			manifest := ManagementManifest{
				Resources: []ResourceSpec{{Key: "docs", Name: "docs", ResourceType: "folder", Scopes: []ScopeSpec{
					{Key: "read", Name: "read", Description: "read"},
					{Key: "write", Name: "write", Description: "write"},
				}}},
				Permissions: []PermissionSpec{{Key: "p", Action: "doc:read", Description: "read"}},
				Roles: []RoleSpec{{Key: "r", Name: "reader", Description: "reader", Grants: []GrantSpec{
					{Permission: "p", Effect: tc.Stated.Effect, Scopes: stated},
				}}},
			}
			plan, err := client.Manifest().Plan(context.Background(), manifest)
			if err != nil {
				t.Fatalf("Plan: %v", err)
			}
			want := map[string]Change{"NoChange": ChangeNone, "Update": ChangeUpdate, "Create": ChangeCreate}[tc.Plan]
			var grant PlannedAction
			for _, a := range plan.Actions {
				if a.Target == TargetRoleGrant {
					grant = a
				} else if a.Change != ChangeNone {
					t.Errorf("unexpected change: %+v", a)
				}
			}
			if grant.Change != want {
				t.Fatalf("plan = %q, want %q (%s)", grant.Change, want, grant.Summary)
			}

			report, err := client.Manifest().Apply(context.Background(), manifest)
			if err != nil {
				t.Fatalf("Apply: %v", err)
			}
			if len(sent) != len(tc.Requests) {
				t.Fatalf("sent %v, want %v", sent, tc.Requests)
			}
			refused := false
			for i, w := range tc.Requests {
				if sent[i].Method != w.Method || sent[i].Path != w.Path {
					t.Fatalf("request %d = %s %s, want %s %s", i, sent[i].Method, sent[i].Path, w.Method, w.Path)
				}
				if w.Body != nil && !reflect.DeepEqual(normaliseGrantBody(sent[i].Body), normaliseGrantBody(w.Body)) {
					t.Fatalf("request %d body = %v, want %v", i, sent[i].Body, w.Body)
				}
				refused = refused || (w.Answer >= 400 && w.Answer != 404)
			}
			failure, failed := report.Failure()
			if failed != refused {
				t.Fatalf("failed = %v, want %v (%+v)", failed, refused, failure)
			}
			for _, s := range report.Steps {
				if s.Action.Target != TargetRoleGrant {
					continue
				}
				if got := s.Outcome.RoleHoldsNeitherGrant; got != (tc.RoleHolds == "neither") {
					t.Errorf("RoleHoldsNeitherGrant = %v, role_holds %q", got, tc.RoleHolds)
				}
				if tc.RoleHolds == "neither" && !strings.Contains(s.Outcome.Message, "403") && s.Outcome.Message == "" {
					t.Error("the grant's error is not reported")
				}
			}
		})
	}
}
