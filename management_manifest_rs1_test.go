package axiam

// CONTRACT.md §27.6.1 and §27.9 (contract 1.75, RS-1): one role on several
// scopes. The key of a binding is (subject, role, resource).

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// rs1 is one subject of one kind bound to the role "editor" in a faketenant
// that already holds the resources "a" and "b".
type rs1 struct {
	f       *faketenant
	c       *Client
	role    Role
	subject uuid.UUID
	a, b    uuid.UUID
	rows    map[uuid.UUID][]bindingRecord
	kind    string
}

func newRS1(t *testing.T, kind string) *rs1 {
	t.Helper()
	f := newFaketenant()
	s := &rs1{f: f, kind: kind, role: f.seedRole("editor", false)}
	switch kind {
	case "user":
		s.subject, s.rows = f.seedUser("alice").ID, f.userBindings
	case "group":
		s.subject, s.rows = f.seedGroup("staff").ID, f.groupBindings
	case "service account":
		s.subject, s.rows = uuid.New(), f.accountBindings
		f.accounts = append(f.accounts, ServiceAccountResponse{ID: s.subject, Name: "fleet"})
	}
	s.a, s.b = uuid.New(), uuid.New()
	f.resources = append(f.resources,
		Resource{ID: s.a, Name: "a", ResourceType: "collection"},
		Resource{ID: s.b, Name: "b", ResourceType: "collection"})
	_, s.c = f.server(t)
	return s
}

func (s *rs1) manifest(bindings ...RoleBinding) ManagementManifest {
	m := ManagementManifest{
		Resources: []ResourceSpec{{Key: "a", Name: "a", ResourceType: "collection"}, {Key: "b", Name: "b", ResourceType: "collection"}},
		Roles:     []RoleSpec{{Key: "editor", Name: "editor", Description: "editor"}},
	}
	switch s.kind {
	case "user":
		m.Users = []UserSpec{{Key: "s", Username: "alice", Email: "alice@example.test", Roles: bindings}}
	case "group":
		m.Groups = []GroupSpec{{Key: "s", Name: "staff", Description: "staff", Roles: bindings}}
	case "service account":
		m.ServiceAccounts = []ServiceAccountSpec{{Key: "s", Name: "fleet", Roles: bindings}}
	}
	return m
}

// hold seeds one assignment per resource (nil: tenant-wide).
func (s *rs1) hold(resources ...*uuid.UUID) {
	for _, r := range resources {
		s.rows[s.role.ID] = append(s.rows[s.role.ID], bindingRecord{subjectID: s.subject, resourceID: r, inherit: true})
	}
}

// plan returns the changes of the binding entries, having written nothing.
func (s *rs1) plan(t *testing.T, m ManagementManifest) []Change {
	t.Helper()
	s.f.writes = nil
	p, err := s.c.Manifest().Plan(context.Background(), m)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if len(s.f.writes) != 0 {
		t.Fatalf("plan wrote: %v", s.f.writes)
	}
	var out []Change
	for _, a := range p.Actions {
		if a.Target == TargetUserRole || a.Target == TargetGroupRole || a.Target == TargetServiceAccountRole {
			out = append(out, a.Change)
		}
	}
	return out
}

func (s *rs1) apply(t *testing.T, m ManagementManifest) ApplyReport {
	t.Helper()
	s.f.writes, s.f.unassigns = nil, nil
	report, err := s.c.Manifest().Apply(context.Background(), m)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	return report
}

func (s *rs1) methods() []string {
	var out []string
	for _, w := range s.f.writes {
		method, _, _ := strings.Cut(w, " ")
		out = append(out, method)
	}
	return out
}

func forEachSubjectKind(t *testing.T, test func(t *testing.T, kind string)) {
	for _, kind := range []string{"user", "group", "service account"} {
		t.Run(kind, func(t *testing.T) { test(t, kind) })
	}
}

func TestRS1_SeveralScopesAreSeveralCreates(t *testing.T) {
	forEachSubjectKind(t, func(t *testing.T, kind string) {
		s := newRS1(t, kind)
		m := s.manifest(RoleKey("editor"), ScopedRole("editor", "a"), ScopedRole("editor", "b"))
		if got := s.plan(t, m); !slices.Equal(got, []Change{ChangeCreate, ChangeCreate, ChangeCreate}) {
			t.Fatalf("plan = %v", got)
		}
		if report := s.apply(t, m); !report.IsComplete() || report.ChangedCount() != 3 || len(s.f.writes) != 3 {
			t.Fatalf("apply: %+v %v", report.Steps, s.f.writes)
		}
		if got := s.plan(t, m); !slices.Equal(got, []Change{ChangeNone, ChangeNone, ChangeNone}) {
			t.Fatalf("second plan = %v", got)
		}
	})
}

func TestRS1_MovingAssignsBeforeItRemoves(t *testing.T) {
	forEachSubjectKind(t, func(t *testing.T, kind string) {
		s := newRS1(t, kind)
		s.hold(&s.a)
		m := s.manifest(ScopedRole("editor", "b"))
		if got := s.plan(t, m); !slices.Equal(got, []Change{ChangeCreate, ChangeRemove}) {
			t.Fatalf("plan = %v", got)
		}

		// A refused assign leaves the subject as it was.
		s.f.failNextUserAssign, s.f.failNextGroupAssign, s.f.failNextAccountAssign = true, true, true
		report := s.apply(t, m)
		if report.IsComplete() || !slices.Equal(s.methods(), []string{"POST"}) || len(s.rows[s.role.ID]) != 1 {
			t.Fatalf("refused assign: %v %+v", s.f.writes, report.Steps)
		}

		// A refused unassign stops, and says what remains.
		s.f.failNextUserAssign, s.f.failNextGroupAssign, s.f.failNextAccountAssign = false, false, false
		s.f.failNextUnassign = true
		report = s.apply(t, m)
		failure, failed := report.Failure()
		if !failed || failure.Action.Change != ChangeRemove || !strings.Contains(failure.Message, "remains") ||
			!strings.Contains(failure.Message, `"a"`) || !slices.Equal(s.methods(), []string{"POST", "DELETE"}) {
			t.Fatalf("refused unassign: %v %+v", s.f.writes, failure)
		}

		// Running it again removes it.
		report = s.apply(t, m)
		if !report.IsComplete() || !slices.Equal(s.methods(), []string{"DELETE"}) ||
			!slices.Equal(s.f.unassigns, []string{s.a.String()}) || report.Steps[len(report.Steps)-1].Outcome.Status != StatusRemoved {
			t.Fatalf("second run: %v %+v", s.f.writes, report.Steps)
		}
		if got := s.plan(t, m); !slices.Equal(got, []Change{ChangeNone}) {
			t.Fatalf("converged plan = %v", got)
		}
	})
}

func TestRS1_TheManifestListsEveryScope(t *testing.T) {
	forEachSubjectKind(t, func(t *testing.T, kind string) {
		s := newRS1(t, kind)
		undeclared := uuid.MustParse("00000000-0000-4000-8000-000000000001")
		s.hold(&s.a, &s.b, nil, &undeclared)
		// Another role, and another subject's assignment of this one.
		other := s.f.seedRole("viewer", false)
		s.rows[other.ID] = []bindingRecord{{subjectID: s.subject, inherit: true}}
		s.rows[s.role.ID] = append(s.rows[s.role.ID], bindingRecord{subjectID: uuid.New(), resourceID: &s.a, inherit: true})
		m := s.manifest(ScopedRole("editor", "b"))
		if got := s.plan(t, m); !slices.Equal(got, []Change{ChangeNone, ChangeRemove, ChangeRemove, ChangeRemove}) {
			t.Fatalf("plan = %v", got)
		}
		p, _ := s.c.Manifest().Plan(context.Background(), m)
		if !slices.ContainsFunc(p.Actions, func(a PlannedAction) bool { return strings.Contains(a.Summary, undeclared.String()) }) {
			t.Fatal("an undeclared resource is named by its id")
		}
		if report := s.apply(t, m); !report.IsComplete() {
			t.Fatalf("apply: %+v", report.Steps)
		}
		// Tenant-wide first (no resource_id), then ascending ids.
		want := []string{"", undeclared.String(), s.a.String()}
		if !slices.Equal(s.f.unassigns, want) || len(s.rows[s.role.ID]) != 2 || len(s.rows[other.ID]) != 1 {
			t.Fatalf("unassigns = %q", s.f.unassigns)
		}
		// A subject that names no role loses nothing.
		if got := s.plan(t, s.manifest()); len(got) != 0 {
			t.Fatalf("no roles: plan = %v", got)
		}
	})
}

func TestRS1_InheritChangeIsAnUpdateOfThatScope(t *testing.T) {
	forEachSubjectKind(t, func(t *testing.T, kind string) {
		s := newRS1(t, kind)
		s.hold(&s.a, &s.b)
		m := s.manifest(ScopedRole("editor", "a"), NonInheritedRole("editor", "b"))
		if got := s.plan(t, m); !slices.Equal(got, []Change{ChangeNone, ChangeUpdate}) {
			t.Fatalf("plan = %v", got)
		}
	})
}

func TestRS1_TenantScopeIsCarriedOrRefused(t *testing.T) {
	forEachSubjectKind(t, func(t *testing.T, kind string) {
		t1, t2 := uuid.New(), uuid.New()
		add := func(s *rs1) ManagementManifest {
			return s.manifest(ScopedRole("editor", "a"), ScopedRole("editor", "b"), RoleKey("editor"))
		}

		s := newRS1(t, kind)
		s.hold(&s.a, &s.b)
		s.rows[s.role.ID][0].tenantScope = []uuid.UUID{t1, t2}
		s.rows[s.role.ID][1].tenantScope = []uuid.UUID{t2, t1}
		m := add(s)
		p, err := s.c.Manifest().Plan(context.Background(), m)
		if err != nil || !slices.ContainsFunc(p.Actions, func(a PlannedAction) bool {
			return a.Change == ChangeCreate && strings.Contains(a.Summary, t1.String())
		}) {
			t.Fatalf("the plan shows the carried tenant_scope: %v %+v", err, p.Actions)
		}
		if report := s.apply(t, m); !report.IsComplete() {
			t.Fatalf("apply: %+v", report.Steps)
		}
		if got := s.rows[s.role.ID][2].tenantScope; !slices.Equal(got, []uuid.UUID{t1, t2}) {
			t.Fatalf("carried %v", got)
		}

		// Two different ones: nothing to carry, refused before any write.
		s = newRS1(t, kind)
		s.hold(&s.a, &s.b)
		s.rows[s.role.ID][0].tenantScope = []uuid.UUID{t1}
		s.f.writes = nil
		_, planErr := s.c.Manifest().Plan(context.Background(), add(s))
		_, applyErr := s.c.Manifest().Apply(context.Background(), add(s))
		var validation *ValidationError
		if !errors.As(planErr, &validation) || !errors.As(applyErr, &validation) || len(s.f.writes) != 0 ||
			!strings.Contains(planErr.Error(), `"editor"`) || !strings.Contains(planErr.Error(), `"s"`) {
			t.Fatalf("plan %v, apply %v, writes %v", planErr, applyErr, s.f.writes)
		}
		// Only removing needs no choice.
		if got := s.plan(t, s.manifest(ScopedRole("editor", "a"))); !slices.Equal(got, []Change{ChangeNone, ChangeRemove}) {
			t.Fatalf("plan = %v", got)
		}

		// None held: the assign has no tenant_scope key.
		s = newRS1(t, kind)
		s.hold(&s.a)
		s.apply(t, add(s))
		for _, row := range s.rows[s.role.ID] {
			if row.tenantScope != nil {
				t.Fatalf("tenant_scope invented: %v", row.tenantScope)
			}
		}
		if kind == "user" {
			if _, has := s.f.lastAssignBody["tenant_scope"]; has {
				t.Fatalf("body = %v", s.f.lastAssignBody)
			}
		}
	})
}

// A resource the same manifest creates has no id at plan time, so it matches no
// existing assignment, the tenant-wide one included.
func TestRS1_ResourceNotYetCreatedMatchesNothing(t *testing.T) {
	forEachSubjectKind(t, func(t *testing.T, kind string) {
		s := newRS1(t, kind)
		s.hold(nil)
		m := s.manifest(ScopedRole("editor", "new"))
		m.Resources = append(m.Resources, ResourceSpec{Key: "new", Name: "new", ResourceType: "collection"})
		if got := s.plan(t, m); !slices.Equal(got, []Change{ChangeCreate, ChangeRemove}) {
			t.Fatalf("plan = %v", got)
		}
		if report := s.apply(t, m); !report.IsComplete() {
			t.Fatalf("apply: %+v", report.Steps)
		}
		if got := s.plan(t, m); !slices.Equal(got, []Change{ChangeNone}) {
			t.Fatalf("second plan = %v", got)
		}
	})
}

// Against a server older than AXIAM 1.8.0 the Create of a second scope is a 409:
// nothing is unassigned, and the error says what is needed.
func TestRS1_OldServerConflictIsNeverAnsweredByUnassigning(t *testing.T) {
	forEachSubjectKind(t, func(t *testing.T, kind string) {
		s := newRS1(t, kind)
		s.f.oneRolePerSubject = true
		s.hold(&s.a)
		report := s.apply(t, s.manifest(ScopedRole("editor", "b")))
		failure, failed := report.Failure()
		if !failed || !strings.Contains(failure.Message, "AXIAM 1.8.0 or later") || !slices.Equal(s.methods(), []string{"POST"}) {
			t.Fatalf("%v %+v", s.f.writes, failure)
		}
	})
}

func TestRS1_TheSameScopeTwiceIsRefused(t *testing.T) {
	forEachSubjectKind(t, func(t *testing.T, kind string) {
		s := newRS1(t, kind)
		for name, bindings := range map[string][]RoleBinding{
			"plain twice":      {RoleKey("editor"), RoleKey("editor")},
			"scoped twice":     {ScopedRole("editor", "a"), ScopedRole("editor", "a")},
			"only inherit set": {ScopedRole("editor", "a"), NonInheritedRole("editor", "a")},
		} {
			s.f.writes = nil
			_, err := s.c.Manifest().Plan(context.Background(), s.manifest(bindings...))
			if err == nil || !strings.Contains(err.Error(), "more than once") || !strings.Contains(err.Error(), `"editor"`) ||
				!strings.Contains(err.Error(), `"s"`) || len(s.f.writes) != 0 {
				t.Errorf("%s: %v", name, err)
			}
		}
	})
}

// S2-R6: AXIAM 1.8.0 or later answers 404 to an unassign that removed nothing.

func TestS2R6_A404OnRemoveCountsAsDone(t *testing.T) {
	forEachSubjectKind(t, func(t *testing.T, kind string) {
		s := newRS1(t, kind)
		s.hold(&s.b, &s.a, nil)
		s.f.unassignStatus = 404
		report := s.apply(t, s.manifest(ScopedRole("editor", "b")))
		if !report.IsComplete() || !slices.Equal(s.f.unassigns, []string{"", s.a.String()}) {
			t.Fatalf("apply: %q %+v", s.f.unassigns, report.Steps)
		}
		for _, step := range report.Steps[len(report.Steps)-2:] {
			if step.Outcome.Status != StatusRemoved {
				t.Fatalf("status = %v", step.Outcome.Status)
			}
		}
	})
}

func TestS2R6_AnUpdateGoesOnAfterA404(t *testing.T) {
	forEachSubjectKind(t, func(t *testing.T, kind string) {
		s := newRS1(t, kind)
		s.hold(&s.a)
		s.f.unassignStatus = 404
		report := s.apply(t, s.manifest(NonInheritedRole("editor", "a")))
		if !report.IsComplete() || !slices.Equal(s.methods(), []string{"DELETE", "POST"}) {
			t.Fatalf("apply: %v %+v", s.f.writes, report.Steps)
		}
	})
}

func TestS2R6_AfterA404AFailedAssignRestoresNothing(t *testing.T) {
	forEachSubjectKind(t, func(t *testing.T, kind string) {
		s := newRS1(t, kind)
		s.hold(&s.a)
		s.f.unassignStatus = 404
		s.f.failNextUserAssign, s.f.failNextGroupAssign, s.f.failNextAccountAssign = true, true, true
		report := s.apply(t, s.manifest(NonInheritedRole("editor", "a")))
		failure, failed := report.Failure()
		if !failed || !slices.Equal(s.methods(), []string{"DELETE", "POST"}) {
			t.Fatalf("apply: %v %+v", s.f.writes, failure)
		}
		for _, step := range report.Steps {
			if strings.HasPrefix(step.Action.Summary, "restore the previous binding") {
				t.Fatal("nothing was removed, so nothing is restored")
			}
		}
	})
}

func TestS2R6_AnotherErrorIsStillReported(t *testing.T) {
	forEachSubjectKind(t, func(t *testing.T, kind string) {
		s := newRS1(t, kind)
		s.hold(&s.a)
		s.f.unassignStatus = 500
		report := s.apply(t, s.manifest(NonInheritedRole("editor", "a")))
		if report.IsComplete() || !slices.Equal(s.methods(), []string{"DELETE"}) {
			t.Fatalf("apply: %v %+v", s.f.writes, report.Steps)
		}
	})
}

func TestS2R6_ADirectUnassignStillReportsNotFound(t *testing.T) {
	forEachSubjectKind(t, func(t *testing.T, kind string) {
		s := newRS1(t, kind)
		s.f.unassignStatus = 404
		roles := s.c.Roles()
		ctx := context.Background()
		var err error
		switch kind {
		case "user":
			err = roles.UnassignFromUser(ctx, s.role.ID, s.subject, "")
		case "group":
			err = roles.UnassignFromGroup(ctx, s.role.ID, s.subject, "")
		default:
			err = roles.UnassignFromServiceAccount(ctx, s.role.ID, s.subject, "")
		}
		if !errors.Is(err, ErrNotFound) {
			t.Fatalf("err = %v", err)
		}
	})
}

// Review F1: only AXIAM's own 404 (a JSON body whose "error" is "not_found")
// says the assignment is gone. A proxy's or ingress's 404 removed nothing.
func TestF1_AForeign404DoesNotCountAsRemoved(t *testing.T) {
	bodies := map[string]string{
		"html":           "<html>default backend - 404</html>",
		"empty":          "",
		"other json":     `{"error":"no_route"}`,
		"json array":     `["not_found"]`,
		"numeric member": `{"error":404}`,
	}
	for name, body := range bodies {
		t.Run(name, func(t *testing.T) {
			forEachSubjectKind(t, func(t *testing.T, kind string) {
				remove := newRS1(t, kind)
				remove.hold(&remove.b, &remove.a)
				remove.f.unassignStatus, remove.f.unassignRaw = 404, &body
				report := remove.apply(t, remove.manifest(ScopedRole("editor", "b")))
				if report.IsComplete() {
					t.Fatalf("remove: reported complete: %+v", report.Steps)
				}

				update := newRS1(t, kind)
				update.hold(&update.a)
				update.f.unassignStatus, update.f.unassignRaw = 404, &body
				report = update.apply(t, update.manifest(NonInheritedRole("editor", "a")))
				if report.IsComplete() || !slices.Equal(update.methods(), []string{"DELETE"}) {
					t.Fatalf("update: %v %+v", update.f.writes, report.Steps)
				}
			})
		})
	}
}

// Review F7: after a 404 the run removed nothing, so a failed assign leaves the
// subject with neither binding, and the failure says so.
func TestF7_AFailedAssignAfterA404SaysNeitherBindingIsHeld(t *testing.T) {
	forEachSubjectKind(t, func(t *testing.T, kind string) {
		s := newRS1(t, kind)
		s.hold(&s.a)
		s.f.unassignStatus = 404
		s.f.failNextUserAssign, s.f.failNextGroupAssign, s.f.failNextAccountAssign = true, true, true
		report := s.apply(t, s.manifest(NonInheritedRole("editor", "a")))
		failure, failed := report.Failure()
		if !failed || !strings.Contains(failure.Message, "the previous assignment was already gone; the subject holds no such binding") {
			t.Fatalf("message = %q", failure.Message)
		}
	})
}
