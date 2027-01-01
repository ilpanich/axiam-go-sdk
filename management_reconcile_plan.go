package axiam

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/google/uuid"
)

// metadataStateEqual is §27.6.1 item 1's drift rule: whole-object JSON
// value equality, never a key-by-key merge. nil (on either side) is
// normalized to an empty object first, because that IS what "no metadata"
// means on the wire — a stated map[string]any{} is defined to equal what
// the server stores for a resource created with none, and a nil Resource
// .Metadata (a server that predates the field, or a decode edge case)
// reads the same way rather than as a comparison this SDK cannot make.
func metadataStateEqual(spec map[string]any, current any) bool {
	if spec == nil {
		spec = map[string]any{}
	}
	if current == nil {
		current = map[string]any{}
	}
	specJSON, err1 := json.Marshal(spec)
	currentJSON, err2 := json.Marshal(current)
	if err1 != nil || err2 != nil {
		// Cannot compare: treat as drifted, so Apply attempts the Update
		// rather than silently accepting an unknown state as matching.
		return false
	}
	return string(specJSON) == string(currentJSON)
}

// planRoleBindings plans one subject's `roles[]` (§27.6.1), shared by groups,
// users and service accounts, which differ only in the call run() makes.
//
// For each role the subject names, the scopes listed are compared with ALL of
// the subject's direct assignments of it, keyed (subject, role, resource).
// Entries come out per role as the unchanged ones, then Creates, Updates and
// Removes, so a new assignment is always made before an old one goes. A role
// the subject does not name is left alone.
func planRoleBindings(
	push func(Change, Target, string, string, step),
	target Target, kind stepKind,
	subjectKey, subjectLabel string,
	bindings []RoleBinding,
	subjectID uuid.UUID, subjectKnown bool,
	serverBindings map[uuid.UUID][]bindingInfo,
	res *resolved,
) error {
	// Grouped by the server's role id when there is one, so that two role
	// specs naming one role are reconciled together.
	var roles []string
	byRole := map[string][]RoleBinding{}
	for _, b := range bindings {
		role := b.Role
		if id, ok := res.roles[b.Role]; ok {
			role = id.String()
		}
		if _, seen := byRole[role]; !seen {
			roles = append(roles, role)
		}
		byRole[role] = append(byRole[role], b)
	}

	for _, role := range roles {
		listed := byRole[role]
		roleKey := listed[0].Role
		roleID, roleKnown := res.roles[roleKey]
		var held []bindingInfo
		if roleKnown && subjectKnown {
			for _, row := range serverBindings[roleID] {
				if row.subjectID == subjectID {
					held = append(held, row)
				}
			}
		}

		type entry struct {
			change Change
			where  string
			bc     bindingChange
		}
		var unchanged, creates, updates, removes []entry
		matched := make([]bool, len(held))
		for _, b := range listed {
			e := entry{change: ChangeCreate, bc: bindingChange{roleKey: b.Role, subjectKey: subjectKey, binding: b}}
			// A resource this plan has yet to create has no id, so it matches
			// no assignment, the tenant-wide one included.
			var want *uuid.UUID
			id, resourceKnown := res.resources[b.Resource]
			if resourceKnown {
				want = &id
			}
			if b.Resource != "" {
				scopeWord := "inheriting"
				if b.NoInherit {
					scopeWord = "non-inheriting"
				}
				e.where = fmt.Sprintf(" at resource %q (%s)", b.Resource, scopeWord)
			}
			i := slices.IndexFunc(held, func(row bindingInfo) bool {
				return (b.Resource == "" || resourceKnown) && samePointerUUID(row.resourceID, want)
			})
			switch {
			case i < 0:
				creates = append(creates, e)
				continue
			case held[i].inherit == (!b.NoInherit || b.Resource == ""):
				e.change = ChangeNone
				unchanged = append(unchanged, e)
			default:
				e.change, e.bc.previous = ChangeUpdate, &held[i]
				updates = append(updates, e)
			}
			matched[i] = true
		}

		var unlisted []*bindingInfo
		for i := range held {
			if !matched[i] {
				unlisted = append(unlisted, &held[i])
			}
		}
		// Tenant-wide first, then ascending resource id, so plans are stable.
		slices.SortFunc(unlisted, func(a, b *bindingInfo) int { return strings.Compare(a.scopeID(), b.scopeID()) })
		for _, row := range unlisted {
			where := res.scopeName(row.resourceID)
			removes = append(removes, entry{change: ChangeRemove, where: " " + where, bc: bindingChange{
				roleKey: roleKey, subjectKey: subjectKey, previous: row, remove: true, where: where,
			}})
		}

		// A new assignment of a role already held carries the held
		// tenant_scope, so it does not reach further (§27.6.1).
		if len(creates) > 0 && len(held) > 0 {
			carried := held[0].tenantScope
			for _, row := range held[1:] {
				if !sameTenantScope(carried, row.tenantScope) {
					return localRefusal("manifest.plan", "tenant_scope", fmt.Sprintf(
						"the assignments of role %q on %s (key %q) have different tenant_scope values, so there is none "+
							"to give a new one: make that assignment with roles.assign_to_* (CONTRACT.md §27.6.1)",
						roleKey, subjectLabel, subjectKey))
				}
			}
			for i := range creates {
				creates[i].bc.tenantScope, creates[i].bc.holdsRole = carried, true
				if len(carried) > 0 {
					creates[i].where += fmt.Sprintf(" with tenant_scope %s", sortedTenants(carried))
				}
			}
		}

		for _, e := range slices.Concat(unchanged, creates, updates, removes) {
			s := step{kind: kind, key: subjectKey, spec: e.bc}
			if e.change == ChangeNone {
				s = step{kind: stepNoop, key: subjectKey}
			}
			push(e.change, target, subjectKey, fmt.Sprintf("role %q on %s%s", e.bc.roleKey, subjectLabel, e.where), s)
		}
	}
	return nil
}

// scopeID orders scopes: "" (tenant-wide) sorts before any resource id.
func (b *bindingInfo) scopeID() string {
	if b.resourceID == nil {
		return ""
	}
	return b.resourceID.String()
}

// scopeName names a held assignment's scope: the manifest's resource key, or
// the id of a resource the manifest does not declare.
func (r *resolved) scopeName(id *uuid.UUID) string {
	if id == nil {
		return "tenant-wide"
	}
	for key, known := range r.resources {
		if known == *id {
			return fmt.Sprintf("at resource %q", key)
		}
	}
	return "at resource " + id.String()
}

func sortedTenants(ids []uuid.UUID) []uuid.UUID {
	out := slices.Clone(ids)
	slices.SortFunc(out, func(a, b uuid.UUID) int { return bytes.Compare(a[:], b[:]) })
	return slices.Compact(out)
}

// sameTenantScope compares two tenant_scope values as sets, absent being empty.
func sameTenantScope(a, b []uuid.UUID) bool { return slices.Equal(sortedTenants(a), sortedTenants(b)) }

// computeSteps is the ordered work that would reconcile a manifest.
//
// Pure: it reads the snapshot, fills res with the ids of things that already
// exist, and returns the work. Nothing here touches the network, which is what
// lets Plan promise it writes nothing.
func computeSteps(m ManagementManifest, snap *snapshot, res *resolved) ([]plannedStep, error) {
	var out []plannedStep
	push := func(change Change, target Target, key, summary string, s step) {
		out = append(out, plannedStep{
			action: PlannedAction{Change: change, Target: target, Key: key, Summary: summary},
			step:   s,
		})
	}

	specs := map[string]ResourceSpec{}
	for _, r := range m.Resources {
		specs[r.Key] = r
	}
	// validateManifest already rejected a cycle, so this cannot error here.
	order, _ := topologicalOrder(m)
	for _, key := range order {
		spec := specs[key]
		parentPending := spec.Parent != "" && !hasKey(res.resources, spec.Parent)
		var parentID *uuid.UUID
		if spec.Parent != "" {
			if id, ok := res.resources[spec.Parent]; ok {
				parentID = &id
			}
		}
		// A child whose parent is itself pending cannot already exist, so
		// matching it against a root of the same name would be wrong.
		var sameName []*Resource
		if !parentPending {
			for i := range snap.resources {
				r := &snap.resources[i]
				if r.Name == spec.Name && samePointerUUID(r.ParentID, parentID) {
					sameName = append(sameName, r)
				}
			}
		}
		// §27.6 rule 2: the identity is a name within a parent, and the server
		// does not enforce it. Picking one would reconcile an arbitrary one.
		if len(sameName) > 1 {
			return nil, &NetworkError{Message: fmt.Sprintf(
				"resource %q (manifest key %q) matches %d existing resources under the same parent; "+
					"rename or delete the duplicate(s) first",
				spec.Name, spec.Key, len(sameName))}
		}
		var existing *Resource
		if len(sameName) == 1 {
			existing = sameName[0]
		}
		summary := fmt.Sprintf("resource %q (%s)", spec.Name, spec.ResourceType)
		if existing != nil {
			res.resources[key] = existing.ID
			metadataDrifted := spec.Metadata != nil && !metadataStateEqual(spec.Metadata, existing.Metadata)
			if existing.ResourceType != spec.ResourceType || metadataDrifted {
				push(ChangeUpdate, TargetResource, key, summary, step{kind: stepUpdateResource, key: key, spec: spec})
			} else {
				push(ChangeNone, TargetResource, key, summary, step{kind: stepNoop, key: key})
			}
			continue
		}
		push(ChangeCreate, TargetResource, key, summary, step{kind: stepCreateResource, key: key, spec: spec})
	}

	for _, spec := range m.Resources {
		var current []Scope
		if id, ok := res.resources[spec.Key]; ok {
			current = snap.scopes[id]
		}
		for _, sc := range spec.Scopes {
			summary := fmt.Sprintf("scope %q under resource %q", sc.Name, spec.Name)
			found := false
			for _, existing := range current {
				if existing.Name == sc.Name {
					res.scopes[sc.Key] = existing.ID
					found = true
					break
				}
			}
			if found {
				push(ChangeNone, TargetScope, sc.Key, summary, step{kind: stepNoop, key: sc.Key})
				continue
			}
			push(ChangeCreate, TargetScope, sc.Key, summary,
				step{kind: stepCreateScope, key: sc.Key, spec: sc, related: spec.Key})
		}
	}

	for _, spec := range m.Permissions {
		summary := fmt.Sprintf("permission %q", spec.Action)
		var found *Permission
		for i := range snap.permissions {
			if snap.permissions[i].Action == spec.Action {
				found = &snap.permissions[i]
				break
			}
		}
		if found != nil {
			res.permissions[spec.Key] = found.ID
			if found.Description != spec.Description {
				push(ChangeUpdate, TargetPermission, spec.Key, summary,
					step{kind: stepUpdatePermission, key: spec.Key, spec: spec})
			} else {
				push(ChangeNone, TargetPermission, spec.Key, summary, step{kind: stepNoop, key: spec.Key})
			}
			continue
		}
		push(ChangeCreate, TargetPermission, spec.Key, summary,
			step{kind: stepCreatePermission, key: spec.Key, spec: spec})
	}

	for _, spec := range m.Roles {
		summary := fmt.Sprintf("role %q", spec.Name)
		var found *Role
		for i := range snap.roles {
			if snap.roles[i].Name == spec.Name {
				found = &snap.roles[i]
				break
			}
		}
		if found != nil {
			res.roles[spec.Key] = found.ID
			if found.Description != spec.Description || found.IsGlobal != spec.IsGlobal {
				push(ChangeUpdate, TargetRole, spec.Key, summary, step{kind: stepUpdateRole, key: spec.Key, spec: spec})
			} else {
				push(ChangeNone, TargetRole, spec.Key, summary, step{kind: stepNoop, key: spec.Key})
			}
			continue
		}
		push(ChangeCreate, TargetRole, spec.Key, summary, step{kind: stepCreateRole, key: spec.Key, spec: spec})
	}

	for _, role := range m.Roles {
		var granted map[uuid.UUID]heldGrant
		if id, ok := res.roles[role.Key]; ok {
			granted = snap.roleGrants[id]
		}
		for _, grant := range role.Grants {
			summary := fmt.Sprintf("grant %q to role %q", grant.Permission, role.Name)
			permissionID, known := res.permissions[grant.Permission]
			if held, ok := granted[permissionID]; known && ok {
				if drift := grantDrift(grant, held, res.scopes); drift != "" {
					push(ChangeUpdate, TargetRoleGrant, role.Key,
						fmt.Sprintf("grant %q of role %q: %s", grant.Permission, role.Name, drift),
						step{kind: stepRegrantPermission, key: role.Key, related: role.Key,
							spec: regrant{spec: grant, held: held}})
				} else {
					push(ChangeNone, TargetRoleGrant, role.Key, summary, step{kind: stepNoop, key: role.Key})
				}
				continue
			}
			push(ChangeCreate, TargetRoleGrant, role.Key, summary,
				step{kind: stepGrantPermission, key: role.Key, spec: grant, related: role.Key})
		}
	}

	for _, spec := range m.Groups {
		summary := fmt.Sprintf("group %q", spec.Name)
		var found *Group
		for i := range snap.groups {
			if snap.groups[i].Name == spec.Name {
				found = &snap.groups[i]
				break
			}
		}
		if found != nil {
			res.groups[spec.Key] = found.ID
			if found.Description != spec.Description {
				push(ChangeUpdate, TargetGroup, spec.Key, summary, step{kind: stepUpdateGroup, key: spec.Key, spec: spec})
			} else {
				push(ChangeNone, TargetGroup, spec.Key, summary, step{kind: stepNoop, key: spec.Key})
			}
			continue
		}
		push(ChangeCreate, TargetGroup, spec.Key, summary, step{kind: stepCreateGroup, key: spec.Key, spec: spec})
	}

	for _, group := range m.Groups {
		groupID, known := res.groups[group.Key]
		if err := planRoleBindings(push, TargetGroupRole, stepBindRoleToGroup,
			group.Key, fmt.Sprintf("group %q", group.Name), group.Roles,
			groupID, known, snap.roleGroupBindings, res); err != nil {
			return nil, err
		}
	}

	for _, spec := range m.Users {
		summary := fmt.Sprintf("user %q", spec.Username)
		var found *UserResponse
		for i := range snap.users {
			if snap.users[i].Username == spec.Username {
				found = &snap.users[i]
				break
			}
		}
		if found != nil {
			res.users[spec.Key] = found.ID
			if found.Email != spec.Email {
				push(ChangeUpdate, TargetUser, spec.Key, summary, step{kind: stepUpdateUser, key: spec.Key, spec: spec})
			} else {
				push(ChangeNone, TargetUser, spec.Key, summary, step{kind: stepNoop, key: spec.Key})
			}
			continue
		}
		push(ChangeCreate, TargetUser, spec.Key, summary, step{kind: stepCreateUser, key: spec.Key, spec: spec})
	}

	for _, user := range m.Users {
		userID, known := res.users[user.Key]
		if err := planRoleBindings(push, TargetUserRole, stepBindRoleToUser,
			user.Key, fmt.Sprintf("user %q", user.Username), user.Roles,
			userID, known, snap.roleUserBindings, res); err != nil {
			return nil, err
		}
	}

	for _, user := range m.Users {
		for _, groupKey := range user.Groups {
			summary := fmt.Sprintf("user %q in group %q", user.Username, groupKey)
			groupID, groupKnown := res.groups[groupKey]
			userID, userKnown := res.users[user.Key]
			if groupKnown && userKnown && containsUUID(snap.groupMembers[groupID], userID) {
				push(ChangeNone, TargetGroupMember, user.Key, summary, step{kind: stepNoop, key: user.Key})
				continue
			}
			push(ChangeCreate, TargetGroupMember, user.Key, summary,
				step{kind: stepAddGroupMember, key: user.Key, spec: groupKey, related: user.Key})
		}
	}

	// Service accounts and their role bindings — ORDERED LAST (§27.6 rule
	// 5, amended by §27.6.1 for contract 1.51), and read/planned only when
	// the manifest names any (a.read already skipped the requests
	// otherwise, so snap.serviceAccounts and every roleServiceAccountBind
	// entry are simply empty here).
	for _, spec := range m.ServiceAccounts {
		summary := fmt.Sprintf("service account %q", spec.Name)
		var matches []ServiceAccountResponse
		for i := range snap.serviceAccounts {
			if snap.serviceAccounts[i].Name == spec.Name {
				matches = append(matches, snap.serviceAccounts[i])
			}
		}
		if len(matches) > 1 {
			// §27.6.1 item 3: "plan MUST fail with a client-side error,
			// before apply writes anything, when more than one existing
			// account matches a stated name. Picking one would reconcile
			// an arbitrary account."
			return nil, &NetworkError{Message: fmt.Sprintf(
				"service account %q (manifest key %q) matches %d existing accounts by name; "+
					"the server does not enforce name uniqueness, and picking one would reconcile "+
					"an arbitrary account — rename in the manifest or delete the duplicate(s) first",
				spec.Name, spec.Key, len(matches))}
		}
		if len(matches) == 1 {
			found := matches[0]
			res.serviceAccounts[spec.Key] = found.ID
			wantDescription := ""
			if spec.Description != "" {
				wantDescription = spec.Description
			}
			currentDescription := ""
			if found.Description != nil {
				currentDescription = *found.Description
			}
			if wantDescription != currentDescription {
				push(ChangeUpdate, TargetServiceAccount, spec.Key, summary,
					step{kind: stepUpdateServiceAccount, key: spec.Key, spec: spec})
			} else {
				push(ChangeNone, TargetServiceAccount, spec.Key, summary, step{kind: stepNoop, key: spec.Key})
			}
			continue
		}
		push(ChangeCreate, TargetServiceAccount, spec.Key, summary,
			step{kind: stepCreateServiceAccount, key: spec.Key, spec: spec})
	}

	for _, sa := range m.ServiceAccounts {
		saID, known := res.serviceAccounts[sa.Key]
		if err := planRoleBindings(push, TargetServiceAccountRole, stepBindRoleToServiceAccount,
			sa.Key, fmt.Sprintf("service account %q", sa.Name), sa.Roles,
			saID, known, snap.roleServiceAccountBind, res); err != nil {
			return nil, err
		}
	}

	// The network namespace — ORDERED LAST (§27.6.2 item 2, contract 1.62): the
	// policy, then the segments, then the profiles. A manifest without a
	// network section plans exactly as it did before 1.62.
	if err := planNetwork(m.Network, snap, res, push); err != nil {
		return nil, err
	}

	return out, nil
}

func hasKey(m map[string]uuid.UUID, key string) bool {
	_, ok := m[key]
	return ok
}

func samePointerUUID(a, b *uuid.UUID) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}

// grantDrift compares what the manifest states about a grant with what the role
// holds (§27.6.1 item 5) and describes the differences; "" means none. An empty
// Effect and a nil Scopes state nothing. scopes maps a scope key to its id, and
// has no entry for a scope that does not exist yet.
func grantDrift(want GrantSpec, held heldGrant, scopes map[string]uuid.UUID) string {
	var differences []string
	if want.Effect != "" && PermissionEffect(want.Effect) != held.effect {
		differences = append(differences, fmt.Sprintf("effect %s -> %s", held.effect, want.Effect))
	}
	if want.Scopes != nil {
		stated := map[uuid.UUID]bool{}
		unknown := false
		for _, key := range want.Scopes {
			id, ok := scopes[key]
			stated[id], unknown = true, unknown || !ok
		}
		same := map[uuid.UUID]bool{}
		for _, id := range held.scopeIDs {
			same[id] = true
		}
		if unknown || !maps.Equal(stated, same) {
			differences = append(differences, fmt.Sprintf("scope ids %v -> scopes %q", held.scopeIDs, want.Scopes))
		}
	}
	return strings.Join(differences, "; ")
}
