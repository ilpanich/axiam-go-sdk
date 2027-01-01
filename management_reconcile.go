package axiam

import (
	"context"
	"fmt"

	"github.com/google/uuid"
)

// Reconciling a manifest against a live tenant — CONTRACT.md §27.6.
//
// The split here is deliberate. Everything that DECIDES — matching specs
// against the tenant's current state, ordering the work, resolving manifest
// keys to server ids — is pure and lives in computeSteps, so Plan and Apply
// cannot disagree about what would happen: Apply runs exactly the steps Plan
// reported. Only reading the snapshot and running a step touch the network.

// planPageSize is how many items a planning read asks for per page.
const planPageSize = 200

// ManifestAPI is the declarative-management handle, reached as c.Manifest().
type ManifestAPI struct {
	c *Client
}

// enter waits until no other Plan or Apply of this client is running, or until
// ctx ends. A second run would otherwise read the gap of the first one's rebind
// and widen the role (§27.6.1). The caller calls the returned func when done.
func (a *ManifestAPI) enter(ctx context.Context) (func(), error) {
	s := a.c.session
	s.manifestGateOnce.Do(func() { s.manifestGate = make(chan struct{}, 1) })
	select {
	case s.manifestGate <- struct{}{}:
		return func() { <-s.manifestGate }, nil
	case <-ctx.Done():
		return nil, newNetworkError(
			"manifest: gave up waiting for another plan or apply of this client", nil, ctx.Err())
	}
}

// Manifest returns the §27.6 declarative-management handle.
//
// Acquiring it performs no I/O, exactly as the namespace handles do not.
func (c *Client) Manifest() *ManifestAPI { return &ManifestAPI{c: c} }

// resolved holds manifest keys resolved to server ids, filled in during
// planning and completed during applying.
type resolved struct {
	resources       map[string]uuid.UUID
	scopes          map[string]uuid.UUID
	permissions     map[string]uuid.UUID
	roles           map[string]uuid.UUID
	groups          map[string]uuid.UUID
	users           map[string]uuid.UUID
	serviceAccounts map[string]uuid.UUID
	// networkSegments and networkSegmentVersions are keyed by the segment
	// spec's Key. The version is the one Plan read, replaced by the response of
	// the segment write an earlier step of the same Apply made (§27.6.2 item
	// 4): it is what a profile write sends as segment_version.
	networkSegments        map[string]uuid.UUID
	networkSegmentVersions map[string]int64
}

func newResolved() *resolved {
	return &resolved{
		resources:       map[string]uuid.UUID{},
		scopes:          map[string]uuid.UUID{},
		permissions:     map[string]uuid.UUID{},
		roles:           map[string]uuid.UUID{},
		groups:          map[string]uuid.UUID{},
		users:           map[string]uuid.UUID{},
		serviceAccounts: map[string]uuid.UUID{},

		networkSegments:        map[string]uuid.UUID{},
		networkSegmentVersions: map[string]int64{},
	}
}

// bindingInfo is a role assignment as the server holds it — one entry of a
// roles.list_users/_groups/_service_accounts response — carrying what
// §27.6.1's two-shape reconciliation needs beyond mere presence: the
// resource it is scoped to (nil for a plain, tenant-wide assignment),
// whether it inherits, and the tenant_scope to carry across.
type bindingInfo struct {
	subjectID   uuid.UUID
	resourceID  *uuid.UUID
	inherit     bool
	tenantScope []uuid.UUID
}

// heldGrant is what a role holds for one permission (§27.6.1 item 5).
type heldGrant struct {
	effect   PermissionEffect
	scopeIDs []uuid.UUID
}

// snapshot is the current tenant state a plan is computed against.
type snapshot struct {
	resources              []Resource
	scopes                 map[uuid.UUID][]Scope
	permissions            []Permission
	roles                  []Role
	groups                 []Group
	users                  []UserResponse
	serviceAccounts        []ServiceAccountResponse
	roleGrants             map[uuid.UUID]map[uuid.UUID]heldGrant
	roleUserBindings       map[uuid.UUID][]bindingInfo
	roleGroupBindings      map[uuid.UUID][]bindingInfo
	roleServiceAccountBind map[uuid.UUID][]bindingInfo
	groupMembers           map[uuid.UUID][]uuid.UUID
	network                *networkSnapshot
}

// stepKind names one executable operation.
type stepKind string

const (
	stepNoop                     stepKind = "noop"
	stepCreateResource           stepKind = "create-resource"
	stepUpdateResource           stepKind = "update-resource"
	stepCreateScope              stepKind = "create-scope"
	stepCreatePermission         stepKind = "create-permission"
	stepUpdatePermission         stepKind = "update-permission"
	stepCreateRole               stepKind = "create-role"
	stepUpdateRole               stepKind = "update-role"
	stepRegrantPermission        stepKind = "regrant-permission"
	stepGrantPermission          stepKind = "grant-permission"
	stepCreateGroup              stepKind = "create-group"
	stepUpdateGroup              stepKind = "update-group"
	stepBindRoleToGroup          stepKind = "bind-role-to-group"
	stepCreateUser               stepKind = "create-user"
	stepUpdateUser               stepKind = "update-user"
	stepBindRoleToUser           stepKind = "bind-role-to-user"
	stepAddGroupMember           stepKind = "add-group-member"
	stepCreateServiceAccount     stepKind = "create-service-account"
	stepUpdateServiceAccount     stepKind = "update-service-account"
	stepBindRoleToServiceAccount stepKind = "bind-role-to-service-account"
	stepUpdateNetworkPolicy      stepKind = "update-network-policy"
	stepCreateNetworkSegment     stepKind = "create-network-segment"
	stepUpdateNetworkSegment     stepKind = "update-network-segment"
	stepCreateNetworkProfile     stepKind = "create-network-profile"
	stepUpdateNetworkProfile     stepKind = "update-network-profile"
)

// bindingChange is the step.spec payload for stepBindRoleTo{User,Group,
// ServiceAccount}: an assignment to make (previous == nil), to change in place
// (previous != nil: unassign it, then assign binding) or, with remove, only to
// unassign previous (§27.6.1).
type bindingChange struct {
	roleKey    string
	subjectKey string
	binding    RoleBinding
	// previous is the server's assignment on this scope, restored if the
	// re-assignment of an Update fails.
	previous *bindingInfo
	remove   bool
	// where names a removed assignment's scope, for a failure message.
	where string
	// tenantScope is what a new assignment carries from the subject's other
	// assignments of the role; holdsRole reports that there are some.
	tenantScope []uuid.UUID
	holdsRole   bool
}

// rebindFailure is returned by run() for a failed REBIND (never a plain
// Create) so execute() can emit the two AppliedSteps §27.6.1 requires: the
// failed assign, and the restore attempt's own outcome.
type rebindFailure struct {
	assignErr  error
	restoreErr error // nil: the restore succeeded. non-nil: it also failed.
}

func (r *rebindFailure) Error() string { return r.assignErr.Error() }

// step is one executable step, carrying manifest keys rather than ids.
//
// Ids are deliberately absent: a step that creates a child resource is planned
// before its parent exists, so it can only name the parent by key and resolve
// it when the parent's own step has run.
type step struct {
	kind    stepKind
	key     string
	spec    any
	related string
}

// plannedStep pairs the action a human reads with the step that carries it out.
type plannedStep struct {
	action PlannedAction
	step   step
}

// Plan reports what reconciling the manifest would do. It issues NO writes.
func (a *ManifestAPI) Plan(ctx context.Context, m ManagementManifest) (ManagementPlan, error) {
	ctx = pinSession(ctx) // §9 rule 10: one session for the whole run
	if err := validateManifest(m); err != nil {
		return ManagementPlan{}, err
	}
	leave, err := a.enter(ctx)
	if err != nil {
		return ManagementPlan{}, err
	}
	defer leave()
	snap, err := a.read(ctx, m)
	if err != nil {
		return ManagementPlan{}, err
	}
	steps, err := computeSteps(m, snap, newResolved())
	if err != nil {
		return ManagementPlan{}, err
	}
	if err := requirePasswords(steps); err != nil {
		return ManagementPlan{}, err
	}
	plan := ManagementPlan{}
	for _, s := range steps {
		plan.Actions = append(plan.Actions, s.action)
	}
	return plan, nil
}

// Apply reconciles the manifest, stopping at the first failure.
//
// Re-running after fixing the cause is the recovery path, and is safe: applying
// twice converges (§27.6 rule 6).
//
// Cancelling ctx during a change of a binding's inherit flag does not lose the
// role: Apply returns only after the assignment, or the restore of the previous
// one, has ended. Close, a logout and a new sign-in do end that pair, and what
// is left of it is refused locally: an application that wants to close or sign
// out waits for Apply first (§27.6.1).
//
// Plan and Apply of one Client wait for each other, until ctx ends. Another
// Client or process is not held back.
func (a *ManifestAPI) Apply(ctx context.Context, m ManagementManifest) (ApplyReport, error) {
	ctx = pinSession(ctx) // §9 rule 10: one session for the whole run
	if err := validateManifest(m); err != nil {
		return ApplyReport{}, err
	}
	leave, err := a.enter(ctx)
	if err != nil {
		return ApplyReport{}, err
	}
	defer leave()
	snap, err := a.read(ctx, m)
	if err != nil {
		return ApplyReport{}, err
	}
	res := newResolved()
	steps, err := computeSteps(m, snap, res)
	if err != nil {
		return ApplyReport{}, err
	}
	if err := requirePasswords(steps); err != nil {
		return ApplyReport{}, err
	}
	return a.execute(ctx, steps, res)
}

// requirePasswords refuses, before any request, when a user must be created
// with no password.
//
// §27.6 rule 1: discovering this halfway through an apply leaves the tenant
// part-reconciled, and the fix — supply the password — is one a caller could
// have been told about before anything was written.
func requirePasswords(steps []plannedStep) error {
	var missing []string
	for _, s := range steps {
		if s.step.kind != stepCreateUser {
			continue
		}
		if spec, ok := s.step.spec.(UserSpec); ok && spec.InitialPassword == "" {
			missing = append(missing, spec.Key)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	return &NetworkError{Message: fmt.Sprintf(
		"manifest would create %d user(s) with no InitialPassword: %v. A user cannot be "+
			"created without one, and this is refused before any request rather than part-way "+
			"through an apply (§27.6 rule 1).", len(missing), sortedStrings(missing))}
}

// read gathers the tenant state a plan is computed against.
func (a *ManifestAPI) read(ctx context.Context, m ManagementManifest) (*snapshot, error) {
	start := Limited(planPageSize)
	snap := &snapshot{
		scopes:                 map[uuid.UUID][]Scope{},
		roleGrants:             map[uuid.UUID]map[uuid.UUID]heldGrant{},
		roleUserBindings:       map[uuid.UUID][]bindingInfo{},
		roleGroupBindings:      map[uuid.UUID][]bindingInfo{},
		roleServiceAccountBind: map[uuid.UUID][]bindingInfo{},
		groupMembers:           map[uuid.UUID][]uuid.UUID{},
	}

	var err error
	if snap.resources, err = a.c.Resources().ListAll(ctx, start); err != nil {
		return nil, err
	}
	if snap.permissions, err = a.c.Permissions().ListAll(ctx, start); err != nil {
		return nil, err
	}
	if snap.roles, err = a.c.Roles().ListAll(ctx, start); err != nil {
		return nil, err
	}
	if snap.groups, err = a.c.Groups().ListAll(ctx, start); err != nil {
		return nil, err
	}
	if snap.users, err = a.c.Users().ListAll(ctx, start); err != nil {
		return nil, err
	}

	// Only the resources, roles and groups the manifest could match: a tenant
	// with a thousand resources should not cost a thousand scope reads to plan
	// five.
	wantedResources := map[string]bool{}
	for _, r := range m.Resources {
		wantedResources[r.Name] = true
	}
	for _, r := range snap.resources {
		if !wantedResources[r.Name] {
			continue
		}
		scopes, err := a.c.Scopes().List(ctx, r.ID)
		if err != nil {
			return nil, err
		}
		snap.scopes[r.ID] = scopes
	}

	wantedRoles := map[string]bool{}
	for _, r := range m.Roles {
		wantedRoles[r.Name] = true
	}
	for _, r := range snap.roles {
		if !wantedRoles[r.Name] {
			continue
		}
		grants, err := a.c.Roles().ListPermissions(ctx, r.ID)
		if err != nil {
			return nil, err
		}
		held := map[uuid.UUID]heldGrant{}
		for _, g := range grants {
			held[g.Permission.ID] = heldGrant{effect: g.Effect, scopeIDs: g.ScopeIDs}
		}
		snap.roleGrants[r.ID] = held
		users, err := a.c.Roles().ListUsers(ctx, r.ID)
		if err != nil {
			return nil, err
		}
		for _, u := range users {
			snap.roleUserBindings[r.ID] = append(snap.roleUserBindings[r.ID], bindingInfo{
				subjectID: u.User.ID, resourceID: u.ResourceID, inherit: u.Inherits(), tenantScope: u.TenantScope,
			})
		}
		groups, err := a.c.Roles().ListGroups(ctx, r.ID)
		if err != nil {
			return nil, err
		}
		for _, g := range groups {
			snap.roleGroupBindings[r.ID] = append(snap.roleGroupBindings[r.ID], bindingInfo{
				subjectID: g.Group.ID, resourceID: g.ResourceID, inherit: g.Inherits(), tenantScope: g.TenantScope,
			})
		}
		// Only read when the manifest actually has service accounts at
		// all: a manifest without a ServiceAccounts section makes no
		// service-account request (§27.6.1's own framing for the
		// namespace as a whole).
		if len(m.ServiceAccounts) > 0 {
			serviceAccounts, err := a.c.Roles().ListServiceAccounts(ctx, r.ID)
			if err != nil {
				return nil, err
			}
			for _, sa := range serviceAccounts {
				snap.roleServiceAccountBind[r.ID] = append(snap.roleServiceAccountBind[r.ID], bindingInfo{
					subjectID: sa.ServiceAccount.ID, resourceID: sa.ResourceID, inherit: sa.Inherits(), tenantScope: sa.TenantScope,
				})
			}
		}
	}

	if len(m.ServiceAccounts) > 0 {
		if snap.serviceAccounts, err = a.c.ServiceAccounts().ListAll(ctx, start); err != nil {
			return nil, err
		}
	}

	wantedGroups := map[string]bool{}
	for _, g := range m.Groups {
		wantedGroups[g.Name] = true
	}
	for _, g := range snap.groups {
		if !wantedGroups[g.Name] {
			continue
		}
		members, err := a.c.Groups().ListMembersAll(ctx, g.ID, start)
		if err != nil {
			return nil, err
		}
		for _, u := range members {
			snap.groupMembers[g.ID] = append(snap.groupMembers[g.ID], u.ID)
		}
	}
	if err := a.readNetwork(ctx, m.Network, snap); err != nil {
		return nil, err
	}
	return snap, nil
}

func containsUUID(haystack []uuid.UUID, needle uuid.UUID) bool {
	for _, v := range haystack {
		if v == needle {
			return true
		}
	}
	return false
}
