package axiam

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/google/uuid"
)

// execute runs every step in order, stopping at the first failure (§27.6 rule 7).
func (a *ManifestAPI) execute(ctx context.Context, steps []plannedStep, res *resolved) (ApplyReport, error) {
	report := ApplyReport{}
	stopped := false
	for _, planned := range steps {
		if stopped {
			report.Steps = append(report.Steps, AppliedStep{
				Action: planned.action, Outcome: StepOutcome{Status: StatusNotAttempted},
			})
			continue
		}
		if planned.step.kind == stepNoop {
			report.Steps = append(report.Steps, AppliedStep{
				Action: planned.action, Outcome: StepOutcome{Status: StatusUnchanged},
			})
			continue
		}
		created, err := a.run(ctx, planned.step, res)
		if err != nil {
			if rf, ok := err.(*rebindFailure); ok {
				// §27.6.1: "If the assign fails, the SDK MUST attempt to
				// assign the previous binding again ... and report both
				// outcomes" — the failed rebind AND the restore attempt,
				// as two AppliedSteps.
				report.Steps = append(report.Steps, AppliedStep{
					Action:  planned.action,
					Outcome: StepOutcome{Status: StatusFailed, Message: rf.assignErr.Error()},
				})
				restoreStatus, restoreMessage := StatusRestored, ""
				if rf.restoreErr != nil {
					restoreStatus, restoreMessage = StatusRestoreFailed, rf.restoreErr.Error()
					// "Already assigned" to a restore does not say what the
					// subject holds once the request before it has ended.
					var conflict *ConflictError
					if errors.As(rf.restoreErr, &conflict) {
						restoreMessage = "whether the subject holds the previous binding is not known: " + restoreMessage
					}
				}
				report.Steps = append(report.Steps, AppliedStep{
					Action: PlannedAction{
						Change:  ChangeUpdate,
						Target:  planned.action.Target,
						Key:     planned.action.Key,
						Summary: "restore the previous binding after a failed rebind: " + planned.action.Summary,
					},
					Outcome: StepOutcome{Status: restoreStatus, Message: restoreMessage},
				})
				stopped = true
				continue
			}
			failed := StepOutcome{Status: StatusFailed, Message: err.Error()}
			var neither *regrantFailure
			failed.RoleHoldsNeitherGrant = errors.As(err, &neither)
			var conflict *ConflictError
			if errors.As(err, &conflict) {
				failed.ReasonCode = conflict.ReasonCode
			}
			report.Steps = append(report.Steps, AppliedStep{Action: planned.action, Outcome: failed})
			stopped = true
			continue
		}
		// The step's own Change already says create vs. update — more
		// robust than guessing from the step-kind string, which a
		// two-shape role binding's single kind (stepBindRoleTo*) does not
		// encode: the very same kind is a Create step for a brand-new
		// binding and an Update (rebind) step for one that already
		// existed with a different resource/inherit.
		status := StatusCreated
		switch planned.action.Change {
		case ChangeUpdate:
			status = StatusUpdated
		case ChangeRemove:
			status = StatusRemoved
		}
		outcome := StepOutcome{Status: status}
		if created != nil {
			outcome.CreatedServiceAccount = created
		}
		report.Steps = append(report.Steps, AppliedStep{
			Action: planned.action, Outcome: outcome,
		})
	}
	return report, nil
}

// run carries out one step, recording any id it mints. The
// *ServiceAccountCreatedResponse return is non-nil ONLY for a successful
// stepCreateServiceAccount (§27.5 rule 5) — execute() attaches it to that
// step's StepOutcome.
func (a *ManifestAPI) run(ctx context.Context, s step, res *resolved) (*ServiceAccountCreatedResponse, error) {
	c := a.c
	switch s.kind {
	case stepBindRoleToGroup, stepBindRoleToUser, stepBindRoleToServiceAccount:
		return nil, a.runBinding(ctx, s.kind, s.spec.(bindingChange), res)

	case stepCreateResource:
		spec := s.spec.(ResourceSpec)
		body := CreateResourceRequest{Name: spec.Name, ResourceType: spec.ResourceType}
		if spec.Parent != "" {
			if parent, ok := res.resources[spec.Parent]; ok {
				body.ParentID = &parent
			}
		}
		if spec.Metadata != nil {
			var v any = spec.Metadata
			body.Metadata = &v
		}
		created, err := c.Resources().Create(ctx, body)
		if err != nil {
			return nil, err
		}
		res.resources[s.key] = created.ID
		return nil, nil

	case stepUpdateResource:
		spec := s.spec.(ResourceSpec)
		body := UpdateResourceRequest{ResourceType: ptr(spec.ResourceType)}
		if spec.Metadata != nil {
			var v any = spec.Metadata
			body.Metadata = &v
		}
		_, err := c.Resources().Update(ctx, res.resources[s.key], body)
		return nil, err

	case stepCreateScope:
		spec := s.spec.(ScopeSpec)
		created, err := c.Scopes().Create(ctx, res.resources[s.related],
			CreateScopeRequest{Name: spec.Name, Description: spec.Description})
		if err != nil {
			return nil, err
		}
		res.scopes[s.key] = created.ID
		return nil, nil

	case stepCreatePermission:
		spec := s.spec.(PermissionSpec)
		created, err := c.Permissions().Create(ctx,
			CreatePermissionRequest{Action: spec.Action, Description: spec.Description})
		if err != nil {
			return nil, err
		}
		res.permissions[s.key] = created.ID
		return nil, nil

	case stepUpdatePermission:
		spec := s.spec.(PermissionSpec)
		_, err := c.Permissions().Update(ctx, res.permissions[s.key],
			UpdatePermissionRequest{Description: ptr(spec.Description)})
		return nil, err

	case stepCreateRole:
		spec := s.spec.(RoleSpec)
		created, err := c.Roles().Create(ctx, CreateRoleRequest{
			Name: spec.Name, Description: spec.Description, IsGlobal: spec.IsGlobal,
		})
		if err != nil {
			return nil, err
		}
		res.roles[s.key] = created.ID
		return nil, nil

	case stepUpdateRole:
		spec := s.spec.(RoleSpec)
		_, err := c.Roles().Update(ctx, res.roles[s.key], UpdateRole{
			Description: ptr(spec.Description), IsGlobal: ptr(spec.IsGlobal),
		})
		return nil, err

	case stepGrantPermission:
		grant := s.spec.(GrantSpec)
		body := GrantPermissionRequest{PermissionID: res.permissions[grant.Permission]}
		if grant.Effect != "" {
			effect := PermissionEffect(grant.Effect)
			body.Effect = &effect
		}
		for _, scopeKey := range grant.Scopes {
			body.ScopeIDs = append(body.ScopeIDs, res.scopes[scopeKey])
		}
		return nil, c.Roles().GrantPermission(ctx, res.roles[s.related], body)

	case stepRegrantPermission:
		return nil, a.runRegrant(ctx, s, res)

	case stepCreateGroup:
		spec := s.spec.(GroupSpec)
		created, err := c.Groups().Create(ctx,
			CreateGroupRequest{Name: spec.Name, Description: spec.Description})
		if err != nil {
			return nil, err
		}
		res.groups[s.key] = created.ID
		return nil, nil

	case stepUpdateGroup:
		spec := s.spec.(GroupSpec)
		_, err := c.Groups().Update(ctx, res.groups[s.key],
			UpdateGroup{Description: ptr(spec.Description)})
		return nil, err

	case stepCreateUser:
		spec := s.spec.(UserSpec)
		created, err := c.Users().Create(ctx, CreateUserRequest{
			Username: spec.Username, Email: spec.Email, Password: spec.InitialPassword,
		})
		if err != nil {
			return nil, err
		}
		res.users[s.key] = created.ID
		return nil, nil

	case stepUpdateUser:
		spec := s.spec.(UserSpec)
		_, err := c.Users().Update(ctx, res.users[s.key],
			UpdateUserRequest{Email: ptr(spec.Email)})
		return nil, err

	case stepAddGroupMember:
		groupKey := s.spec.(string)
		return nil, c.Groups().AddMember(ctx, res.groups[groupKey],
			AddMemberRequest{UserID: res.users[s.related]})

	case stepCreateServiceAccount:
		spec := s.spec.(ServiceAccountSpec)
		body := CreateServiceAccountRequest{Name: spec.Name}
		if spec.Description != "" {
			body.Description = ptr(spec.Description)
		}
		created, err := c.ServiceAccounts().Create(ctx, body)
		if err != nil {
			return nil, err
		}
		res.serviceAccounts[s.key] = created.ID
		return &created, nil

	case stepUpdateServiceAccount:
		spec := s.spec.(ServiceAccountSpec)
		_, err := c.ServiceAccounts().Update(ctx, res.serviceAccounts[s.key],
			UpdateServiceAccount{Description: ptr(spec.Description)})
		return nil, err

	case stepUpdateNetworkPolicy, stepCreateNetworkSegment, stepUpdateNetworkSegment,
		stepCreateNetworkProfile, stepUpdateNetworkProfile:
		return nil, a.runNetwork(ctx, s, res)
	}
	// Unreachable: computeSteps emits only the kinds above.
	return nil, &NetworkError{Message: fmt.Sprintf("unknown manifest step %q", s.kind)}
}

// bindingRequest is what the three assign_to_* request shapes share.
type bindingRequest struct {
	resourceID  *uuid.UUID
	inherit     *bool
	tenantScope []uuid.UUID
}

// bindingRequestFor builds an assignment from the manifest binding. An Update
// carries its own assignment's tenant_scope, a Create the one its subject's
// other assignments of the role share (§27.6.1).
func bindingRequestFor(bc bindingChange, res *resolved) bindingRequest {
	req := bindingRequest{tenantScope: bc.tenantScope}
	if bc.binding.Resource != "" {
		id := res.resources[bc.binding.Resource]
		req.resourceID = &id
		if bc.binding.NoInherit {
			req.inherit = ptr(false)
		}
	}
	if bc.previous != nil {
		req.tenantScope = bc.previous.tenantScope
	}
	return req
}

// restoreRequestFor puts bc.previous back exactly, after an Update's new
// assign has failed.
func restoreRequestFor(bc bindingChange) bindingRequest {
	req := bindingRequest{resourceID: bc.previous.resourceID, tenantScope: bc.previous.tenantScope}
	if !bc.previous.inherit {
		req.inherit = ptr(false)
	}
	return req
}

// unassignFoundNothing reports AXIAM's own 404 to an unassign.
func unassignFoundNothing(err error) bool {
	var notFound *NotFoundError
	return errors.As(err, &notFound) && notFound.Code == "not_found"
}

// outcomeUnknown reports whether the server may have carried out a write that
// failed with err: no answer arrived, it was a 408 or a 5xx, or it was a success
// that could not be read. Everything else is a definite refusal, by the server
// or by this SDK (which gives its own refusals no cause).
func outcomeUnknown(err error) bool {
	var network *NetworkError
	if !errors.As(err, &network) {
		return false
	}
	if network.status == 0 {
		return network.cause != nil
	}
	return network.status < http.StatusMultipleChoices || network.status == http.StatusRequestTimeout ||
		network.status >= http.StatusInternalServerError
}

// regrant is the spec of a role-grant Update: what the manifest states and what
// the role held at planning time.
type regrant struct {
	spec GrantSpec
	held heldGrant
}

// regrantFailure is a grant that failed after its revoke succeeded.
type regrantFailure struct{ err error }

func (e *regrantFailure) Error() string {
	return "the role holds neither the old nor the new grant: " + e.err.Error()
}

func (e *regrantFailure) Unwrap() error { return e.err }

// detached is where the rest of a remove-then-add pair runs: out of reach of the
// caller's cancellation (§27.6.1) and bounded by the client's request timeout,
// so a server that never answers does not hold the caller.
func (a *ManifestAPI) detached(ctx context.Context) (context.Context, context.CancelFunc) {
	limit := a.c.httpc.Timeout
	if limit <= 0 {
		limit = defaultConnectRequestTimeout
	}
	return context.WithTimeout(context.WithoutCancel(ctx), limit)
}

// runRegrant changes a grant as revoke, then grant (§27.6.1 item 5). What the
// manifest does not state is carried over from the held grant, so that a change
// of scopes never turns a deny into an allow.
func (a *ManifestAPI) runRegrant(ctx context.Context, s step, res *resolved) error {
	change := s.spec.(regrant)
	roleID, permissionID := res.roles[s.related], res.permissions[change.spec.Permission]
	body := GrantPermissionRequest{PermissionID: permissionID, ScopeIDs: change.held.scopeIDs}
	effect := change.held.effect
	if change.spec.Effect != "" {
		effect = PermissionEffect(change.spec.Effect)
	}
	if effect != "" {
		body.Effect = &effect
	}
	if change.spec.Scopes != nil {
		body.ScopeIDs = nil
		for _, key := range change.spec.Scopes {
			body.ScopeIDs = append(body.ScopeIDs, res.scopes[key])
		}
	}
	// Nothing has been sent yet: a caller that has stopped waiting stops here.
	if err := ctx.Err(); err != nil {
		return err
	}
	own, cancel := a.detached(ctx)
	defer cancel()
	if err := a.c.Roles().RevokePermission(own, roleID, permissionID); err != nil && !unassignFoundNothing(err) {
		return err // refused: the old grant is in place.
	}
	own, cancelGrant := a.detached(ctx)
	defer cancelGrant()
	if err := a.c.Roles().GrantPermission(own, roleID, body); err != nil {
		return &regrantFailure{err: err}
	}
	return nil
}

// runBinding carries out one role-assignment step for any subject kind.
func (a *ManifestAPI) runBinding(ctx context.Context, kind stepKind, bc bindingChange, res *resolved) error {
	roles := a.c.Roles()
	roleID := res.roles[bc.roleKey]
	var assign func(context.Context, bindingRequest) error
	var unassign func(ctx context.Context, resourceParam string) error
	switch kind {
	case stepBindRoleToUser:
		id := res.users[bc.subjectKey]
		assign = func(ctx context.Context, r bindingRequest) error {
			return roles.AssignToUser(ctx, roleID, AssignRoleToUserRequest{
				UserID: id, ResourceID: r.resourceID, Inherit: r.inherit, TenantScope: r.tenantScope})
		}
		unassign = func(ctx context.Context, p string) error { return roles.UnassignFromUser(ctx, roleID, id, p) }
	case stepBindRoleToGroup:
		id := res.groups[bc.subjectKey]
		assign = func(ctx context.Context, r bindingRequest) error {
			return roles.AssignToGroup(ctx, roleID, AssignRoleToGroupRequest{
				GroupID: id, ResourceID: r.resourceID, Inherit: r.inherit, TenantScope: r.tenantScope})
		}
		unassign = func(ctx context.Context, p string) error { return roles.UnassignFromGroup(ctx, roleID, id, p) }
	default:
		id := res.serviceAccounts[bc.subjectKey]
		assign = func(ctx context.Context, r bindingRequest) error {
			return roles.AssignToServiceAccount(ctx, roleID, AssignRoleToServiceAccountRequest{
				ServiceAccountID: id, ResourceID: r.resourceID, Inherit: r.inherit, TenantScope: r.tenantScope})
		}
		unassign = func(ctx context.Context, p string) error { return roles.UnassignFromServiceAccount(ctx, roleID, id, p) }
	}

	// restore puts the previous binding back.
	restore := func() error {
		own, cancel := a.detached(ctx)
		defer cancel()
		return assign(own, restoreRequestFor(bc))
	}

	removed := false
	if bc.previous != nil {
		// Nothing has been sent yet: a caller that has stopped waiting stops
		// here.
		if err := ctx.Err(); err != nil {
			return err
		}
		// AXIAM's own 404 says the subject no longer holds what the plan wanted
		// gone (contract 1.75, S2-R6), so it counts as done. A 404 without its
		// "not_found" body — a proxy's or an ingress's — removed nothing. AXIAM's
		// body does not tell an unknown role or subject from an assignment
		// already removed; either way nothing is left to remove.
		//
		// The unassign of an Update, once sent, is not aborted: the server would
		// go on with it, and a restore sent meanwhile would overtake it. Its
		// answer decides what follows.
		unassignCtx := ctx
		if !bc.remove {
			own, cancel := a.detached(ctx)
			defer cancel()
			unassignCtx = own
		}
		err := unassign(unassignCtx, bc.previous.scopeID())
		removed = err == nil
		if err != nil && !unassignFoundNothing(err) {
			if bc.remove {
				return fmt.Errorf("the assignment of role %q %s remains: %w", bc.roleKey, bc.where, err)
			}
			// Where the answer stayed unknown under a cancelled caller, the
			// previous binding is assigned again without knowing. A refusal of
			// that restore, "already assigned" included, leaves it unknown and
			// is reported: the removal may still follow (§27.6.1). After a
			// definite refusal nothing is restored: that could grant again what
			// somebody else has just taken away.
			if ctx.Err() != nil && outcomeUnknown(err) {
				if restoreErr := restore(); restoreErr != nil {
					return &rebindFailure{assignErr: err, restoreErr: restoreErr}
				}
			}
			return err // nothing changed yet: an ordinary failure, not a rebindFailure.
		}
	}
	if bc.remove {
		return nil
	}
	err := assign(ctx, bindingRequestFor(bc, res))
	if err == nil {
		return nil
	}
	if bc.previous == nil {
		// A server older than AXIAM 1.8.0 keys an assignment on (subject, role).
		// Never answered by unassigning first.
		var conflict *ConflictError
		if bc.holdsRole && errors.As(err, &conflict) {
			return fmt.Errorf("%w (several scopes for one role need AXIAM 1.8.0 or later)", err)
		}
		return err
	}
	if !removed {
		// This run removed nothing, so there is nothing to restore; but the
		// subject now holds neither binding.
		return fmt.Errorf("%w (the previous assignment was already gone; the subject holds no such binding)", err)
	}
	return &rebindFailure{assignErr: err, restoreErr: restore()}
}
