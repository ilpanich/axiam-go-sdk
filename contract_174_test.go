package axiam

// Contract 1.74 — provider linking (§38), lock reports (§27.16), role sources,
// step-up current_password (§5.2 rule 4). Mocked server throughout.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func c174ptr[T any](v T) *T { return &v }

// fixtureSecret returns a fresh random value, so no secret-shaped literal sits
// in the source. Every leak assertion compares against these generated values.
func fixtureSecret(prefix string) string {
	buf := make([]byte, 12)
	if _, err := rand.Read(buf); err != nil {
		panic(err)
	}
	return prefix + hex.EncodeToString(buf)
}

var (
	secretPassword   = fixtureSecret("pw-")
	secretInvitation = fixtureSecret("inv-")
	secretCode       = fixtureSecret("code-")
)

var linkID = uuid.MustParse("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb")

const linkJSON = `{"id":"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb","federation_config_id":"11111111-1111-4111-8111-111111111111",` +
	`"provider_name":"Acme SSO","provider_kind":"some_future_kind","external_account":"j***@example.test",` +
	`"external_email":"jo@example.test","created_at":"2026-12-20T10:00:00Z"}`

func TestContract174_ListRolesDecodesSources(t *testing.T) {
	srv, c := managementServer(t)
	role := `"role":{"id":"` + roleID.String() + `","name":"editor","description":"","is_global":false,` +
		`"tenant_id":"` + tenantID.String() + `","created_at":"","updated_at":""}`
	srv.mount(http.MethodGet, "/api/v1/users/"+memberID.String()+"/roles", http.StatusOK,
		`[{`+role+`,"source":"direct"},`+
			`{`+role+`,"source":"group","group_id":"`+exampleID.String()+`","group_name":"ops"},`+
			`{`+role+`,"source":"group"},`+
			`{`+role+`,"source":"delegated"}]`)
	rows, err := c.Users().ListRoles(context.Background(), memberID)
	if err != nil {
		t.Fatalf("ListRoles: %v", err)
	}
	if len(rows) != 4 {
		t.Fatalf("got %d rows, want 4", len(rows))
	}
	if rows[0].Source != UserRoleSourceDirect || rows[0].GroupID != nil || rows[0].GroupName != nil {
		t.Errorf("direct row decoded wrongly: %+v", rows[0])
	}
	if rows[1].Source != UserRoleSourceGroup || rows[1].GroupID == nil || *rows[1].GroupID != exampleID ||
		rows[1].GroupName == nil || *rows[1].GroupName != "ops" {
		t.Errorf("group row decoded wrongly: %+v", rows[1])
	}
	if rows[2].Source != UserRoleSourceGroup || rows[2].GroupID != nil || rows[2].GroupName != nil {
		t.Errorf("group row without group fields decoded wrongly: %+v", rows[2])
	}
	if rows[3].Source != "delegated" {
		t.Errorf("an unknown source must decode openly, got %q", rows[3].Source)
	}
	if !rows[0].Inherits() {
		t.Error("Inherits() must still read an absent inherit as true")
	}
}

func TestContract174_UpdateUserCurrentPassword(t *testing.T) {
	srv, c := managementServer(t)
	route := srv.mount(http.MethodPut, "/api/v1/users/"+exampleID.String(), http.StatusOK,
		`{"created_at":"2026-08-26T00:00:00Z","email":"x@example.test","email_verified":true,"failed_login_attempts":0,`+
			`"id":"`+exampleID.String()+`","is_locked":false,"metadata":{},"mfa_enabled":false,"status":"Active",`+
			`"tenant_id":"`+tenantID.String()+`","updated_at":"2026-08-26T00:00:00Z","username":"x"}`)

	pw := Sensitive(secretPassword)
	if _, err := c.Users().Update(context.Background(), exampleID,
		UpdateUserRequest{Email: c174ptr("new@example.test"), CurrentPassword: &pw}); err != nil {
		t.Fatalf("Update: %v", err)
	}
	if got := route.last(t).jsonBody(t)["current_password"]; got != secretPassword {
		t.Errorf("current_password on the wire = %v, want the raw value", got)
	}
	if _, err := c.Users().Update(context.Background(), exampleID,
		UpdateUserRequest{Email: c174ptr("new@example.test")}); err != nil {
		t.Fatalf("Update: %v", err)
	}
	if _, present := route.last(t).jsonBody(t)["current_password"]; present {
		t.Error("current_password must be omitted when not given")
	}
	req := UpdateUserRequest{CurrentPassword: &pw}
	for _, rendered := range []string{fmt.Sprintf("%v", req), fmt.Sprintf("%+v", req), fmt.Sprintf("%#v", req), pw.String()} {
		if strings.Contains(rendered, secretPassword) {
			t.Errorf("a rendering leaked current_password: %s", rendered)
		}
	}
}

func TestContract174_StepUpOperationsBody(t *testing.T) {
	srv, c := managementServer(t)
	mfa := srv.mount(http.MethodDelete, "/api/v1/users/"+exampleID.String()+"/mfa-methods/totp-1", http.StatusNoContent, "")
	reset := srv.mount(http.MethodPost, "/api/v1/users/"+exampleID.String()+"/reset-mfa", http.StatusNoContent, "")
	ctx := context.Background()

	if err := c.Users().DeleteMFAMethod(ctx, exampleID, "totp-1", nil); err != nil {
		t.Fatalf("DeleteMFAMethod: %v", err)
	}
	if err := c.Users().ResetMFA(ctx, exampleID, nil); err != nil {
		t.Fatalf("ResetMFA: %v", err)
	}
	for name, route := range map[string]*mountedRoute{"delete_mfa_method": mfa, "reset_mfa": reset} {
		req := route.last(t)
		if len(req.body) != 0 {
			t.Errorf("%s without a password sent a body: %q", name, req.body)
		}
		if ct := req.header.Get("Content-Type"); ct != "" {
			t.Errorf("%s without a password sent Content-Type %q", name, ct)
		}
	}

	pw := Sensitive(secretPassword)
	if err := c.Users().DeleteMFAMethod(ctx, exampleID, "totp-1", &pw); err != nil {
		t.Fatalf("DeleteMFAMethod: %v", err)
	}
	if err := c.Users().ResetMFA(ctx, exampleID, &pw); err != nil {
		t.Fatalf("ResetMFA: %v", err)
	}
	for name, route := range map[string]*mountedRoute{"delete_mfa_method": mfa, "reset_mfa": reset} {
		req := route.last(t)
		if got := string(req.body); got != `{"current_password":"`+secretPassword+`"}` {
			t.Errorf("%s body = %s", name, got)
		}
		if ct := req.header.Get("Content-Type"); ct != "application/json" {
			t.Errorf("%s Content-Type = %q", name, ct)
		}
	}
}

func TestContract174_OIDCAuthorizeAndCallback(t *testing.T) {
	srv, c := managementServer(t)
	auth := srv.mount(http.MethodPost, "/api/v1/federation/oidc/authorize", http.StatusOK,
		`{"url":"https://idp.example.test/auth","state":"server-state"}`)
	cb := srv.mount(http.MethodPost, "/api/v1/federation/oidc/callback", http.StatusOK,
		`{"user_id":"`+exampleID.String()+`","federation_link_id":"`+linkID.String()+`","newly_provisioned":false,"external_account":"j***@example.test"}`)

	pw := Sensitive(secretPassword)
	res, err := c.Federation().OIDCAuthorize(context.Background(), OIDCAuthorizeRequest{
		ConfigID: exampleID, Nonce: "n", RedirectURI: "https://app.example.test/cb", CurrentPassword: &pw,
	})
	if err != nil {
		t.Fatalf("OIDCAuthorize: %v", err)
	}
	if res.State != "server-state" {
		t.Errorf("state = %q, want the server's", res.State)
	}
	if got := auth.last(t).jsonBody(t)["current_password"]; got != secretPassword {
		t.Errorf("current_password on the wire = %v", got)
	}
	if fmt.Sprintf("%+v", OIDCAuthorizeRequest{CurrentPassword: &pw}) == "" ||
		strings.Contains(fmt.Sprintf("%+v", OIDCAuthorizeRequest{CurrentPassword: &pw}), secretPassword) {
		t.Error("an OIDCAuthorizeRequest rendering leaked current_password")
	}

	out, err := c.Federation().OIDCCallback(context.Background(), OIDCCallbackRequest{
		Code: "c", ConfigID: exampleID, Nonce: "n", RedirectURI: "https://app.example.test/cb", State: "server-state",
	})
	if err != nil {
		t.Fatalf("OIDCCallback: %v", err)
	}
	if out.ExternalAccount != "j***@example.test" || out.NewlyProvisioned {
		t.Errorf("callback decoded wrongly: %+v", out)
	}
	if cb.calls() != 1 {
		t.Errorf("callback calls = %d", cb.calls())
	}
}

func TestContract174_ResolveLockReport(t *testing.T) {
	srv, c := managementServer(t)
	report := `{"id":"` + exampleID.String() + `","tenant_id":"` + tenantID.String() + `","user_id":"` + memberID.String() + `",` +
		`"change_id":"` + linkID.String() + `","old_email":"a@example.test","new_email":"b@example.test",` +
		`"changed_at":"2026-12-20T10:00:00Z","reported_at":"2026-12-20T11:00:00Z","status":"escalated",` +
		`"previous_address_restored":false,"lock_incomplete":false,"outcome":"some_new_outcome"}`
	route := srv.mount(http.MethodPost, "/api/v1/account-lock-reports/"+exampleID.String()+"/unlock", http.StatusOK,
		`{"report":`+report+`,"account_status":"Active","password_reset_sent":true}`)

	res, err := c.Users().ResolveLockReport(context.Background(), exampleID,
		UnlockRequest{Outcome: UnlockOutcomeRestorePrevious, ResolutionNote: c174ptr("checked by phone")})
	if err != nil {
		t.Fatalf("ResolveLockReport: %v", err)
	}
	body := route.last(t).jsonBody(t)
	if body["outcome"] != "restore_previous" || body["resolution_note"] != "checked by phone" || len(body) != 2 {
		t.Errorf("request body = %v", body)
	}
	if !res.PasswordResetSent || res.AccountStatus != UserStatusActive {
		t.Errorf("response decoded wrongly: %+v", res)
	}
	if res.Report.Status != "escalated" || res.Report.Outcome == nil || *res.Report.Outcome != "some_new_outcome" {
		t.Errorf("unknown status/outcome must decode openly: %+v", res.Report)
	}

	if _, err := c.Users().ResolveLockReport(context.Background(), exampleID, UnlockRequest{Outcome: UnlockOutcomeRejectReport}); err != nil {
		t.Fatalf("ResolveLockReport: %v", err)
	}
	if _, present := route.last(t).jsonBody(t)["resolution_note"]; present {
		t.Error("resolution_note must be omitted when not given")
	}
}

func TestContract174_MfaConfirmAndWebauthnFinishCurrentPassword(t *testing.T) {
	srv, c := managementServer(t)
	confirm := srv.mount(http.MethodPost, mfaConfirmPath, http.StatusOK, `{"mfa_enabled":true}`)
	finish := srv.mount(http.MethodPost, webauthnRegisterFinishPath, http.StatusOK,
		`{"id":"cred-1","name":"key","created_at":"2026-12-20T10:00:00Z"}`)
	ctx := context.Background()

	if _, err := c.MfaConfirm(ctx, "123456"); err != nil {
		t.Fatalf("MfaConfirm: %v", err)
	}
	if got := confirm.last(t).keys(t); strings.Join(got, ",") != "totp_code" {
		t.Errorf("MfaConfirm keys = %v", got)
	}
	if _, err := c.MfaConfirm(ctx, "123456", Sensitive(secretPassword)); err != nil {
		t.Fatalf("MfaConfirm: %v", err)
	}
	if got := confirm.last(t).jsonBody(t)["current_password"]; got != secretPassword {
		t.Errorf("MfaConfirm current_password = %v", got)
	}

	resp := map[string]any{"id": "x"}
	if _, err := c.WebauthnRegisterFinish(ctx, "state-tok", "key", resp); err != nil {
		t.Fatalf("WebauthnRegisterFinish: %v", err)
	}
	if _, present := finish.last(t).jsonBody(t)["current_password"]; present {
		t.Error("WebauthnRegisterFinish must omit current_password when not given")
	}
	if _, err := c.WebauthnRegisterFinish(ctx, "state-tok", "key", resp, Sensitive(secretPassword)); err != nil {
		t.Fatalf("WebauthnRegisterFinish: %v", err)
	}
	if got := finish.last(t).jsonBody(t)["current_password"]; got != secretPassword {
		t.Errorf("WebauthnRegisterFinish current_password = %v", got)
	}
}

func TestContract174_LinkRequestShapes(t *testing.T) {
	srv, c := managementServer(t)
	ctx := context.Background()
	list := srv.mount(http.MethodGet, federationLinksPath, http.StatusOK, `{"links":[],"providers":[]}`)
	start := srv.mount(http.MethodPost, federationLinksStartPath, http.StatusOK,
		`{"authorize_url":"https://idp.example.test/a","state":"st","expires_in_secs":600}`)
	complete := srv.mount(http.MethodPost, federationLinksCompletePath, http.StatusOK, `{"link":`+linkJSON+`,"already_linked":false}`)
	unlink := srv.mount(http.MethodDelete, federationLinksPath+"/"+linkID.String(), http.StatusNoContent, "")

	if _, err := c.ListMyProviderLinks(ctx); err != nil {
		t.Fatalf("ListMyProviderLinks: %v", err)
	}
	if len(list.last(t).body) != 0 {
		t.Error("the list sends no body")
	}

	in := StartProviderLinkInput{FederationConfigID: exampleID, RedirectURI: "https://app.example.test/cb?x=1", CurrentPassword: Sensitive(secretPassword)}
	if _, err := c.StartProviderLink(ctx, in); err != nil {
		t.Fatalf("StartProviderLink: %v", err)
	}
	if got := strings.Join(start.last(t).keys(t), ","); got != "current_password,federation_config_id,redirect_uri" {
		t.Errorf("start keys = %s (invitation_token must be omitted when not given)", got)
	}
	if got := start.last(t).jsonBody(t)["redirect_uri"]; got != "https://app.example.test/cb?x=1" {
		t.Errorf("redirect_uri was not passed verbatim: %v", got)
	}
	in.InvitationToken = Sensitive(secretInvitation)
	if _, err := c.StartProviderLink(ctx, in); err != nil {
		t.Fatalf("StartProviderLink: %v", err)
	}
	if got := start.last(t).jsonBody(t)["invitation_token"]; got != secretInvitation {
		t.Errorf("invitation_token = %v", got)
	}

	if _, err := c.CompleteProviderLink(ctx, "st", Sensitive(secretCode)); err != nil {
		t.Fatalf("CompleteProviderLink: %v", err)
	}
	if got := strings.Join(complete.last(t).keys(t), ","); got != "code,state" {
		t.Errorf("complete keys = %s", got)
	}

	if err := c.UnlinkProvider(ctx, linkID, Sensitive(secretPassword)); err != nil {
		t.Fatalf("UnlinkProvider: %v", err)
	}
	req := unlink.last(t)
	if string(req.body) != `{"current_password":"`+secretPassword+`"}` {
		t.Errorf("unlink body = %s", req.body)
	}
	if req.header.Get("Content-Type") != "application/json" {
		t.Errorf("unlink Content-Type = %q", req.header.Get("Content-Type"))
	}
}

func TestContract174_LinkStartAndCompleteShareCookieJar(t *testing.T) {
	srv, c := managementServer(t)
	srv.mountFunc(http.MethodPost, federationLinksStartPath, func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "fed_bind", Value: "bind-1", Path: "/"})
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"authorize_url":"https://idp.example.test/a","state":"st","expires_in_secs":600}`))
	})
	var seen string
	srv.mountFunc(http.MethodPost, federationLinksCompletePath, func(w http.ResponseWriter, r *http.Request) {
		if ck, err := r.Cookie("fed_bind"); err == nil {
			seen = ck.Value
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"link":` + linkJSON + `,"already_linked":false}`))
	})
	ctx := context.Background()
	if _, err := c.StartProviderLink(ctx, StartProviderLinkInput{FederationConfigID: exampleID, RedirectURI: "https://app.example.test/cb", CurrentPassword: Sensitive(secretPassword)}); err != nil {
		t.Fatalf("StartProviderLink: %v", err)
	}
	if _, err := c.CompleteProviderLink(ctx, "st", Sensitive(secretCode)); err != nil {
		t.Fatalf("CompleteProviderLink: %v", err)
	}
	if seen != "bind-1" {
		t.Errorf("the binding cookie from start was not sent on complete (saw %q)", seen)
	}
}

func TestContract174_LinkResultDecoded(t *testing.T) {
	srv, c := managementServer(t)
	ctx := context.Background()
	srv.mount(http.MethodGet, federationLinksPath, http.StatusOK,
		`{"links":[`+linkJSON+`],"providers":[`+
			`{"id":"`+exampleID.String()+`","provider_name":"Acme","provider_kind":"brand_new","protocol":"future_proto","linkable_in_browser":true,"linkable_with_native_token":false}]}`)
	got, err := c.ListMyProviderLinks(ctx)
	if err != nil {
		t.Fatalf("ListMyProviderLinks: %v", err)
	}
	if len(got.Links) != 1 || got.Links[0].ExternalAccount != "j***@example.test" || got.Links[0].ProviderKind != "some_future_kind" ||
		got.Links[0].ExternalEmail == nil {
		t.Errorf("links decoded wrongly: %+v", got.Links)
	}
	if len(got.Providers) != 1 || got.Providers[0].Protocol != "future_proto" || got.Providers[0].ProviderKind != "brand_new" ||
		!got.Providers[0].LinkableInBrowser || got.Providers[0].LinkableWithNativeToken {
		t.Errorf("providers decoded wrongly: %+v", got.Providers)
	}

	for _, already := range []bool{false, true} {
		srv.mount(http.MethodPost, federationLinksCompletePath, http.StatusOK,
			fmt.Sprintf(`{"link":%s,"already_linked":%t}`, linkJSON, already))
		res, err := c.CompleteProviderLink(ctx, "st", Sensitive(secretCode))
		if err != nil {
			t.Fatalf("already_linked=%t is a success: %v", already, err)
		}
		if res.AlreadyLinked != already || res.Link.ExternalAccount != "j***@example.test" {
			t.Errorf("already_linked=%t decoded wrongly: %+v", already, res)
		}
	}
}

// linkFailure is one §38.2 row.
type linkFailure struct {
	status int
	check  func(error) bool
	label  string
}

var linkFailures = []linkFailure{
	{400, func(e error) bool { var v *ValidationError; return errors.As(e, &v) && errors.Is(e, ErrNetwork) }, "400 -> NetworkError family"},
	{401, func(e error) bool { var v *AuthError; return errors.As(e, &v) }, "401 -> AuthError"},
	{403, func(e error) bool { var v *AuthzError; return errors.As(e, &v) }, "403 -> AuthzError"},
	{404, func(e error) bool { var v *NotFoundError; return errors.As(e, &v) }, "404 -> NotFoundError"},
	{409, func(e error) bool { var v *ConflictError; return errors.As(e, &v) && errors.Is(e, ErrAuthz) }, "409 -> AuthzError family"},
	{429, func(e error) bool { var v *NetworkError; return errors.As(e, &v) }, "429 -> rate-limit NetworkError"},
}

// linkCalls runs every ship-able operation once.
func linkCalls(c *Client) map[string]func() error {
	ctx := context.Background()
	return map[string]func() error{
		"list": func() error { _, err := c.ListMyProviderLinks(ctx); return err },
		"start": func() error {
			_, err := c.StartProviderLink(ctx, StartProviderLinkInput{FederationConfigID: exampleID,
				RedirectURI: "https://app.example.test/cb", CurrentPassword: Sensitive(secretPassword), InvitationToken: Sensitive(secretInvitation)})
			return err
		},
		"complete": func() error { _, err := c.CompleteProviderLink(ctx, "st", Sensitive(secretCode)); return err },
		"unlink":   func() error { return c.UnlinkProvider(ctx, linkID, Sensitive(secretPassword)) },
	}
}

func linkRoutes() map[string][2]string {
	return map[string][2]string{
		"list":     {http.MethodGet, federationLinksPath},
		"start":    {http.MethodPost, federationLinksStartPath},
		"complete": {http.MethodPost, federationLinksCompletePath},
		"unlink":   {http.MethodDelete, federationLinksPath + "/" + linkID.String()},
	}
}

func TestContract174_LinkErrorsMappedOnce(t *testing.T) {
	srv, c := managementServer(t)
	calls := linkCalls(c)
	for name, route := range linkRoutes() {
		for _, f := range linkFailures {
			t.Run(fmt.Sprintf("%s/%d", name, f.status), func(t *testing.T) {
				mounted := srv.mount(route[0], route[1], f.status, `{"message":"refused"}`)
				err := calls[name]()
				if err == nil {
					t.Fatal("expected an error")
				}
				if !f.check(err) {
					t.Errorf("%s: got %T %v", f.label, err, err)
				}
				if mounted.calls() != 1 {
					t.Errorf("%d requests sent, want exactly 1 (no retry, no re-send, no refresh)", mounted.calls())
				}
			})
		}
	}
}

func TestContract174_LinkSecretsNotLogged(t *testing.T) {
	srv, _ := managementServer(t)
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug - 8}))
	c, err := NewClient(srv.server.URL, "acme", WithLogger(logger))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if _, err := c.Login(context.Background(), "admin@example.test", "hunter2hunter2"); err != nil {
		t.Fatalf("login: %v", err)
	}

	secrets := []string{secretPassword, secretInvitation, secretCode}
	var rendered []string
	calls := linkCalls(c)
	for name, route := range linkRoutes() {
		statuses := []int{200, 400, 401, 403, 404, 409, 429}
		for _, status := range statuses {
			body := `{"message":"refused"}`
			if status == 200 {
				body = `{"links":[],"providers":[],"authorize_url":"u","state":"s","expires_in_secs":1,"link":` + linkJSON + `,"already_linked":false}`
			}
			srv.mount(route[0], route[1], status, body)
			err := calls[name]()
			if err != nil {
				rendered = append(rendered, err.Error(), fmt.Sprintf("%v|%+v|%#v", err, err, err))
			}
		}
	}
	in := StartProviderLinkInput{FederationConfigID: exampleID, CurrentPassword: Sensitive(secretPassword), InvitationToken: Sensitive(secretInvitation)}
	rendered = append(rendered, fmt.Sprintf("%v|%+v|%#v", in, in, in), logs.String())
	for _, text := range rendered {
		for _, s := range secrets {
			if strings.Contains(text, s) {
				t.Errorf("secret %q leaked into: %.200s", s, text)
			}
		}
	}
}
