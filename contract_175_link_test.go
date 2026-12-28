package axiam

// Contract 1.75 — provider linking (§38): step-up at a linked provider, one
// proof chosen by the caller, and the link offer of a federation sign-in.
// Mocked server throughout.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"testing"
)

var (
	secretStepUp = fixtureSecret("su-")
	secretOffer  = fixtureSecret("offer-")
)

const (
	test175StepUpStart    = federationLinksPath + "/step-up/start"
	test175StepUpComplete = federationLinksPath + "/step-up/complete"
	test175Describe       = "/api/v1/auth/federation/link-offer"
	test175Decline        = "/api/v1/auth/federation/link-offer/decline"
	test175Accept         = federationLinksPath + "/offer/complete"
)

const offerJSON = `{"provider_name":"GitHub","provider_kind":"github","federation_config_id":"11111111-1111-4111-8111-111111111111",` +
	`"external_account":"account ****1234","external_name":"octo-ada","email":"ada@example.test",` +
	`"org_slug":"acme-org","tenant_slug":"acme","expires_in_secs":899}`

const startJSON = `{"authorize_url":"https://idp.example.test/a","state":"st","expires_in_secs":600}`

func TestContract175_StepUpShapes(t *testing.T) {
	srv, c := managementServer(t)
	ctx := context.Background()
	start := srv.mount(http.MethodPost, test175StepUpStart, http.StatusOK, startJSON)
	complete := srv.mount(http.MethodPost, test175StepUpComplete, http.StatusOK,
		`{"step_up_token":"`+secretStepUp+`","expires_in_secs":300}`)

	got, err := c.StartProviderLinkStepUp(ctx, linkID, "https://app.example.test/cb?x=1")
	if err != nil || got.State != "st" || got.AuthorizeURL == "" {
		t.Fatalf("start: %v %+v", err, got)
	}
	body := start.last(t).jsonBody(t)
	if strings.Join(start.last(t).keys(t), ",") != "link_id,redirect_uri" || body["link_id"] != linkID.String() ||
		body["redirect_uri"] != "https://app.example.test/cb?x=1" {
		t.Errorf("start body = %s", start.last(t).body)
	}
	up, err := c.CompleteProviderLinkStepUp(ctx, "st", Sensitive(secretCode))
	if err != nil || up.StepUpToken.Expose() != secretStepUp || up.ExpiresInSecs != 300 {
		t.Fatalf("complete: %v", err)
	}
	if strings.Join(complete.last(t).keys(t), ",") != "code,state" || complete.last(t).jsonBody(t)["code"] != secretCode {
		t.Errorf("complete body = %s", complete.last(t).body)
	}
	if strings.Contains(fmt.Sprintf("%v %+v %#v", up, up, up), secretStepUp) {
		t.Error("the step-up token was rendered")
	}
}

func TestContract175_ExactlyOneProofMember(t *testing.T) {
	srv, c := managementServer(t)
	ctx := context.Background()
	start := srv.mount(http.MethodPost, federationLinksStartPath, http.StatusOK, startJSON)
	unlink := srv.mount(http.MethodDelete, federationLinksPath+"/"+linkID.String(), http.StatusNoContent, "")

	for _, tc := range []struct {
		proof          LinkProof
		member, absent string
		value          string
	}{
		{LinkProofPassword(Sensitive(secretPassword)), "current_password", "step_up_token", secretPassword},
		{LinkProofStepUpToken(Sensitive(secretStepUp)), "step_up_token", "current_password", secretStepUp},
	} {
		if _, err := c.StartProviderLinkWithProof(ctx, StartProviderLinkWithProofInput{
			FederationConfigID: exampleID, RedirectURI: "https://app.example.test/cb", Proof: tc.proof}); err != nil {
			t.Fatalf("start: %v", err)
		}
		if err := c.UnlinkProviderWithProof(ctx, linkID, tc.proof); err != nil {
			t.Fatalf("unlink: %v", err)
		}
		for name, req := range map[string]*recordedRequest{"start": start.last(t), "unlink": unlink.last(t)} {
			body := req.jsonBody(t)
			if body[tc.member] != tc.value {
				t.Errorf("%s: %s = %v", name, tc.member, body[tc.member])
			}
			if _, present := body[tc.absent]; present {
				t.Errorf("%s: %s must be absent", name, tc.absent)
			}
		}
		if _, present := start.last(t).jsonBody(t)["invitation_token"]; present {
			t.Error("invitation_token must be omitted when not given")
		}
		for _, v := range []any{tc.proof, &tc.proof, StartProviderLinkWithProofInput{Proof: tc.proof}} {
			rendered := fmt.Sprintf("%v|%+v|%#v|%s", v, v, v, v)
			encoded, _ := json.Marshal(v)
			if strings.Contains(rendered+string(encoded), tc.value) {
				t.Errorf("a proof was rendered: %s %s", rendered, encoded)
			}
		}
	}
	if _, err := c.StartProviderLinkWithProof(ctx, StartProviderLinkWithProofInput{
		FederationConfigID: exampleID, InvitationToken: Sensitive(secretInvitation),
		Proof: LinkProofPassword(Sensitive(secretPassword))}); err != nil {
		t.Fatalf("start: %v", err)
	}
	if start.last(t).jsonBody(t)["invitation_token"] != secretInvitation {
		t.Error("invitation_token was not sent")
	}

	before := start.calls() + unlink.calls()
	if _, err := c.StartProviderLinkWithProof(ctx, StartProviderLinkWithProofInput{}); err == nil {
		t.Error("an empty proof must be refused")
	}
	if err := c.UnlinkProviderWithProof(ctx, linkID, LinkProof{}); err == nil {
		t.Error("an empty proof must be refused")
	}
	if _, err := c.AcceptProviderLinkOffer(ctx, "o", &LinkProof{}); err == nil {
		t.Error("an empty proof must be refused")
	}
	if start.calls()+unlink.calls() != before {
		t.Error("an empty proof reached the server")
	}
}

func TestContract175_ListDecodesStepUp(t *testing.T) {
	srv, c := managementServer(t)
	ctx := context.Background()
	link := strings.Replace(linkJSON, `"created_at"`, `"can_step_up":false,"created_at"`, 1)
	for body, want := range map[string]struct {
		method LinkStepUpMethod
		first  FirstPasswordRoute
		can    *bool
	}{
		`{"links":[` + linkJSON + `],"providers":[]}`: {},
		`{"links":[` + link + `],"providers":[],"step_up":"unavailable","first_password":"reset_mail"}`: {
			StepUpUnavailable, FirstPasswordResetMail, c174ptr(false)},
		`{"links":[` + link + `],"providers":[],"step_up":"carrier_pigeon","first_password":"by_post"}`: {
			"carrier_pigeon", "by_post", c174ptr(false)},
	} {
		srv.mount(http.MethodGet, federationLinksPath, http.StatusOK, body)
		got, err := c.ListMyProviderLinks(ctx)
		if err != nil {
			t.Fatalf("list: %v", err)
		}
		if got.StepUp != want.method || got.FirstPassword != want.first ||
			(want.can == nil) != (got.Links[0].CanStepUp == nil) ||
			(want.can != nil && *got.Links[0].CanStepUp != *want.can) {
			t.Errorf("%s: %+v", body, got)
		}
	}
}

// newOps runs every operation added by contract 1.75 once.
func newOps(c *Client) map[string]func() error {
	ctx := context.Background()
	proof := LinkProofStepUpToken(Sensitive(secretStepUp))
	return map[string]func() error{
		"step_up_start": func() error {
			_, err := c.StartProviderLinkStepUp(ctx, linkID, "https://app.example.test/cb")
			return err
		},
		"step_up_complete": func() error {
			_, err := c.CompleteProviderLinkStepUp(ctx, "st", Sensitive(secretCode))
			return err
		},
		"start_with_proof": func() error {
			_, err := c.StartProviderLinkWithProof(ctx, StartProviderLinkWithProofInput{
				FederationConfigID: exampleID, Proof: LinkProofPassword(Sensitive(secretPassword)),
				InvitationToken: Sensitive(secretInvitation)})
			return err
		},
		"unlink_with_proof": func() error { return c.UnlinkProviderWithProof(ctx, linkID, proof) },
		"offer_get": func() error {
			_, err := c.GetProviderLinkOffer(ctx, Sensitive(secretOffer))
			return err
		},
		"offer_decline": func() error { return c.DeclineProviderLinkOffer(ctx, Sensitive(secretOffer)) },
		"offer_accept": func() error {
			_, err := c.AcceptProviderLinkOffer(ctx, Sensitive(secretOffer), &proof)
			return err
		},
	}
}

func newOpRoutes() map[string][2]string {
	return map[string][2]string{
		"step_up_start":     {http.MethodPost, test175StepUpStart},
		"step_up_complete":  {http.MethodPost, test175StepUpComplete},
		"start_with_proof":  {http.MethodPost, federationLinksStartPath},
		"unlink_with_proof": {http.MethodDelete, federationLinksPath + "/" + linkID.String()},
		"offer_get":         {http.MethodPost, test175Describe},
		"offer_decline":     {http.MethodPost, test175Decline},
		"offer_accept":      {http.MethodPost, test175Accept},
	}
}

func TestContract175_RefusalsSentOnceWithTheirCodes(t *testing.T) {
	srv, c := managementServer(t)
	calls := newOps(c)
	for name, route := range newOpRoutes() {
		for _, f := range []struct {
			status       int
			slug, reason string
		}{
			{400, "validation_error", ""},
			{401, "authentication_failed", "link_offer_invalid"},
			{401, "authentication_failed", ""},
			{403, "step_up_required", "current_password"},
			{403, "step_up_unavailable", "provider_cannot_prove_sign_in"},
			{403, "step_up_unavailable", "sign_in_time_missing"},
			{403, "step_up_unavailable", "sign_in_too_old"},
			{404, "not_found", ""},
			{409, "conflict", "signed_in_to_another_account"},
		} {
			t.Run(fmt.Sprintf("%s/%d/%s", name, f.status, f.reason), func(t *testing.T) {
				reason := ""
				if f.reason != "" {
					reason = `,"reason_code":"` + f.reason + `"`
				}
				mounted := srv.mount(route[0], route[1], f.status, `{"error":"`+f.slug+`","message":"why"`+reason+`}`)
				err := calls[name]()
				if mounted.calls() != 1 {
					t.Errorf("%d requests sent, want exactly 1", mounted.calls())
				}
				switch f.status {
				case 401:
					var e *AuthError
					if !errors.As(err, &e) || e.ReasonCode != f.reason {
						t.Errorf("%T %v", err, err)
					}
				case 403:
					var e *AuthzError
					if !errors.As(err, &e) || e.ErrorCode != f.slug || e.ReasonCode != f.reason || e.ServerMessage != "why" {
						t.Errorf("%T %+v", err, err)
					}
				case 404:
					var e *NotFoundError
					if !errors.As(err, &e) {
						t.Errorf("%T", err)
					}
				case 409:
					var e *ConflictError
					if !errors.As(err, &e) || !errors.Is(err, ErrAuthz) || e.ReasonCode != f.reason {
						t.Errorf("%T %v", err, err)
					}
				default:
					var e *ValidationError
					if !errors.As(err, &e) {
						t.Errorf("%T", err)
					}
				}
			})
		}
	}
}

func TestContract175_NewSecretsNotRendered(t *testing.T) {
	srv, _ := managementServer(t)
	var logs bytes.Buffer
	c, err := NewClient(srv.server.URL, "acme",
		WithLogger(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug - 8}))))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if _, err := c.Login(context.Background(), "admin@example.test", "hunter2hunter2"); err != nil {
		t.Fatalf("login: %v", err)
	}
	var rendered []string
	calls := newOps(c)
	for name, route := range newOpRoutes() {
		for _, status := range []int{200, 401, 403, 409} {
			body := `{"message":"refused"}`
			if status == 200 {
				body = offerJSON
			}
			srv.mount(route[0], route[1], status, body)
			if err := calls[name](); err != nil {
				rendered = append(rendered, err.Error(), fmt.Sprintf("%v|%+v|%#v", err, err, err))
			}
		}
	}
	rendered = append(rendered, logs.String())
	for _, text := range rendered {
		for _, s := range []string{secretPassword, secretInvitation, secretCode, secretStepUp, secretOffer} {
			if strings.Contains(text, s) {
				t.Errorf("secret %q leaked into: %.200s", s, text)
			}
		}
	}
}

func TestContract175_OfferShapesAndDecode(t *testing.T) {
	srv, c := managementServer(t)
	ctx := context.Background()
	describe := srv.mount(http.MethodPost, test175Describe, http.StatusOK, offerJSON)
	decline := srv.mount(http.MethodPost, test175Decline, http.StatusNoContent, "")
	accept := srv.mount(http.MethodPost, test175Accept, http.StatusOK, `{"link":`+linkJSON+`,"already_linked":true}`)

	offer, err := c.GetProviderLinkOffer(ctx, Sensitive(secretOffer))
	if err != nil || offer.ProviderName != "GitHub" || offer.ExternalName == nil || *offer.ExternalName != "octo-ada" ||
		offer.ExternalAccount != "account ****1234" || offer.OrgSlug != "acme-org" || offer.TenantSlug == nil ||
		offer.FederationConfigID.String() != "11111111-1111-4111-8111-111111111111" || offer.ExpiresInSecs != 899 {
		t.Fatalf("describe: %v %+v", err, offer)
	}
	if string(describe.last(t).body) != `{"offer":"`+secretOffer+`"}` {
		t.Errorf("describe body = %s", describe.last(t).body)
	}
	if describe.last(t).header.Get("Authorization") != "" {
		t.Error("describe carries no bearer credential")
	}
	if err := c.DeclineProviderLinkOffer(ctx, Sensitive(secretOffer)); err != nil {
		t.Fatalf("decline: %v", err)
	}
	if string(decline.last(t).body) != `{"offer":"`+secretOffer+`"}` {
		t.Errorf("decline body = %s", decline.last(t).body)
	}
	res, err := c.AcceptProviderLinkOffer(ctx, Sensitive(secretOffer), nil)
	if err != nil || !res.AlreadyLinked || res.Link.ExternalAccount == "" {
		t.Fatalf("accept: %v %+v", err, res)
	}
	if string(accept.last(t).body) != `{"offer":"`+secretOffer+`"}` {
		t.Errorf("accept body = %s", accept.last(t).body)
	}
	for _, p := range []LinkProof{LinkProofPassword(Sensitive(secretPassword)), LinkProofStepUpToken(Sensitive(secretStepUp))} {
		if _, err := c.AcceptProviderLinkOffer(ctx, Sensitive(secretOffer), &p); err != nil {
			t.Fatalf("accept: %v", err)
		}
		if got := len(accept.last(t).keys(t)); got != 2 {
			t.Errorf("accept body must carry offer and one proof: %s", accept.last(t).body)
		}
	}
}

func TestContract175_SsoConflictCarriesTheOffer(t *testing.T) {
	srv, c := managementServer(t)
	ctx := context.Background()
	completions := map[string]func() error{
		"oidc": func() error {
			_, err := c.SsoComplete(ctx, SsoCompleteParams{State: "s", Code: "c"})
			return err
		},
		"oauth2": func() error {
			_, err := c.SsoCompleteOauth2(ctx, SsoCompleteOauth2Params{State: "s", Code: "c"})
			return err
		},
		"handoff": func() error {
			_, err := c.SsoCompleteHandoff(ctx, SsoCompleteHandoffParams{Code: "c"})
			return err
		},
	}
	paths := map[string]string{"oidc": ssoCompletePath, "oauth2": ssoOAuth2CompletePath, "handoff": ssoHandoffPath}
	for name, call := range completions {
		for _, withOffer := range []bool{true, false} {
			body := `{"error":"conflict","message":"an account with this address exists"}`
			if withOffer {
				body = `{"error":"conflict","message":"an account with this address exists","link_offer":"` + secretOffer + `"}`
			}
			route := srv.mount(http.MethodPost, paths[name], http.StatusConflict, body)
			err := call()
			var authz *AuthzError
			if !errors.As(err, &authz) || route.calls() != 1 {
				t.Fatalf("%s: %T %v", name, err, err)
			}
			want := ""
			if withOffer {
				want = secretOffer
			}
			if authz.LinkOffer.Expose() != want || authz.ErrorCode != "conflict" ||
				authz.ServerMessage != "an account with this address exists" {
				t.Errorf("%s offer=%t: %+v", name, withOffer, authz)
			}
			encoded, _ := json.Marshal(authz)
			if strings.Contains(fmt.Sprintf("%v|%+v|%#v|%v", err, err, err, *authz)+string(encoded), secretOffer) {
				t.Errorf("%s: the offer was rendered", name)
			}
		}
	}
}

// The provider sign-in binds the offer to this client's cookie jar; the ordinary
// sign-in in between replaces the session and must keep that binding
// (§38.1 rule 10).
func TestContract175_BindingCookieSurvivesTheSignInBetween(t *testing.T) {
	for _, cookie := range []string{"axiam_fed_bind", "__Host-axiam_fed_bind"} {
		t.Run(cookie, func(t *testing.T) {
			srv, c := managementServer(t)
			ctx := context.Background()
			srv.mountFunc(http.MethodPost, ssoStartPath, func(w http.ResponseWriter, _ *http.Request) {
				http.SetCookie(w, &http.Cookie{Name: cookie, Value: "bind-9", Path: "/", HttpOnly: true})
				_, _ = w.Write([]byte(startJSON))
			})
			srv.mount(http.MethodPost, ssoCompletePath, http.StatusConflict,
				`{"error":"conflict","message":"m","link_offer":"`+secretOffer+`"}`)
			seen := map[string]string{}
			record := func(route string, status int, body string) {
				srv.mountFunc(http.MethodPost, route, func(w http.ResponseWriter, r *http.Request) {
					if ck, err := r.Cookie(cookie); err == nil {
						seen[route] = ck.Value
					}
					w.WriteHeader(status)
					_, _ = w.Write([]byte(body))
				})
			}
			record(test175Describe, http.StatusOK, offerJSON)
			record(test175Decline, http.StatusNoContent, "")
			record(test175Accept, http.StatusOK, `{"link":`+linkJSON+`,"already_linked":false}`)

			if _, err := c.SsoStart(ctx, SsoStartParams{FederationConfigID: exampleID.String(),
				RedirectURI: "https://app.example.test/cb", OrgSlug: "acme-org"}); err != nil {
				t.Fatalf("sso start: %v", err)
			}
			_, err := c.SsoComplete(ctx, SsoCompleteParams{State: "st", Code: "c"})
			var authz *AuthzError
			if !errors.As(err, &authz) || authz.LinkOffer == "" {
				t.Fatalf("no offer: %v", err)
			}
			if _, err := c.GetProviderLinkOffer(ctx, authz.LinkOffer); err != nil {
				t.Fatalf("describe: %v", err)
			}
			if _, err := c.Login(ctx, "admin@example.test", "hunter2hunter2"); err != nil {
				t.Fatalf("login: %v", err)
			}
			if _, err := c.AcceptProviderLinkOffer(ctx, authz.LinkOffer, nil); err != nil {
				t.Fatalf("accept: %v", err)
			}
			if err := c.DeclineProviderLinkOffer(ctx, authz.LinkOffer); err != nil {
				t.Fatalf("decline: %v", err)
			}
			for _, route := range []string{test175Describe, test175Accept, test175Decline} {
				// A __Host- cookie is Secure and not sent over this test's http.
				if strings.HasPrefix(cookie, "__Host-") {
					continue
				}
				if seen[route] != "bind-9" {
					t.Errorf("%s: the binding cookie was not sent (saw %q)", route, seen[route])
				}
			}
			if !strings.HasPrefix(cookie, "__Host-") {
				return
			}
			held := c.federationBinding()
			if len(held) != 1 || held[0].Value != "bind-9" {
				t.Errorf("the binding cookie did not survive the login: %v", held)
			}
		})
	}
}

func TestContract175_LogoutStillClearsTheBindingCookie(t *testing.T) {
	srv, c := managementServer(t)
	ctx := context.Background()
	srv.mountFunc(http.MethodPost, ssoStartPath, func(w http.ResponseWriter, _ *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "axiam_fed_bind", Value: "bind-9", Path: "/"})
		_, _ = w.Write([]byte(startJSON))
	})
	if _, err := c.SsoStart(ctx, SsoStartParams{FederationConfigID: exampleID.String(),
		RedirectURI: "https://app.example.test/cb", OrgSlug: "acme-org"}); err != nil {
		t.Fatalf("sso start: %v", err)
	}
	if len(c.federationBinding()) != 1 {
		t.Fatal("no binding cookie")
	}
	_ = c.Logout(ctx)
	if len(c.federationBinding()) != 0 {
		t.Error("logout must clear every cookie (§9 rule 9)")
	}
}

// The offer requests fail closed: a closed client sends nothing, and an answer
// that cannot be read or decoded is an error, not an empty offer.
func TestContract175_OfferTransportFailures(t *testing.T) {
	srv, c := managementServer(t)
	ctx := context.Background()
	offer := Sensitive(secretOffer)

	srv.mount(http.MethodPost, test175Describe, http.StatusOK, `not json`)
	if _, err := c.GetProviderLinkOffer(ctx, offer); !errors.Is(err, ErrNetwork) {
		t.Errorf("an undecodable answer: %v", err)
	}
	srv.mountFunc(http.MethodPost, test175Describe, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "100")
		_, _ = w.Write([]byte("short"))
	})
	if _, err := c.GetProviderLinkOffer(ctx, offer); !errors.Is(err, ErrNetwork) {
		t.Errorf("a truncated answer: %v", err)
	}
	srv.mountFunc(http.MethodPost, test175Describe, func(w http.ResponseWriter, _ *http.Request) {
		panic(http.ErrAbortHandler)
	})
	_, err := c.GetProviderLinkOffer(ctx, offer)
	if !errors.Is(err, ErrNetwork) || strings.Contains(fmt.Sprintf("%+v", err), secretOffer) {
		t.Errorf("a dropped connection: %v", err)
	}
	srv.mount(http.MethodGet, federationLinksPath, http.StatusOK, `not json`)
	if _, err := c.ListMyProviderLinks(ctx); !errors.Is(err, ErrNetwork) {
		t.Errorf("an undecodable list: %v", err)
	}
	decline := srv.mount(http.MethodPost, test175Decline, http.StatusNoContent, "")
	_ = c.Close()
	if err := c.DeclineProviderLinkOffer(ctx, offer); err == nil || decline.calls() != 0 {
		t.Errorf("a closed client sent the request: %v", err)
	}
	if _, err := c.StartProviderLinkStepUp(ctx, linkID, "https://app.example.test/cb"); err == nil {
		t.Error("a closed client started a step-up")
	}
}

// §38.5 test 11: an account whose links a provider manages.
func TestContract175_LinkManagedAccount(t *testing.T) {
	srv, c := managementServer(t)
	ctx := context.Background()
	for body, want := range map[string]bool{
		`{"links":[],"providers":[],"managed":true}`: true,
		`{"links":[],"providers":[]}`:                false,
	} {
		srv.mount(http.MethodGet, federationLinksPath, http.StatusOK, body)
		got, err := c.ListMyProviderLinks(ctx)
		if err != nil || got.Managed != want {
			t.Fatalf("%s: managed %v, %v", body, got.Managed, err)
		}
	}

	const refusal = `{"error":"step_up_unavailable","reason_code":"managed_by_provider","message":"why"}`
	calls := newOps(c)
	for _, name := range []string{"start_with_proof", "unlink_with_proof", "offer_accept"} {
		route := newOpRoutes()[name]
		mounted := srv.mount(route[0], route[1], http.StatusForbidden, refusal)
		var e *AuthzError
		if err := calls[name](); !errors.As(err, &e) || e.ErrorCode != "step_up_unavailable" ||
			e.ReasonCode != "managed_by_provider" || e.ServerMessage != "why" {
			t.Errorf("%s: %v", name, err)
		}
		if mounted.calls() != 1 {
			t.Errorf("%s: %d requests", name, mounted.calls())
		}
	}

	// Nothing is refused locally: an administrator's invitation still works.
	srv.mount(http.MethodGet, federationLinksPath, http.StatusOK, `{"links":[],"providers":[],"managed":true}`)
	if _, err := c.ListMyProviderLinks(ctx); err != nil {
		t.Fatal(err)
	}
	start := srv.mount(http.MethodPost, federationLinksStartPath, http.StatusOK, `{"authorize_url":"https://idp.example.test/a"}`)
	if _, err := c.StartProviderLink(ctx, StartProviderLinkInput{
		FederationConfigID: exampleID, CurrentPassword: Sensitive(secretPassword),
		InvitationToken: Sensitive(secretInvitation)}); err != nil || start.calls() != 1 {
		t.Fatalf("start: %v, %d requests", err, start.calls())
	}
}
