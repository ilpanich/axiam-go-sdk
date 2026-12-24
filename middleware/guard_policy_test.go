package middleware

// CONTRACT.md §10.1 "Rule 6 at start-up" (H-059), rule 14 and §11.2 rule 12: a
// guard states its audience, and a UMA permission token is not a sign-in.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ilpanich/axiam-go-sdk/internal/jwks"
)

const (
	rptResource      = "11111111-2222-4333-8444-abcdefabcdef"
	otherRPTResource = "99999999-2222-4333-8444-abcdefabcdef"
)

// startPanic returns what Middleware(…, opts) panicked with, "" if it started.
func startPanic(verifier jwksVerifier, opts ...Option) (message string) {
	defer func() {
		if p := recover(); p != nil {
			message = fmt.Sprint(p)
		}
	}()
	Middleware(verifier, testConfiguredTenant, opts...)
	return ""
}

func guardFixture(t *testing.T) (*jwks.Verifier, func(aud, extra string) string) {
	t.Helper()
	priv, pubJWK := generateTestKey(t, "kid-1")
	verifier := newTestVerifier(t, newTestJWKSServer(t, pubJWK))
	return verifier, func(aud, extra string) string {
		return signTestTokenRaw(t, priv, "kid-1", []byte(fmt.Sprintf(
			`{"sub":"user-1","tenant_id":%q,"aud":%q,"exp":%d%s}`,
			testConfiguredTenant, aud, time.Now().Add(time.Hour).Unix(), extra)))
	}
}

// permissions is the extra-claims text for guardFixture.
func permissions(value string) string { return `,"permissions":` + value }

func rptEntry(resource, scope string, exp time.Time) string {
	return fmt.Sprintf(`{"resource_id":%q,"resource_scopes":[%q],"exp":%d}`, resource, scope, exp.Unix())
}

func TestGuardWithoutAudienceRefusesToStart(t *testing.T) {
	verifier, _ := guardFixture(t)
	for name, opts := range map[string][]Option{
		"neither":              nil,
		"no value":             {WithExpectedAudience()},
		"empty":                {WithExpectedAudience("")},
		"blank":                {WithExpectedAudience("  ")},
		"blank member":         {WithExpectedAudience("axiam:user", "")},
		"audience and opt-out": {WithExpectedAudience("axiam:user"), WithAcceptAnyTenantAudience()},
		"opt-out and metadata url": {WithAcceptAnyTenantAudience(),
			WithResourceMetadataURL("https://mcp.example.com/.well-known/oauth-protected-resource")},
		"two audiences and metadata url": {WithExpectedAudience("a", "b"),
			WithResourceMetadataURL("https://mcp.example.com/.well-known/oauth-protected-resource")},
	} {
		message := startPanic(verifier, opts...)
		if message == "" {
			t.Errorf("%s: Middleware started", name)
			continue
		}
		if !strings.Contains(message, "WithExpectedAudience") {
			t.Errorf("%s: message does not name the audience option: %s", name, message)
		}
		if name == "neither" && (!strings.Contains(message, "WithAcceptAnyTenantAudience") ||
			!strings.Contains(message, "axiam:user") || !strings.Contains(message, "axiam:m2m")) {
			t.Errorf("message = %s", message)
		}
	}
}

func TestGuardAudienceSetAndOptOut(t *testing.T) {
	verifier, token := guardFixture(t)

	two := Middleware(verifier, testConfiguredTenant, WithExpectedAudience("https://a", "https://b"))
	assertAdmitted(t, two, token("https://a", ""))
	assertAdmitted(t, two, token("https://b", ""))
	assertRejected(t, two, token("https://c", ""))

	anyAud := Middleware(verifier, testConfiguredTenant, WithAcceptAnyTenantAudience())
	assertAdmitted(t, anyAud, token("https://c", ""))
	assertAdmitted(t, anyAud, token("axiam:m2m", ""))
	other := Middleware(verifier, "another-tenant", WithAcceptAnyTenantAudience())
	assertRejected(t, other, token("axiam:user", ""))
	assertRejected(t, anyAud, "not-a-jwt")
}

func TestVerifyWithoutAudiencePolicyIsAConfigurationError(t *testing.T) {
	verifier, token := guardFixture(t)
	for name, opts := range map[string]jwks.ValidationOptions{
		"neither":          {Tenant: testConfiguredTenant},
		"empty list":       {Tenant: testConfiguredTenant, ExpectedAudiences: []string{}},
		"blank member":     {Tenant: testConfiguredTenant, ExpectedAudiences: []string{"a", " "}},
		"both":             {Tenant: testConfiguredTenant, ExpectedAudience: "a", AcceptAnyTenantAudience: true},
		"two ways, differ": {Tenant: testConfiguredTenant, ExpectedAudience: "a", ExpectedAudiences: []string{"b"}},
	} {
		// A valid token and junk alike: refused before the token is read.
		for _, raw := range []string{token("a", ""), "junk"} {
			_, err := verifier.VerifyAccessToken(context.Background(), []byte(raw), opts)
			if !errors.Is(err, jwks.ErrGuardConfiguration) {
				t.Errorf("%s: err = %v, want ErrGuardConfiguration", name, err)
			}
		}
	}
	for _, opts := range []jwks.ValidationOptions{
		{Tenant: testConfiguredTenant, ExpectedAudience: "a"},
		{Tenant: testConfiguredTenant, ExpectedAudiences: []string{"b", "a"}},
		{Tenant: testConfiguredTenant, AcceptAnyTenantAudience: true},
	} {
		if _, err := verifier.VerifyAccessToken(context.Background(), []byte(token("a", "")), opts); err != nil {
			t.Errorf("%+v: %v", opts, err)
		}
	}
}

// identity drives token through mw and returns the User the handler saw, nil
// when the guard refused it.
func identity(mw func(http.Handler) http.Handler, token string) (seen *User) {
	h := mw(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { seen, _ = UserFromContext(r.Context()) }))
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	h.ServeHTTP(httptest.NewRecorder(), req)
	return seen
}

func TestGuardPermissionTokens(t *testing.T) {
	verifier, token := guardFixture(t)
	hour := time.Now().Add(time.Hour)
	valid := permissions("[" + rptEntry(rptResource, "invoices:read", hour) + "]")
	wellFormed := []string{valid, permissions(`[]`)}
	malformed := []string{
		permissions(`null`), permissions(`"invoices:read"`), permissions(`{}`), permissions(`7`),
		permissions(`[null]`), permissions(`[{}]`),
		permissions(`[{"resource_id":"not-a-uuid","resource_scopes":[],"exp":1}]`),
		permissions(`[{"resource_id":"` + rptResource + `","resource_scopes":"a","exp":1}]`),
		permissions(`[{"resource_id":"` + rptResource + `","resource_scopes":[null],"exp":1}]`),
		permissions(`[{"resource_id":"` + rptResource + `","resource_scopes":[],"exp":"1"}]`),
		permissions(`[{"resource_id":"` + rptResource + `","resource_scopes":[],"exp":1e400}]`),
		permissions(`[{"resource_id":"` + rptResource + `","resource_scopes":[],"exp":-1}]`),
		permissions(`[{"resource_id":"` + rptResource + `","resource_scopes":[],"exp":253402300800}]`),
	}

	strict := Middleware(verifier, testConfiguredTenant, WithExpectedAudience("axiam:user"))
	anyAud := Middleware(verifier, testConfiguredTenant, WithAcceptAnyTenantAudience())
	for _, extra := range append(append([]string{}, wellFormed...), malformed...) {
		assertRejected(t, strict, token("axiam:user", extra))
		assertRejected(t, anyAud, token("axiam:user", extra))
	}

	optIn := Middleware(verifier, testConfiguredTenant, WithExpectedAudience("axiam:user"), WithAcceptPermissionTokens())
	for _, extra := range malformed {
		assertRejected(t, optIn, token("axiam:user", extra))
	}
	assertRejected(t, optIn, token("https://elsewhere", valid))

	for extra, want := range map[string]int{
		valid:             1,
		permissions(`[]`): 0,
		// An entry past its exp counts as absent; the 60 s leeway applies.
		permissions("[" + rptEntry(rptResource, "a", time.Now().Add(-2*time.Minute)) + "]"):  0,
		permissions("[" + rptEntry(rptResource, "a", time.Now().Add(-30*time.Second)) + "]"): 1,
	} {
		user := identity(optIn, token("axiam:user", extra))
		if user == nil || !user.IsPermissionToken || user.Permissions == nil || len(user.Permissions) != want {
			t.Errorf("%s: user = %+v, want %d entries", extra, user, want)
		}
	}
	if user := identity(optIn, token("axiam:user", "")); user == nil || user.IsPermissionToken || user.Permissions != nil {
		t.Errorf("ordinary token: user = %+v", user)
	}
}

func TestPermissionTokenAndTheRequireHelpers(t *testing.T) {
	verifier, token := guardFixture(t)
	optIn := Middleware(verifier, testConfiguredTenant, WithExpectedAudience("axiam:user"), WithAcceptPermissionTokens())
	hour := time.Now().Add(time.Hour)
	rpt := func(entries ...string) string {
		return token("axiam:user", `,"roles":["admin"],"scope":"invoices:read"`+permissions("["+strings.Join(entries, ",")+"]"))
	}
	listed := rpt(rptEntry(strings.ToUpper(rptResource), "invoices:read", hour))

	// run sends one request through the guard and then helper.
	run := func(helper func(http.Handler) http.Handler, raw string) int {
		h := optIn(helper(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {})))
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("Authorization", "Bearer "+raw)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w.Code
	}

	if code := run(RequireAuth(), listed); code != http.StatusOK {
		t.Errorf("RequireAuth: %d", code)
	}
	for _, allow := range []bool{true, false} {
		checker := &fakeChecker{allowed: allow}
		code := run(RequireAccess(checker, "invoices:read", StaticResource(rptResource)), listed)
		want := map[bool]int{true: http.StatusOK, false: http.StatusForbidden}[allow]
		if code != want || checker.calls != 1 {
			t.Errorf("covered, allow=%v: status %d, %d calls", allow, code, checker.calls)
		}
	}
	for name, tc := range map[string]struct{ action, resource, token string }{
		"action not listed": {"invoices:write", rptResource, listed},
		"other resource":    {"invoices:read", otherRPTResource, listed},
		"expired entry":     {"invoices:read", rptResource, rpt(rptEntry(rptResource, "invoices:read", time.Now().Add(-time.Hour)))},
		"empty list":        {"invoices:read", rptResource, rpt()},
	} {
		checker := &fakeChecker{allowed: true}
		code := run(RequireAccess(checker, tc.action, StaticResource(tc.resource)), tc.token)
		if code != http.StatusForbidden || checker.calls != 0 {
			t.Errorf("%s: status %d, %d calls; want 403 and none", name, code, checker.calls)
		}
	}
	for name, helper := range map[string]func(http.Handler) http.Handler{
		"RequireRole":  RequireRole("admin"),
		"RequireScope": RequireScope("invoices:read"),
	} {
		if code := run(helper, listed); code != http.StatusForbidden {
			t.Errorf("%s: %d, want 403", name, code)
		}
	}
}

// §20.7: an ordinary token is denied and handed a ticket; a permission token
// outside its entries is refused without a check and handed one too.
func TestPermissionTokenDenialCarriesATicket(t *testing.T) {
	minter, checker := &fakeMinter{}, &fakeChecker{allowed: true}
	h := RequireAccess(checker, "invoices:write", StaticResource(rptResource),
		WithUmaChallenge(testChallenger(minter)))((&recordingHandler{}).handler())
	w := httptest.NewRecorder()
	h.ServeHTTP(w, reqWithUser(&User{UserID: "user-1", IsPermissionToken: true}))
	if w.Code != http.StatusForbidden || minter.calls != 1 || checker.calls != 0 ||
		!strings.Contains(w.Header().Get("WWW-Authenticate"), "UMA ") {
		t.Fatalf("status %d, %d tickets, %d checks, %q", w.Code, minter.calls, checker.calls, w.Header().Get("WWW-Authenticate"))
	}
}
