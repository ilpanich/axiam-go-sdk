package axiam

// An organization or tenant id taken from the session goes out only under that
// session's credentials (CONTRACT.md §27.4 rule 3).

import (
	"context"
	"crypto/rand"
	"io"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
)

// duringNextCall is a telemetry hook: it runs between resolving the ids of a
// management call and attaching the credentials.
type duringNextCall struct{ do func() }

func (d *duringNextCall) hook(event TelemetryEvent) {
	if start, ok := event.(RequestStartEvent); ok && strings.Contains(start.PathTemplate, "{") && d.do != nil {
		do := d.do
		d.do = nil
		do()
	}
}

// scopedCalls take an organization or a tenant id from the session.
var scopedCalls = map[string]func(context.Context, *Client) error{
	"organization id": func(ctx context.Context, c *Client) error {
		_, err := c.Tenants().List(ctx, PageRequest{})
		return err
	},
	"tenant id": func(ctx context.Context, c *Client) error {
		_, err := c.Ssf().ListStreams(ctx, PageRequest{})
		return err
	},
	"auto-paging": func(ctx context.Context, c *Client) error {
		_, err := c.Tenants().ListAll(ctx, PageRequest{})
		return err
	},
}

func (s *matrixServer) requestsUnder(prefix string) []seenRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	var found []seenRequest
	for _, r := range s.seen {
		if strings.HasPrefix(r.path, prefix) {
			found = append(found, r)
		}
	}
	return found
}

func TestSessionIDsAreNotSentUnderAnotherSession(t *testing.T) {
	changes := map[string]func(*testing.T, *Client){
		"sign-in": func(t *testing.T, c *Client) { mustDo(t, login(c, "b")) },
		"logout":  func(t *testing.T, c *Client) { mustDo(t, c.Logout(bg)) },
		"logout and sign-in": func(t *testing.T, c *Client) {
			mustDo(t, c.Logout(bg))
			mustDo(t, login(c, "b"))
		},
	}
	for what, call := range scopedCalls {
		for how, change := range changes {
			t.Run(what+", "+how, func(t *testing.T) {
				s := newMatrixServer(t)
				during := &duringNextCall{}
				c := s.signedIn(WithTelemetryHook(during.hook))
				during.do = func() { change(t, c) }
				authError(t, call(bg, c))
				if sent := append(s.requestsUnder("/api/v1/organizations/"), s.requestsUnder("/api/v1/tenants/")...); len(sent) != 0 {
					t.Fatalf("sent %s as %q", sent[0].path, sent[0].cookie)
				}
				if during.do != nil {
					t.Fatal("the session was never changed")
				}
			})
		}
	}
}

// The same, with the change between resolving the id and entering the request
// path.
func TestSessionIDsResolvedBeforeTheCallBegins(t *testing.T) {
	s := newMatrixServer(t)
	c := s.signedIn()
	call, err := c.Tenants().callTenantsList(PageRequest{})
	mustDo(t, err)
	mustDo(t, login(c, "b"))
	_, err = sendManagement[Page[Tenant]](bg, c, call)
	authError(t, err)
	authError(t, sendManagementNoContent(bg, c, call))
	_, err = sendManagementRaw(bg, c, call)
	authError(t, err)
	if sent := s.requestsUnder("/api/v1/organizations/"); len(sent) != 0 {
		t.Fatalf("sent %s as %q", sent[0].path, sent[0].cookie)
	}
}

func TestIDsTheCallerNamedAreSentAfterASignIn(t *testing.T) {
	org, tenant := uuid.New(), uuid.New()
	cases := map[string]struct {
		options []Option
		call    func(*Client) error
		prefix  string
	}{
		"InOrg": {nil, func(c *Client) error {
			_, err := c.Tenants().InOrg(org).List(bg, PageRequest{})
			return err
		}, "/api/v1/organizations/" + org.String()},
		"ForTenant": {nil, func(c *Client) error {
			_, err := c.Ssf().ForTenant(tenant).ListStreams(bg, PageRequest{})
			return err
		}, "/api/v1/tenants/" + tenant.String()},
		"WithOrgID": {[]Option{WithOrgID(org)}, func(c *Client) error {
			_, err := c.Tenants().List(bg, PageRequest{})
			return err
		}, "/api/v1/organizations/" + org.String()},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			s := newMatrixServer(t)
			during := &duringNextCall{}
			c, err := NewClient(s.URL, "acme", append(tc.options, WithTelemetryHook(during.hook))...)
			mustDo(t, err)
			mustDo(t, login(c, "a"))
			during.do = func() { mustDo(t, login(c, "b")) }
			mustDo(t, tc.call(c))
			if sent := s.requestsUnder(tc.prefix); len(sent) != 1 {
				t.Fatalf("%d requests, want 1", len(sent))
			}
		})
	}
}

func TestARefreshInBetweenIsNoSessionChange(t *testing.T) {
	for what, call := range scopedCalls {
		t.Run(what, func(t *testing.T) {
			s := newMatrixServer(t)
			during := &duringNextCall{}
			c := s.signedIn(WithTelemetryHook(during.hook))
			during.do = func() { mustDo(t, c.Refresh(bg)) }
			mustDo(t, call(bg, c))
			if s.count(refreshPath) != 1 {
				t.Fatalf("%d refreshes", s.count(refreshPath))
			}
		})
	}
}

// onFirstRead runs do before the first random bytes are drawn: after
// OpaqueEnrollmentForSelf read the principal's tenant, and before it sends.
type onFirstRead struct {
	io.Reader
	once sync.Once
	do   func()
}

func (r *onFirstRead) Read(p []byte) (int, error) {
	r.once.Do(r.do)
	return r.Reader.Read(p)
}

func TestTheSelfEnrolmentNamesItsOwnSessionsTenant(t *testing.T) {
	s := newMatrixServer(t)
	c := s.signedIn()
	principal := uuid.New()
	c.setPrincipalTenantID(&principal)
	before := rand.Reader
	t.Cleanup(func() { rand.Reader = before })
	rand.Reader = &onFirstRead{Reader: before, do: func() {
		rand.Reader = before
		mustDo(t, login(c, "b"))
	}}
	_, err := c.OpaqueEnrollmentForSelf(bg, "pw")
	authError(t, err)
	if !strings.Contains(err.Error(), "session changed") {
		t.Fatal(err)
	}
}
