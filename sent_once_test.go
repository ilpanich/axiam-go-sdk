package axiam

import (
	"testing"
	"time"

	"github.com/google/uuid"
)

// A request that carries the current password, or a single-use proof, is sent
// once: its 401 starts no refresh.
var onceOnly = []struct {
	name, path string
	call       func(c *Client) error
}{
	{"reset_mfa", "/api/v1/users/" + uuid.Nil.String() + "/reset-mfa", func(c *Client) error {
		return c.Users().ResetMFA(bg, uuid.Nil, sensitivePointer("wrong"))
	}},
	{"mfa confirm", mfaConfirmPath, func(c *Client) error { _, err := c.MfaConfirm(bg, "000000"); return err }},
	{"mfa confirm with password", mfaConfirmPath, func(c *Client) error {
		_, err := c.MfaConfirm(bg, "000000", Sensitive("wrong"))
		return err
	}},
	{"webauthn register finish", webauthnRegisterFinishPath, func(c *Client) error {
		_, err := c.WebauthnRegisterFinish(bg, Sensitive("s"), "key", []byte(`{}`))
		return err
	}},
	{"link start", federationLinksStartPath, func(c *Client) error {
		_, err := c.StartProviderLink(bg, StartProviderLinkInput{CurrentPassword: Sensitive("wrong")})
		return err
	}},
	{"link complete", federationLinksCompletePath, func(c *Client) error {
		_, err := c.CompleteProviderLink(bg, "state", Sensitive("code"))
		return err
	}},
	{"unlink", federationLinksPath + "/" + uuid.Nil.String(), func(c *Client) error {
		return c.UnlinkProvider(bg, uuid.Nil, Sensitive("wrong"))
	}},
}

func sensitivePointer(s string) *Sensitive { v := Sensitive(s); return &v }

func TestAPasswordOrProofIsSentOnce(t *testing.T) {
	for _, op := range onceOnly {
		t.Run(op.name, func(t *testing.T) {
			s := newMatrixServer(t)
			c := s.client()
			mustDo(t, login(c, "a"))
			s.on(op.path, status(401), status(401))

			if err := op.call(c); err == nil {
				t.Fatal("the refused call succeeded")
			}
			if n, r := s.count(op.path), s.count(refreshPath); n != 1 || r != 0 {
				t.Fatalf("%d requests and %d refreshes, want 1 and 0", n, r)
			}
		})
	}
}

// With an access token the client knows to be expired, it refreshes first and
// then sends the request, once.
func TestAProofWithAnExpiredAccessTokenIsSentAfterARefresh(t *testing.T) {
	s := newMatrixServer(t)
	s.maxAge = 1
	c := s.client()
	mustDo(t, login(c, "a"))
	time.Sleep(1100 * time.Millisecond)

	_, err := c.MfaConfirm(bg, "000000")
	mustDo(t, err)
	if n, r := s.count(mfaConfirmPath), s.count(refreshPath); n != 1 || r != 1 {
		t.Fatalf("%d requests and %d refreshes, want 1 and 1", n, r)
	}
}
