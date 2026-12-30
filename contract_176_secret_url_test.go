package axiam

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
)

// The three requests whose URL holds a single-use token (CONTRACT.md §12.1
// rule 3, "A secret in a URL").
var secretURLCalls = map[string]struct {
	path string
	call func(ctx context.Context, c *Client, token string) error
}{
	"password_reset_context": {
		path: resetContextPath,
		call: func(ctx context.Context, c *Client, token string) error {
			_, err := c.PasswordResetContext(ctx, Sensitive(token))
			return err
		},
	},
	"cancel_delete": {
		path: "/api/v1/auth/account/delete/cancel",
		call: func(ctx context.Context, c *Client, token string) error {
			return c.Privacy().CancelDelete(ctx, token)
		},
	},
	"download_export": {
		path: "/api/v1/account/export/",
		call: func(ctx context.Context, c *Client, token string) error {
			_, err := c.Privacy().DownloadExport(ctx, token)
			return err
		},
	},
}

func secretFree(t *testing.T, name, token string, err error) {
	t.Helper()
	if err == nil {
		t.Errorf("%s: no error", name)
		return
	}
	for cause := err; cause != nil; cause = errors.Unwrap(cause) {
		for _, text := range []string{cause.Error(), fmt.Sprintf("%+v", cause), fmt.Sprintf("%#v", cause)} {
			if strings.Contains(text, token) {
				t.Errorf("%s: the token is in the error (%T)", name, cause)
				return
			}
		}
	}
}

func TestNoErrorHoldsATokenInAURL(t *testing.T) {
	handlers := map[string]func(w http.ResponseWriter, r *http.Request){
		"dropped": func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) },
		"timeout": func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() },
		"a redirect loop": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", r.URL.String())
			w.WriteHeader(http.StatusFound)
		},
		"a broken Location": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", "http://[x/"+r.URL.String())
			w.WriteHeader(http.StatusFound)
		},
	}
	for op, secret := range secretURLCalls {
		for how, handler := range handlers {
			srv, c := managementServer(t)
			token := uuid.NewString()
			path := secret.path
			if strings.HasSuffix(path, "/") {
				path += token
			}
			srv.mount(http.MethodGet, path, http.StatusOK, "x").handler = handler
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			secretFree(t, op+", "+how, token, secret.call(ctx, c, token))
			cancel()
		}
		srv, c := managementServer(t)
		srv.server.Close()
		token := uuid.NewString()
		secretFree(t, op+", refused", token, secret.call(context.Background(), c, token))
	}
}

// cancel_delete spends its token: it is sent once.
func TestCancelDeleteIsNeverRetried(t *testing.T) {
	srv, c := managementServer(t)
	for name, handler := range map[string]func(w http.ResponseWriter, r *http.Request){
		"503":       func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) },
		"no answer": func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) },
	} {
		var sent atomic.Int32
		srv.mount(http.MethodGet, "/api/v1/auth/account/delete/cancel", http.StatusOK, "x").handler =
			func(w http.ResponseWriter, r *http.Request) {
				sent.Add(1)
				handler(w, r)
			}
		if err := c.Privacy().CancelDelete(context.Background(), uuid.NewString()); err == nil {
			t.Fatalf("%s: no error", name)
		}
		if n := sent.Load(); n != 1 {
			t.Errorf("%s: %d requests", name, n)
		}
	}
}
