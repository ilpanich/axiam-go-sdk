package axiam

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// CONTRACT.md §27.8: no error of download_export holds the token or its URL.
func TestNoExportErrorHoldsTheToken(t *testing.T) {
	check := func(name, token string, err error) {
		t.Helper()
		if err == nil {
			t.Fatalf("%s: no error", name)
		}
		for cause := err; cause != nil; cause = errors.Unwrap(cause) {
			for _, text := range []string{cause.Error(), fmt.Sprintf("%+v", cause), fmt.Sprintf("%#v", cause)} {
				if strings.Contains(text, token) || strings.Contains(text, "/account/export/") {
					t.Errorf("%s: the error (%T) holds the request URL", name, cause)
					return
				}
			}
		}
	}

	srv, c := managementServer(t)
	for name, handler := range map[string]func(w http.ResponseWriter, r *http.Request){
		"broken transfer": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "4096")
			_, _ = w.Write([]byte("half"))
		},
		"no answer": func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) },
		"timeout":   func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() },
	} {
		token := uuid.NewString()
		srv.mount(http.MethodGet, "/api/v1/account/export/"+token, http.StatusOK, "x").handler = handler
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		_, err := c.Privacy().DownloadExport(ctx, token)
		check(name, token, err)
		if name == "timeout" && !errors.Is(err, context.DeadlineExceeded) {
			t.Error("timeout: the deadline is no longer in the chain")
		}
		cancel()
	}

	token := uuid.NewString()
	srv.server.Close()
	_, err := c.Privacy().DownloadExport(context.Background(), token)
	check("refused", token, err)
	var network *NetworkError
	if !errors.As(err, &network) {
		t.Errorf("refused: %T", err)
	}
}
