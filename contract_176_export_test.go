package axiam

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"
)

// CONTRACT.md §27.8, "Raw bodies": the two exports return their content.
func TestTheExportsReturnTheirBytes(t *testing.T) {
	srv, c := managementServer(t)
	token := uuid.NewString()
	personal := "{\"name\":\"Zoë\"}\n"
	trail := "{\"actor\":\"Zoë\"}\n{\"manifest\":true}\n"
	srv.mount(http.MethodGet, "/api/v1/account/export/"+token, http.StatusOK, personal)
	srv.mount(http.MethodPost, "/api/v1/organizations/"+orgID.String()+"/tenants/"+tenantID.String()+"/audit-export",
		http.StatusOK, trail)
	ctx := context.Background()

	got, err := c.Privacy().DownloadExport(ctx, token)
	if err != nil || string(got) != personal {
		t.Fatalf("download_export = %d bytes, %v", len(got), err)
	}
	got, err = c.Tenants().InOrg(orgID).ExportAudit(ctx, tenantID)
	if err != nil || string(got) != trail {
		t.Fatalf("export_audit = %d bytes, %v", len(got), err)
	}

	marker := uuid.NewString()
	missing := uuid.NewString()
	srv.mount(http.MethodGet, "/api/v1/account/export/"+missing, http.StatusNotFound,
		`{"error":"not_found","message":"`+marker+`"}`)
	got, err = c.Privacy().DownloadExport(ctx, missing)
	var notFound *NotFoundError
	if !errors.As(err, &notFound) || notFound.Code != "not_found" || got != nil {
		t.Fatalf("404 = %T", err)
	}
	if !strings.Contains(err.Error(), marker) {
		t.Fatal("a failed call keeps the server's message")
	}
}

// download_export is sent once: the link is spent when the server answers, so a
// retry would report a 404 in place of the cause.
func TestDownloadExportIsNeverRetried(t *testing.T) {
	srv, c := managementServer(t)
	for name, handler := range map[string]func(w http.ResponseWriter, r *http.Request){
		"503": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) },
		"broken off": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "4096")
			_, _ = w.Write([]byte("half"))
		},
		"no answer": func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) },
	} {
		token := uuid.NewString()
		route := srv.mount(http.MethodGet, "/api/v1/account/export/"+token, http.StatusOK, "x")
		var sent atomic.Int32
		route.handler = func(w http.ResponseWriter, r *http.Request) {
			sent.Add(1)
			handler(w, r)
		}
		if _, err := c.Privacy().DownloadExport(context.Background(), token); err == nil {
			t.Fatalf("%s: no error", name)
		}
		if n := sent.Load(); n != 1 {
			t.Errorf("%s: %d requests", name, n)
		}
	}
}

func TestATruncatedExportIsAnError(t *testing.T) {
	srv, c := managementServer(t)
	token := uuid.NewString()
	route := srv.mount(http.MethodGet, "/api/v1/account/export/"+token, http.StatusOK, "half")
	route.handler = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "4096")
		_, _ = w.Write([]byte("half")) // and the connection ends short
	}
	got, err := c.Privacy().DownloadExport(context.Background(), token)
	var network *NetworkError
	if !errors.As(err, &network) || got != nil {
		t.Fatalf("got %d bytes, %T", len(got), err)
	}
}
