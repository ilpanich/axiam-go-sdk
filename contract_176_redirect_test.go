package axiam

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"
)

// A token shaped well enough to make the verifier fetch its keys.
const unsignedJWT = "eyJhbGciOiJFZERTQSIsImtpZCI6ImsifQ.e30.c2ln"

// CONTRACT.md §12.1 rule 3, "Reads": a redirect is followed only within the
// origin of the request.
func TestAReadDoesNotFollowARedirectOffItsOrigin(t *testing.T) {
	var reached atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"keys":[]}`))
	}))
	defer target.Close()
	// The same listener under another host name.
	otherHost := strings.Replace(target.URL, "127.0.0.1", "localhost", 1)

	for name, to := range map[string]string{"other port": target.URL, "other host": otherHost} {
		srv, c := managementServer(t)
		c.adoptOidcCredential(Sensitive(uuid.NewString()))
		token := uuid.NewString()
		redirect := func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", to+"/x/"+token)
			w.WriteHeader(http.StatusFound)
		}
		srv.mount(http.MethodGet, "/api/v1/account/export/"+token, http.StatusOK, "x").handler = redirect
		srv.mount(http.MethodGet, oidcDiscoveryPath, http.StatusOK, "x").handler = redirect
		srv.mount(http.MethodGet, "/oauth2/jwks", http.StatusOK, "x").handler = redirect

		_, exportErr := c.Privacy().DownloadExport(context.Background(), token)
		_, discoveryErr := c.OidcDiscover(context.Background())
		for call, err := range map[string]error{"export": exportErr, "discovery": discoveryErr} {
			var network *NetworkError
			if !errors.As(err, &network) {
				t.Errorf("%s, %s: %T", name, call, err)
				continue
			}
			for cause := err; cause != nil; cause = errors.Unwrap(cause) {
				if strings.Contains(cause.Error(), token) {
					t.Errorf("%s, %s: the error holds the Location", name, call)
				}
			}
		}
		verifier, err := c.oidcJWKSVerifier(context.Background(), srv.server.URL+"/oauth2/jwks")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = verifier.VerifyPayload(context.Background(), []byte(unsignedJWT))
		if n := reached.Swap(0); n != 0 {
			t.Errorf("%s: %d requests reached the redirect target", name, n)
		}
	}
}

func TestAReadFollowsARedirectWithinItsOrigin(t *testing.T) {
	srv, c := managementServer(t)
	token, next := uuid.NewString(), uuid.NewString()
	srv.mount(http.MethodGet, "/api/v1/account/export/"+token, http.StatusOK, "x").handler =
		func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/api/v1/account/export/"+next, http.StatusFound)
		}
	srv.mount(http.MethodGet, "/api/v1/account/export/"+next, http.StatusOK, "body")
	got, err := c.Privacy().DownloadExport(context.Background(), token)
	if err != nil || string(got) != "body" {
		t.Fatalf("%q, %T", got, err)
	}
}

// No bearer credential goes to a discovery request.
func TestDiscoveryCarriesNoBearer(t *testing.T) {
	srv, c := managementServer(t)
	c.adoptOidcCredential(Sensitive(uuid.NewString()))
	var mu sync.Mutex
	var sent []string
	srv.mount(http.MethodGet, oidcDiscoveryPath, http.StatusOK, "x").handler =
		func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			sent = append(sent, r.Header.Get("Authorization"))
			mu.Unlock()
			_, _ = w.Write([]byte(`{}`))
		}
	_, _ = c.OidcDiscover(context.Background())
	mu.Lock()
	defer mu.Unlock()
	if len(sent) != 1 || sent[0] != "" {
		t.Fatalf("%d discovery requests, an Authorization header on one of them", len(sent))
	}
}
