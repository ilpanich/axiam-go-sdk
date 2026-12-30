// Package redirect holds the redirect rule of reads (CONTRACT.md §12.1 rule 3).
package redirect

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
)

// Check is an http.Client.CheckRedirect that follows a redirect only within the
// origin (scheme, host, port) of the request before it, or from http:80 to
// https:443 of the same host. Any other 3xx is returned unfollowed: a followed
// one takes the session's headers and cookies, and the URL as Referer, to
// another service.
func Check(req *http.Request, via []*http.Request) error {
	if len(via) == 0 {
		return nil
	}
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	if !allowed(via[len(via)-1].URL, req.URL) {
		return http.ErrUseLastResponse
	}
	return nil
}

// Client returns a copy of hc that redirects by Check.
func Client(hc *http.Client) *http.Client {
	clone := *hc
	clone.CheckRedirect = Check
	return &clone
}

func allowed(from, to *url.URL) bool {
	if !strings.EqualFold(from.Hostname(), to.Hostname()) {
		return false
	}
	if from.Scheme == to.Scheme {
		return port(from) == port(to)
	}
	return from.Scheme == "http" && port(from) == "80" && to.Scheme == "https" && port(to) == "443"
}

func port(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if u.Scheme == "https" {
		return "443"
	}
	return "80"
}
