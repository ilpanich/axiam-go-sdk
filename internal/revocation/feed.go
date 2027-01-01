// Package revocation implements the optional session-revocation feed poller
// (CONTRACT.md §10.4, contract 1.44 — AXIAM threats T-39 and T-143).
//
// # What this narrows, and what it is not
//
// An AXIAM access token is self-contained and valid for up to fifteen minutes,
// and this SDK verifies it locally. A logout, a role removal or an account
// disable therefore does not reach a token already in a caller's hands until
// it expires — §10.2 records that, and the documented answer has been "route
// the decision through gRPC introspection instead", which is correct and costs
// a round trip PER REQUEST.
//
// A deployment may publish GET /oauth2/revocations: the base64url-unpadded
// SHA-256 of every session id revoked within the last access-token lifetime. A
// guard that polls it rejects a revoked session within ONE POLL INTERVAL
// instead of one token lifetime, for one cacheable fetch per interval.
//
// It is NOT a control, and every rule below follows from that:
//
//   - Default off. Nothing polls unless a caller attaches a Feed.
//   - Never on the request path. IsRevoked answers from the held set and, at
//     most, starts a background fetch that the NEXT caller sees.
//   - Never fail closed. An unreachable feed, a non-200, a body that does not
//     parse, an alg this build does not know — every one of them behaves
//     exactly as no feed at all. Not as an empty list: an empty list asserts
//     that nothing has been revoked, which is a guard that silently honours no
//     revocations while appearing to honour them.
//   - It only ever rejects. Every §10.1 rule runs first and still decides. The
//     feed can turn an accept into a reject and never the reverse.
//   - A token with no sid is never matched. There is no session behind a
//     client-credentials token, an RPT or a token exchange, and hashing jti
//     instead would match nothing while looking like it worked.
package revocation

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/ilpanich/axiam-go-sdk/internal/urlpolicy"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ilpanich/axiam-go-sdk/internal/pqkex"
	"github.com/ilpanich/axiam-go-sdk/internal/redirect"
)

// FeedPath is the published feed's path, appended to a deployment's base URL.
const FeedPath = "/oauth2/revocations"

// supportedAlg is the only digest the feed publishes, and the only one this
// poller accepts.
//
// A document naming anything else is treated as unusable — exactly as an
// unreachable feed is — rather than as a list of entries that happen not to
// match. Silently matching nothing is how a guard ends up reporting that it
// honours revocations while honouring none.
const supportedAlg = "SHA-256"

// MinPollInterval is the shortest interval a caller may configure (§10.4
// rule 2).
//
// Bounded because the feed is one deployment-wide document and a fleet of
// guards polling it at a hundred milliseconds is a load source rather than a
// security improvement. The floor is applied by clamping, not by refusing: a
// caller who asked for something faster gets the fastest thing on offer.
const MinPollInterval = 15 * time.Second

// DefaultPollInterval is the interval §10.4 recommends, and the one a Feed
// uses unless told otherwise.
const DefaultPollInterval = 30 * time.Second

// MaxEntries is the largest number of entries kept in the cache (§10.4
// rule 2).
//
// The server bounds the document by its own revocation rate over one token
// lifetime, so this is defence against a server that stops doing so — a cache
// with no ceiling is an allocation an unauthenticated endpoint controls.
// Overflow drops the WHOLE set rather than truncating it: a truncated set is a
// guard that admits some revoked sessions and reports none, which is worse
// than a guard that admits all of them and says the feed is unusable.
const MaxEntries = 100_000

// maxBodyBytes caps what is read off the wire before the entry count can be
// known, since the count is only knowable after decoding. 64 bytes of entry
// plus JSON framing over MaxEntries, rounded up.
const maxBodyBytes = 8 << 20

// feedDocument is the feed document as published.
type feedDocument struct {
	Alg     string    `json:"alg"`
	TTL     int64     `json:"ttl"`
	Revoked *[]string `json:"revoked"`
}

// fetchTimeout bounds one fetch: connect, headers and body.
const fetchTimeout = 5 * time.Second

// reportAfter is how many failures in a row are reported.
const reportAfter = 3

// maxServerDelay caps how long a Retry-After or Cache-Control can postpone the
// next poll, and maxTTL how long a document can ask to be held.
const (
	maxServerDelay = 5 * time.Minute
	maxTTL         = 24 * time.Hour
)

// EntryFor is the feed entry for a sid, as the server computes it.
//
// Base64url without padding over the claim's EXACT string — never a
// parsed-and-re-rendered UUID, or the answer would depend on this module's
// UUID parser rather than on the feed.
func EntryFor(sid string) string {
	sum := sha256.Sum256([]byte(sid))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// Feed is a poller for one deployment's revocation feed.
//
// Safe for concurrent use, and meant to be shared: several guards built from
// one Feed poll once between them rather than once each.
//
// Fetches run in the background, one at a time, with a timeout of their own:
// no guard waits for a poll except before the first one has ended, and
// cancelling the request that started a fetch does not stop it (§10.4 rule 2).
type Feed struct {
	feedURL string

	mu           sync.Mutex
	httpClient   *http.Client
	logger       *slog.Logger
	pollInterval time.Duration
	// flight is closed when the running fetch ends; nil when none runs.
	flight chan struct{}
	// entries nil means "no set held", which is NOT the same as an empty set,
	// and is why this is compared against nil rather than len.
	entries map[string]struct{}
	// expires is when the held set ages out; zero when it names no ttl.
	expires time.Time
	etag    string
	// ttl is the held document's.
	ttl       time.Duration
	attempted bool
	nextPoll  time.Time
	failures  int

	// now and timeout are testing seams only; zero means time.Now and
	// fetchTimeout. Unexported so they can never be reached from configuration.
	now     func() time.Time
	timeout time.Duration
}

// NewFeed polls {baseURL}/oauth2/revocations on the default interval, through
// hc (nil means a client on the default transport). TLS never negotiates below
// 1.3 (CONTRACT.md §6.3). Pass the client your SDK calls use, so that the feed
// trusts the same custom CA; with nil, use WithCustomCA.
//
// A deployment that does not publish the feed is not an error here — that is
// discovered on the first poll, and behaves as no feed at all from then on.
// The only error is a baseURL that cannot be parsed.
func NewFeed(hc *http.Client, baseURL string) (*Feed, error) {
	base, err := url.Parse(baseURL)
	if err != nil || base.Scheme == "" || base.Host == "" {
		return nil, errors.New("revocation: base URL is not absolute")
	}
	if err := urlpolicy.Check(baseURL); err != nil {
		return nil, fmt.Errorf("revocation: base URL %w", err)
	}
	feed := *base
	feed.Path = FeedPath
	feed.RawQuery = ""
	feed.Fragment = ""
	// CONTRACT.md §6.3: never below TLS 1.3, whichever client was supplied.
	hc = redirect.Client(pqkex.FlooredHTTPClient(hc, 0))
	return &Feed{httpClient: hc, feedURL: feed.String(), pollInterval: DefaultPollInterval}, nil
}

// WithCustomCA trusts the PEM certificates beside the system roots, for a feed
// built without a client. It replaces the feed's transport.
func (f *Feed) WithCustomCA(pem []byte) (*Feed, error) {
	roots, err := pqkex.Roots(pem)
	if err != nil {
		return nil, fmt.Errorf("revocation: %w", err)
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	config := pqkex.NewClientConfig()
	config.RootCAs = roots
	transport.TLSClientConfig = config
	f.mu.Lock()
	defer f.mu.Unlock()
	f.httpClient = redirect.Client(&http.Client{Transport: transport})
	return f, nil
}

// WithLogger sets where three failed polls in a row, and the next success, are
// reported; the default is slog.Default().
func (f *Feed) WithLogger(logger *slog.Logger) *Feed {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.logger = logger
	return f
}

// WithPollInterval overrides the poll interval, clamped to MinPollInterval,
// and returns f so construction reads as one expression.
func (f *Feed) WithPollInterval(interval time.Duration) *Feed {
	if interval < MinPollInterval {
		interval = MinPollInterval
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pollInterval = interval
	return f
}

// URL is the feed document's URL, for diagnostics.
func (f *Feed) URL() string { return f.feedURL }

func (f *Feed) currentTime() time.Time {
	if f.now != nil {
		return f.now()
	}
	return time.Now()
}

// IsRevoked reports whether this session has been revoked, as far as this
// poller knows. A due poll is started in the background and the answer comes
// from the set held now; only before the first poll has ended does it wait.
//
// False whenever the answer is not a confident yes — a feed never fetched,
// unreachable, malformed, aged out, or simply not listing this session. The
// caller admits the request in all of those cases, which is §10.4 rule 3 and is
// the whole reason the feature is safe to turn on.
func (f *Feed) IsRevoked(ctx context.Context, sid string) bool {
	if sid == "" {
		return false
	}
	f.mu.Lock()
	var wait chan struct{}
	if !f.currentTime().Before(f.nextPoll) {
		f.startLocked(ctx)
	}
	if !f.attempted {
		wait = f.flight
	}
	f.mu.Unlock()
	if wait != nil {
		// Bounded by the fetch's own timeout, not by ctx: a request that stops
		// waiting must not be admitted ahead of the first answer.
		<-wait
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.expires.IsZero() && !f.currentTime().Before(f.expires) {
		f.entries, f.expires, f.etag = nil, time.Time{}, ""
	}
	_, revoked := f.entries[EntryFor(sid)]
	return revoked
}

// Refresh fetches now, whatever the interval says, joining a fetch that is
// already running, and returns when it has ended or ctx is done. For tests, and
// for a caller that wants the first poll to have happened before it serves.
func (f *Feed) Refresh(ctx context.Context) {
	f.mu.Lock()
	done := f.startLocked(ctx)
	f.mu.Unlock()
	select {
	case <-done:
	case <-ctx.Done():
	}
}

// startLocked starts a fetch unless one is running, and returns the channel
// closed when it ends. Called with f.mu held.
func (f *Feed) startLocked(caller context.Context) chan struct{} {
	if f.flight != nil {
		return f.flight
	}
	done := make(chan struct{})
	f.flight = done
	timeout := f.timeout
	if timeout <= 0 {
		timeout = fetchTimeout
	}
	client, etag := f.httpClient, ""
	if f.entries != nil {
		etag = f.etag
	}
	started := f.currentTime()
	go func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(caller), timeout)
		result := f.fetch(ctx, client, etag)
		cancel()
		f.mu.Lock()
		report := f.recordLocked(started, result)
		f.flight = nil
		logger := f.logger
		f.mu.Unlock()
		close(done)
		report(logger)
	}()
	return done
}

// recordLocked takes in one fetch's result and returns the report it owes.
// Called with f.mu held.
func (f *Feed) recordLocked(started time.Time, result fetchResult) func(*slog.Logger) {
	f.attempted = true
	delay := min(result.delay, maxServerDelay)
	f.nextPoll = f.currentTime().Add(max(f.pollInterval, delay))
	report := func(level slog.Level, message string, args ...any) func(*slog.Logger) {
		return func(logger *slog.Logger) {
			if logger == nil {
				logger = slog.Default()
			}
			logger.Log(context.Background(), level, message, args...)
		}
	}
	if result.err != nil {
		// On failure the previous set is deliberately left in place, until its
		// ttl: a blip must not un-revoke a session the guard already knows.
		if f.failures++; f.failures == reportAfter {
			return report(slog.LevelWarn, "axiam: the revocation feed failed three times in a row",
				"reason", result.err.Error())
		}
		return func(*slog.Logger) {}
	}
	if !result.notModified {
		f.entries, f.etag = result.entries, result.etag
		f.ttl = result.ttl
	}
	f.expires = time.Time{}
	if f.ttl > 0 {
		f.expires = started.Add(f.ttl)
	}
	recovered := f.failures >= reportAfter
	f.failures = 0
	if recovered {
		return report(slog.LevelInfo, "axiam: the revocation feed is reachable again")
	}
	return func(*slog.Logger) {}
}

// fetchResult is what one fetch brought. err is set for every kind of failure,
// which the caller treats identically — see the package docs on why "unusable"
// must not collapse into "empty". It never holds a token.
type fetchResult struct {
	entries     map[string]struct{}
	ttl         time.Duration
	etag        string
	notModified bool
	delay       time.Duration
	err         error
}

// fetch performs one fetch.
func (f *Feed) fetch(ctx context.Context, client *http.Client, etag string) (result fetchResult) {
	failed := func(reason string) fetchResult {
		result.err = errors.New(reason)
		return result
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, f.feedURL, nil)
	if err != nil {
		return failed("the request could not be built")
	}
	if etag != "" {
		request.Header.Set("If-None-Match", etag)
	}
	response, err := client.Do(request)
	if err != nil {
		return failed("no answer")
	}
	defer func() { _ = response.Body.Close() }()
	result.delay = serverDelay(response.Header)
	if response.StatusCode == http.StatusNotModified && etag != "" {
		result.notModified = true
		return result
	}
	if response.StatusCode != http.StatusOK {
		return failed(fmt.Sprintf("HTTP %d", response.StatusCode))
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxBodyBytes))
	if err != nil {
		return failed("the body could not be read")
	}
	var document feedDocument
	if err := json.Unmarshal(body, &document); err != nil || document.Revoked == nil {
		return failed("the body is not a feed document")
	}
	if document.Alg != supportedAlg {
		return failed("the document names another digest")
	}
	if len(*document.Revoked) > MaxEntries {
		return failed("the document has too many entries")
	}
	result.entries = make(map[string]struct{}, len(*document.Revoked))
	for _, entry := range *document.Revoked {
		result.entries[entry] = struct{}{}
	}
	if document.TTL > 0 {
		result.ttl = time.Duration(min(document.TTL, int64(maxTTL/time.Second))) * time.Second
	}
	result.etag = response.Header.Get("ETag")
	return result
}

// serverDelay is how long the answer asks the poller to stay away: the larger
// of Retry-After and Cache-Control's max-age.
func serverDelay(h http.Header) time.Duration {
	seconds := func(value string) time.Duration {
		n, err := strconv.ParseInt(strings.TrimSpace(value), 10, 32)
		if err != nil || n < 0 {
			return 0
		}
		return time.Duration(n) * time.Second
	}
	retry := seconds(h.Get("Retry-After"))
	if at, err := http.ParseTime(h.Get("Retry-After")); err == nil {
		retry = max(time.Until(at), 0)
	}
	for _, directive := range strings.Split(h.Get("Cache-Control"), ",") {
		if value, ok := strings.CutPrefix(strings.ToLower(strings.TrimSpace(directive)), "max-age="); ok {
			retry = max(retry, seconds(value))
		}
	}
	return retry
}
