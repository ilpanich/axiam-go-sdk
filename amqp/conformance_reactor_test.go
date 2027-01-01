package amqp

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ilpanich/axiam-go-sdk/internal/conformance"
)

// settled waits for a delivery to be acked or nacked.
func settled(t *testing.T, d *fakeReactorDelivery) (acked, nacked int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if acked, nacked = d.counts(); acked+nacked > 0 {
			return acked, nacked
		}
		if time.Now().After(deadline) {
			t.Fatal("the delivery was never settled")
		}
		time.Sleep(time.Millisecond)
	}
}

// serveFake runs ReactorServe over a fake transport until the test ends.
func serveFake(t *testing.T, cfg ReactorConfig, handler ReactorHandler, opts ...ReactorOption) *fakeReactorTransport {
	t.Helper()
	transport := newFakeReactorTransport()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = ReactorServe(ctx, func(context.Context) (ReactorTransport, error) { return transport, nil },
			cfg, handler, opts...)
	}()
	t.Cleanup(func() { cancel(); <-done })
	return transport
}

func TestConformance_ReactorEvents(t *testing.T) {
	var group struct {
		Now       int64  `json:"now"`
		TenantID  string `json:"tenant_id"`
		SubkeyHex string `json:"subkey_hex"`
		Cases     []struct {
			Name      string `json:"name"`
			Expect    string `json:"expect"`
			BodyParts []struct {
				B64    string `json:"b64"`
				Repeat int    `json:"repeat"`
			} `json:"body_parts"`
		} `json:"cases"`
	}
	conformance.Group(t, "reactor_events", &group)
	subkey, err := hex.DecodeString(group.SubkeyHex)
	if err != nil {
		t.Fatalf("subkey_hex: %v", err)
	}

	var payloads []string
	logger := &reactorRecordingLogger{}
	transport := serveFake(t, ReactorConfig{TenantID: group.TenantID, ReactorID: uuid.NewString(), SigningKey: subkey},
		func(_ context.Context, ev ReactorEvent) (ReactorAnswer, error) {
			payloads = append(payloads, string(ev.Payload))
			return ReactorDeny("no"), nil
		},
		WithReactorSecurityLogger(logger),
		func(c *reactorConfig) { c.now = func() time.Time { return time.Unix(group.Now, 0).UTC() } })

	handled, refused := 0, 0
	for _, tc := range group.Cases {
		var body []byte
		for _, part := range tc.BodyParts {
			raw, err := base64.StdEncoding.DecodeString(part.B64)
			if err != nil {
				t.Fatalf("%s: %v", tc.Name, err)
			}
			for range max(part.Repeat, 0) {
				body = append(body, raw...)
			}
		}
		delivery := &fakeReactorDelivery{body: body, replyTo: "reply", correlationID: "c"}
		replies, calls := len(transport.replies()), len(payloads)
		transport.deliveries <- delivery
		acked, nacked := settled(t, delivery)
		replies, calls = len(transport.replies())-replies, len(payloads)-calls
		switch tc.Expect {
		case "handle":
			handled++
			if calls != 1 || replies != 1 || acked != 1 || nacked != 0 {
				t.Errorf("%s: handler %d, replies %d, ack %d, nack %d; want it handled", tc.Name, calls, replies, acked, nacked)
			}
		case "refuse":
			refused++
			if calls != 0 || replies != 0 || acked != 0 || nacked != 1 {
				t.Errorf("%s: handler %d, replies %d, ack %d, nack %d; want it refused", tc.Name, calls, replies, acked, nacked)
			}
		default:
			t.Fatalf("%s: unknown expectation %q", tc.Name, tc.Expect)
		}
		if tc.Name == "unknown_grantee_kind" && (calls != 1 || !strings.Contains(payloads[len(payloads)-1], `"grantee_kind"`)) {
			t.Errorf("%s did not reach the handler unchanged", tc.Name)
		}
	}
	if handled == 0 || refused == 0 {
		t.Fatalf("handled %d, refused %d", handled, refused)
	}
	if got := strings.Count(logger.joined(), "axiam_sdk_security"); got != refused {
		t.Errorf("%d warnings for %d refused deliveries", got, refused)
	}
}

// §22.13: more bad deliveries than the prefetch, a handler that panics and one
// that hangs, then a genuine event: it is answered, every earlier delivery was
// settled once, and nothing was requeued.
func TestReactorServe_SurvivesBadDeliveriesAndBadHandlers(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	tenant := uuid.NewString()
	release := make(chan struct{})
	defer close(release)
	transport := serveFake(t, ReactorConfig{TenantID: tenant, ReactorID: uuid.NewString(), SigningKey: key},
		func(_ context.Context, ev ReactorEvent) (ReactorAnswer, error) {
			switch ev.CorrelationID {
			case "panic":
				panic("handler")
			case "hang":
				<-release // ignores its context
			}
			return ReactorAllow(), nil
		})

	send := func(body []byte) *fakeReactorDelivery {
		d := &fakeReactorDelivery{body: body, replyTo: "reply", correlationID: "c"}
		transport.deliveries <- d
		return d
	}
	var earlier []*fakeReactorDelivery
	for _, body := range []string{"", "{", "not json", `{"hmac_signature":null}`, strings.Repeat("[", 500000)} {
		for range 3 {
			earlier = append(earlier, send([]byte(body)))
		}
	}
	for _, id := range []string{"panic", "hang"} {
		earlier = append(earlier, send(freshReactorEvent(t, key, tenant, ReactorEventTokenPreIssue, id, 100)))
	}
	genuine := send(freshReactorEvent(t, key, tenant, ReactorEventTokenPreIssue, "genuine", 2000))

	for i, d := range append(earlier, genuine) {
		acked, nacked := settled(t, d)
		if acked+nacked != 1 {
			t.Errorf("delivery %d settled %d times", i, acked+nacked)
		}
	}
	if got := transport.replies(); len(got) != 1 || !strings.Contains(string(got[0].body), `"correlation_id":"genuine"`) {
		t.Errorf("replies = %d, want the genuine event's only", len(got))
	}
}
