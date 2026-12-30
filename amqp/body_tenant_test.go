package amqp

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// CONTRACT.md §8, "The body names the consumer's tenant" (contract 1.76): every
// holder of a tenant's subkey can sign, so a correctly signed body naming
// another tenant is refused as `malformed`, before its nonce is recorded.

// bodyTenant has hex letters, so that upper and lower case differ.
const bodyTenant = "abcdefab-cdef-abcd-efab-cdefabcdefab"

func bodyTenantRequest(tenant, nonce string) string {
	return strings.Replace(
		oi38Request("2", nonce, time.Now().UTC().Format(time.RFC3339)),
		c2SignedTenant, tenant, 1)
}

func bodyTenantRun(configured string, body []byte, g *replayGuard) (int, *recordingDelivery, *recordingLogger) {
	calls := 0
	d := newRecordingDelivery(body)
	log := &recordingLogger{}
	spec := eventConsumerSpec{msgType: AuthzRequestMessage, tenantID: configured, queue: oi38Queue, now: time.Now}
	verifyAndDispatch(context.Background(), d, spec, []byte(fixtureSigningKey), func(context.Context, Event) error {
		calls++
		return nil
	}, log, g)
	return calls, d, log
}

func TestConsumer_BodyOfAnotherTenantIsMalformedAndSpendsNoNonce(t *testing.T) {
	key := []byte(fixtureSigningKey)
	for name, other := range map[string]string{"another tenant": uuid.NewString(), "not a UUID": "tenant-a"} {
		t.Run(name, func(t *testing.T) {
			g := newReplayGuard(defaultSkew)
			nonce := uuid.NewString()

			calls, d, log := bodyTenantRun(bodyTenant, oi16Sign(key, bodyTenantRequest(other, nonce)), g)
			if calls != 0 {
				t.Fatalf("the handler ran %d time(s) for another tenant's body", calls)
			}
			if acked, requeued, dropped := d.counts(); acked != 0 || requeued != 0 || dropped != 1 {
				t.Fatalf("want Nack(false) only, got acked=%d requeued=%d dropped=%d", acked, requeued, dropped)
			}
			events := log.events()
			if len(events) != 1 || events[0].members["reason"] != "malformed" || events[0].members["tenant_id"] != bodyTenant {
				t.Fatalf("want one `malformed` event naming the configured tenant, got %+v", events)
			}

			calls, d, _ = bodyTenantRun(bodyTenant, oi16Sign(key, bodyTenantRequest(bodyTenant, nonce)), g)
			if acked, _, _ := d.counts(); calls != 1 || acked != 1 {
				t.Fatalf("the nonce must still be unspent (calls=%d acked=%d)", calls, acked)
			}
		})
	}
}

func TestConsumer_BodyTenantIsComparedAsAUUID(t *testing.T) {
	key := []byte(fixtureSigningKey)
	body := oi16Sign(key, bodyTenantRequest(bodyTenant, uuid.NewString()))
	calls, _, log := bodyTenantRun(strings.ToUpper(bodyTenant), body, newReplayGuard(defaultSkew))
	if calls != 1 || len(log.events()) != 0 {
		t.Fatalf("an upper-case configured tenant must accept the lower-case form (calls=%d events=%+v)", calls, log.events())
	}
}
