package amqp

import (
	"context"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// CONTRACT.md §8 rule 1: an HMAC under an empty key can be computed by anybody,
// so Consume refuses one before it touches the channel (nil here: reaching it
// would panic).
func TestConsume_RefusesAnEmptySigningKey(t *testing.T) {
	for _, key := range [][]byte{nil, {}} {
		err := Consume(context.Background(), nil, "q", AuthzRequestMessage, uuid.NewString(), key, nil)
		if err == nil || !strings.Contains(err.Error(), "signingKey is empty") {
			t.Fatalf("err = %v", err)
		}
	}
}
