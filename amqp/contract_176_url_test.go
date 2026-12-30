package amqp

import (
	"context"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// An AMQP URL carries credentials, so no dial error repeats any of it.
func TestAMQPSDialerErrorsDoNotRepeatTheURL(t *testing.T) {
	password := uuid.NewString()
	host := "host-" + uuid.NewString() + ".invalid"
	for name, url := range map[string]string{
		"does not parse": "amqps://user:" + password + "@" + host + ":port",
		"bad escape":     "amqps://user:" + password + "%zz@" + host,
		"no such host":   "amqps://user:" + password + "@" + host + ":5671",
	} {
		_, err := AMQPSDialer(url)(context.Background())
		if err == nil {
			t.Fatalf("%s: dialled", name)
		}
		if strings.Contains(err.Error(), password) || strings.Contains(err.Error(), host) {
			t.Errorf("%s: the error repeats the URL", name)
		}
	}
}
