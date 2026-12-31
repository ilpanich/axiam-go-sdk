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

// An empty or unreadable host is refused before a connection: the library
// would dial localhost as guest.
func TestAMQPSDialerRefusesAURLWithoutABrokerHost(t *testing.T) {
	password := uuid.NewString()
	for _, url := range []string{
		"amqps:///v",
		"amqps://u:" + password + "@/v",
		"amqps://:5671/v",
		"amqps://u:" + password + "@broker.invalid:99x",
		"amqps://u:" + password + "@broker.invalid:99999",
		"amqps://u:" + password + "@broker.invalid:0",
	} {
		_, err := AMQPSDialer(url)(context.Background())
		if err == nil || !strings.Contains(err.Error(), "needs a broker host") {
			t.Errorf("%d bytes of URL: not refused before dialling", len(url))
		} else if strings.Contains(err.Error(), password) || strings.Contains(err.Error(), "broker.invalid") {
			t.Error("the error repeats the URL")
		}
	}
}
