// Signature v2 (CONTRACT.md §13, contract 1.75), driven by the shared vectors
// in testdata, which are copied unchanged.
package webhook_test

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	axiam "github.com/ilpanich/axiam-go-sdk"
	"github.com/ilpanich/axiam-go-sdk/webhook"
)

type vector struct {
	Name      string  `json:"name"`
	Secret    string  `json:"secret"`
	Now       int64   `json:"now"`
	RequireV2 bool    `json:"require_v2"`
	Signature string  `json:"signature_header"`
	Delivery  *string `json:"delivery_header"`
	Event     *string `json:"event_header"`
	BodyHex   string  `json:"body_hex"`
	Expect    string  `json:"expect"`
	SignedBy  *string `json:"signed_by"`
}

func vectors(t *testing.T) map[string]vector {
	t.Helper()
	raw, err := os.ReadFile("testdata/webhook-signature-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Cases []vector `json:"cases"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	out := map[string]vector{}
	for _, c := range file.Cases {
		out[c.Name] = c
	}
	if len(out) != 17 {
		t.Fatalf("got %d vectors, want 17", len(out))
	}
	return out
}

func (v vector) body(t *testing.T) []byte {
	t.Helper()
	b, err := hex.DecodeString(v.BodyHex)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (v vector) run(t *testing.T) (webhook.Event, error) {
	t.Helper()
	opts := []webhook.Option{webhook.WithNow(func() time.Time { return time.Unix(v.Now, 0) })}
	if v.RequireV2 {
		opts = append(opts, webhook.WithRequireV2())
	}
	if v.Delivery != nil && v.Event != nil {
		opts = append(opts, webhook.WithDelivery(*v.Delivery, *v.Event))
	}
	return webhook.Verify(axiam.Sensitive(v.Secret), v.Signature, v.body(t), opts...)
}

func TestVerify_Vectors(t *testing.T) {
	for name, v := range vectors(t) {
		t.Run(name, func(t *testing.T) {
			event, err := v.run(t)
			if v.Expect == "reject" {
				if !errors.Is(err, webhook.ErrVerify) {
					t.Fatalf("got %v, want a refusal", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if string(event.SignatureVersion) != *v.SignedBy {
				t.Fatalf("version %q, want %q", event.SignatureVersion, *v.SignedBy)
			}
			wantID, wantType := "", "user.created"
			if *v.SignedBy == "v2" {
				wantID, wantType = *v.Delivery, *v.Event
			}
			if event.DeliveryID != wantID || event.Type != wantType {
				t.Fatalf("got (%q, %q), want (%q, %q)", event.DeliveryID, event.Type, wantID, wantType)
			}
		})
	}
}

func TestVerify_V2FurtherCases(t *testing.T) {
	all := vectors(t)
	mixed := all["mixed"]
	parts := strings.Split(mixed.Signature, ",")
	ts, v1, v2 := parts[0], parts[1], parts[2]
	wrongV1 := "v1=" + strings.Repeat("00", 32)
	wrongV2 := "v2=" + strings.Repeat("00", 64)

	accept := func(name, header string, base vector, version string) {
		t.Run(name, func(t *testing.T) {
			base.Signature = header
			event, err := base.run(t)
			if err != nil || string(event.SignatureVersion) != version {
				t.Fatalf("got %q, %v", event.SignatureVersion, err)
			}
		})
	}
	only1 := all["v1_only_default"]
	accept("second v1 matches", ts+","+wrongV1+","+v1, only1, "v1")
	accept("second v2 matches", ts+","+v1+","+wrongV2+","+v2, mixed, "v2")
	accept("undecodable v2", ts+","+v1+",v2=zz,v2=ab,"+v2, mixed, "v2")
	accept("undecodable v1", ts+",v1=zz,"+v1, only1, "v1")

	refuse := func(name string, v vector) {
		t.Run(name, func(t *testing.T) {
			_, err := v.run(t)
			if !errors.Is(err, webhook.ErrVerify) {
				t.Fatalf("got %v, want a refusal", err)
			}
			body := v.body(t)
			mac := hmac.New(sha256.New, []byte(v.Secret))
			_, _ = fmt.Fprintf(mac, "%d.%s", v.Now, body)
			for _, secret := range []string{hex.EncodeToString(mac.Sum(nil)), v2[3:], v.Secret} {
				if strings.Contains(fmt.Sprintf("%v %+v %#v", err, err, err), secret) {
					t.Fatal("the error names a signature or the secret")
				}
			}
		})
	}
	bad := func(id, eventType string) vector {
		v := mixed
		v.Delivery, v.Event = &id, &eventType
		return v
	}
	id := *mixed.Delivery
	// All of these keep a matching v1.
	refuse("empty delivery id", bad("", "user.created"))
	refuse("space in delivery id", bad("a b", "user.created"))
	refuse("long delivery id", bad(strings.Repeat("x", 129), "user.created"))
	refuse("empty event type", bad(id, ""))
	refuse("long event type", bad(id, strings.Repeat("x", 256)))
	refuse("non-ASCII event type", bad(id, "user.créated"))
	for name, header := range map[string]string{
		"wrong v1":        ts + "," + wrongV1,
		"wrong v2":        ts + "," + v1 + "," + wrongV2,
		"negative t":      "t=-1," + v1 + "," + v2,
		"signed t":        "t=+1785700000," + v1 + "," + v2,
		"t beyond int64":  "t=99999999999999999999," + v1 + "," + v2,
		"largest int64 t": "t=9223372036854775807," + v1 + "," + v2,
	} {
		v := mixed
		v.Signature = header
		refuse(name, v)
	}
}
