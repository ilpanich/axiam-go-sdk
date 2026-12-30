package axiam

import (
	"bytes"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// CONTRACT.md §27.18 (c): the addresses of an account lock report are personal
// data and stay out of debug and log output.
func TestAccountLockReportDebugOutputHoldsNoAddress(t *testing.T) {
	address := func() string { return uuid.NewString() + "@example.test" }
	current, addresses := address(), []string{address(), address(), address(), address()}
	change := AddressChange{ChangedAt: "2026-01-01T00:00:00Z", OldEmail: addresses[0], NewEmail: addresses[1]}
	report := AccountLockReport{
		ID: uuid.New(), OldEmail: addresses[2], NewEmail: addresses[3], CurrentEmail: &current,
		AddressHistory: []AddressChange{change},
	}

	var logged bytes.Buffer
	for _, logger := range []*slog.Logger{
		slog.New(slog.NewTextHandler(&logged, nil)), slog.New(slog.NewJSONHandler(&logged, nil)),
	} {
		logger.Info("report", "report", report, "pointer", &report, "change", change)
	}
	out := logged.String()
	for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
		out += fmt.Sprintf(verb, report) + fmt.Sprintf(verb, &report) + fmt.Sprintf(verb, change) +
			fmt.Sprintf(verb, []AccountLockReport{report}) + fmt.Sprintf(verb, struct{ Report AccountLockReport }{report})
	}
	for _, secret := range append(addresses, current) {
		if strings.Contains(out, secret) {
			t.Fatalf("an address is in debug output")
		}
	}
	if !strings.Contains(out, report.ID.String()) {
		t.Fatal("the report itself must still be readable")
	}
	// The values are still the caller's to read.
	if report.OldEmail != addresses[2] || report.AddressHistory[0].NewEmail != addresses[1] {
		t.Fatal("formatting changed the report")
	}
}
