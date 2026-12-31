package axiam

import (
	"fmt"
	"log/slog"
)

// The addresses of an account lock report are personal data (CONTRACT.md
// §27.18 (c)): fmt and slog print the report without them. The fields
// themselves, and JSON encoding, are unchanged.

const redactedAddress = "[REDACTED]"

// Format implements fmt.Formatter.
func (r AccountLockReport) Format(f fmt.State, verb rune) {
	type plain AccountLockReport
	p := plain(r)
	p.OldEmail, p.NewEmail, p.CurrentEmail, p.AddressHistory = redactedAddress, redactedAddress, nil, nil
	_, _ = fmt.Fprintf(f, fmt.FormatString(f, verb), p)
}

// LogValue implements slog.LogValuer.
func (r AccountLockReport) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprintf("%+v", r))
}

// Format implements fmt.Formatter.
func (a AddressChange) Format(f fmt.State, verb rune) {
	type plain AddressChange
	p := plain(a)
	p.OldEmail, p.NewEmail = redactedAddress, redactedAddress
	_, _ = fmt.Fprintf(f, fmt.FormatString(f, verb), p)
}

// LogValue implements slog.LogValuer.
func (a AddressChange) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprintf("%+v", a))
}
