// Package numericdate reads the time claims of a signed token (CONTRACT.md §10.1 "Time claims"):
// each is a finite JSON number from 0 to [Max]. RFC 7519 allows a fraction; where whole seconds
// are needed they are rounded so that the token never lives longer: exp down, nbf and iat up.
package numericdate

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
)

// Max is the last second of the year 9999, the largest time claim read.
const Max = 253402300799

// ErrInvalid is returned for a time claim that is not a finite number in range.
var ErrInvalid = errors.New("a time claim must be a JSON number from 0 to 253402300799")

// Parse reads one time claim that is present; null and every other non-number are refused.
func Parse(raw json.RawMessage) (float64, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || (trimmed[0] != '-' && (trimmed[0] < '0' || trimmed[0] > '9')) {
		return 0, ErrInvalid
	}
	var seconds float64
	// A number no float64 can hold (1e400) is an error here; NaN fails the range.
	if json.Unmarshal(raw, &seconds) != nil || !(seconds >= 0 && seconds <= Max) {
		return 0, ErrInvalid
	}
	return seconds, nil
}

// Claims are the time claims of a payload in whole seconds, nil when absent.
type Claims struct {
	Exp, Nbf, Iat *int64
}

// Read checks exp, nbf and iat of a verified payload, by their exact names.
func Read(payload []byte) (Claims, error) {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(payload, &members); err != nil {
		return Claims{}, fmt.Errorf("payload is not a JSON object: %w", err)
	}
	var out Claims
	for _, c := range []struct {
		name  string
		round func(float64) float64
		to    **int64
	}{{"exp", math.Floor, &out.Exp}, {"nbf", math.Ceil, &out.Nbf}, {"iat", math.Ceil, &out.Iat}} {
		raw, present := members[c.name]
		if !present {
			continue
		}
		seconds, err := Parse(raw)
		if err != nil {
			return Claims{}, fmt.Errorf("invalid %q claim: %w", c.name, err)
		}
		whole := int64(c.round(seconds))
		*c.to = &whole
	}
	return out, nil
}
