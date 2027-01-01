package axiam

import (
	"fmt"
	"regexp"
)

// The limits of a check (CONTRACT.md §11.2 rule 15): what the server evaluates
// in one batch_check, and the longest action or scope, in bytes of UTF-8.
const (
	maxBatchChecks = 100
	maxNameBytes   = 256
)

// checkNames refuses, before any request, a check whose action or scope the
// server would not evaluate. The value is never cut and never repeated.
func checkNames(operation string, checks ...AccessCheck) error {
	for _, check := range checks {
		for field, value := range map[string]string{"action": check.Action, "scope": check.Scope} {
			if len(value) > maxNameBytes {
				return localRefusal(operation, field, fmt.Sprintf("longer than %d bytes", maxNameBytes))
			}
		}
	}
	return nil
}

var canonicalUUID = regexp.MustCompile(`^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$`)

// requireUUID refuses, before any request, an id that is not a UUID in its
// hyphenated form (CONTRACT.md §27.4 rule 2).
func requireUUID(operation, field, value string) error {
	if !canonicalUUID.MatchString(value) {
		return &NetworkError{Message: fmt.Sprintf("%s: %s is not a UUID (CONTRACT.md §27.4 rule 2)", operation, field)}
	}
	return nil
}
