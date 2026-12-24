package jwks

import "testing"

// §10.1 "Time claims" (contract 1.75): the access-token path and the permission entries.
func TestParseClaimsTimeClaimRange(t *testing.T) {
	const id = "0f4bb13a-8f43-4e0e-9a0f-6f1a2b3c4d5e"
	for _, value := range []string{"-1", "253402300800", "1e300", "1e400", `"1700000000"`, "null", "true", "[1]"} {
		for _, claim := range []string{"exp", "nbf", "iat"} {
			if _, err := parseClaims([]byte(`{"` + claim + `":` + value + `}`)); err == nil {
				t.Errorf("%s=%s was accepted", claim, value)
			}
		}
		claims, err := parseClaims([]byte(`{"permissions":[{"resource_id":"` + id + `","resource_scopes":[],"exp":` + value + `}]}`))
		if err == nil && !claims.malformedPermissions {
			t.Errorf("a permission exp of %s was accepted", value)
		}
	}

	claims, err := parseClaims([]byte(`{"exp":1700000000.9,"nbf":1600000000.1,"iat":0,` +
		`"permissions":[{"resource_id":"` + id + `","resource_scopes":[],"exp":1700000000.5}]}`))
	if err != nil {
		t.Fatalf("fractions are accepted: %v", err)
	}
	if *claims.Exp != 1700000000 || *claims.Nbf != 1600000001 {
		t.Errorf("exp rounds down and nbf up, got %d and %d", *claims.Exp, *claims.Nbf)
	}
	if claims.malformedPermissions || len(claims.Permissions) != 1 || claims.Permissions[0].Exp != 1700000000 {
		t.Errorf("a fractional permission exp is read and rounded down: %+v", claims.Permissions)
	}
}
