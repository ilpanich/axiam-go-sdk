package numericdate

import "testing"

// §10.1 "Time claims": absent is nil; present is a finite number in range, rounded so that a
// token never lives longer.
func TestRead(t *testing.T) {
	got, err := Read([]byte(`{"exp":1700000000.9,"nbf":1700000000.1,"EXP":"ignored"}`))
	if err != nil || got.Iat != nil || *got.Exp != 1700000000 || *got.Nbf != 1700000001 {
		t.Fatalf("got %+v, %v", got, err)
	}
	for _, edge := range []string{"0", "253402300799"} {
		if _, err := Parse([]byte(edge)); err != nil {
			t.Errorf("%s is in range: %v", edge, err)
		}
	}
	for _, bad := range []string{"", "null", "-5", `"1"`, "true", `{}`, "[1]", "253402300799.5", "1e400"} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	if _, err := Read([]byte(`[1]`)); err == nil {
		t.Error("a payload that is not an object was accepted")
	}
}
