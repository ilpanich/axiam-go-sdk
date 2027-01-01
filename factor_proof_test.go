package axiam

import (
	"encoding/json"
	"strings"
	"testing"
)

// CONTRACT.md §5.2 rule 4: the code and the state token are secrets that still
// reach the server, nested as they are inside another body.
func TestFactorProofIsRedactedAndStillSent(t *testing.T) {
	code := Sensitive("123456")
	request := OIDCAuthorizeRequest{FactorProof: &FactorProof{TOTPCode: &code}}
	shown, err := json.Marshal(request)
	if err != nil || strings.Contains(string(shown), "123456") {
		t.Fatalf("rendering leaked the code: %s %v", shown, err)
	}
	sent, err := json.Marshal(request.toWire())
	if err != nil || !strings.Contains(string(sent), `"factor_proof":{"totp_code":"123456"}`) {
		t.Fatalf("wire body = %s %v", sent, err)
	}
}
