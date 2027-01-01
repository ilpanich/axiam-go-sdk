package axiam

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// CONTRACT.md §5.2 rule 4: the code and the state token are secrets that still
// reach the server, nested as they are inside another body.
func TestFactorProofIsRedactedAndStillSent(t *testing.T) {
	request := OIDCAuthorizeRequest{FactorProof: TOTPFactorProof("123456")}
	shown, err := json.Marshal(request)
	if err != nil || strings.Contains(string(shown), "123456") {
		t.Fatalf("rendering leaked the code: %s %v", shown, err)
	}
	if text := fmt.Sprintf("%v %+v %#v", *request.FactorProof, request.FactorProof, request); strings.Contains(text, "123456") {
		t.Fatalf("formatting leaked the code: %s", text)
	}
	sent, err := json.Marshal(request.toWire())
	if err != nil || !strings.Contains(string(sent), `"factor_proof":{"totp_code":"123456"}`) {
		t.Fatalf("wire body = %s %v", sent, err)
	}
}
