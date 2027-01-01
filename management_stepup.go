package axiam

// stepUpRequestWire is the StepUpRequest body (CONTRACT §5.2 rule 4), unwrapped
// for the socket. Sensitive.MarshalJSON emits the redaction placeholder, so the
// raw values are carried as strings here and this type is never logged or
// formatted.
type stepUpRequestWire struct {
	CurrentPassword *string          `json:"current_password,omitempty"`
	FactorProof     *factorProofWire `json:"factor_proof,omitempty"`
	StepUpToken     *string          `json:"step_up_token,omitempty"`
}

// stepUpBody builds the optional body of a step-up operation (§27.16 (d)).
// Nothing given yields a nil interface — no body and no Content-Type, which is
// what an account without a confirmed factor sends.
func stepUpBody(currentPassword *Sensitive, proof ...ChangeProof) any {
	var p ChangeProof
	if len(proof) > 0 {
		p = proof[0]
	}
	if currentPassword != nil {
		p.CurrentPassword = currentPassword
	}
	if p == (ChangeProof{}) {
		return nil
	}
	return p.wire()
}
