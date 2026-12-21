package axiam

// stepUpRequestWire is the StepUpRequest body (CONTRACT §5.2 rule 4): the
// caller's own password, unwrapped for the socket. Sensitive.MarshalJSON emits
// the redaction placeholder, so the raw value is carried as a string here and
// this type is never logged or formatted.
type stepUpRequestWire struct {
	CurrentPassword string `json:"current_password"`
}

// stepUpBody builds the optional body of a step-up operation (§27.16 (d)).
// A nil pointer yields a nil interface — no body and no Content-Type, which is
// what an account without a confirmed factor sends — and a value yields
// exactly {"current_password": "..."}.
func stepUpBody(currentPassword *Sensitive) any {
	if currentPassword == nil {
		return nil
	}
	return stepUpRequestWire{CurrentPassword: currentPassword.expose()}
}
