package grpc

import (
	"testing"

	axiamv1 "github.com/ilpanich/axiam-go-sdk/internal/gen/axiam/v1"
)

// CONTRACT.md §1.1 rule 5: email_verified and preferred_username can be absent.
func TestUserInfoKeepsEmailVerifiedAbsentOrSaid(t *testing.T) {
	if got := userInfoFromWire(&axiamv1.GetUserInfoResponse{}); got.EmailVerified != nil || got.PreferredUsername != nil {
		t.Fatalf("absent members read as present: %+v", got)
	}
	unverified := false
	got := userInfoFromWire(&axiamv1.GetUserInfoResponse{EmailVerified: &unverified})
	if got.EmailVerified == nil || *got.EmailVerified {
		t.Fatalf("EmailVerified = %v, want a false that was said", got.EmailVerified)
	}
}
