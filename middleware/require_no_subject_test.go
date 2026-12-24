package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// CONTRACT.md §11.2 rule 13: with no user id the guard refuses without a call.
func TestRequireAccess_AnEmptyUserIDIsRefusedWithoutACall(t *testing.T) {
	checker := &fakeChecker{allowed: true}
	rec := &recordingHandler{}
	h := RequireAccess(checker, "documents:read", ResourceFromPath("id"))(rec.handler())

	user := testUser()
	user.UserID = ""
	w := httptest.NewRecorder()
	h.ServeHTTP(w, reqWithUser(user))

	if rec.called || checker.calls != 0 || w.Code != http.StatusForbidden {
		t.Fatalf("called=%v checks=%d status=%d", rec.called, checker.calls, w.Code)
	}
}
