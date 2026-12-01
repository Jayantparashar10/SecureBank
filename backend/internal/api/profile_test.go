package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// GET /me/profile: the user's own details, email and mobile masked; any role.
func TestProfileShowsOwnDetailsMasked(t *testing.T) {
	a := newTestAPI(t)
	c, u, _ := a.payer(t)
	rec := c.do(http.MethodGet, "/api/me/profile", "", nil)
	var got map[string]string
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &got) != nil {
		t.Fatalf("profile = %d %s", rec.Code, rec.Body.String())
	}
	_, domain, _ := strings.Cut(u.email, "@")
	if got["customer_id"] != u.customerID || got["full_name"] != "Kiran Rao" || got["email_masked"] != u.email[:1]+"***@"+domain ||
		got["mobile_masked"] != "XXXXXX3210" || got["created_at"] == "" || len(got) != 5 {
		t.Fatalf("profile = %v", got)
	}
	if strings.Contains(rec.Body.String(), u.email) || strings.Contains(rec.Body.String(), "9876543210") {
		t.Fatal("profile shows the full email or mobile")
	}

	support, s := a.staffClient(t, "support")
	if rec := support.do(http.MethodGet, "/api/me/profile", "", nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), s.customerID) {
		t.Fatalf("staff profile = %d %s", rec.Code, rec.Body.String())
	}
	if rec := a.client(t).do(http.MethodGet, "/api/me/profile", "", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous profile = %d, want 401", rec.Code)
	}
}
