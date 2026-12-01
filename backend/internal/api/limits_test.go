package api

import (
	"encoding/json"
	"net/http"
	"testing"
)

// GET /limits: customers only; amounts as strings, counts as integers. What it
// counts is tested in transfers (TestUsageReportsWhatTheLimitsCount).
func TestLimitsForCustomersOnly(t *testing.T) {
	a := newTestAPI(t)
	c, _, _ := a.payer(t)
	rec := c.do(http.MethodGet, "/api/limits", "", nil)
	var got map[string]any
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &got) != nil {
		t.Fatalf("limits = %d %s", rec.Code, rec.Body.String())
	}
	want := map[string]any{"per_transfer": "25000.00", "daily": "50000.00", "used_today": "0.00", "daily_remaining": "50000.00",
		"daily_used_percent": 0.0, "transfers_this_hour": 0.0, "hourly_max": 5.0}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %#v, want %#v", k, got[k], v)
		}
	}
	if len(got) != len(want) {
		t.Errorf("fields = %v", got)
	}

	support, _ := a.staffClient(t, "support")
	if rec := support.do(http.MethodGet, "/api/limits", "", nil); rec.Code != http.StatusForbidden {
		t.Errorf("staff reading limits = %d, want 403", rec.Code)
	}
}
