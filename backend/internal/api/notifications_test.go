package api

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

type notification struct {
	ID     string  `json:"id"`
	Kind   string  `json:"kind"`
	Title  string  `json:"title"`
	Body   string  `json:"body"`
	ReadAt *string `json:"read_at"`
}

// notificationsPage pages through the signed-in user's notifications.
func notificationsPage(t *testing.T, c *client, query string) ([]notification, int) {
	t.Helper()
	var all []notification
	unread, cursor := 0, ""
	for range 100 {
		rec := c.do(http.MethodGet, "/api/me/notifications?cursor="+cursor+query, "", nil)
		if rec.Code != 200 {
			t.Fatalf("notifications = %d %s", rec.Code, rec.Body.String())
		}
		var page struct {
			Items       []notification `json:"items"`
			UnreadCount int            `json:"unread_count"`
			NextCursor  *string        `json:"next_cursor"`
		}
		decodeJSON(t, rec.Body.Bytes(), &page)
		all, unread = append(all, page.Items...), page.UnreadCount
		if page.NextCursor == nil {
			return all, unread
		}
		cursor = *page.NextCursor
	}
	t.Fatal("notifications never end")
	return nil, 0
}

func kinds(ns []notification) string {
	k := make([]string, len(ns))
	for i, n := range ns {
		k[i] = n.Kind
	}
	return strings.Join(k, ",")
}

// notificationsOf reads a user's notifications (newest first) straight from the database.
func (a *testAPI) notificationsOf(t *testing.T, userID uuid.UUID) []string {
	t.Helper()
	rows, err := a.pool.Query(context.Background(), "SELECT kind || ': ' || body FROM notifications WHERE user_id = $1 ORDER BY created_at DESC, id DESC", userID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		_ = rows.Scan(&s)
		out = append(out, s)
	}
	return out
}

func TestNotificationsFollowEvents(t *testing.T) {
	a := newTestAPI(t)
	s := a.newSender(t) // signing in from a new device is the first notification
	tr, _ := a.sendNow(t, s, "1500", "")
	held := a.heldTransfer(t, s)
	manager, _ := a.staffClient(t, "manager")
	if rec := manager.json(http.MethodPost, "/api/staff/transfers/"+held.TransferID+"/reject", `{"reason":"Not recognised"}`); rec.Code != 200 {
		t.Fatalf("reject = %d", rec.Code)
	}

	all, unread := notificationsPage(t, s.c, "")
	if kinds(all) != "transfer_rejected,transfer_held,debit_alert,new_device_login" || unread != 4 {
		t.Fatalf("payer's notifications %s (unread %d)", kinds(all), unread)
	}
	debit := all[2]
	if debit.Title != "Money sent" || debit.ReadAt != nil ||
		!strings.Contains(debit.Body, "₹1500.00 was sent from account XXXXXXXX") || !strings.Contains(debit.Body, tr.Reference) {
		t.Fatalf("debit notification %+v", debit)
	}
	if paged, _ := notificationsPage(t, s.c, "&limit=1"); kinds(paged) != kinds(all) {
		t.Fatalf("one per page: %s", kinds(paged))
	}

	// The receiver gets a credit notification.
	receiver := a.client(t)
	receiver.signIn(s.toUser)
	theirs, _ := notificationsPage(t, receiver, "")
	if kinds(theirs) != "new_device_login,credit_alert" || !strings.Contains(theirs[1].Body, "₹1500.00 was received") {
		t.Fatalf("receiver's notifications %+v", theirs)
	}

	// Mark read: once, by the owner only.
	read := func(c *client, id string) int {
		return c.do(http.MethodPost, "/api/me/notifications/"+id+"/read", "", nil).Code
	}
	if got := read(receiver, debit.ID); got != http.StatusNotFound {
		t.Fatalf("another user's notification = %d, want 404", got)
	}
	if got := read(s.c, "not-a-uuid"); got != http.StatusNotFound {
		t.Fatalf("malformed ID = %d, want 404", got)
	}
	if got := read(s.c, debit.ID); got != http.StatusNoContent {
		t.Fatalf("mark read = %d", got)
	}
	all, unread = notificationsPage(t, s.c, "")
	if unread != 3 || all[2].ReadAt == nil {
		t.Fatalf("after reading: unread %d, %+v", unread, all[2])
	}
	// Reading again keeps the first time (moved an hour back here so a change shows).
	ctx := context.Background()
	var first, again time.Time
	_ = a.pool.QueryRow(ctx, "UPDATE notifications SET read_at = read_at - interval '1 hour' WHERE id = $1 RETURNING read_at", debit.ID).Scan(&first)
	if got := read(s.c, debit.ID); got != http.StatusNoContent {
		t.Fatalf("mark read again = %d", got)
	}
	_ = a.pool.QueryRow(ctx, "SELECT read_at FROM notifications WHERE id = $1", debit.ID).Scan(&again)
	if !again.Equal(first) {
		t.Fatalf("read again moved read_at: %s → %s", first, again)
	}
	if unreadOnly, n := notificationsPage(t, s.c, "&unread_only=true"); kinds(unreadOnly) != "transfer_rejected,transfer_held,new_device_login" || n != 3 {
		t.Fatalf("unread only: %s (%d)", kinds(unreadOnly), n)
	}
	if rec := s.c.do(http.MethodGet, "/api/me/notifications?unread_only=yes", "", nil); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("unread_only=yes = %d, want 422", rec.Code)
	}
	// Staff have notifications too (their own sign-ins).
	if mine, _ := notificationsPage(t, manager, ""); kinds(mine) != "new_device_login" {
		t.Fatalf("manager's notifications %s", kinds(mine))
	}
}
