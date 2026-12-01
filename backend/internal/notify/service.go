package notify

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"securebank/internal/platform/httpx"
	"securebank/internal/platform/pagination"
	"securebank/internal/session"
	"securebank/internal/store"
)

// Service lists the signed-in user's notifications and marks them read.
type Service struct {
	pool     *pgxpool.Pool
	sessions *session.Manager
}

// New returns the notification service.
func New(pool *pgxpool.Pool, sessions *session.Manager) *Service {
	return &Service{pool: pool, sessions: sessions}
}

// Notification is one in-app message.
type Notification struct {
	ID        uuid.UUID
	Kind      string
	Title     string
	Body      string
	ReadAt    *time.Time
	CreatedAt time.Time
}

// newest is the keyset start for a newest-first list.
var newest = pgtype.Timestamptz{Time: time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC), Valid: true}

// List returns a page of the user's notifications, newest first, and how many are unread.
func (s *Service) List(ctx context.Context, cursor string, limit int, unreadOnly bool) ([]Notification, int, string, error) {
	at, id, ok, err := pagination.Decode(cursor)
	if err != nil {
		return nil, 0, "", err
	}
	before := newest
	if ok {
		before = pgtype.Timestamptz{Time: at, Valid: true}
	} else {
		id = uuid.Max
	}
	userID := s.sessions.UserUUID(ctx)
	q := store.New(s.pool)
	rows, err := q.ListNotifications(ctx, store.ListNotificationsParams{UserID: userID, UnreadOnly: unreadOnly, BeforeAt: before, BeforeID: id,
		MaxRows: int32(limit + 1)}) //nolint:gosec // limit is 1..50
	if err != nil {
		return nil, 0, "", err
	}
	unread, err := q.CountUnreadNotifications(ctx, userID)
	if err != nil {
		return nil, 0, "", err
	}
	next := ""
	if len(rows) > limit {
		rows = rows[:limit]
		next = pagination.Encode(rows[limit-1].CreatedAt.Time, rows[limit-1].ID)
	}
	out := make([]Notification, 0, len(rows))
	for _, r := range rows {
		n := Notification{ID: r.ID, Kind: r.Kind, Title: r.Title, Body: r.Body, CreatedAt: r.CreatedAt.Time}
		if r.ReadAt.Valid {
			n.ReadAt = &r.ReadAt.Time
		}
		out = append(out, n)
	}
	return out, int(unread), next, nil
}

// MarkRead marks the user's notification read; another user's is "not found".
func (s *Service) MarkRead(ctx context.Context, id uuid.UUID) error {
	n, err := store.New(s.pool).MarkNotificationRead(ctx, store.MarkNotificationReadParams{ID: id, UserID: s.sessions.UserUUID(ctx)})
	if err != nil {
		return err
	}
	if n == 0 {
		return httpx.ErrNotFound
	}
	return nil
}
