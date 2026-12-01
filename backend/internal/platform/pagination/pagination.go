// Package pagination reads ?limit= and keyset cursors ("RFC 3339 time|uuid",
// base64url) the same way for every list endpoint.
package pagination

import (
	"encoding/base64"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"securebank/internal/platform/httpx"
)

const DefaultLimit, MaxLimit = 20, 50

var (
	errLimit  = httpx.Validation(map[string]string{"limit": "Use a number from 1 to 50."})
	errCursor = httpx.Validation(map[string]string{"cursor": "This value is not valid."})
)

// Limit reads ?limit= (1..50, default 20).
func Limit(r *http.Request) (int, error) {
	v := r.URL.Query().Get("limit")
	if v == "" {
		return DefaultLimit, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > MaxLimit {
		return 0, errLimit
	}
	return n, nil
}

// Encode makes the cursor for the row (at, id).
func Encode(at time.Time, id uuid.UUID) string {
	return base64.RawURLEncoding.EncodeToString([]byte(at.UTC().Format(time.RFC3339Nano) + "|" + id.String()))
}

// Decode reads a cursor; ok is false for "" (the first page). A malformed cursor is a 422.
func Decode(cursor string) (at time.Time, id uuid.UUID, ok bool, err error) {
	if cursor == "" {
		return time.Time{}, uuid.Nil, false, nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	ts, idText, found := strings.Cut(string(raw), "|")
	t, terr := time.Parse(time.RFC3339Nano, ts)
	u, uerr := uuid.Parse(idText)
	if err != nil || !found || terr != nil || uerr != nil {
		return time.Time{}, uuid.Nil, false, errCursor
	}
	return t, u, true, nil
}

// EncodeSeq makes the cursor for a row keyed by a sequence number (the audit log).
func EncodeSeq(seq int64) string {
	return base64.RawURLEncoding.EncodeToString([]byte(strconv.FormatInt(seq, 10)))
}

// DecodeSeq reads an EncodeSeq cursor; ok is false for "" (the first page).
func DecodeSeq(cursor string) (seq int64, ok bool, err error) {
	if cursor == "" {
		return 0, false, nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	n, perr := strconv.ParseInt(string(raw), 10, 64)
	if err != nil || perr != nil || n < 1 {
		return 0, false, errCursor
	}
	return n, true, nil
}
