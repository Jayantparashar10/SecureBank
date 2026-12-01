// Package httpx holds the HTTP plumbing shared by every handler: the error
// envelope, strict JSON decoding and the request middleware.
package httpx

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"time"

	"securebank/internal/platform/logging"
)

// Error is an API error that is safe to show the client. Anything that is not
// an *Error becomes a generic 500, with the details only in the logs.
type Error struct {
	Status     int
	Code       string
	Message    string
	Fields     map[string]string // per-field messages for 422
	RetryAfter time.Duration     // sent as the Retry-After header for 429
	Repeat     bool              // the same refusal was already audited in this window (rate limits), so it isn't again
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }

// Errors used by the platform layer. Feature packages add their own as they need them.
var (
	ErrBadRequest       = &Error{Status: http.StatusBadRequest, Code: "bad_request", Message: "The request is invalid."}
	ErrUnauthenticated  = &Error{Status: http.StatusUnauthorized, Code: "unauthenticated", Message: "Please sign in to continue."}
	ErrForbidden        = &Error{Status: http.StatusForbidden, Code: "forbidden", Message: "You don't have access to this."}
	ErrCSRFFailed       = &Error{Status: http.StatusForbidden, Code: "csrf_failed", Message: "Your security token is missing or out of date. Refresh the page and try again."}
	ErrNotFound         = &Error{Status: http.StatusNotFound, Code: "not_found", Message: "Not found."}
	ErrMethodNotAllowed = &Error{Status: http.StatusMethodNotAllowed, Code: "method_not_allowed", Message: "This method is not allowed here."}
	ErrTooLarge         = &Error{Status: http.StatusRequestEntityTooLarge, Code: "too_large", Message: "The request body is too large."}
	ErrInternal         = &Error{Status: http.StatusInternalServerError, Code: "internal", Message: "Something went wrong. Please try again."}
)

// Validation returns a 422 listing each invalid field.
func Validation(fields map[string]string) *Error {
	return &Error{Status: http.StatusUnprocessableEntity, Code: "validation_failed", Message: "Some fields are invalid.", Fields: fields}
}

// RateLimited returns a 429 telling the client how long to wait.
func RateLimited(retryAfter time.Duration) *Error {
	return &Error{Status: http.StatusTooManyRequests, Code: "rate_limited", Message: "Too many attempts. Please wait and try again.", RetryAfter: retryAfter}
}

type envelope struct {
	Error struct {
		Code    string            `json:"code"`
		Message string            `json:"message"`
		Fields  map[string]string `json:"fields,omitempty"`
	} `json:"error"`
	RequestID string `json:"request_id"`
}

type errorKey struct{}

// TrackError returns r with a slot in which WriteError notes the error it
// sends, so a middleware can read it after the handler (the denial audit).
// The function returns nil when no envelope was written.
func TrackError(r *http.Request) (*http.Request, func() *Error) {
	slot := new(*Error)
	return r.WithContext(context.WithValue(r.Context(), errorKey{}, slot)), func() *Error { return *slot }
}

// WriteError sends err as the standard error envelope.
func WriteError(w http.ResponseWriter, r *http.Request, err error) {
	var e *Error
	if !errors.As(err, &e) {
		slog.ErrorContext(r.Context(), "unhandled error", "error", err.Error())
		e = ErrInternal
	}
	if slot, ok := r.Context().Value(errorKey{}).(**Error); ok {
		*slot = e
	}
	var body envelope
	body.Error.Code = e.Code
	body.Error.Message = e.Message
	body.Error.Fields = e.Fields
	body.RequestID = logging.RequestID(r.Context())
	if e.RetryAfter > 0 {
		// Whole seconds, rounded up so the client never retries too early.
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(e.RetryAfter.Seconds()))))
	}
	WriteJSON(w, e.Status, body)
}

// WriteJSON sends v as a JSON response with the given status.
func WriteJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		slog.Error("write JSON response", "error", err.Error())
	}
}
