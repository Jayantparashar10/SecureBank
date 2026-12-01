// Package session manages server-side sessions (scs, stored in Postgres), the
// CSRF token and the one-session-per-user rule.
package session

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/alexedwards/scs/pgxstore"
	"github.com/alexedwards/scs/v2"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"securebank/internal/platform/crypto"
	"securebank/internal/platform/db"
	"securebank/internal/platform/httpx"
	"securebank/internal/store"
)

// Level is how far a session has authenticated.
type Level string

const (
	Anonymous  Level = "anonymous"  // has a CSRF token, nothing else
	Onboarding Level = "onboarding" // signed up, setup not finished
	Pre2FA     Level = "pre_2fa"    // password accepted, authenticator pending
	Full       Level = "full"       // fully signed in
)

const (
	CookieName  = "__Host-sb_session"
	IdleTimeout = 5 * time.Minute
	Lifetime    = 30 * time.Minute // absolute; cannot be extended

	// Response headers (RFC 3339, UTC) on every request of an onboarding or
	// full session, for the frontend's session timer.
	HeaderIdleExpires     = "X-Session-Idle-Expires"
	HeaderAbsoluteExpires = "X-Session-Absolute-Expires"
)

// Session data keys. Values are strings only.
const (
	keyUserID   = "user_id"
	keyRole     = "role"
	keyLevel    = "auth_level"
	keyCSRF     = "csrf_token"
	keyDeviceID = "device_id"
	keyPre2FA   = "pre_2fa_until" // unix seconds; the password step's fixed window
)

// Pre2FAWindow is how long a session may sit between the password and the
// authenticator step. Requests do not extend it.
const Pre2FAWindow = 5 * time.Minute

// Manager wraps scs with this app's rules.
type Manager struct {
	scs  *scs.SessionManager
	pool *pgxpool.Pool
	now  func() time.Time
}

// New configures sessions: a __Host- cookie that is
// Secure, HttpOnly and SameSite=Strict, a 5-minute idle and 30-minute absolute
// timeout. The cookie is not persisted, so closing the browser also ends it.
func New(pool *pgxpool.Pool) *Manager {
	sm := scs.New()
	// No background cleanup goroutine: the daily cleanup cron deletes expired rows.
	sm.Store = pgxstore.NewWithCleanupInterval(pool, 0)
	sm.IdleTimeout = IdleTimeout
	sm.Lifetime = Lifetime
	sm.Cookie.Name = CookieName
	sm.Cookie.Path = "/"  // required by the __Host- prefix, along with Secure and no Domain
	sm.Cookie.Domain = "" // never set: __Host- forbids it
	sm.Cookie.Secure = true
	sm.Cookie.HttpOnly = true
	sm.Cookie.SameSite = http.SameSiteStrictMode
	sm.Cookie.Persist = false
	sm.ErrorFunc = func(w http.ResponseWriter, r *http.Request, err error) { httpx.WriteError(w, r, err) }
	return &Manager{scs: sm, pool: pool, now: time.Now}
}

// LoadAndSave loads the session from Postgres, applies
// the timeouts and saves changes. Because an idle timeout is set, scs
// re-saves the session on every request, which is what keeps it alive.
func (m *Manager) LoadAndSave(next http.Handler) http.Handler {
	return m.scs.LoadAndSave(m.tracked(next))
}

// tracked ends a full session whose user_sessions row is gone. scs saves
// every loaded session when the request ends, so a request in flight during a
// revocation writes the session row back; the mapping is never written back,
// so it is the source of truth. It also keeps last_seen_at current.
func (m *Manager) tracked(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		if Level(m.scs.GetString(ctx, keyLevel)) == Full {
			n, err := store.New(m.pool).TouchUserSession(ctx, m.scs.Token(ctx))
			if err != nil {
				httpx.WriteError(w, r, err)
				return
			}
			if n == 0 {
				if err := m.scs.Destroy(ctx); err != nil { // the request goes on as a stale cookie's would
					httpx.WriteError(w, r, err)
					return
				}
			}
		}
		// Every request (background polls included) extends an onboarding or
		// full session's idle timer, so every response tells the client's
		// session timer the new expiry.
		if l := m.Level(ctx); l == Onboarding || l == Full {
			h := w.Header()
			h.Set(HeaderIdleExpires, m.IdleExpiry(ctx).UTC().Format(time.RFC3339))
			h.Set(HeaderAbsoluteExpires, m.AbsoluteExpiry(ctx).UTC().Format(time.RFC3339))
		}
		next.ServeHTTP(w, r)
	})
}

// Level returns the session's authentication level. A pre-2FA session older
// than Pre2FAWindow counts as anonymous everywhere.
func (m *Manager) Level(ctx context.Context) Level {
	l := Level(m.scs.GetString(ctx, keyLevel))
	switch {
	case l == "":
		return Anonymous
	case l == Pre2FA && m.now().Unix() >= m.scs.GetInt64(ctx, keyPre2FA):
		return Anonymous
	}
	return l
}

// Role returns the session user's role.
func (m *Manager) Role(ctx context.Context) string { return m.scs.GetString(ctx, keyRole) }

// IdleExpiry is when the session ends if no request arrives: 5 minutes from
// now, but never past the 30-minute absolute deadline.
func (m *Manager) IdleExpiry(ctx context.Context) time.Time {
	idle := m.now().Add(IdleTimeout)
	if deadline := m.scs.Deadline(ctx); deadline.Before(idle) {
		return deadline
	}
	return idle
}

// AbsoluteExpiry is the session's 30-minute deadline.
func (m *Manager) AbsoluteExpiry(ctx context.Context) time.Time { return m.scs.Deadline(ctx) }

// UserID returns the signed-in user's ID, or "" for an anonymous session.
func (m *Manager) UserID(ctx context.Context) string {
	return m.scs.GetString(ctx, keyUserID)
}

// UserUUID returns the session's user ID, or uuid.Nil when there is none.
func (m *Manager) UserUUID(ctx context.Context) uuid.UUID {
	id, err := uuid.Parse(m.scs.GetString(ctx, keyUserID))
	if err != nil {
		return uuid.Nil
	}
	return id
}

// Value and SetValue store feature-owned strings in the session. Keys are
// namespaced, so they can never overwrite the identity, level or CSRF token.
func (m *Manager) Value(ctx context.Context, key string) string {
	return m.scs.GetString(ctx, "x:"+key)
}

// SetValue stores a feature-owned string; see Value.
func (m *Manager) SetValue(ctx context.Context, key, value string) {
	m.scs.Put(ctx, "x:"+key, value)
}

// CSRF requires every POST, PUT, PATCH and DELETE to carry an
// X-CSRF-Token header equal to the session's token.
func (m *Manager) CSRF(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
			want := m.scs.GetString(r.Context(), keyCSRF)
			got := r.Header.Get("X-CSRF-Token")
			if want == "" || !crypto.Equal([]byte(got), []byte(want)) {
				httpx.WriteError(w, r, httpx.ErrCSRFFailed)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// RequireLevel lets through only sessions at one of the given levels;
// anything else gets 401.
func (m *Manager) RequireLevel(levels ...Level) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			current := m.Level(r.Context())
			for _, l := range levels {
				if current == l {
					next.ServeHTTP(w, r)
					return
				}
			}
			httpx.WriteError(w, r, httpx.ErrUnauthenticated)
		})
	}
}

// RequireRole lets only the given roles through: 403 otherwise. It runs after
// RequireLevel, so the session is already authenticated.
func (m *Manager) RequireRole(roles ...string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			role := m.Role(r.Context())
			for _, want := range roles {
				if role == want {
					next.ServeHTTP(w, r)
					return
				}
			}
			httpx.WriteError(w, r, httpx.ErrForbidden)
		})
	}
}

// Token is the session's current token (its user_sessions key).
func (m *Manager) Token(ctx context.Context) string { return m.scs.Token(ctx) }

// Identity is who a session belongs to after a login step.
type Identity struct {
	UserID   uuid.UUID
	Role     string
	Level    Level
	DeviceID uuid.NullUUID // set at full login once the device cookie exists
}

// Login moves the session to a new authentication level. It always issues a
// new session ID (no session fixation) and a new CSRF token, and drops the
// feature values (Value) when the user changes. At Full, it also
// ends every other session of the user and records this one in user_sessions.
func (m *Manager) Login(ctx context.Context, id Identity, ip netip.Addr, userAgent string) error {
	if err := m.scs.RenewToken(ctx); err != nil {
		return err
	}
	if m.scs.GetString(ctx, keyUserID) != id.UserID.String() {
		// A different user (or none before) in this browser: nothing a feature
		// stored for the previous one (a pending re-enrolment, step-up
		// failures, a pending email change) may carry over.
		for _, k := range m.scs.Keys(ctx) {
			if strings.HasPrefix(k, "x:") {
				m.scs.Remove(ctx, k)
			}
		}
	}
	m.scs.Put(ctx, keyUserID, id.UserID.String())
	m.scs.Put(ctx, keyRole, id.Role)
	m.scs.Put(ctx, keyLevel, string(id.Level))
	m.scs.Put(ctx, keyCSRF, newCSRFToken())
	if id.DeviceID.Valid {
		m.scs.Put(ctx, keyDeviceID, id.DeviceID.UUID.String())
	}
	if id.Level == Pre2FA {
		m.scs.Put(ctx, keyPre2FA, m.now().Add(Pre2FAWindow).Unix())
	} else {
		m.scs.Remove(ctx, keyPre2FA)
	}
	if id.Level != Full {
		return nil
	}

	token := m.scs.Token(ctx) // the renewed token; scs writes its row after the handler
	if len(userAgent) > 256 {
		userAgent = userAgent[:256]
	}
	return db.WithTx(ctx, m.pool, func(q *store.Queries) error {
		if err := q.RevokeOtherSessions(ctx, store.RevokeOtherSessionsParams{UserID: id.UserID, KeepToken: token}); err != nil {
			return err
		}
		return q.InsertUserSession(ctx, store.InsertUserSessionParams{
			UserID:    id.UserID,
			Token:     token,
			DeviceID:  id.DeviceID,
			Ip:        ip,
			UserAgent: userAgent,
		})
	})
}

// Logout destroys the session: its row, its user_sessions mapping and the cookie.
func (m *Manager) Logout(ctx context.Context) error {
	if token := m.scs.Token(ctx); token != "" {
		if err := store.New(m.pool).DeleteUserSession(ctx, token); err != nil {
			return err
		}
	}
	return m.scs.Destroy(ctx)
}

func newCSRFToken() string {
	return base64.RawURLEncoding.EncodeToString(crypto.RandomBytes(32))
}
