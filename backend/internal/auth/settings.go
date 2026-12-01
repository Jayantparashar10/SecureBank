package auth

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"

	"securebank/internal/accounts"
	"securebank/internal/audit"
	"securebank/internal/captcha"
	"securebank/internal/mail"
	"securebank/internal/otp"
	"securebank/internal/pin"
	"securebank/internal/platform/crypto"
	"securebank/internal/platform/db"
	"securebank/internal/platform/httpx"
	"securebank/internal/platform/pagination"
	"securebank/internal/platform/ratelimit"
	"securebank/internal/store"
)

// Account recovery and security settings. Every change is audited in
// the same transaction and followed by an alert email.

// Step-up: settings changes need a fresh authenticator code. Each code uses up
// its 30 s step, and 5 wrong codes end the session, so a stolen session cannot
// guess its way through.
const maxStepUpFailures = 5

const (
	keyStepUpFailures = "stepup_failures"
	keyPendingEmail   = "pending_email" // set by email/start, used by email/confirm
	keyResetChallenge = "reset_challenge"
	keyResetUser      = "reset_user" // empty for an unknown customer ID
	keyResetAttempts  = "reset_attempts"
)

var (
	errBadStepUp       = httpx.Validation(map[string]string{"totp_code": "That code is incorrect. Use the newest code from your app."})
	errBadCurrent      = httpx.Validation(map[string]string{"current_password": "Your current password is incorrect."})
	errStaffPurpose    = &httpx.Error{Status: http.StatusForbidden, Code: "forbidden", Message: "Staff accounts can only change their password here."}
	errSameEmail       = httpx.Validation(map[string]string{"new_email": "That is already your email address."})
	errEmailUnusable   = &httpx.Error{Status: http.StatusConflict, Code: "conflict", Message: "That email address can't be used. Choose another."}
	errNoEmailChange   = &httpx.Error{Status: http.StatusConflict, Code: "conflict", Message: "Start the email change first."}
	errResetBadCode    = httpx.Validation(map[string]string{"otp": "That code is incorrect or has expired."})
	errResetCodeLocked = &httpx.Error{Status: http.StatusLocked, Code: "locked", Message: "Too many wrong codes. Request a new code."}
)

// StepUp checks a fresh authenticator code from the signed-in user, for
// other packages' sensitive actions (staff approvals); failures count towards
// the same 5-per-session limit.
func (s *Service) StepUp(ctx context.Context, code string) error {
	return s.stepUp(ctx, s.sessions.UserUUID(ctx), code)
}

// stepUp checks an authenticator code for a settings change.
func (s *Service) stepUp(ctx context.Context, userID uuid.UUID, code string) error {
	err := s.authn.Check(ctx, userID, code)
	if !errors.Is(err, ErrCodeRejected) {
		if err == nil {
			s.sessions.SetValue(ctx, keyStepUpFailures, "0")
		}
		return err
	}
	n, _ := strconv.Atoi(s.sessions.Value(ctx, keyStepUpFailures))
	n++
	if n >= maxStepUpFailures {
		_ = s.sessions.Logout(ctx)
		return httpx.ErrUnauthenticated
	}
	s.sessions.SetValue(ctx, keyStepUpFailures, strconv.Itoa(n))
	return errBadStepUp
}

func (s *Service) currentUser(ctx context.Context) (store.User, error) {
	return store.New(s.pool).GetUserByID(ctx, s.sessions.UserUUID(ctx))
}

// event fills in who and where for an audit entry.
func (s *Service) event(ctx context.Context, u store.User, category, action string, details map[string]string) audit.Event {
	e := audit.New(ctx, u.ID, u.Role, category, action)
	e.TargetType, e.TargetID, e.Details = "user", u.ID.String(), details
	return e
}

// change runs fn and its audit entry in one transaction.
func (s *Service) change(ctx context.Context, e audit.Event, fn func(q *store.Queries) error) error {
	return db.WithTx(ctx, s.pool, func(q *store.Queries) error {
		if err := fn(q); err != nil {
			return err
		}
		return audit.Append(ctx, q, s.auditKey, e)
	})
}

// alert emails the user about a change. A failed alert does not undo the change.
func (s *Service) alert(ctx context.Context, u store.User, to, change string) {
	if err := s.mailer.Send(ctx, uuid.NullUUID{UUID: u.ID, Valid: true}, mail.SecurityAlert, to,
		map[string]string{"Name": u.FullName, "Change": change, "Time": istTime(time.Now())}); err != nil {
		slog.ErrorContext(ctx, "send security alert", "error", err.Error())
	}
}

func settingsBinding(p otp.Purpose, userID uuid.UUID) string {
	return string(p) + ":" + userID.String()
}

// ---- Forgot and reset password (public) ----

// ForgotPassword emails a reset code. The answer is the same 202 for unknown
// customer IDs, and the per-ID limit (3 an hour) applies to them too. The
// reset must happen in the same browser session, which counts wrong codes,
// so an unknown ID also "locks" at the 3rd guess.
func (s *Service) ForgotPassword(ctx context.Context, customerID, captchaToken string, c Client) (uuid.UUID, error) {
	if err := s.captcha.Verify(ctx, captchaToken, c.IP); err != nil {
		if !errors.Is(err, captcha.ErrRejected) {
			slog.WarnContext(ctx, "captcha check could not run", "error", err.Error())
		}
		return uuid.Nil, errCaptcha
	}
	if err := s.limiter.Allow(ctx, ratelimit.ForgotPassword, customerID); err != nil {
		return uuid.Nil, err
	}
	challenge, userID := uuid.New(), ""
	u, err := store.New(s.pool).GetUserByCustomerID(ctx, customerID)
	switch {
	case err == nil && u.Status != "closed":
		ch, err := s.otp.Issue(ctx, otp.Recipient{UserID: u.ID, Email: u.Email, Name: u.FullName},
			otp.ResetPassword, settingsBinding(otp.ResetPassword, u.ID), nil)
		var he *httpx.Error
		switch {
		case err == nil:
			challenge, userID = ch.ID, u.ID.String()
		case errors.Is(err, otp.ErrNotSent):
			// Answered as if sent: an unknown ID never fails here either. The user asks again.
			slog.ErrorContext(ctx, "send password reset code", "error", err.Error())
			challenge, userID = ch.ID, u.ID.String()
		case errors.As(err, &he) && he.Status == http.StatusTooManyRequests:
			// Not shown: an unknown ID never gets a 429 here either. No new code was sent.
		default:
			return uuid.Nil, err
		}
	case err != nil && !errors.Is(err, pgx.ErrNoRows):
		return uuid.Nil, err
	}
	s.sessions.SetValue(ctx, keyResetChallenge, challenge.String())
	s.sessions.SetValue(ctx, keyResetUser, userID)
	s.sessions.SetValue(ctx, keyResetAttempts, "0")
	return challenge, nil
}

// ResetPassword sets a new password with the emailed code, ends every
// session of the user and sends an alert. The authenticator is still needed
// at the next sign-in.
func (s *Service) ResetPassword(ctx context.Context, challengeID uuid.UUID, code, newPassword string) error {
	// Checks that do not depend on the account run first, the same for every ID.
	if n := len([]rune(newPassword)); n < 10 || n > 128 {
		return httpx.Validation(map[string]string{"new_password": "Use 10 to 128 characters."}) //nolint:gosec // G101: a field name and message, not a credential
	}
	if breached, err := s.breach.Breached(ctx, newPassword); err != nil {
		slog.WarnContext(ctx, "breached-password check unavailable; password accepted", "error", err.Error())
	} else if breached {
		return httpx.Validation(map[string]string{"new_password": "This password has appeared in a data breach. Choose a different one."})
	}

	attempts, _ := strconv.Atoi(s.sessions.Value(ctx, keyResetAttempts))
	if attempts >= 3 {
		return errResetCodeLocked
	}
	stored := s.sessions.Value(ctx, keyResetChallenge)
	userID, err := uuid.Parse(s.sessions.Value(ctx, keyResetUser))
	if stored != challengeID.String() || err != nil { // no reset in this session, another challenge, or an unknown ID
		attempts++
		s.sessions.SetValue(ctx, keyResetAttempts, strconv.Itoa(attempts))
		if attempts >= 3 {
			return errResetCodeLocked
		}
		return errResetBadCode
	}
	if err := s.otp.Verify(ctx, challengeID, userID, otp.ResetPassword, settingsBinding(otp.ResetPassword, userID), code); err != nil {
		attempts++
		s.sessions.SetValue(ctx, keyResetAttempts, strconv.Itoa(attempts))
		if errors.Is(err, otp.ErrLocked) || (errors.Is(err, otp.ErrInvalid) && attempts >= 3) {
			return errResetCodeLocked
		}
		if errors.Is(err, otp.ErrInvalid) {
			return errResetBadCode
		}
		return err
	}

	u, err := store.New(s.pool).GetUserByID(ctx, userID)
	if err != nil {
		return err
	}
	if fields := newPasswordProblems(newPassword, u); fields != nil {
		return httpx.Validation(fields) // the code is used; the user requests a new one
	}
	hash, err := crypto.HashPassword(newPassword)
	if err != nil {
		return err
	}
	err = s.change(ctx, s.event(ctx, u, audit.Account, "password_reset", nil), func(q *store.Queries) error {
		if err := q.UpdatePassword(ctx, store.UpdatePasswordParams{ID: u.ID, PasswordHash: hash}); err != nil {
			return err
		}
		return q.RevokeAllSessions(ctx, u.ID)
	})
	if err != nil {
		return err
	}
	s.sessions.SetValue(ctx, keyResetChallenge, "")
	s.alert(ctx, u, u.Email, "Your password was reset and every signed-in session was ended")
	return nil
}

// newPasswordProblems applies the password policy for a known account.
func newPasswordProblems(pw string, u store.User) map[string]string {
	if f := passwordProblems(pw, u.Email); f != nil {
		return map[string]string{"new_password": f["password"]}
	}
	if strings.Contains(strings.ToUpper(pw), u.CustomerID) {
		return map[string]string{"new_password": "Don't include your Customer ID in your password."}
	}
	return nil
}

// ---- Signed-in settings ----

// RequestSettingsOTP emails a code for a settings change. Staff may only
// change their password. For the PIN, the code's purpose
// follows the PIN's lock state, whichever of the two was asked for.
func (s *Service) RequestSettingsOTP(ctx context.Context, purpose otp.Purpose) (uuid.UUID, error) {
	u, err := s.currentUser(ctx)
	if err != nil {
		return uuid.Nil, err
	}
	if u.Role != "customer" && purpose != otp.ChangePassword {
		return uuid.Nil, errStaffPurpose
	}
	if purpose == otp.ChangePIN || purpose == otp.PINReset {
		// The client can't see whether the PIN is locked; ChangePIN needs a
		// pin_reset code if it is, else change_pin. Either request gets the right one.
		locked, err := s.pins.Locked(ctx, u.ID)
		if err != nil {
			return uuid.Nil, err
		}
		purpose = otp.ChangePIN
		if locked {
			purpose = otp.PINReset
		}
	}
	ch, err := s.otp.Issue(ctx, otp.Recipient{UserID: u.ID, Email: u.Email, Name: u.FullName}, purpose, settingsBinding(purpose, u.ID), nil)
	return ch.ID, err
}

// ChangePasswordInput is a validated change-password form.
type ChangePasswordInput struct {
	CurrentPassword, TOTPCode, OTP, NewPassword string
	ChallengeID                                 uuid.UUID
}

// ChangePassword needs the current password, an authenticator code and an
// email code. Every other session of the user ends.
func (s *Service) ChangePassword(ctx context.Context, in ChangePasswordInput) error {
	u, err := s.currentUser(ctx)
	if err != nil {
		return err
	}
	if fields := newPasswordProblems(in.NewPassword, u); fields != nil {
		return httpx.Validation(fields)
	}
	if breached, err := s.breach.Breached(ctx, in.NewPassword); err != nil {
		slog.WarnContext(ctx, "breached-password check unavailable; password accepted", "error", err.Error())
	} else if breached {
		return httpx.Validation(map[string]string{"new_password": "This password has appeared in a data breach. Choose a different one."})
	}
	// The authenticator first: each try uses up a 30 s step, which also slows
	// guessing of the current password.
	if err := s.stepUp(ctx, u.ID, in.TOTPCode); err != nil {
		return err
	}
	if ok, err := crypto.VerifyPassword(in.CurrentPassword, u.PasswordHash); err != nil {
		return err
	} else if !ok {
		return errBadCurrent
	}
	if err := s.otp.Verify(ctx, in.ChallengeID, u.ID, otp.ChangePassword, settingsBinding(otp.ChangePassword, u.ID), in.OTP); err != nil {
		return otpError(err)
	}
	hash, err := crypto.HashPassword(in.NewPassword)
	if err != nil {
		return err
	}
	keep := s.sessions.Token(ctx)
	err = s.change(ctx, s.event(ctx, u, audit.Account, "password_changed", nil), func(q *store.Queries) error {
		if err := q.UpdatePassword(ctx, store.UpdatePasswordParams{ID: u.ID, PasswordHash: hash}); err != nil {
			return err
		}
		return q.RevokeOtherSessions(ctx, store.RevokeOtherSessionsParams{UserID: u.ID, KeepToken: keep})
	})
	if err != nil {
		return err
	}
	s.alert(ctx, u, u.Email, "Your password was changed and your other sessions were ended")
	return nil
}

// ChangePIN sets a new PIN with an authenticator code and an email code. A
// locked PIN needs a pin_reset code and is unlocked; otherwise change_pin.
func (s *Service) ChangePIN(ctx context.Context, totpCode string, challengeID uuid.UUID, code, newPIN string) error {
	u, err := s.currentUser(ctx)
	if err != nil {
		return err
	}
	if pin.Weak(newPIN, u.Mobile) {
		return httpx.Validation(map[string]string{"new_pin": "This PIN is too easy to guess. Avoid repeated or sequential digits and your mobile number."})
	}
	locked, err := s.pins.Locked(ctx, u.ID)
	if err != nil {
		return err
	}
	purpose, action := otp.ChangePIN, "pin_changed"
	if locked {
		purpose, action = otp.PINReset, "pin_reset"
	}
	if err := s.stepUp(ctx, u.ID, totpCode); err != nil {
		return err
	}
	if err := s.otp.Verify(ctx, challengeID, u.ID, purpose, settingsBinding(purpose, u.ID), code); err != nil {
		return otpError(err)
	}
	hash, err := s.pins.Hash(newPIN)
	if err != nil {
		return err
	}
	err = s.change(ctx, s.event(ctx, u, audit.Account, action, nil), func(q *store.Queries) error {
		n, err := q.ReplacePIN(ctx, store.ReplacePINParams{UserID: u.ID, PinHash: hash})
		if err == nil && n == 0 {
			return pin.ErrNotSet
		}
		return err
	})
	if err != nil {
		return err
	}
	s.alert(ctx, u, u.Email, "Your Transaction PIN was changed")
	return nil
}

// EmailChallenges are the two codes an email change needs.
type EmailChallenges struct{ Old, New uuid.UUID }

func emailBinding(newEmail string) string { return "email:" + strings.ToLower(newEmail) }

// StartEmailChange sends one code to the current address and one to the new
// one. Whether the new address is taken is only checked at confirm, after
// both inboxes have answered, so this step cannot be used to probe addresses.
func (s *Service) StartEmailChange(ctx context.Context, newEmail, totpCode string) (EmailChallenges, error) {
	u, err := s.currentUser(ctx)
	if err != nil {
		return EmailChallenges{}, err
	}
	if strings.EqualFold(newEmail, u.Email) {
		return EmailChallenges{}, errSameEmail
	}
	if err := s.stepUp(ctx, u.ID, totpCode); err != nil {
		return EmailChallenges{}, err
	}
	old, err := s.otp.Issue(ctx, otp.Recipient{UserID: u.ID, Email: u.Email, Name: u.FullName}, otp.ChangeEmailOld, emailBinding(newEmail), nil)
	if err != nil {
		return EmailChallenges{}, err
	}
	next, err := s.otp.Issue(ctx, otp.Recipient{UserID: u.ID, Email: newEmail, Name: u.FullName}, otp.ChangeEmailNew, emailBinding(newEmail), nil)
	if err != nil {
		return EmailChallenges{}, err
	}
	s.sessions.SetValue(ctx, keyPendingEmail, newEmail)
	return EmailChallenges{Old: old.ID, New: next.ID}, nil
}

// ConfirmEmailChange checks both codes, changes the address and alerts the old one.
func (s *Service) ConfirmEmailChange(ctx context.Context, oldCh uuid.UUID, oldCode string, newCh uuid.UUID, newCode string) error {
	newEmail := s.sessions.Value(ctx, keyPendingEmail)
	if newEmail == "" {
		return errNoEmailChange
	}
	u, err := s.currentUser(ctx)
	if err != nil {
		return err
	}
	if err := s.otp.Verify(ctx, oldCh, u.ID, otp.ChangeEmailOld, emailBinding(newEmail), oldCode); err != nil {
		return otpError(err)
	}
	if err := s.otp.Verify(ctx, newCh, u.ID, otp.ChangeEmailNew, emailBinding(newEmail), newCode); err != nil {
		return otpError(err)
	}
	err = s.change(ctx, s.event(ctx, u, audit.Account, "email_changed", nil), func(q *store.Queries) error {
		return q.UpdateEmail(ctx, store.UpdateEmailParams{ID: u.ID, Email: newEmail})
	})
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return errEmailUnusable
	}
	if err != nil {
		return err
	}
	s.sessions.SetValue(ctx, keyPendingEmail, "")
	if err := s.mailer.Send(ctx, uuid.NullUUID{UUID: u.ID, Valid: true}, mail.EmailChanged, u.Email,
		map[string]string{"Name": u.FullName, "NewEmail": newEmail}); err != nil {
		slog.ErrorContext(ctx, "send email-changed alert", "error", err.Error())
	}
	return nil
}

// RegenerateRecoveryCodes replaces all recovery codes (authenticator code required).
func (s *Service) RegenerateRecoveryCodes(ctx context.Context, totpCode string) ([]string, error) {
	u, err := s.currentUser(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.stepUp(ctx, u.ID, totpCode); err != nil {
		return nil, err
	}
	codes := make([]string, recoveryCodeCount)
	err = s.change(ctx, s.event(ctx, u, audit.Account, "recovery_codes_regenerated", nil), func(q *store.Queries) error {
		return s.authn.replaceRecoveryCodes(ctx, q, u.ID, codes)
	})
	if err != nil {
		return nil, err
	}
	s.alert(ctx, u, u.Email, "New recovery codes were created and the old ones stopped working")
	return codes, nil
}

// SessionInfo is one signed-in session in the settings list.
type SessionInfo struct {
	ID                  uuid.UUID
	DeviceLabel, IP     string
	CreatedAt, LastSeen time.Time
	Current             bool
}

// ListSessions lists the user's tracked (fully signed-in) sessions.
func (s *Service) ListSessions(ctx context.Context) ([]SessionInfo, error) {
	rows, err := store.New(s.pool).ListUserSessions(ctx, s.sessions.UserUUID(ctx))
	if err != nil {
		return nil, err
	}
	current := s.sessions.Token(ctx)
	out := make([]SessionInfo, 0, len(rows))
	for _, r := range rows {
		label := r.DeviceLabel.String
		if !r.DeviceLabel.Valid {
			label = deviceLabel(r.UserAgent)
		}
		out = append(out, SessionInfo{ID: r.ID, DeviceLabel: label, IP: r.Ip.String(), CreatedAt: r.CreatedAt.Time,
			LastSeen: r.LastSeenAt.Time, Current: crypto.Equal([]byte(r.Token), []byte(current))})
	}
	return out, nil
}

// RevokeSession ends one of the user's sessions; another user's ID is a 404.
func (s *Service) RevokeSession(ctx context.Context, id uuid.UUID) error {
	u, err := s.currentUser(ctx)
	if err != nil {
		return err
	}
	var token string
	err = s.change(ctx, s.event(ctx, u, audit.Security, "session_revoked", map[string]string{"session_id": id.String()}), func(q *store.Queries) error {
		token, err = q.RevokeUserSession(ctx, store.RevokeUserSessionParams{ID: id, UserID: u.ID})
		if errors.Is(err, pgx.ErrNoRows) {
			return httpx.ErrNotFound
		}
		return err
	})
	if err != nil {
		return err
	}
	if token == s.sessions.Token(ctx) {
		_ = s.sessions.Logout(ctx) // otherwise scs would save this session again after the handler
	}
	s.alert(ctx, u, u.Email, "A signed-in session was ended from your security settings")
	return nil
}

// DeviceInfo is one remembered device.
type DeviceInfo struct {
	ID                  uuid.UUID
	Label               string
	FirstSeen, LastSeen time.Time
}

// Profile is the signed-in user's own details, with the email and mobile
// masked (the settings page shows which address the codes go to).
type Profile struct {
	CustomerID, FullName, EmailMasked, MobileMasked string
	CreatedAt                                       time.Time
}

func (s *Service) Profile(ctx context.Context) (Profile, error) {
	u, err := s.currentUser(ctx)
	if err != nil {
		return Profile{}, err
	}
	return Profile{u.CustomerID, u.FullName, accounts.MaskEmail(u.Email), accounts.MaskMobile(u.Mobile), u.CreatedAt.Time}, nil
}

// ListDevices lists the user's remembered devices.
func (s *Service) ListDevices(ctx context.Context) ([]DeviceInfo, error) {
	rows, err := store.New(s.pool).ListDevices(ctx, s.sessions.UserUUID(ctx))
	if err != nil {
		return nil, err
	}
	out := make([]DeviceInfo, 0, len(rows))
	for _, r := range rows {
		out = append(out, DeviceInfo{ID: r.ID, Label: r.Label, FirstSeen: r.CreatedAt.Time, LastSeen: r.LastSeenAt.Time})
	}
	return out, nil
}

// RevokeDevice forgets a device: its next sign-in counts as new again.
func (s *Service) RevokeDevice(ctx context.Context, id uuid.UUID) error {
	u, err := s.currentUser(ctx)
	if err != nil {
		return err
	}
	err = s.change(ctx, s.event(ctx, u, audit.Security, "device_revoked", map[string]string{"device_id": id.String()}), func(q *store.Queries) error {
		n, err := q.RevokeDevice(ctx, store.RevokeDeviceParams{ID: id, UserID: u.ID})
		if err == nil && n == 0 {
			return httpx.ErrNotFound
		}
		return err
	})
	if err != nil {
		return err
	}
	s.alert(ctx, u, u.Email, "A device was removed from your account")
	return nil
}

// LoginEntry is one row of the login history.
type LoginEntry struct {
	At                       time.Time
	IP, DeviceLabel, Outcome string
}

const historyPage = 20

// LoginHistory returns the user's sign-in attempts, newest first, and the
// cursor for the next page ("" when there is none).
func (s *Service) LoginHistory(ctx context.Context, cursor string, limit int) ([]LoginEntry, string, error) {
	if limit <= 0 {
		limit = historyPage
	}
	beforeAt, beforeID := time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC), uuid.Max
	if at, id, ok, err := pagination.Decode(cursor); err != nil {
		return nil, "", err
	} else if ok {
		beforeAt, beforeID = at, id
	}
	rows, err := store.New(s.pool).LoginHistory(ctx, store.LoginHistoryParams{
		UserID:   uuid.NullUUID{UUID: s.sessions.UserUUID(ctx), Valid: true},
		BeforeAt: pgtype.Timestamptz{Time: beforeAt, Valid: true}, BeforeID: beforeID,
		MaxRows: int32(limit + 1), //nolint:gosec // limit is validated to 1..50
	})
	if err != nil {
		return nil, "", err
	}
	next := ""
	if len(rows) > limit {
		last := rows[limit-1]
		next = pagination.Encode(last.CreatedAt.Time, last.ID)
		rows = rows[:limit]
	}
	out := make([]LoginEntry, 0, len(rows))
	for _, r := range rows {
		out = append(out, LoginEntry{At: r.CreatedAt.Time, IP: r.Ip.String(), DeviceLabel: deviceLabel(r.UserAgent), Outcome: r.Outcome})
	}
	return out, next, nil
}

// Freeze lets a customer freeze their own account: the user and their
// accounts become frozen and every session ends. Only staff can unfreeze.
func (s *Service) Freeze(ctx context.Context, totpCode string) error {
	u, err := s.currentUser(ctx)
	if err != nil {
		return err
	}
	if err := s.stepUp(ctx, u.ID, totpCode); err != nil {
		return err
	}
	err = s.change(ctx, s.event(ctx, u, audit.Account, "self_freeze", nil), func(q *store.Queries) error {
		if err := q.FreezeUser(ctx, u.ID); err != nil {
			return err
		}
		if err := q.FreezeUserAccounts(ctx, uuid.NullUUID{UUID: u.ID, Valid: true}); err != nil {
			return err
		}
		return q.RevokeAllSessions(ctx, u.ID)
	})
	if err != nil {
		return err
	}
	_ = s.sessions.Logout(ctx)
	s.alert(ctx, u, u.Email, "You froze your account. Contact support to unfreeze it")
	return nil
}
