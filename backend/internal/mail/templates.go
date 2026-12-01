package mail

import (
	"bytes"
	"fmt"
	"html/template"
)

// Template names one of the emails the service sends.
type Template string

const (
	VerifyEmail    Template = "verify_email"
	NewDeviceLogin Template = "new_device_login"
	TransferOTP    Template = "transfer_otp"
	PayeeOTP       Template = "payee_otp"
	PasswordReset  Template = "password_reset"
	SettingsOTP    Template = "settings_otp"
	DebitAlert     Template = "debit_alert"
	CreditAlert    Template = "credit_alert"
	AccountLocked  Template = "account_locked"
	EmailChanged   Template = "email_changed"
	// RegistrationAttempt goes to an existing customer when someone signs up
	// with their email, so the sign-up form never reveals who has an account.
	RegistrationAttempt Template = "registration_attempt"
	// SecurityAlert reports any security setting change; Change says which.
	SecurityAlert Template = "security_alert"
	// The KYC decision.
	KYCApproved Template = "kyc_approved"
	KYCRejected Template = "kyc_rejected"
	// A transfer held for review; then one a manager rejected, or released but which then failed.
	TransferHeld     Template = "transfer_held"
	TransferRejected Template = "transfer_rejected"
	TransferFailed   Template = "transfer_failed"
)

// Subjects are fixed text, never user data, so nothing can be injected into
// the header. Bodies use html/template, which escapes every value (a name like
// <script> arrives as text).
type emailTemplate struct {
	subject string
	body    *template.Template
}

const codeNote = `<p>This code expires in 5 minutes. SecureBank will never ask you for it by phone, chat or email.</p>`
const notYou = `<p>If this wasn't you, sign in and change your password, or contact support.</p>`

var templates = map[Template]emailTemplate{
	VerifyEmail: tmpl("Your SecureBank verification code", `
<p>Hello {{.Name}},</p>
<p>Your verification code is <strong>{{.Code}}</strong>.</p>
<p>Your Customer ID is <strong>{{.CustomerID}}</strong>. You'll sign in with it, so keep it somewhere safe.</p>`+codeNote),

	NewDeviceLogin: tmpl("New sign-in to your SecureBank account", `
<p>Hello {{.Name}},</p>
<p>Your account was signed in to from a new device: {{.Device}}, IP address {{.IP}}, at {{.Time}}.</p>`+notYou),

	TransferOTP: tmpl("Confirm your SecureBank transfer", `
<p>Hello {{.Name}},</p>
<p>Use <strong>{{.Code}}</strong> to confirm sending ₹{{.Amount}} to {{.Payee}} (reference {{.Reference}}).</p>
<p>Only enter this code if you started this transfer.</p>`+codeNote),

	PayeeOTP: tmpl("Confirm your new SecureBank payee", `
<p>Hello {{.Name}},</p>
<p>Use <strong>{{.Code}}</strong> to confirm adding {{.Payee}} as a payee.</p>`+codeNote),

	PasswordReset: tmpl("Reset your SecureBank password", `
<p>Hello {{.Name}},</p>
<p>Your password reset code is <strong>{{.Code}}</strong>.</p>`+codeNote+notYou),

	SettingsOTP: tmpl("Your SecureBank security code", `
<p>Hello {{.Name}},</p>
<p>Use <strong>{{.Code}}</strong> to {{.Action}}.</p>`+codeNote+notYou),

	DebitAlert: tmpl("Money sent from your SecureBank account", `
<p>Hello {{.Name}},</p>
<p>₹{{.Amount}} was sent from account {{.Account}} (reference {{.Reference}}). Available balance: ₹{{.Balance}}.</p>`+notYou),

	CreditAlert: tmpl("Money received in your SecureBank account", `
<p>Hello {{.Name}},</p>
<p>₹{{.Amount}} was received in account {{.Account}} (reference {{.Reference}}). Available balance: ₹{{.Balance}}.</p>`),

	AccountLocked: tmpl("Your SecureBank sign-in is locked", `
<p>Hello {{.Name}},</p>
<p>After several wrong passwords, sign-in to your account is locked until {{.Until}}.</p>`+notYou),

	RegistrationAttempt: tmpl("Someone tried to open a SecureBank account with your email", `
<p>Hello {{.Name}},</p>
<p>Someone just tried to open a new SecureBank account using this email address. You already have an account, so no new account was created.</p>
<p>If this was you, sign in with your Customer ID instead. If it wasn't, you don't need to do anything.</p>`),

	SecurityAlert: tmpl("A security setting on your SecureBank account changed", `
<p>Hello {{.Name}},</p>
<p>{{.Change}} on {{.Time}}.</p>`+notYou),

	EmailChanged: tmpl("Your SecureBank email address was changed", `
<p>Hello {{.Name}},</p>
<p>The email address on your account was changed to {{.NewEmail}}.</p>`+notYou),

	KYCApproved: tmpl("Your SecureBank account is open", `
<p>Hello {{.Name}},</p>
<p>Your identity document was approved. Your savings account {{.Account}} is open, with a welcome credit of ₹10,000.00.</p>`),

	KYCRejected: tmpl("Your SecureBank identity document needs another look", `
<p>Hello {{.Name}},</p>
<p>We couldn't approve your identity document: {{.Reason}}</p>
<p>Sign in to upload a new one.</p>`),

	TransferHeld: tmpl("Your SecureBank transfer is being reviewed", `
<p>Hello {{.Name}},</p>
<p>Your transfer of ₹{{.Amount}} (reference {{.Reference}}) was held for a security review. No money has left your account; we'll email you when it is decided.</p>`+notYou),

	TransferRejected: tmpl("Your SecureBank transfer was not sent", `
<p>Hello {{.Name}},</p>
<p>Your transfer of ₹{{.Amount}} (reference {{.Reference}}) was held for a security review and was not sent. No money left your account.</p>`+notYou),

	TransferFailed: tmpl("Your SecureBank transfer could not be sent", `
<p>Hello {{.Name}},</p>
<p>Your transfer of ₹{{.Amount}} (reference {{.Reference}}) was approved after a security review, but it could not be sent: your balance, your account or the payee changed while it waited. No money left your account.</p>`),
}

func tmpl(subject, body string) emailTemplate {
	page := `<!doctype html><html><body style="font-family: sans-serif">` + body + `<p>SecureBank (a simulated bank, no real money)</p></body></html>`
	return emailTemplate{
		subject: subject,
		// missingkey=error: a forgotten field fails loudly instead of printing "<no value>".
		body: template.Must(template.New("").Option("missingkey=error").Parse(page)),
	}
}

func render(t Template, data map[string]string) (subject, body string, err error) {
	et, ok := templates[t]
	if !ok {
		return "", "", fmt.Errorf("mail: unknown template %q", t)
	}
	var buf bytes.Buffer
	if err := et.body.Execute(&buf, data); err != nil {
		return "", "", fmt.Errorf("mail: render %s: %w", t, err)
	}
	return et.subject, buf.String(), nil
}
