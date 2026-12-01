package staff

import (
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"securebank/internal/platform/httpx"
	"securebank/internal/platform/pagination"
	"securebank/internal/platform/validate"
	"securebank/internal/session"
)

// Handler serves /api/staff/*.
type Handler struct {
	svc      *Service
	sessions *session.Manager
}

// NewHandler returns the staff console endpoints.
func NewHandler(svc *Service, sessions *session.Manager) *Handler {
	return &Handler{svc: svc, sessions: sessions}
}

// Routes mounts the console: support and managers review KYC, look up
// customers and raise requests; only managers decide requests.
func (h *Handler) Routes(r chi.Router) {
	r.Group(func(r chi.Router) {
		r.Use(h.sessions.RequireLevel(session.Full), h.sessions.RequireRole("support", "manager"))
		r.Get("/staff/summary", h.summary)
		r.Get("/staff/kyc", h.kycQueue)
		r.Get("/staff/kyc/{kyc_id}", h.kycDetail)
		r.Post("/staff/kyc/{kyc_id}/decision", h.kycDecision)
		r.Get("/staff/customers", h.lookUpCustomer)
		r.Post("/staff/requests", h.raise)
		r.Get("/staff/requests", h.requests)
	})
	r.Group(func(r chi.Router) {
		r.Use(h.sessions.RequireLevel(session.Full), h.sessions.RequireRole("manager"))
		r.Post("/staff/requests/{request_id}/approve", h.approve)
		r.Post("/staff/requests/{request_id}/reject", h.reject)
	})
}

func decode(w http.ResponseWriter, r *http.Request, dst any) bool {
	if err := httpx.DecodeJSON(r, dst); err != nil {
		httpx.WriteError(w, r, err)
		return false
	}
	if fields := validate.Struct(dst); fields != nil {
		httpx.WriteError(w, r, httpx.Validation(fields))
		return false
	}
	return true
}

func pathID(w http.ResponseWriter, r *http.Request, name string) (uuid.UUID, bool) {
	id, err := uuid.Parse(chi.URLParam(r, name))
	if err != nil {
		httpx.WriteError(w, r, httpx.ErrNotFound)
	}
	return id, err == nil
}

// statusParam reads ?status= from a whitelist (default: the first value).
func statusParam(w http.ResponseWriter, r *http.Request, allowed ...string) (string, bool) {
	v := r.URL.Query().Get("status")
	if v == "" {
		return allowed[0], true
	}
	for _, a := range allowed {
		if v == a {
			return v, true
		}
	}
	httpx.WriteError(w, r, httpx.Validation(map[string]string{"status": "This value is not allowed."}))
	return "", false
}

func listParams(w http.ResponseWriter, r *http.Request, statuses ...string) (status string, limit int, ok bool) {
	status, ok = statusParam(w, r, statuses...)
	if !ok {
		return "", 0, false
	}
	limit, err := pagination.Limit(r)
	if err != nil {
		httpx.WriteError(w, r, err)
		return "", 0, false
	}
	return status, limit, true
}

func rfc3339(t time.Time) string { return t.UTC().Format(time.RFC3339) }

func nextCursor(next string) *string {
	if next == "" {
		return nil
	}
	return &next
}

type customerJSON struct {
	CustomerID   string `json:"customer_id"`
	FullName     string `json:"full_name"`
	EmailMasked  string `json:"email_masked"`
	MobileMasked string `json:"mobile_masked"`
	JoinedAt     string `json:"joined_at"`
}

func customerOut(c Customer) customerJSON {
	return customerJSON{c.CustomerID, c.FullName, c.EmailMasked, c.MobileMasked, rfc3339(c.JoinedAt)}
}

// GET /api/staff/summary → 200 {pending_kyc, pending_requests, held_transfers}
// held_transfers is null for support (held transfers are the managers' queue).
func (h *Handler) summary(w http.ResponseWriter, r *http.Request) {
	s, err := h.svc.Summary(r.Context())
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	out := struct {
		PendingKYC      int64  `json:"pending_kyc"`
		PendingRequests int64  `json:"pending_requests"`
		HeldTransfers   *int64 `json:"held_transfers"`
	}{PendingKYC: s.PendingKYC, PendingRequests: s.PendingRequests}
	if h.sessions.Role(r.Context()) == "manager" {
		out.HeldTransfers = &s.HeldTransfers
	}
	httpx.WriteJSON(w, http.StatusOK, out)
}

// GET /api/staff/kyc?status=&cursor=&limit= → 200 {items, next_cursor}
func (h *Handler) kycQueue(w http.ResponseWriter, r *http.Request) {
	status, limit, ok := listParams(w, r, "pending", "approved", "rejected")
	if !ok {
		return
	}
	items, next, err := h.svc.KYCQueue(r.Context(), status, r.URL.Query().Get("cursor"), limit)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	type item struct {
		KYCID      uuid.UUID `json:"kyc_id"`
		CustomerID string    `json:"customer_id"`
		FullName   string    `json:"full_name"`
		DocType    string    `json:"doc_type"`
		UploadedAt string    `json:"uploaded_at"`
		Status     string    `json:"status"`
	}
	out := struct {
		Items      []item  `json:"items"`
		NextCursor *string `json:"next_cursor"`
	}{Items: make([]item, 0, len(items)), NextCursor: nextCursor(next)}
	for _, k := range items {
		out.Items = append(out.Items, item{k.ID, k.CustomerID, k.FullName, k.DocType, rfc3339(k.UploadedAt), k.Status})
	}
	httpx.WriteJSON(w, http.StatusOK, out)
}

// GET /api/staff/kyc/{kyc_id} → 200 {customer, doc_type, mime, size_bytes, sha256, status, uploaded_at}
func (h *Handler) kycDetail(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "kyc_id")
	if !ok {
		return
	}
	d, err := h.svc.KYCDocument(r.Context(), id)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	out := struct {
		Customer     customerJSON `json:"customer"`
		DocType      string       `json:"doc_type"`
		Mime         string       `json:"mime"`
		SizeBytes    int32        `json:"size_bytes"`
		SHA256       string       `json:"sha256"`
		Status       string       `json:"status"`
		RejectReason *string      `json:"reject_reason,omitempty"`
		UploadedAt   string       `json:"uploaded_at"`
	}{customerOut(d.Customer), d.DocType, d.Mime, d.SizeBytes, d.SHA256, d.Status, nil, rfc3339(d.UploadedAt)}
	if d.RejectReason != "" {
		out.RejectReason = &d.RejectReason
	}
	httpx.WriteJSON(w, http.StatusOK, out)
}

// POST /api/staff/kyc/{kyc_id}/decision {decision, reason?} → 200 {status, account_masked?}
func (h *Handler) kycDecision(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "kyc_id")
	if !ok {
		return
	}
	var req struct {
		Decision string `json:"decision" validate:"required,oneof=approve reject"`
		Reason   string `json:"reason" validate:"text"` // required for a rejection: checked by the service
	}
	if !decode(w, r, &req) {
		return
	}
	masked, err := h.svc.DecideKYC(r.Context(), id, req.Decision == "approve", req.Reason)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	out := struct {
		Status        string  `json:"status"`
		AccountMasked *string `json:"account_masked,omitempty"`
	}{Status: "rejected"}
	if req.Decision == "approve" {
		out.Status, out.AccountMasked = "approved", &masked
	}
	httpx.WriteJSON(w, http.StatusOK, out)
}

// GET /api/staff/customers?customer_id= (exact match) → 200 {customer, accounts, status, kyc_status}
func (h *Handler) lookUpCustomer(w http.ResponseWriter, r *http.Request) {
	q := struct {
		CustomerID string `validate:"required,customer_id"`
	}{r.URL.Query().Get("customer_id")}
	if fields := validate.Struct(q); fields != nil {
		httpx.WriteError(w, r, httpx.Validation(map[string]string{"customer_id": fields["customer_id"]}))
		return
	}
	v, err := h.svc.LookUpCustomer(r.Context(), q.CustomerID)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	type account struct {
		ID           uuid.UUID `json:"id"`
		Type         string    `json:"type"`
		MaskedNumber string    `json:"masked_number"`
		Handle       string    `json:"handle"`
		Balance      string    `json:"balance"`
		Status       string    `json:"status"`
	}
	out := struct {
		Customer  customerJSON `json:"customer"`
		Accounts  []account    `json:"accounts"`
		Status    string       `json:"status"`
		KYCStatus string       `json:"kyc_status"`
	}{customerOut(v.Customer), make([]account, 0, len(v.Accounts)), v.Status, v.KYCStatus}
	for _, a := range v.Accounts {
		out.Accounts = append(out.Accounts, account{a.ID, a.Type, a.MaskedNumber, a.Handle, a.Balance.String(), a.Status})
	}
	httpx.WriteJSON(w, http.StatusOK, out)
}

// POST /api/staff/requests {type, target_customer_id, account_id?, amount?, reason} → 201 {request_id, status}
func (h *Handler) raise(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Type             string `json:"type" validate:"required,oneof=freeze_account unfreeze_account cash_deposit reset_authenticator"`
		TargetCustomerID string `json:"target_customer_id" validate:"required,customer_id"`
		AccountID        string `json:"account_id" validate:"omitempty,uuid"`
		Amount           string `json:"amount" validate:"omitempty,amount"`
		Reason           string `json:"reason" validate:"required,max=500,text"`
	}
	if !decode(w, r, &req) {
		return
	}
	id, err := h.svc.Raise(r.Context(), NewRequest(req))
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusCreated, struct {
		RequestID uuid.UUID `json:"request_id"`
		Status    string    `json:"status"`
	}{id, "pending"})
}

// GET /api/staff/requests?status=&cursor=&limit= → 200 {items, next_cursor}
func (h *Handler) requests(w http.ResponseWriter, r *http.Request) {
	status, limit, ok := listParams(w, r, "pending", "approved", "rejected", "expired")
	if !ok {
		return
	}
	items, next, err := h.svc.Requests(r.Context(), status, r.URL.Query().Get("cursor"), limit)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	type item struct {
		RequestID        uuid.UUID `json:"request_id"`
		Type             string    `json:"type"`
		TargetCustomerID string    `json:"target_customer_id"`
		AccountMasked    *string   `json:"account_masked"`
		Amount           *string   `json:"amount"`
		Reason           string    `json:"reason"`
		Status           string    `json:"status"`
		MakerCustomerID  string    `json:"maker_customer_id"`
		CreatedAt        string    `json:"created_at"`
		ExpiresAt        string    `json:"expires_at"`
	}
	opt := func(s string) *string {
		if s == "" {
			return nil
		}
		return &s
	}
	out := struct {
		Items      []item  `json:"items"`
		NextCursor *string `json:"next_cursor"`
	}{Items: make([]item, 0, len(items)), NextCursor: nextCursor(next)}
	for _, q := range items {
		out.Items = append(out.Items, item{q.ID, q.Type, q.TargetCustomerID, opt(q.AccountMasked), opt(q.Amount), q.Reason, q.Status,
			q.MakerCustomerID, rfc3339(q.CreatedAt), rfc3339(q.ExpiresAt)})
	}
	httpx.WriteJSON(w, http.StatusOK, out)
}

// POST /api/staff/requests/{request_id}/approve {totp_code} → 200 {status: "approved"}
func (h *Handler) approve(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "request_id")
	if !ok {
		return
	}
	var req struct {
		TOTPCode string `json:"totp_code" validate:"required,otp6"`
	}
	if !decode(w, r, &req) {
		return
	}
	if err := h.svc.Approve(r.Context(), id, req.TOTPCode); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, struct {
		Status string `json:"status"`
	}{"approved"})
}

// POST /api/staff/requests/{request_id}/reject {reason} → 200 {status: "rejected"}
func (h *Handler) reject(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "request_id")
	if !ok {
		return
	}
	var req struct {
		Reason string `json:"reason" validate:"required,max=500,text"`
	}
	if !decode(w, r, &req) {
		return
	}
	if err := h.svc.Reject(r.Context(), id, req.Reason); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, struct {
		Status string `json:"status"`
	}{"rejected"})
}
