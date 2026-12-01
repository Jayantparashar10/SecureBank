package kyc

import (
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"securebank/internal/platform/httpx"
	"securebank/internal/session"
)

// Handler serves the upload and the staff download.
type Handler struct {
	svc      *Service
	sessions *session.Manager
}

// NewHandler returns the KYC endpoints.
func NewHandler(svc *Service, sessions *session.Manager) *Handler {
	return &Handler{svc: svc, sessions: sessions}
}

var (
	errBadForm     = &httpx.Error{Status: http.StatusBadRequest, Code: "bad_request", Message: "Send a multipart form with exactly the fields doc_type and file."}
	errBadDocType  = httpx.Validation(map[string]string{"doc_type": "Choose national_id, passport or driving_licence."})
	errBadFilename = httpx.Validation(map[string]string{"file": "The file name is not allowed. Rename the file and try again."})
)

// Upload is POST /api/onboarding/kyc (multipart: doc_type, file) → 202 {kyc_status: "pending"}.
// The form is read part by part, so nothing is ever spooled to disk.
func (h *Handler) Upload(w http.ResponseWriter, r *http.Request) {
	docType, data, err := readForm(r)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	if err := h.svc.Submit(r.Context(), h.sessions.UserUUID(r.Context()), docType, data); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusAccepted, struct {
		KYCStatus string `json:"kyc_status"`
	}{"pending"})
}

func readForm(r *http.Request) (docType string, data []byte, err error) {
	mr, err := r.MultipartReader() // also requires Content-Type: multipart/form-data
	if err != nil {
		return "", nil, errBadForm
	}
	seenType, seenFile := false, false
	for {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", nil, tooLargeOr(err, errBadForm)
		}
		switch {
		case part.FormName() == "doc_type" && !seenType:
			seenType = true
			raw, err := io.ReadAll(io.LimitReader(part, 64))
			if err != nil {
				return "", nil, tooLargeOr(err, errBadForm)
			}
			docType = string(raw)
		case part.FormName() == "file" && !seenFile:
			seenFile = true
			// The name is never stored or used; one that tries a path is refused as hostile.
			if !safeFilename(part.Header.Get("Content-Disposition")) {
				return "", nil, errBadFilename
			}
			data, err = io.ReadAll(io.LimitReader(part, MaxFileSize+1))
			if err != nil {
				return "", nil, tooLargeOr(err, errBadForm)
			}
			if len(data) > MaxFileSize {
				return "", nil, ErrTooLarge
			}
		default: // an unknown or repeated field
			return "", nil, errBadForm
		}
	}
	if !DocTypes[docType] {
		return "", nil, errBadDocType
	}
	if !seenFile {
		return "", nil, errEmpty
	}
	return docType, data, nil
}

func tooLargeOr(err error, other error) error {
	var mb *http.MaxBytesError
	if errors.As(err, &mb) {
		return ErrTooLarge
	}
	return other
}

// safeFilename reads the raw filename (Part.FileName would strip the path and
// hide the attempt) and refuses paths and control characters.
func safeFilename(disposition string) bool {
	_, params, err := mime.ParseMediaType(disposition)
	if err != nil {
		return false
	}
	name := params["filename"]
	if strings.ContainsAny(name, `/\`) || strings.Contains(name, "..") {
		return false
	}
	for _, c := range name {
		if c < 0x20 || c == 0x7F {
			return false
		}
	}
	return true
}

var extensions = map[string]string{"application/pdf": "pdf", "image/jpeg": "jpg", "image/png": "png"}

// Download is GET /api/staff/kyc/{kyc_id}/document (support, manager). The
// headers make sure a browser saves the file instead of rendering it, never
// guesses another type, runs nothing from it and keeps no copy.
func (h *Handler) Download(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "kyc_id"))
	if err != nil {
		httpx.WriteError(w, r, httpx.ErrNotFound)
		return
	}
	ctx := r.Context()
	doc, err := h.svc.Document(ctx, id, h.sessions.UserUUID(ctx), h.sessions.Role(ctx))
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	hd := w.Header()
	hd.Set("Content-Type", doc.Mime)
	hd.Set("Content-Disposition", `attachment; filename="kyc-`+doc.ID.String()+"."+extensions[doc.Mime]+`"`)
	hd.Set("X-Content-Type-Options", "nosniff")
	hd.Set("Content-Security-Policy", "sandbox; default-src 'none'; frame-ancestors 'none'") // keeps the API-wide policy too
	hd.Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(doc.Data)
}
