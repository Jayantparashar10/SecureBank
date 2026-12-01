// Package kyc accepts identity-document uploads: type checked from the
// bytes, active PDF content refused, contents encrypted at rest, and the
// staff download served so a browser can never render or run it.
package kyc

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"securebank/internal/audit"
	"securebank/internal/platform/crypto"
	"securebank/internal/platform/db"
	"securebank/internal/platform/httpx"
	"securebank/internal/store"
)

const (
	MaxFileSize = 4 << 20              // 4 MB, also a CHECK on kyc_documents.size_bytes
	BodyLimit   = MaxFileSize + 64<<10 // the upload route's MaxBytesReader
	recordType  = "kyc_documents"      // with the document ID, the ciphertext's associated data
)

// DocTypes is the whitelist (CHECK on kyc_documents.doc_type).
var DocTypes = map[string]bool{"national_id": true, "passport": true, "driving_licence": true}

var (
	ErrTooLarge  = &httpx.Error{Status: http.StatusRequestEntityTooLarge, Code: "too_large", Message: "Files must be 4 MB or smaller."}
	errEmpty     = httpx.Validation(map[string]string{"file": "Choose a file to upload."})
	errFileType  = httpx.Validation(map[string]string{"file": "Upload a PDF, JPEG or PNG file."})
	errActivePDF = httpx.Validation(map[string]string{"file": "This PDF contains scripts, actions or embedded files. Upload a plain PDF or an image."})
	errSubmitted = &httpx.Error{Status: http.StatusConflict, Code: "conflict", Message: "Your document is already under review."}
	errCorrupted = errors.New("kyc: stored document does not match its SHA-256")
)

// signatures maps leading bytes to the only types accepted.
var signatures = []struct {
	magic []byte
	mime  string
}{
	{[]byte("%PDF-"), "application/pdf"},
	{[]byte{0xFF, 0xD8, 0xFF}, "image/jpeg"},
	{[]byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A}, "image/png"},
}

// Inspect returns the file's type, judged only from its bytes: the magic
// number and Go's content sniffer must agree. PDFs with scripts, launch
// actions or embedded files are refused.
func Inspect(data []byte) (string, error) {
	switch {
	case len(data) == 0:
		return "", errEmpty
	case len(data) > MaxFileSize:
		return "", ErrTooLarge
	}
	mime := ""
	for _, s := range signatures {
		if bytes.HasPrefix(data, s.magic) {
			mime = s.mime
			break
		}
	}
	if mime == "" || http.DetectContentType(data) != mime {
		return "", errFileType
	}
	if mime == "application/pdf" && activePDF(data) {
		return "", errActivePDF
	}
	return mime, nil
}

var activeNames = [][]byte{[]byte("/JavaScript"), []byte("/JS"), []byte("/Launch"), []byte("/EmbeddedFile")}

// activePDF looks for the names that run code or carry other files. PDF names
// may hide letters as #xx escapes (/J#61vaScript), so those are decoded first.
// Names inside compressed object streams are not seen; the download headers
// (attachment, sandbox, nosniff) are the backstop.
func activePDF(data []byte) bool {
	plain := decodeNameEscapes(data)
	for _, n := range activeNames {
		if bytes.Contains(plain, n) {
			return true
		}
	}
	return false
}

func decodeNameEscapes(data []byte) []byte {
	if !bytes.Contains(data, []byte("#")) {
		return data
	}
	out := make([]byte, 0, len(data))
	for i := 0; i < len(data); i++ {
		if data[i] == '#' && i+2 < len(data) {
			var b [1]byte
			if _, err := hex.Decode(b[:], data[i+1:i+3]); err == nil {
				out = append(out, b[0])
				i += 2
				continue
			}
		}
		out = append(out, data[i])
	}
	return out
}

// Service stores and serves documents.
type Service struct {
	pool     *pgxpool.Pool
	cipher   *crypto.Cipher
	auditKey []byte
}

// New takes the DATA_ENCRYPTION_KEY cipher and AUDIT_HMAC_KEY.
func New(pool *pgxpool.Pool, cipher *crypto.Cipher, auditKey []byte) *Service {
	return &Service{pool: pool, cipher: cipher, auditKey: auditKey}
}

// Submit stores the user's document encrypted and moves the user to
// pending_kyc, in one transaction with its audit entry.
func (s *Service) Submit(ctx context.Context, userID uuid.UUID, docType string, data []byte) error {
	mime, err := Inspect(data)
	if err != nil {
		return err
	}
	id := uuid.New()
	sum := sha256.Sum256(data)
	enc := s.cipher.Encrypt(data, recordType, id.String())

	e := audit.New(ctx, userID, "customer", audit.Account, "kyc_submitted")
	e.TargetType, e.TargetID = recordType, id.String()
	e.Details = map[string]string{"doc_type": docType, "mime": mime}
	return db.WithTx(ctx, s.pool, func(q *store.Queries) error {
		n, err := q.MarkKYCSubmitted(ctx, userID)
		if err != nil {
			return err
		}
		if n == 0 {
			return errSubmitted
		}
		if err := q.InsertKYCDocument(ctx, store.InsertKYCDocumentParams{
			ID: id, UserID: userID, DocType: docType, Mime: mime,
			SizeBytes: int32(len(data)), //nolint:gosec // at most MaxFileSize (Inspect)
			Sha256:    sum[:], ContentEnc: enc,
		}); err != nil {
			return err
		}
		return audit.Append(ctx, q, s.auditKey, e)
	})
}

// Document is a decrypted upload, for staff review.
type Document struct {
	ID   uuid.UUID
	Mime string
	Data []byte
}

// Document decrypts a document for a staff member, checks it against its
// stored SHA-256 and records the view in the audit log.
func (s *Service) Document(ctx context.Context, id, staffID uuid.UUID, staffRole string) (Document, error) {
	row, err := store.New(s.pool).GetKYCDocument(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return Document{}, httpx.ErrNotFound
	}
	if err != nil {
		return Document{}, err
	}
	data, err := s.cipher.Decrypt(row.ContentEnc, recordType, id.String())
	if err != nil {
		return Document{}, err
	}
	if sum := sha256.Sum256(data); !crypto.Equal(sum[:], row.Sha256) {
		return Document{}, errCorrupted
	}
	e := audit.New(ctx, staffID, staffRole, audit.Staff, "kyc_document_viewed")
	e.TargetType, e.TargetID = recordType, id.String()
	if err := db.WithTx(ctx, s.pool, func(q *store.Queries) error { return audit.Append(ctx, q, s.auditKey, e) }); err != nil {
		return Document{}, err
	}
	return Document{ID: id, Mime: row.Mime, Data: data}, nil
}
