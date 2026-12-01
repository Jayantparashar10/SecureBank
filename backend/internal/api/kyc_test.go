package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"

	"securebank/internal/kyc"
)

const samplePDF = "%PDF-1.4\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n2 0 obj << /Type /Pages /Kids [] /Count 0 >> endobj\ntrailer << /Root 1 0 R >>\n%%EOF\n"

var exe = append([]byte("MZ\x90\x00\x03\x00\x00\x00\x04\x00"), bytes.Repeat([]byte{0}, 200)...)

type part struct {
	name, filename string
	data           []byte
}

// multipartBody builds a form; parts with a filename are file parts.
func multipartBody(t *testing.T, parts ...part) (io.Reader, string) {
	var b bytes.Buffer
	w := multipart.NewWriter(&b)
	for _, p := range parts {
		h := textproto.MIMEHeader{}
		if p.filename != "" {
			h.Set("Content-Disposition", fmt.Sprintf(`form-data; name="%s"; filename="%s"`, p.name, p.filename))
			h.Set("Content-Type", "application/pdf") // the client's claim, ignored by the server
		} else {
			h.Set("Content-Disposition", fmt.Sprintf(`form-data; name="%s"`, p.name))
		}
		pw, err := w.CreatePart(h)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = pw.Write(p.data)
	}
	_ = w.Close()
	return &b, w.FormDataContentType()
}

func (c *client) upload(filename string, data []byte) int {
	c.t.Helper()
	body, ct := multipartBody(c.t, part{"doc_type", "", []byte("passport")}, part{"file", filename, data})
	return c.do(http.MethodPost, "/api/onboarding/kyc", ct, body).Code
}

// atKYCStep signs in a customer whose next onboarding step is the upload.
func (a *testAPI) atKYCStep(t *testing.T) (*client, user) {
	u := a.newUser(t, "customer", "onboarding", true)
	c := a.client(t)
	c.signIn(u) // an onboarding user's authenticator leads back to onboarding
	return c, u
}

func (a *testAPI) kycState(t *testing.T, u user) (status string, docs int) {
	_ = a.pool.QueryRow(context.Background(), "SELECT status, (SELECT count(*) FROM kyc_documents WHERE user_id = $1) FROM users WHERE id = $1", u.id).Scan(&status, &docs)
	return
}

// These are all rejected.
func TestHostileUploadsAreRejected(t *testing.T) {
	a := newTestAPI(t)
	c, u := a.atKYCStep(t)
	for _, tc := range []struct {
		filename string
		data     []byte
		want     int
	}{
		{"shell.php", []byte("<?php system($_GET['c']); ?>"), http.StatusUnprocessableEntity},
		{"virus.exe", exe, http.StatusUnprocessableEntity},
		{"document.exe.pdf", exe, http.StatusUnprocessableEntity},
		{"../../x.pdf", []byte(samplePDF), http.StatusUnprocessableEntity}, // even with real PDF bytes
		{`..\..\x.pdf`, []byte(samplePDF), http.StatusUnprocessableEntity},
		{"invoice.pdf", exe, http.StatusUnprocessableEntity}, // an EXE renamed to .pdf
		{"big.pdf", append([]byte(samplePDF), make([]byte, 5<<20)...), http.StatusRequestEntityTooLarge},
		{"just-over.pdf", append([]byte(samplePDF), make([]byte, kyc.MaxFileSize)...), http.StatusRequestEntityTooLarge},
		{"script.pdf", []byte("%PDF-1.4\n1 0 obj << /OpenAction << /S /JavaScript /JS (app.alert(1)) >> >> endobj\n%%EOF"), http.StatusUnprocessableEntity},
	} {
		if got := c.upload(tc.filename, tc.data); got != tc.want {
			t.Errorf("%s = %d, want %d", tc.filename, got, tc.want)
		}
	}
	if status, docs := a.kycState(t, u); status != "onboarding" || docs != 0 {
		t.Fatalf("after rejected uploads: status %q, %d documents; want onboarding and none", status, docs)
	}
}

func TestMalformedFormsAreRejected(t *testing.T) {
	a := newTestAPI(t)
	c, _ := a.atKYCStep(t)
	send := func(parts ...part) int {
		body, ct := multipartBody(t, parts...)
		return c.do(http.MethodPost, "/api/onboarding/kyc", ct, body).Code
	}
	doc, file := part{"doc_type", "", []byte("passport")}, part{"file", "id.pdf", []byte(samplePDF)}
	cases := map[string]struct {
		got, want int
	}{
		"JSON instead of multipart": {c.json(http.MethodPost, "/api/onboarding/kyc", `{"doc_type":"passport"}`).Code, 400},
		"unknown field":             {send(doc, file, part{"status", "", []byte("approved")}), 400},
		"two files":                 {send(doc, file, file), 400},
		"doc type not whitelisted":  {send(part{"doc_type", "", []byte("utility_bill")}, file), 422},
		"no file":                   {send(doc), 422},
		"empty file":                {send(doc, part{"file", "id.pdf", nil}), 422},
	}
	for name, tc := range cases {
		if tc.got != tc.want {
			t.Errorf("%s = %d, want %d", name, tc.got, tc.want)
		}
	}
	csrfLess := *c
	csrfLess.csrf = ""
	if got := csrfLess.upload("id.pdf", []byte(samplePDF)); got != http.StatusForbidden {
		t.Errorf("upload without the CSRF token = %d, want 403", got)
	}
}

// A downloaded document's SHA-256 matches the upload.
func TestUploadIsEncryptedAndDownloadMatches(t *testing.T) {
	a := newTestAPI(t)
	c, u := a.atKYCStep(t)
	data := []byte(samplePDF)
	if got := c.upload("my-id.pdf", data); got != http.StatusAccepted {
		t.Fatalf("upload = %d", got)
	}
	ctx := context.Background()
	var id uuid.UUID
	var enc []byte
	var stored []byte
	if err := a.pool.QueryRow(ctx, "SELECT id, content_enc, sha256 FROM kyc_documents WHERE user_id = $1", u.id).Scan(&id, &enc, &stored); err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256(data)
	if !bytes.HasPrefix(enc, []byte("v1:")) || bytes.Contains(enc, []byte("/Catalog")) || !bytes.Equal(stored, want[:]) {
		t.Fatal("document not stored encrypted with its SHA-256")
	}
	if status, _ := a.kycState(t, u); status != "pending_kyc" {
		t.Fatalf("user status %q, want pending_kyc", status)
	}
	var st struct {
		KYCStatus string `json:"kyc_status"`
	}
	rec := c.do(http.MethodGet, "/api/onboarding/status", "", nil)
	_ = json.Unmarshal(rec.Body.Bytes(), &st)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"step":"kyc_pending"`) || st.KYCStatus != "pending" {
		t.Fatalf("status = %d %s", rec.Code, rec.Body.String())
	}
	if got := c.upload("again.pdf", data); got != http.StatusConflict {
		t.Fatalf("second upload = %d, want 409", got)
	}

	staff := a.client(t)
	staff.signIn(a.newUser(t, "support", "active", false))
	rec = staff.do(http.MethodGet, "/api/staff/kyc/"+id.String()+"/document", "", nil)
	got := sha256.Sum256(rec.Body.Bytes())
	if rec.Code != http.StatusOK || got != want {
		t.Fatalf("download = %d, SHA-256 match %v", rec.Code, got == want)
	}
	for k, v := range map[string]string{
		"Content-Type":            "application/pdf",
		"Content-Disposition":     `attachment; filename="kyc-` + id.String() + `.pdf"`,
		"X-Content-Type-Options":  "nosniff",
		"Content-Security-Policy": "sandbox; default-src 'none'; frame-ancestors 'none'",
		"Cache-Control":           "no-store",
	} {
		if rec.Header().Get(k) != v {
			t.Errorf("%s = %q, want %q", k, rec.Header().Get(k), v)
		}
	}
	var views int
	_ = a.pool.QueryRow(ctx, "SELECT count(*) FROM audit_log WHERE action = 'kyc_document_viewed' AND target_id = $1", id.String()).Scan(&views)
	if views != 1 {
		t.Fatalf("%d audited views, want 1", views)
	}
}

func TestOnlySupportAndManagersDownload(t *testing.T) {
	a := newTestAPI(t)
	c, u := a.atKYCStep(t)
	c.upload("id.pdf", []byte(samplePDF))
	var id uuid.UUID
	_ = a.pool.QueryRow(context.Background(), "SELECT id FROM kyc_documents WHERE user_id = $1", u.id).Scan(&id)
	path := "/api/staff/kyc/" + id.String() + "/document"

	for role, want := range map[string]int{"manager": 200, "auditor": 403, "customer": 403} {
		s := a.client(t)
		s.signIn(a.newUser(t, role, "active", role == "customer"))
		if rec := s.do(http.MethodGet, path, "", nil); rec.Code != want {
			t.Errorf("%s download = %d, want %d", role, rec.Code, want)
		}
	}
	if rec := c.do(http.MethodGet, path, "", nil); rec.Code != http.StatusUnauthorized {
		t.Errorf("the uploader (onboarding session) = %d, want 401", rec.Code)
	}
	staff := a.client(t)
	staff.signIn(a.newUser(t, "support", "active", false))
	for _, p := range []string{"/api/staff/kyc/" + uuid.NewString() + "/document", "/api/staff/kyc/not-a-uuid/document"} {
		if rec := staff.do(http.MethodGet, p, "", nil); rec.Code != http.StatusNotFound {
			t.Errorf("%s = %d, want 404", p, rec.Code)
		}
	}
}

func TestDocumentMovedToAnotherRowDoesNotDecrypt(t *testing.T) {
	a := newTestAPI(t)
	c1, u1 := a.atKYCStep(t)
	c2, u2 := a.atKYCStep(t)
	c1.upload("a.pdf", []byte(samplePDF))
	c2.upload("b.png", []byte(samplePDF))
	ctx := context.Background()
	if _, err := a.pool.Exec(ctx, `UPDATE kyc_documents SET content_enc = (SELECT content_enc FROM kyc_documents WHERE user_id = $1) WHERE user_id = $2`, u1.id, u2.id); err != nil {
		t.Fatal(err)
	}
	var id uuid.UUID
	_ = a.pool.QueryRow(ctx, "SELECT id FROM kyc_documents WHERE user_id = $1", u2.id).Scan(&id)
	staff := a.client(t)
	staff.signIn(a.newUser(t, "support", "active", false))
	if rec := staff.do(http.MethodGet, "/api/staff/kyc/"+id.String()+"/document", "", nil); rec.Code != http.StatusInternalServerError || bytes.Contains(rec.Body.Bytes(), []byte("%PDF")) {
		t.Fatalf("moved ciphertext = %d, want a generic 500 and no file", rec.Code)
	}
}

func TestUploadNeedsTheEarlierSteps(t *testing.T) {
	a := newTestAPI(t)
	u := a.newUser(t, "customer", "onboarding", false) // no PIN yet
	c := a.client(t)
	c.signIn(u)
	if got := c.upload("id.pdf", []byte(samplePDF)); got != http.StatusConflict {
		t.Fatalf("upload before the PIN = %d, want 409", got)
	}
	active := a.client(t)
	active.signIn(a.newUser(t, "customer", "active", true))
	if got := active.upload("id.pdf", []byte(samplePDF)); got != http.StatusUnauthorized {
		t.Fatalf("upload by an active customer = %d, want 401", got)
	}
}

func TestSimultaneousUploadsStoreOneDocument(t *testing.T) {
	a := newTestAPI(t)
	c, u := a.atKYCStep(t)
	var wg sync.WaitGroup
	var mu sync.Mutex
	codes := map[int]int{}
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cc := *c // same session
			got := cc.upload("id.pdf", []byte(samplePDF))
			mu.Lock()
			codes[got]++
			mu.Unlock()
		}()
	}
	wg.Wait()
	if _, docs := a.kycState(t, u); docs != 1 || codes[http.StatusAccepted] != 1 {
		t.Fatalf("%d documents stored, responses %v; want 1 and one 202", docs, codes)
	}
}

func TestStatusShowsARejectionAndAllowsAReupload(t *testing.T) {
	a := newTestAPI(t)
	c, u := a.atKYCStep(t)
	c.upload("id.pdf", []byte(samplePDF))
	reviewer := a.newUser(t, "support", "active", false)
	// What a staff rejection does.
	if _, err := a.pool.Exec(context.Background(), `UPDATE kyc_documents SET status = 'rejected', reviewed_by = $2, reject_reason = 'The photo is blurred.' WHERE user_id = $1`, u.id, reviewer.id); err != nil {
		t.Fatal(err)
	}
	_, _ = a.pool.Exec(context.Background(), "UPDATE users SET status = 'onboarding' WHERE id = $1", u.id)
	rec := c.do(http.MethodGet, "/api/onboarding/status", "", nil)
	if body := rec.Body.String(); rec.Code != http.StatusOK || !strings.Contains(body, `"step":"kyc"`) ||
		!strings.Contains(body, `"kyc_status":"rejected"`) || !strings.Contains(body, `"reject_reason":"The photo is blurred."`) {
		t.Fatalf("status after rejection = %d %s", rec.Code, body)
	}
	if got := c.upload("better.pdf", []byte(samplePDF)); got != http.StatusAccepted {
		t.Fatalf("re-upload after rejection = %d, want 202", got)
	}
}
