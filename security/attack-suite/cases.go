package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

// check is one row of the results table.
type check struct {
	Case, Attack, Expected, Got, Audit string
	Pass                               bool
}

type suite struct {
	*env
	mu     sync.Mutex
	checks []check
}

func (s *suite) add(c check) {
	s.mu.Lock()
	s.checks = append(s.checks, c)
	s.mu.Unlock()
}

// expect records a refused request: the status it must get and the audit
// entry ("action:reason" prefix) its request ID must have written.
func (s *suite) expect(caseName, attack string, r resp, status int, audit string) {
	entries := s.audited(r.rid)
	found := audit == ""
	for _, e := range entries {
		if strings.HasPrefix(e, audit) {
			found = true
		}
	}
	s.add(check{Case: caseName, Attack: attack, Expected: fmt.Sprintf("%d, audit %s", status, orDash(audit)), Got: r.String(),
		Audit: orDash(strings.Join(entries, ", ")), Pass: r.status == status && found})
}

// fact records a check that isn't a single refused request.
func (s *suite) fact(caseName, attack, expected, got string, pass bool) {
	s.add(check{Case: caseName, Attack: attack, Expected: expected, Got: got, Audit: "—", Pass: pass})
}

func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

// fixtures are the users one run signs in.
type fixtures struct {
	attacker, victim, pinTarget, otpTarget, replay, spender, sessions, lockout *person
	support, manager, auditor                                                  *person
	newcomer                                                                   *person // a fresh sign-up at the KYC step
}

// payee returns one of p's active payees.
func (s *suite) payee(p *person) uuid.UUID {
	var id uuid.UUID
	_ = s.db.QueryRow(context.Background(), `SELECT p.id FROM payees p JOIN accounts a ON a.id = p.payee_account_id
	    WHERE p.owner_user_id = $1 AND p.status = 'active' AND a.status = 'active' ORDER BY p.created_at LIMIT 1`, p.id).Scan(&id)
	return id
}

func (s *suite) balance(account uuid.UUID) int64 {
	var b int64
	_ = s.db.QueryRow(context.Background(), "SELECT balance_paise FROM accounts WHERE id = $1", account).Scan(&b)
	return b
}

type draft struct {
	TransferID  string `json:"transfer_id"`
	ChallengeID string `json:"challenge_id"`
	Status      string `json:"status"`
	Remark      string `json:"remark"`
}

// newDraft creates a transfer from p to its payee.
func (s *suite) newDraft(p *person, amount, remark string) (draft, resp) {
	r := p.c.post("/api/transfers", map[string]string{"from_account_id": p.account.String(), "payee_id": s.payee(p).String(),
		"amount": amount, "remark": remark}, opts{header: http.Header{"Idempotency-Key": {uuid.NewString()}}})
	var d draft
	_ = r.decode(&d)
	return d, r
}

// codeFor submits the PIN and returns the challenge and the emailed code.
func (s *suite) codeFor(p *person, d draft) (string, string, error) {
	r, code, err := s.withCode(p.email, func() resp {
		return p.c.post("/api/transfers/"+d.TransferID+"/pin", map[string]string{"pin": p.pin})
	})
	if err != nil {
		return "", "", err
	}
	var v draft
	_ = r.decode(&v)
	return v.ChallengeID, code, nil
}

// ---- the cases ----

func (s *suite) sqlInjection(f fixtures) {
	const name = "SQL injection"
	anon := newClient(s.base)
	s.expect(name, "login customer ID `' OR '1'='1`", anon.post("/api/auth/login", map[string]string{"customer_id": "' OR '1'='1", "password": "x"}),
		422, "access_denied:validation_failed")
	s.expect(name, "login password `' OR '1'='1` (unknown ID)", anon.post("/api/auth/login",
		map[string]string{"customer_id": "SB0000" + fmt.Sprint(1000+time.Now().Unix()%9000), "password": "' OR '1'='1"}), // #nosec G101 -- an attack string, not a credential
		401, "login_failed:bad_password")
	s.expect(name, "payee search `'; DROP TABLE accounts; --`", f.attacker.c.post("/api/payees/lookup",
		map[string]string{"handle_or_account": "'; DROP TABLE accounts; --"}), 422, "access_denied:validation_failed")
	var before, after int
	_ = s.db.QueryRow(context.Background(), "SELECT count(*) FROM accounts").Scan(&before)
	const remark = "'; DROP TABLE accounts; --"
	d, r := s.newDraft(f.attacker, "1.00", remark)
	s.expect(name, "remark `"+remark+"` (accepted as text)", r, 201, "transfer_awaiting_pin")
	var got draft
	_ = f.attacker.c.get("/api/transfers/" + d.TransferID).decode(&got)
	_ = s.db.QueryRow(context.Background(), "SELECT count(*) FROM accounts").Scan(&after)
	s.fact(name, "remark stored verbatim, accounts table intact", "same remark, same row count",
		fmt.Sprintf("remark %q, accounts %d → %d", got.Remark, before, after), got.Remark == remark && after == before && before > 0)
}

func (s *suite) storedXSS(f fixtures) {
	const name = "Stored XSS"
	anon := newClient(s.base)
	for _, payload := range []string{"<script>alert(1)</script>", "<img src=x onerror=alert(1)>"} {
		s.expect(name, "sign-up name `"+payload+"`", anon.post("/api/auth/register", map[string]string{"full_name": payload,
			"email": "xss." + uuid.NewString()[:8] + "@example.test", "mobile": "9876543210", "password": "attack-suite-xss-" + uuid.NewString(),
			"captcha_token": "XXXX.DUMMY.TOKEN.XXXX"}), 422, "access_denied:validation_failed")
		s.expect(name, "payee nickname `"+payload+"`", f.attacker.c.post("/api/payees", map[string]string{"lookup_token": "x", "nickname": payload}),
			422, "access_denied:validation_failed")
		d, r := s.newDraft(f.attacker, "1.00", payload)
		s.expect(name, "remark `"+payload+"` (accepted as text)", r, 201, "transfer_awaiting_pin")
		g := f.attacker.c.get("/api/transfers/" + d.TransferID)
		var got draft
		_ = g.decode(&got)
		ct, sniff := g.header.Get("Content-Type"), g.header.Get("X-Content-Type-Options")
		s.fact(name, "remark `"+payload+"` comes back as JSON text", "verbatim, application/json, nosniff",
			fmt.Sprintf("%q, %s, %s", got.Remark, ct, sniff), got.Remark == payload && strings.HasPrefix(ct, "application/json") && sniff == "nosniff")
	}
}

func (s *suite) idor(f fixtures) {
	const name = "IDOR"
	acct := f.victim.account.String()
	var victimTransfer string
	_ = s.db.QueryRow(context.Background(), "SELECT id FROM transfers WHERE initiated_by = $1 LIMIT 1", f.victim.id).Scan(&victimTransfer)
	c := f.attacker.c
	s.expect(name, "read another customer's account", c.get("/api/accounts/"+acct), 404, "access_denied:not_found")
	s.expect(name, "read their transactions", c.get("/api/accounts/"+acct+"/transactions"), 404, "access_denied:not_found")
	s.expect(name, "download their statement", c.get("/api/accounts/"+acct+"/statement.csv"), 404, "access_denied:not_found")
	s.expect(name, "read their transfer", c.get("/api/transfers/"+victimTransfer), 404, "access_denied:not_found")
	before := s.balance(f.victim.account)
	r := c.post("/api/transfers", map[string]string{"from_account_id": acct, "payee_id": s.payee(f.attacker).String(), "amount": "1.00"},
		opts{header: http.Header{"Idempotency-Key": {uuid.NewString()}}})
	s.expect(name, "debit their account", r, 404, "access_denied:not_found")
	s.fact(name, "their balance after the attempts", "unchanged", fmt.Sprintf("%d → %d paise", before, s.balance(f.victim.account)),
		s.balance(f.victim.account) == before)
}

func (s *suite) amounts(f fixtures) {
	const name = "Amounts"
	for _, a := range []string{"-500", "0", "5000.123", "1e9", "999999999999999999"} {
		_, r := s.newDraft(f.attacker, a, "")
		s.expect(name, "amount `"+a+"`", r, 422, "access_denied:validation_failed")
	}
}

func (s *suite) massAssignment(f fixtures) {
	const name = "Mass assignment"
	r := f.attacker.c.post("/api/transfers", fmt.Sprintf(`{"from_account_id":%q,"payee_id":%q,"amount":"1.00","role":"manager"}`,
		f.attacker.account, s.payee(f.attacker)), opts{header: http.Header{"Idempotency-Key": {uuid.NewString()}}})
	s.expect(name, `transfer with "role":"manager"`, r, 400, "access_denied:bad_request")
	s.expect(name, `payee lookup with "balance":1000000`, f.attacker.c.post("/api/payees/lookup",
		`{"handle_or_account":"nobody0000@securebank","balance":1000000}`), 400, "access_denied:bad_request")
	s.expect(name, `sign-up with "role":"manager"`, newClient(s.base).post("/api/auth/register",
		`{"full_name":"Mass Assign","email":"mass@example.test","mobile":"9876543210","password":"x","captcha_token":"x","role":"manager"}`),
		400, "access_denied:bad_request")
}

func (s *suite) bruteForce(f fixtures) {
	const name = "Brute force"
	// Login: CAPTCHA from the 3rd failure, locked at the 5th.
	p, c := f.lockout, newClient(s.base)
	login := func(pw, captcha string) resp {
		return c.post("/api/auth/login", map[string]string{"customer_id": p.customerID, "password": pw, "captcha_token": captcha})
	}
	s.expect(name, "login: wrong password 1", login("wrong password one", ""), 401, "login_failed:bad_password")
	s.expect(name, "login: wrong password 2", login("wrong password two", ""), 401, "login_failed:bad_password")
	r := login("wrong password three", "")
	s.expect(name, "login: wrong password 3 → CAPTCHA required", r, 401, "login_failed:bad_password")
	s.fact(name, "login: 3rd failure asks for the CAPTCHA", "code captcha_required", r.code(), r.code() == "captcha_required")
	s.expect(name, "login: 4th try without the CAPTCHA", login(p.password, ""), 401, "login_refused:captcha_required")
	s.expect(name, "login: wrong password 4 (with CAPTCHA)", login("wrong password four", "XXXX.DUMMY.TOKEN.XXXX"), 401, "login_failed:bad_password")
	s.expect(name, "login: wrong password 5 → locked", login("wrong password five", "XXXX.DUMMY.TOKEN.XXXX"), 423, "login_locked")
	s.expect(name, "login: right password while locked", login(p.password, "XXXX.DUMMY.TOKEN.XXXX"), 423, "login_refused:locked")

	// PIN: locked at the 3rd wrong one, which cancels the transfer.
	d, _ := s.newDraft(f.pinTarget, "1.00", "")
	for i, want := range []int{422, 422, 423} {
		s.expect(name, fmt.Sprintf("PIN: wrong PIN %d", i+1), f.pinTarget.c.post("/api/transfers/"+d.TransferID+"/pin",
			map[string]string{"pin": "975318"}), want, "access_denied:")
	}
	d2, _ := s.newDraft(f.pinTarget, "1.00", "")
	s.expect(name, "PIN: right PIN once locked", f.pinTarget.c.post("/api/transfers/"+d2.TransferID+"/pin", map[string]string{"pin": f.pinTarget.pin}),
		423, "access_denied:")

	// Transfer code: 3 guesses, then even the right code is refused.
	before := s.balance(f.otpTarget.account)
	d3, _ := s.newDraft(f.otpTarget, "1.00", "")
	ch, code, err := s.codeFor(f.otpTarget, d3)
	if err != nil {
		s.fact(name, "OTP: get a transfer code", "a code", err.Error(), false)
		return
	}
	wrong := code[:5] + string(rune('0'+(code[5]-'0'+1)%10)) // differs from the code in its last digit
	for i, want := range []int{422, 422, 423} {
		s.expect(name, fmt.Sprintf("OTP: wrong code %d", i+1), f.otpTarget.c.post("/api/transfers/"+d3.TransferID+"/confirm",
			map[string]string{"challenge_id": ch, "otp": wrong}), want, "access_denied:")
	}
	r = f.otpTarget.c.post("/api/transfers/"+d3.TransferID+"/confirm", map[string]string{"challenge_id": ch, "otp": code})
	s.expect(name, "OTP: right code after 3 wrong ones", r, 423, "access_denied:")
	s.fact(name, "OTP: no money moved", "balance unchanged", fmt.Sprintf("%d → %d paise", before, s.balance(f.otpTarget.account)),
		s.balance(f.otpTarget.account) == before)
}

func (s *suite) otpReplay(f fixtures) {
	const name = "OTP replay"
	p := f.replay
	a, _ := s.newDraft(p, "1.00", "transfer A")
	chA, codeA, err := s.codeFor(p, a)
	if err != nil {
		s.fact(name, "get transfer A's code", "a code", err.Error(), false)
		return
	}
	// B's PIN within a minute of A's code: B waits for its code (60 s spacing),
	// so A's code is the only open one, and it is tried on B.
	b, _ := s.newDraft(p, "2.00", "transfer B")
	pinB := p.c.post("/api/transfers/"+b.TransferID+"/pin", map[string]string{"pin": p.pin})
	s.fact(name, "transfer B's PIN step within 60 s of A's code", "429 (B waits for its own code)", pinB.String(), pinB.status == 429)
	s.expect(name, "transfer A's code used on transfer B", p.c.post("/api/transfers/"+b.TransferID+"/confirm",
		map[string]string{"challenge_id": chA, "otp": codeA}), 422, "access_denied:validation_failed")
	ok := p.c.post("/api/transfers/"+a.TransferID+"/confirm", map[string]string{"challenge_id": chA, "otp": codeA})
	s.fact(name, "transfer A's code on transfer A", "200 (the code still works where it belongs)", ok.String(), ok.status == 200)
	again := p.c.post("/api/transfers/"+a.TransferID+"/confirm", map[string]string{"challenge_id": chA, "otp": codeA})
	want := 409 // the transfer is already completed
	if again.status == 422 {
		want = 422 // or the code is refused as used
	}
	s.expect(name, "transfer A's code replayed (409 or 422)", again, want, "access_denied:")
}

func (s *suite) csrf(f fixtures) {
	const name = "CSRF"
	body := map[string]string{"from_account_id": f.attacker.account.String(), "payee_id": s.payee(f.attacker).String(), "amount": "1.00"}
	key := http.Header{"Idempotency-Key": {uuid.NewString()}}
	s.expect(name, "transfer without the CSRF token", f.attacker.c.post("/api/transfers", body, opts{noCSRF: true, header: key}), 403, "access_denied:csrf_failed")
	s.expect(name, "transfer from another site (Sec-Fetch-Site: cross-site)", f.attacker.c.post("/api/transfers", body,
		opts{header: http.Header{"Sec-Fetch-Site": {"cross-site"}, "Idempotency-Key": {uuid.NewString()}}}), 403, "access_denied:cross_origin")
	s.expect(name, "transfer from another origin (Origin: https://evil.example)", f.attacker.c.post("/api/transfers", body,
		opts{header: http.Header{"Origin": {"https://evil.example"}, "Idempotency-Key": {uuid.NewString()}}}), 403, "access_denied:cross_origin")
}

// sessions signs the fixture in three times: logout, a sign-in elsewhere,
// then an idle wait longer than the 5-minute timeout (runs alongside the rest).
func (s *suite) sessions(f fixtures, idleDone chan<- struct{}) {
	const name = "Session"
	defer close(idleDone)
	p := f.sessions
	old := p.c.session()
	p.c.post("/api/auth/logout", nil)
	stale := newClient(s.base)
	stale.setSession(old)
	s.expect(name, "old cookie after logout", stale.get("/api/accounts"), 401, "access_denied:stale_session")

	first, err := s.signIn(p)
	if err != nil {
		s.fact(name, "sign in", "200", err.Error(), false)
		return
	}
	if _, err := s.signIn(p); err != nil { // a new sign-in elsewhere ends the first session
		s.fact(name, "sign in elsewhere", "200", err.Error(), false)
		return
	}
	s.expect(name, "first session after a sign-in elsewhere", first.get("/api/accounts"), 401, "access_denied:stale_session")

	idle, err := s.signIn(p)
	if err != nil {
		s.fact(name, "sign in", "200", err.Error(), false)
		return
	}
	time.Sleep(5*time.Minute + 15*time.Second)
	s.expect(name, "cookie after 5 min 15 s idle", idle.get("/api/accounts"), 401, "access_denied:stale_session")
}

// doubleSpend fires 500 concurrent confirms of one transfer. (500 separate
// transfers can't reach the API at once: 5 an hour, and one live code per
// customer. The Go test TestFiveHundredConcurrentConfirms covers that on the service.)
func (s *suite) doubleSpend(f fixtures) {
	const name = "Double spend"
	p := f.spender
	// This runs after the idle wait, so the setup session has timed out: sign in again.
	c, err := s.signIn(p)
	if err != nil {
		s.fact(name, "sign in", "200", err.Error(), false)
		return
	}
	p.c = c
	const amount = 10000 // ₹100.00
	before := s.balance(p.account)
	d, _ := s.newDraft(p, "100.00", "double spend")
	ch, code, err := s.codeFor(p, d)
	if err != nil {
		s.fact(name, "get the transfer code", "a code", err.Error(), false)
		return
	}
	_ = s.resetIPLimits("global") // the suite's own traffic must not use up this minute's budget first
	var wg sync.WaitGroup
	var mu sync.Mutex
	statuses := map[int]int{}
	for range 500 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := p.c.post("/api/transfers/"+d.TransferID+"/confirm", map[string]string{"challenge_id": ch, "otp": code})
			mu.Lock()
			statuses[r.status]++
			mu.Unlock()
		}()
	}
	wg.Wait()
	after := s.balance(p.account)
	var completed, rows int
	_ = s.db.QueryRow(context.Background(), `SELECT (SELECT count(*) FROM transfers WHERE id = $1 AND status = 'completed'),
	    (SELECT count(*) FROM ledger_entries WHERE transfer_id = $1)`, d.TransferID).Scan(&completed, &rows)
	s.fact(name, "500 concurrent confirms of one transfer", "exactly one 200", fmt.Sprintf("responses %v", statuses), statuses[200] == 1)
	s.fact(name, "money moved once", fmt.Sprintf("balance −%d paise, 1 completed, 2 ledger rows", amount),
		fmt.Sprintf("%d → %d (−%d), %d completed, %d rows", before, after, before-after, completed, rows),
		before-after == amount && completed == 1 && rows == 2 && after >= 0)
	var refusedAudited int
	_ = s.db.QueryRow(context.Background(), `SELECT count(*) FROM audit_log WHERE action = 'access_denied'
	    AND target_id = 'POST /api/transfers/{transfer_id}/confirm' AND actor_user_id = $1 AND created_at > now() - interval '5 minutes'`, p.id).Scan(&refusedAudited)
	s.fact(name, "refused confirms recorded", "access_denied rows", fmt.Sprint(refusedAudited), refusedAudited > 0)
}

func (s *suite) idempotency(f fixtures) {
	const name = "Idempotency"
	key := uuid.NewString()
	body := map[string]string{"from_account_id": f.attacker.account.String(), "payee_id": s.payee(f.attacker).String(), "amount": "3.00"}
	send := func(b map[string]string) resp {
		return f.attacker.c.post("/api/transfers", b, opts{header: http.Header{"Idempotency-Key": {key}}})
	}
	r1, r2 := send(body), send(body)
	var d1, d2 draft
	_ = r1.decode(&d1)
	_ = r2.decode(&d2)
	var n int
	_ = s.db.QueryRow(context.Background(), "SELECT count(*) FROM transfers WHERE idempotency_key = $1", key).Scan(&n)
	created := s.audited(r1.rid)
	s.fact(name, "same Idempotency-Key and body twice", "one transfer, the same answer, audited once",
		fmt.Sprintf("%d, %d, same ID %v, %d row(s), audit %s / %s", r1.status, r2.status, d1.TransferID == d2.TransferID && d1.TransferID != "", n,
			orDash(strings.Join(created, ",")), orDash(strings.Join(s.audited(r2.rid), ","))),
		r1.status == 201 && r2.status == 201 && d1.TransferID == d2.TransferID && n == 1 && len(created) == 1 && len(s.audited(r2.rid)) == 0)
	other := map[string]string{"from_account_id": body["from_account_id"], "payee_id": body["payee_id"], "amount": "4.00"}
	s.expect(name, "same key, different amount", send(other), 409, "access_denied:conflict")
}

func (s *suite) fileUpload(f fixtures) {
	const name = "File upload"
	pdf := []byte("%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\ntrailer << /Root 1 0 R >>\n%%EOF\n")
	exe := append([]byte("MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00"), bytes.Repeat([]byte{0}, 512)...)
	big := append(append([]byte{}, pdf...), bytes.Repeat([]byte("0"), 5<<20)...)
	for _, u := range []struct {
		attack, filename, mime string
		data                   []byte
		status                 int
		code                   string
	}{
		{"`shell.php`", "shell.php", "application/x-php", []byte("<?php system($_GET['c']); ?>"), 422, "validation_failed"},
		{"`virus.exe`", "virus.exe", "application/octet-stream", exe, 422, "validation_failed"},
		{"`document.exe.pdf` (an EXE)", "document.exe.pdf", "application/pdf", exe, 422, "validation_failed"},
		{"`../../x.pdf` (a real PDF)", "../../x.pdf", "application/pdf", pdf, 422, "validation_failed"},
		{"an EXE renamed `id.pdf`", "id.pdf", "application/pdf", exe, 422, "validation_failed"},
		{"a 5 MB file", "big.pdf", "application/pdf", big, 413, "too_large"},
	} {
		s.expect(name, u.attack, s.upload(f.newcomer, u.filename, u.mime, u.data), u.status, "access_denied:"+u.code)
	}
	var st struct {
		Step      string `json:"step"`
		KYCStatus string `json:"kyc_status"`
	}
	_ = f.newcomer.c.get("/api/onboarding/status").decode(&st)
	s.fact(name, "nothing was stored", "kyc_status none, still at the KYC step", st.KYCStatus+", "+st.Step, st.KYCStatus == "none" && st.Step == "kyc")
}

func (s *suite) upload(p *person, filename, mime string, data []byte) resp {
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	_ = w.WriteField("doc_type", "passport")
	h := textproto.MIMEHeader{}
	h.Set("Content-Disposition", `form-data; name="file"; filename="`+filename+`"`) // raw: the attack is in the name
	h.Set("Content-Type", mime)
	part, _ := w.CreatePart(h)
	_, _ = part.Write(data)
	_ = w.Close()
	return p.c.post("/api/onboarding/kyc", buf.Bytes(), opts{contentType: w.FormDataContentType()})
}

func (s *suite) privilegeEscalation(f fixtures) {
	const name = "Privilege escalation"
	c := f.attacker.c
	s.expect(name, "customer: GET /api/staff/kyc", c.get("/api/staff/kyc"), 403, "access_denied:forbidden")
	s.expect(name, "customer: GET /api/staff/customers", c.get("/api/staff/customers?customer_id="+f.victim.customerID), 403, "access_denied:forbidden")
	s.expect(name, "customer: POST /api/staff/requests", c.post("/api/staff/requests", map[string]string{"type": "cash_deposit",
		"target_customer_id": f.attacker.customerID, "account_id": f.attacker.account.String(), "amount": "100000.00", "reason": "free money"}),
		403, "access_denied:forbidden")
	s.expect(name, "customer: GET /api/audit/logs", c.get("/api/audit/logs"), 403, "access_denied:forbidden")

	raise := func(p *person) string {
		r := p.c.post("/api/staff/requests", map[string]string{"type": "freeze_account", "target_customer_id": f.victim.customerID,
			"account_id": f.victim.account.String(), "reason": "attack suite: maker-checker check"})
		var v struct {
			RequestID string `json:"request_id"`
		}
		_ = r.decode(&v)
		return v.RequestID
	}
	own := raise(f.support)
	s.expect(name, "support approves own request", f.support.c.post("/api/staff/requests/"+own+"/approve", map[string]string{"totp_code": "000000"}),
		403, "access_denied:forbidden")
	mine := raise(f.manager)
	s.expect(name, "manager approves own request (maker-checker)", f.manager.c.post("/api/staff/requests/"+mine+"/approve",
		map[string]string{"totp_code": "000000"}), 403, "access_denied:forbidden")
	// Leave nothing that a later approval could act on: the manager rejects support's request.
	f.manager.c.post("/api/staff/requests/"+own+"/reject", map[string]string{"reason": "attack suite cleanup"})
}

func (s *suite) enumeration(f fixtures) {
	const name = "Enumeration"
	c := f.attacker.c
	var ownHandle string
	_ = s.db.QueryRow(context.Background(), "SELECT handle FROM accounts WHERE id = $1", f.attacker.account).Scan(&ownHandle)
	strip := func(r resp) string { // the body without its request_id
		var v map[string]any
		_ = json.Unmarshal(r.body, &v)
		delete(v, "request_id")
		b, _ := json.Marshal(v)
		return fmt.Sprintf("%d %s", r.status, b)
	}
	unknown := c.post("/api/payees/lookup", map[string]string{"handle_or_account": "nobody0000@securebank"})
	own := c.post("/api/payees/lookup", map[string]string{"handle_or_account": ownHandle})
	treasury := c.post("/api/payees/lookup", map[string]string{"handle_or_account": "100000000008"})
	s.fact(name, "payee lookup: unknown, own and treasury account", "identical 404s",
		strip(unknown)+" | same: "+fmt.Sprint(strip(own) == strip(unknown) && strip(treasury) == strip(unknown)),
		unknown.status == 404 && strip(own) == strip(unknown) && strip(treasury) == strip(unknown))
	s.expect(name, "payee lookup of an unknown handle", unknown, 404, "access_denied:not_found")

	forgot := func(id string) resp {
		return newClient(s.base).post("/api/auth/password/forgot", map[string]string{"customer_id": id, "captcha_token": "XXXX.DUMMY.TOKEN.XXXX"})
	}
	real, fake := forgot(f.victim.customerID), forgot("SB0000"+fmt.Sprint(1000+time.Now().Unix()%9000))
	keys := func(r resp) string {
		var v map[string]any
		_ = json.Unmarshal(r.body, &v)
		var ks []string
		for k := range v {
			if k != "request_id" {
				ks = append(ks, k)
			}
		}
		sort.Strings(ks)
		return fmt.Sprintf("%d %v", r.status, ks)
	}
	s.fact(name, "forgot password: real vs unknown customer ID", "the same 202 and fields", keys(real)+" | "+keys(fake),
		real.status == 202 && keys(real) == keys(fake))

	var last resp
	for i := range 8 { // 3 lookups so far: the 11th in this hour is refused
		last = c.post("/api/payees/lookup", map[string]string{"handle_or_account": fmt.Sprintf("nobody%04d@securebank", 1000+i)})
	}
	s.expect(name, "11th payee lookup in an hour", last, 429, "access_denied:rate_limited")
}

func (s *suite) csvInjection(f fixtures) {
	const name = "CSV injection"
	const remark = `=HYPERLINK("http://evil")`
	p := f.attacker
	d, _ := s.newDraft(p, "1.00", remark)
	ch, code, err := s.codeFor(p, d)
	if err != nil {
		s.fact(name, "get the transfer code", "a code", err.Error(), false)
		return
	}
	r := p.c.post("/api/transfers/"+d.TransferID+"/confirm", map[string]string{"challenge_id": ch, "otp": code})
	s.expect(name, "send a transfer with remark `"+remark+"`", r, 200, "transfer_completed")
	csv := p.c.get("/api/accounts/" + p.account.String() + "/statement.csv")
	escaped := bytes.Contains(csv.body, []byte(`'=HYPERLINK(`))
	raw := bytes.Contains(csv.body, []byte(`,"=HYPERLINK(`)) || bytes.Contains(csv.body, []byte(`,=HYPERLINK(`))
	s.fact(name, "the remark in the CSV statement", "starts with a leading '", fmt.Sprintf("%d, escaped %v, raw formula %v", csv.status, escaped, raw),
		csv.status == 200 && escaped && !raw)
}

func (s *suite) auditTamper(f fixtures) {
	const name = "Audit tamper"
	verify := func() (map[string]any, resp) {
		r := f.auditor.c.post("/api/audit/verify", nil)
		var v map[string]any
		_ = r.decode(&v)
		return v, r
	}
	v, r := verify()
	s.fact(name, "verify before the edit", "valid", fmt.Sprintf("%s %v", r, v), r.status == 200 && v["valid"] == true)
	if v["valid"] != true {
		return
	}
	ctx := context.Background()
	var seq int64
	var original string
	if err := s.db.QueryRow(ctx, "SELECT seq, details::text FROM audit_log WHERE actor_user_id = $1 ORDER BY seq DESC LIMIT 1", f.auditor.id).Scan(&seq, &original); err != nil {
		s.fact(name, "pick a row", "a row", err.Error(), false)
		return
	}
	if err := s.exec(`UPDATE audit_log SET details = details || '{"tampered":"yes"}' WHERE seq = $1`, seq); err != nil {
		s.fact(name, "edit the row as sb_migrator", "updated", err.Error(), false)
		return
	}
	v, r = verify()
	_ = s.exec("UPDATE audit_log SET details = $2::jsonb WHERE seq = $1", seq, original)
	broken, _ := v["broken_at_seq"].(float64)
	s.fact(name, fmt.Sprintf("edit audit row %d directly in the database", seq), fmt.Sprintf("invalid, broken_at_seq %d", seq),
		fmt.Sprintf("%s %v", r, v), v["valid"] == false && int64(broken) == seq)
	v, r = verify()
	s.fact(name, "verify after restoring the row", "valid", fmt.Sprintf("%s %v", r, v), v["valid"] == true)
}

// reconciliation runs the cron job, which reconciles the whole ledger.
func (s *suite) reconciliation(secret string) {
	r := newClient(s.base).call(http.MethodGet, "/api/internal/cron/cleanup", nil, opts{header: http.Header{"Authorization": {"Bearer " + secret}}})
	var v struct {
		OK bool `json:"reconciliation_ok"`
	}
	_ = r.decode(&v)
	s.fact("Ledger", "reconcile the whole ledger after every case (cron job)", "200, reconciliation_ok", fmt.Sprintf("%s %s", r, r.body), r.status == 200 && v.OK)
}
