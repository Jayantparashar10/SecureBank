package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

const sessionCookie = "__Host-sb_session"

// transport is shared: the double-spend case sends hundreds of requests at once.
var transport = &http.Transport{MaxConnsPerHost: 128, MaxIdleConnsPerHost: 128, IdleConnTimeout: 30 * time.Second}

// client is one browser: its own cookies and CSRF token. Go's cookie jar
// never sends Secure cookies over http://, and the API's cookies are
// __Host- (Secure), so the cookies are kept by hand.
type client struct {
	base    string
	http    *http.Client
	mu      sync.Mutex
	cookies map[string]string
	csrf    string
}

func newClient(base string) *client {
	return &client{base: base, http: &http.Client{Transport: transport, Timeout: 60 * time.Second}, cookies: map[string]string{}}
}

type resp struct {
	status int
	body   []byte
	header http.Header
	rid    string // X-Request-ID: how the suite finds the audit entries a request wrote
}

func (r resp) decode(v any) error { return json.Unmarshal(r.body, v) }

// code is the error envelope's code ("" for a success).
func (r resp) code() string {
	var e struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	_ = json.Unmarshal(r.body, &e)
	return e.Error.Code
}

func (r resp) String() string {
	if c := r.code(); c != "" {
		return fmt.Sprintf("%d %s", r.status, c)
	}
	return fmt.Sprint(r.status)
}

// opts change one request: extra headers, no CSRF token, a raw body.
type opts struct {
	header      http.Header
	noCSRF      bool
	contentType string
}

// call sends a JSON request (body: nil, a string of raw JSON, []byte, or a
// value to marshal). Writes carry the CSRF token unless noCSRF.
func (c *client) call(method, path string, body any, o ...opts) resp {
	var op opts
	if len(o) > 0 {
		op = o[0]
	}
	var raw []byte
	switch b := body.(type) {
	case nil:
	case string:
		raw = []byte(b)
	case []byte:
		raw = b
	default:
		raw, _ = json.Marshal(b)
	}
	if method != http.MethodGet && !op.noCSRF && op.header.Get("X-CSRF-Token") == "" {
		c.ensureCSRF()
	}
	req, err := http.NewRequest(method, c.base+path, bytes.NewReader(raw))
	if err != nil {
		panic(err)
	}
	ct := op.contentType
	if ct == "" && raw != nil {
		ct = "application/json"
	}
	if ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	c.mu.Lock()
	if method != http.MethodGet && !op.noCSRF {
		req.Header.Set("X-CSRF-Token", c.csrf)
	}
	var cookie []string
	for k, v := range c.cookies {
		cookie = append(cookie, k+"="+v)
	}
	c.mu.Unlock()
	if len(cookie) > 0 {
		req.Header.Set("Cookie", strings.Join(cookie, "; "))
	}
	for k, vs := range op.header {
		req.Header[k] = vs
	}
	res, err := c.http.Do(req)
	if err != nil {
		return resp{status: 0, body: []byte(err.Error())}
	}
	defer func() { _ = res.Body.Close() }()
	data, _ := io.ReadAll(res.Body)
	c.mu.Lock()
	for _, ck := range res.Cookies() {
		if ck.MaxAge < 0 || ck.Value == "" {
			delete(c.cookies, ck.Name)
		} else {
			if ck.Name == sessionCookie && c.cookies[ck.Name] != ck.Value {
				c.csrf = "" // a new session (sign-in, renewal) rotates the CSRF token
			}
			c.cookies[ck.Name] = ck.Value
		}
	}
	c.mu.Unlock()
	return resp{status: res.StatusCode, body: data, header: res.Header, rid: res.Header.Get("X-Request-ID")}
}

func (c *client) ensureCSRF() {
	c.mu.Lock()
	have := c.csrf != ""
	c.mu.Unlock()
	if have {
		return
	}
	r := c.call(http.MethodGet, "/api/auth/csrf", nil)
	var v struct {
		CSRFToken string `json:"csrf_token"`
	}
	_ = r.decode(&v)
	c.mu.Lock()
	c.csrf = v.CSRFToken
	c.mu.Unlock()
}

func (c *client) session() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cookies[sessionCookie]
}

func (c *client) setSession(v string) {
	c.mu.Lock()
	c.cookies[sessionCookie] = v
	c.mu.Unlock()
}

func (c *client) get(path string) resp { return c.call(http.MethodGet, path, nil) }
func (c *client) post(path string, body any, o ...opts) resp {
	return c.call(http.MethodPost, path, body, o...)
}
