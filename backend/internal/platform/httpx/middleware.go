package httpx

import (
	"context"
	"crypto/rand"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"runtime/debug"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"

	"securebank/internal/platform/logging"
)

// The middleware order is set in internal/api/router.go.

type ipKey struct{}

// RealIP stores the client IP in the request context. Behind Vercel, the first
// X-Forwarded-For address is trusted because Vercel overwrites the header;
// locally (trustForwarded false) the socket address is used.
func RealIP(trustForwarded bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ip := socketIP(r.RemoteAddr)
			if trustForwarded {
				first, _, _ := strings.Cut(r.Header.Get("X-Forwarded-For"), ",")
				if addr, err := netip.ParseAddr(strings.TrimSpace(first)); err == nil {
					ip = addr.Unmap()
				}
			}
			// No IPv6 zone ("%eth0"): Postgres inet drops it, so a zone would
			// make the audit chain's hash (which covers the IP) fail to verify.
			ip = ip.WithZone("")
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ipKey{}, ip)))
		})
	}
}

// ClientIP returns the IP stored by RealIP (the zero Addr if none).
func ClientIP(ctx context.Context) netip.Addr {
	ip, _ := ctx.Value(ipKey{}).(netip.Addr)
	return ip
}

func socketIP(remoteAddr string) netip.Addr {
	if ap, err := netip.ParseAddrPort(remoteAddr); err == nil {
		return ap.Addr().Unmap()
	}
	addr, _ := netip.ParseAddr(remoteAddr)
	return addr
}

// RequestID gives every request a new random UUID, returned as X-Request-ID
// and attached to log lines. An incoming X-Request-ID is ignored.
func RequestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := newUUID()
		w.Header().Set("X-Request-ID", id)
		next.ServeHTTP(w, r.WithContext(logging.WithRequestID(r.Context(), id)))
	})
}

// newUUID returns a random (version 4) UUID.
func newUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:]) // crypto/rand.Read never returns an error
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

// AccessLog logs one line per request: method, route pattern (never the raw
// path, which holds IDs), status and duration. Never bodies or headers.
func AccessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		ww := middleware.NewWrapResponseWriter(w, r.ProtoMajor)
		next.ServeHTTP(ww, r)

		route := ""
		if rc := chi.RouteContext(r.Context()); rc != nil {
			route = rc.RoutePattern()
		}
		status := ww.Status()
		if status == 0 {
			status = http.StatusOK
		}
		slog.InfoContext(r.Context(), "request",
			"method", r.Method,
			"route", route,
			"status", status,
			"duration_ms", time.Since(start).Milliseconds(),
		)
	})
}

// Recover turns a panic into a logged stack trace and a generic 500.
func Recover(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			v := recover()
			if v == nil {
				return
			}
			if v == http.ErrAbortHandler {
				panic(v) // deliberate abort: let net/http handle it
			}
			slog.ErrorContext(r.Context(), "panic", "panic", fmt.Sprint(v), "stack", string(debug.Stack()))
			WriteError(w, r, ErrInternal)
		}()
		next.ServeHTTP(w, r)
	})
}

var securityHeaders = map[string]string{
	"Strict-Transport-Security":    "max-age=63072000; includeSubDomains",
	"X-Content-Type-Options":       "nosniff",
	"Cache-Control":                "no-store",
	"Referrer-Policy":              "no-referrer",
	"X-Frame-Options":              "DENY",
	"Content-Security-Policy":      "default-src 'none'; frame-ancestors 'none'",
	"Cross-Origin-Resource-Policy": "same-origin",
}

// SecurityHeaders sets the API's security headers on every response.
func SecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for k, v := range securityHeaders {
			w.Header().Set(k, v)
		}
		next.ServeHTTP(w, r)
	})
}

// LimitBody caps the request body at n bytes. DecodeJSON turns an oversize
// body into 413. Applied per route group so the KYC upload can have a larger limit.
func LimitBody(n int64) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.Body = http.MaxBytesReader(w, r.Body, n)
			next.ServeHTTP(w, r)
		})
	}
}

// CrossOrigin rejects state-changing requests that the browser marks as
// cross-site (Sec-Fetch-Site, Origin), using Go's built-in protection.
func CrossOrigin(next http.Handler) http.Handler { return CrossOriginWith(nil)(next) }

// CrossOriginWith is CrossOrigin that also calls onDeny (if set) for each
// refused request, so it can be audited.
func CrossOriginWith(onDeny func(*http.Request)) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		cop := http.NewCrossOriginProtection()
		cop.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if onDeny != nil {
				onDeny(r)
			}
			WriteError(w, r, ErrForbidden)
		}))
		return cop.Handler(next)
	}
}
