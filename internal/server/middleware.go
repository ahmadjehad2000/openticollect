package server

import (
	"crypto/subtle"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// statusRecorder captures the response status code for request logging.
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

// securityHeaders sets HTTP response headers that harden the UI against
// clickjacking, MIME sniffing, and cross-origin leakage. The CSP is strict:
// the app serves no inline scripts or styles and loads nothing cross-origin.
func securityHeaders(next http.Handler) http.Handler {
	const csp = "default-src 'self'; " +
		"script-src 'self'; style-src 'self'; img-src 'self' data:; " +
		"base-uri 'self'; form-action 'self'; frame-ancestors 'none'; " +
		"object-src 'none'"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
		// Dynamic responses (pages, HTMX fragments, API JSON) must never be
		// served from cache. Without this, a browser back/forward navigation
		// restores a stale snapshot — a finding suppressed moments ago would
		// reappear in the list. "no-store" also keeps the page out of the
		// back/forward cache. Static assets stay cacheable but revalidate, so a
		// rebuilt CSS/JS asset is always picked up.
		if r.TLS != nil {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		if strings.HasPrefix(r.URL.Path, "/static/") {
			h.Set("Cache-Control", "no-cache")
		} else {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

// requestLog logs one structured line per request.
func requestLog(log *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		log.Info("http request",
			"method", r.Method, "path", r.URL.Path,
			"status", rec.status, "dur", time.Since(start).String())
	})
}

// recoverPanic turns a handler panic into a 500 instead of crashing the server.
func recoverPanic(log *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				log.Error("http panic", "path", r.URL.Path, "panic", rec)
				http.Error(w, "internal server error", http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// sameOrigin refuses cross-site state-changing requests (CSRF). Browsers
// resend basic-auth credentials automatically, so without this any page the
// analyst opens could post to the console: change where alerts go, disable
// sources, or wipe settings. Safe methods and the bearer-token API (which a
// browser never sends on its own) pass through.
func sameOrigin(log *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			next.ServeHTTP(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") || sameOriginRequest(r) {
			next.ServeHTTP(w, r)
			return
		}
		log.Warn("refused cross-site request", "method", r.Method, "path", r.URL.Path,
			"origin", r.Header.Get("Origin"), "fetch_site", r.Header.Get("Sec-Fetch-Site"))
		http.Error(w, "cross-site request refused", http.StatusForbidden)
	})
}

// sameOriginRequest decides from the browser's provenance headers. A request
// with none of them comes from a script or CLI, not a browser, so it cannot be
// a forged cross-site request and is allowed.
func sameOriginRequest(r *http.Request) bool {
	switch r.Header.Get("Sec-Fetch-Site") {
	case "same-origin", "none":
		return true
	case "same-site", "cross-site":
		return false
	}
	if o := r.Header.Get("Origin"); o != "" {
		return o != "null" && urlHost(o) == r.Host
	}
	if ref := r.Header.Get("Referer"); ref != "" {
		return urlHost(ref) == r.Host
	}
	return true
}

func urlHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Host
}

// loginLimiter slows password guessing: after maxFails failures from one
// client inside failWindow, that client is locked out, for lockBase at first
// and doubling with each further failure up to lockMax. A success resets it.
type loginLimiter struct {
	mu   sync.Mutex
	now  func() time.Time
	log  *slog.Logger
	seen map[string]*loginAttempts
}

type loginAttempts struct {
	fails       int
	first, last time.Time
	lockedUntil time.Time
}

const (
	maxFails   = 10
	failWindow = 15 * time.Minute
	lockBase   = time.Minute
	lockMax    = 15 * time.Minute
)

func newLoginLimiter(log *slog.Logger) *loginLimiter {
	return &loginLimiter{now: time.Now, log: log, seen: map[string]*loginAttempts{}}
}

// locked reports how long the client must still wait, if it is locked out.
func (l *loginLimiter) locked(client string) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	if a := l.seen[client]; a != nil {
		if d := a.lockedUntil.Sub(l.now()); d > 0 {
			return d
		}
	}
	return 0
}

func (l *loginLimiter) fail(client string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	l.prune(now)
	a := l.seen[client]
	if a == nil || now.Sub(a.first) > failWindow && a.lockedUntil.Before(now) {
		a = &loginAttempts{first: now}
		l.seen[client] = a
	}
	a.fails++
	a.last = now
	if a.fails >= maxFails {
		lock := lockBase << min(a.fails-maxFails, 4) // 1, 2, 4, 8, 16 min
		if lock > lockMax {
			lock = lockMax
		}
		a.lockedUntil = now.Add(lock)
		l.log.Warn("login locked after repeated failures", "client", client,
			"failures", a.fails, "locked_for", lock.String())
	}
}

func (l *loginLimiter) success(client string) {
	l.mu.Lock()
	delete(l.seen, client)
	l.mu.Unlock()
}

// prune drops clients idle for over an hour; callers hold l.mu.
func (l *loginLimiter) prune(now time.Time) {
	if len(l.seen) < 1024 {
		return
	}
	for k, a := range l.seen {
		if now.Sub(a.last) > time.Hour && a.lockedUntil.Before(now) {
			delete(l.seen, k)
		}
	}
}

// clientIP is the connecting address. Behind a reverse proxy every client
// shares the proxy's address, so a lockout there applies to everyone.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// basicAuth guards next with HTTP basic auth. When user or pass is empty it is
// a no-op (auth disabled). Credentials are compared in constant time.
func basicAuth(user, pass string, limit *loginLimiter, next http.Handler) http.Handler {
	if user == "" || pass == "" {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		client := clientIP(r)
		if wait := limit.locked(client); wait > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
			http.Error(w, "too many failed logins; try again later", http.StatusTooManyRequests)
			return
		}
		u, p, ok := r.BasicAuth()
		if !ok ||
			subtle.ConstantTimeCompare([]byte(u), []byte(user)) != 1 ||
			subtle.ConstantTimeCompare([]byte(p), []byte(pass)) != 1 {
			if ok { // a browser's first, credential-less request is not a guess
				limit.fail(client)
			}
			w.Header().Set("WWW-Authenticate", `Basic realm="openTIcollect"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		limit.success(client)
		next.ServeHTTP(w, r)
	})
}
