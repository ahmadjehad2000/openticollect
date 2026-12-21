// Package server renders the embedded web UI and handles HTTP requests.
package server

import (
	"bytes"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"openticollect/internal/collectors"
	"openticollect/internal/config"
	"openticollect/internal/logbuf"
	"openticollect/internal/risk"
	"openticollect/internal/store"
	"openticollect/web"
)

// NextRunner reports a collector's next scheduled run and whether it is
// running now; *scheduler.Scheduler satisfies it. Kept minimal so handlers are
// testable without a live scheduler.
type NextRunner interface {
	NextRun(name string) (time.Time, bool)
	Running(name string) (time.Time, bool)
	RunningNames() []string
}

type Server struct {
	cfg      *config.Config
	store    *store.Store
	sched    NextRunner
	cols     []collectors.Collector
	log      *slog.Logger
	logs     *logbuf.Buffer
	pages    map[string]*template.Template
	partials *template.Template
	mux      http.Handler
	restart  func() // triggers a graceful self-restart; nil disables it
	limiter  *loginLimiter
	// baseline is the configuration before Settings-page overrides: the
	// process environment plus .env. See SetBaseline.
	baseline map[string]string
}

// SetRestart installs the callback used to apply settings changes.
func (s *Server) SetRestart(fn func()) { s.restart = fn }

// pageData is the value passed to every full-page template.
type pageData struct {
	Title       string
	Heading     string
	Description string
	Nav         string // active nav item id
	Auth        bool   // basic auth configured
	NewCount    int    // findings awaiting triage, shown in the sidebar
	Insecure    bool   // listening beyond loopback with no password
	// ProxyDown has one line per proxy that collection depends on and that
	// is not answering (Tor for Telegram and the dark web).
	ProxyDown   []string
	Pulse       pulseData
	AutoRefresh bool // the page re-fetches its content every 30s while live
	Data        any
}

// pulseData is the sidebar's live status line.
type pulseData struct {
	Running []string
	Updated time.Time
}

func (s *Server) pulse() pulseData {
	return pulseData{Running: s.sched.RunningNames(), Updated: time.Now()}
}

func (s *Server) newCount() int {
	_, n, err := s.store.ListFindings(store.FindingFilter{Statuses: []string{"new"}, Limit: 1})
	if err != nil {
		return 0
	}
	return n
}

// New builds a Server, parsing all templates up front.
func New(cfg *config.Config, st *store.Store, sched NextRunner,
	cols []collectors.Collector, log *slog.Logger, logs *logbuf.Buffer) (*Server, error) {
	if log == nil {
		log = slog.Default()
	}
	s := &Server{cfg: cfg, store: st, sched: sched, cols: cols, log: log, logs: logs,
		baseline: config.Environ()}
	if err := s.parseTemplates(); err != nil {
		return nil, err
	}
	s.routes()
	return s, nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

func (s *Server) parseTemplates() error {
	funcs := s.funcMap()
	pages := map[string]*template.Template{}
	for _, name := range []string{"dashboard", "findings", "sources", "keywords", "correlation", "settings", "logs", "analytics", "coverage"} {
		t, err := template.New("layout.html").Funcs(funcs).ParseFS(web.Templates,
			"templates/layout.html", "templates/partials/*.html", "templates/"+name+".html")
		if err != nil {
			return fmt.Errorf("server: parse %s page: %w", name, err)
		}
		pages[name] = t
	}
	partials, err := template.New("partials").Funcs(funcs).ParseFS(web.Templates,
		"templates/partials/*.html")
	if err != nil {
		return fmt.Errorf("server: parse partials: %w", err)
	}
	s.pages = pages
	s.partials = partials
	return nil
}

func (s *Server) funcMap() template.FuncMap {
	return template.FuncMap{
		"icon":          icon,
		"truncate":      truncate,
		"sevClass":      sevClass,
		"fmtTime":       fmtTime,
		"fmtTimePtr":    fmtTimePtr,
		"mask":          config.Mask,
		"logLevelClass": logLevelClass,
		"riskBand":      risk.Band,
		"ago":           ago,
		"agoPtr":        agoPtr,
		"navCount":      func(n int) navCount { return navCount{N: n} },
		"elapsed":       elapsed,
		"join":          strings.Join,
	}
}

// render writes a full page (layout + content) via a buffer so a mid-render
// error never produces a partially-written response.
func (s *Server) render(w http.ResponseWriter, page string, d pageData) {
	d.Auth = s.cfg.BasicAuthUser != "" && s.cfg.BasicAuthPass != ""
	d.NewCount = s.newCount()
	d.Insecure = s.cfg.ExposedWithoutAuth()
	if pr, ok := s.sched.(interface{ ProxyProblems() []string }); ok {
		d.ProxyDown = pr.ProxyProblems()
	}
	d.Pulse = s.pulse()
	tmpl, ok := s.pages[page]
	if !ok {
		s.log.Error("server: unknown page", "page", page)
		http.Error(w, "unknown page", http.StatusInternalServerError)
		return
	}
	var buf bytes.Buffer
	if err := tmpl.ExecuteTemplate(&buf, "layout.html", d); err != nil {
		s.log.Error("server: render failed", "page", page, "err", err)
		http.Error(w, "render error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	io.Copy(w, &buf)
}

// renderPartial writes a single named partial, for HTMX fragment responses.
func (s *Server) renderPartial(w http.ResponseWriter, name string, data any) {
	var buf bytes.Buffer
	if err := s.partials.ExecuteTemplate(&buf, name, data); err != nil {
		s.log.Error("server: render partial failed", "name", name, "err", err)
		http.Error(w, "render error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	io.Copy(w, &buf)
}

func (s *Server) routes() {
	mux := http.NewServeMux()

	mux.Handle("GET /static/", http.FileServerFS(web.Static))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	})

	mux.HandleFunc("GET /pulse", s.handlePulse)
	mux.HandleFunc("GET /{$}", s.handleDashboard)
	mux.HandleFunc("GET /findings", s.handleFindings)
	mux.HandleFunc("GET /findings.csv", s.handleFindingsCSV)
	mux.HandleFunc("GET /archive", s.handleArchive)
	mux.HandleFunc("POST /findings/bulk", s.handleFindingsBulk)
	mux.HandleFunc("GET /findings/{id}", s.handleFindingDetail)
	mux.HandleFunc("POST /findings/{id}/status", s.handleFindingStatus)
	mux.HandleFunc("POST /findings/{id}/resend", s.handleFindingResend)
	mux.HandleFunc("POST /findings/{id}/notes", s.handleFindingNote)
	mux.HandleFunc("POST /findings/{id}/suppress-similar", s.handleSuppressSimilar)
	mux.HandleFunc("POST /suppress-rules/{id}/delete", s.handleSuppressRuleDelete)
	mux.HandleFunc("GET /coverage", s.handleCoverage)
	mux.HandleFunc("GET /sources", s.handleSources)
	mux.HandleFunc("POST /sources/{name}/toggle", s.handleSourceToggle)
	mux.HandleFunc("POST /sources/{name}/test", s.handleSourceTest)
	mux.HandleFunc("GET /keywords", s.handleKeywords)
	mux.HandleFunc("POST /keywords", s.handleKeywordAdd)
	mux.HandleFunc("POST /keywords/bulk", s.handleKeywordBulk)
	mux.HandleFunc("GET /keywords.csv", s.handleKeywordExport)
	mux.HandleFunc("POST /keywords/import", s.handleKeywordImport)
	mux.HandleFunc("POST /keywords/{id}/toggle", s.handleKeywordToggle)
	mux.HandleFunc("POST /keywords/{id}/delete", s.handleKeywordDelete)
	mux.HandleFunc("POST /assets", s.handleAssetAdd)
	mux.HandleFunc("POST /assets/{id}/delete", s.handleAssetDelete)
	mux.HandleFunc("GET /analytics", s.handleAnalytics)
	mux.HandleFunc("GET /correlation", s.handleCorrelation)
	mux.HandleFunc("POST /correlation", s.handleCorrelationRuleAdd)
	mux.HandleFunc("POST /correlation/{id}/toggle", s.handleCorrelationRuleToggle)
	mux.HandleFunc("POST /correlation/{id}/delete", s.handleCorrelationRuleDelete)
	mux.HandleFunc("GET /logs", s.handleLogs)
	mux.HandleFunc("GET /settings", s.handleSettings)
	mux.HandleFunc("POST /settings", s.handleSettingsSave)
	mux.HandleFunc("POST /settings/test-webhook", s.handleTestWebhook)
	mux.HandleFunc("POST /settings/test-email", s.handleTestEmail)
	mux.HandleFunc("GET /backup.json", s.handleBackupExport)
	mux.HandleFunc("POST /backup", s.handleBackupImport)

	// JSON read API — bearer-token guarded, bypasses HTML basic-auth.
	apiMux := http.NewServeMux()
	apiMux.HandleFunc("GET /api/findings", s.handleAPIFindings)
	apiMux.HandleFunc("GET /api/findings.csv", s.handleAPIFindingsCSV)
	apiMux.HandleFunc("GET /api/findings/{id}", s.handleAPIFindingDetail)
	apiMux.HandleFunc("GET /api/indicators", s.handleAPIIndicators)
	apiMux.HandleFunc("GET /api/stix", s.handleAPISTIX)
	mux.Handle("/api/", s.apiGuard(apiMux))

	// Basic auth (when configured) guards everything except static, health, and API.
	s.limiter = newLoginLimiter(s.log)
	authed := basicAuth(s.cfg.BasicAuthUser, s.cfg.BasicAuthPass, s.limiter, mux)
	guard := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/static/") ||
			strings.HasPrefix(r.URL.Path, "/api/") ||
			r.URL.Path == "/healthz" {
			mux.ServeHTTP(w, r)
			return
		}
		authed.ServeHTTP(w, r)
	})
	s.mux = securityHeaders(recoverPanic(s.log, requestLog(s.log, sameOrigin(s.log, guard))))
}

// truncate shortens s to at most n characters (runes, not bytes, so
// non-Latin text is never cut mid-character).
func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return strings.TrimSpace(string(r[:n])) + "…"
}

// ago renders t relative to now: "just now", "5 min ago", "in 3 h".
// Older than a week falls back to the date.
// elapsed renders how long a run has been going: "8s", "3 min 20s", "1 h 4 min".
func elapsed(since *time.Time) string {
	if since == nil {
		return ""
	}
	d := time.Since(*since).Round(time.Second)
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%d min %ds", int(d.Minutes()), int(d.Seconds())%60)
	default:
		return fmt.Sprintf("%d h %d min", int(d.Hours()), int(d.Minutes())%60)
	}
}

func ago(t time.Time) string {
	if t.IsZero() {
		return "—"
	}
	d := time.Since(t)
	future := d < 0
	if future {
		d = -d
	}
	var s string
	switch {
	case d < time.Minute:
		if future {
			return "in under a minute"
		}
		return "just now"
	case d < time.Hour:
		s = fmt.Sprintf("%d min", int(d.Minutes()))
	case d < 48*time.Hour:
		s = fmt.Sprintf("%d h", int(d.Hours()))
	case d < 7*24*time.Hour:
		s = fmt.Sprintf("%d d", int(d.Hours()/24))
	default:
		return t.UTC().Format("2006-01-02")
	}
	if future {
		return "in " + s
	}
	return s + " ago"
}

func agoPtr(t *time.Time) string {
	if t == nil {
		return "—"
	}
	return ago(*t)
}

func sevClass(severity string) string { return "badge-" + severity }

func fmtTime(t time.Time) string {
	if t.IsZero() {
		return "—"
	}
	return t.UTC().Format("2006-01-02 15:04")
}

func fmtTimePtr(t *time.Time) string {
	if t == nil {
		return "—"
	}
	return fmtTime(*t)
}

// navCount feeds the sidebar's new-findings badge; OOB marks it for an htmx
// out-of-band swap when it rides along with the pulse.
type navCount struct {
	N   int
	OOB bool
}

// handlePulse returns the sidebar's live status line, plus the new-findings
// badge as an out-of-band swap, for the 30-second live poll.
func (s *Server) handlePulse(w http.ResponseWriter, r *http.Request) {
	var buf bytes.Buffer
	if err := s.partials.ExecuteTemplate(&buf, "pulse_detail", s.pulse()); err != nil {
		s.log.Error("server: render pulse failed", "err", err)
		http.Error(w, "render error", http.StatusInternalServerError)
		return
	}
	if err := s.partials.ExecuteTemplate(&buf, "nav_count", navCount{N: s.newCount(), OOB: true}); err != nil {
		s.log.Error("server: render nav count failed", "err", err)
		http.Error(w, "render error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	io.Copy(w, &buf)
}
