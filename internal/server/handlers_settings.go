package server

import (
	"fmt"
	"html/template"
	"net/http"
	"net/mail"
	"net/url"
	"strconv"
	"strings"

	"openticollect/internal/collectors"
	"openticollect/internal/config"
	"openticollect/internal/models"
	"openticollect/internal/notifier"
)

// settingField describes one editable configuration value.
type settingField struct {
	Env     string
	Label   string
	Kind    string // "text" | "select" | "bool"
	Secret  bool
	Options []string
	Default string // value config applies when the variable is unset
}

// settingGroups is the editable surface of the configuration. DATABASE_PATH and
// LISTEN_ADDR are intentionally excluded — they bootstrap the process.
var settingGroups = []struct {
	Name   string
	Fields []settingField
}{
	{"Core", []settingField{
		{Env: "LOG_LEVEL", Label: "Log level", Kind: "select", Options: []string{"debug", "info", "warn", "error"}, Default: "info"},
		{Env: "BASIC_AUTH_USER", Label: "Basic auth user", Kind: "text"},
		{Env: "BASIC_AUTH_PASS", Label: "Basic auth password", Kind: "text", Secret: true},
	}},
	{"Notifiers", []settingField{
		{Env: "WEBHOOK_URL", Label: "Webhook URL", Kind: "text"},
		{Env: "WEBHOOK_SECRET", Label: "Webhook secret", Kind: "text", Secret: true},
		{Env: "WEBHOOK_MIN_SEVERITY", Label: "Webhook min severity", Kind: "select", Options: []string{"info", "warn", "critical"}, Default: "warn"},
		{Env: "SMTP_HOST", Label: "SMTP host", Kind: "text"},
		{Env: "SMTP_PORT", Label: "SMTP port", Kind: "text"},
		{Env: "SMTP_USER", Label: "SMTP user", Kind: "text"},
		{Env: "SMTP_PASS", Label: "SMTP password", Kind: "text", Secret: true},
		{Env: "SMTP_FROM", Label: "SMTP from", Kind: "text"},
		{Env: "SMTP_TO", Label: "SMTP recipients", Kind: "text"},
		{Env: "EMAIL_MIN_SEVERITY", Label: "Email min severity", Kind: "select", Options: []string{"info", "warn", "critical"}, Default: "critical"},
	}},
	{"Collector API keys", []settingField{
		{Env: "OTX_API_KEY", Label: "AlienVault OTX", Kind: "text", Secret: true},
		{Env: "ABUSEIPDB_API_KEY", Label: "AbuseIPDB", Kind: "text", Secret: true},
		{Env: "ABUSECH_AUTH_KEY", Label: "abuse.ch", Kind: "text", Secret: true},
		{Env: "PULSEDIVE_API_KEY", Label: "Pulsedive", Kind: "text", Secret: true},
		{Env: "INTELX_API_KEY", Label: "IntelX", Kind: "text", Secret: true},
		{Env: "NVD_API_KEY", Label: "NVD (optional)", Kind: "text", Secret: true},
		{Env: "URLSCAN_API_KEY", Label: "urlscan.io (optional; raises the search limit)", Kind: "text", Secret: true},
		{Env: "GITHUB_TOKEN", Label: "GitHub token (code leak search)", Kind: "text", Secret: true},
	}},
	{"Sources", []settingField{
		{Env: "FETCH_WINDOW_DAYS", Label: "Fetch window — days of history to pull", Kind: "text"},
		{Env: "WEBSCRAPER_URLS", Label: "Web scraper URLs (comma-separated)", Kind: "text"},
		{Env: "SECRETSCAN_URLS", Label: "Secret-scan URLs (comma-separated)", Kind: "text"},
		{Env: "RSS_FEEDS", Label: "RSS/Atom feeds (comma-separated)", Kind: "text"},
		{Env: "TELEGRAM_CHANNELS", Label: "Telegram channels (comma-separated)", Kind: "text"},
		{Env: "TOR_PROXY", Label: "Tor SOCKS5 proxy", Kind: "text"},
		{Env: "TELEGRAM_PROXY", Label: "Telegram proxy (socks5h://, http://, or tor) for networks that block t.me", Kind: "text"},
		{Env: "ONION_URLS", Label: ".onion watchlist (comma-separated)", Kind: "text"},
		{Env: "ENABLE_AHMIA", Label: "Ahmia dark-web search", Kind: "bool", Default: "true"},
		{Env: "PASTEBIN_SCRAPE", Label: "Use Pastebin's scraping API (needs PRO and an allowlisted IP)", Kind: "bool", Default: "false"},
		{Env: "TELEGRAM_DISCOVERY", Label: "Telegram channel auto-discovery", Kind: "bool", Default: "true"},
		{Env: "TELEGRAM_DISCOVER_MAX", Label: "Telegram discovered-channel cap", Kind: "text"},
		{Env: "TELEGRAM_BACKFILL_PAGES", Label: "Telegram backfill pages for new channels", Kind: "text"},
		{Env: "ONION_SEARCH_URLS", Label: "Onion search engines, {q} = query (comma-separated)", Kind: "text"},
		{Env: "DARKWEB_MAX_PAGES", Label: "Dark-web page budget per run", Kind: "text"},
		{Env: "DARKWEB_DEPTH", Label: "Dark-web crawl depth per site", Kind: "text"},
		{Env: "TOR_CONCURRENCY", Label: "Parallel Tor fetches", Kind: "text"},
		{Env: "DARKWEB_RANSOMWARE_SEEDS", Label: "Crawl live ransomware leak sites", Kind: "bool", Default: "true"},
		{Env: "HTTP_USER_AGENT", Label: "HTTP User-Agent override", Kind: "text"},
		{Env: "NETWORK_IPV4_ONLY", Label: "Connect over IPv4 only (for networks whose IPv6 is broken: timeouts or \"unexpected EOF\")", Kind: "bool", Default: "false"},
	}},
	{"Brand & domain protection", []settingField{
		{Env: "ENABLE_RANSOMWARE", Label: "Ransomware leak-site victim watch", Kind: "bool", Default: "true"},
		{Env: "ENABLE_CERTWATCH", Label: "Certificate Transparency watch", Kind: "bool", Default: "true"},
		{Env: "ENABLE_LOOKALIKE", Label: "Typosquat / lookalike domain hunt", Kind: "bool", Default: "true"},
		{Env: "ENABLE_DOMAINWATCH", Label: "Own-domain watch: DNS changes, subdomain takeover, expiry", Kind: "bool", Default: "true"},
		{Env: "LOOKALIKE_MAX", Label: "Lookalike permutations per domain", Kind: "text"},
		{Env: "RETENTION_DAYS", Label: "Days to keep reviewed and suppressed findings (0 keeps all; active findings are never removed)", Kind: "text"},
		{Env: "LOOKALIKE_WORKERS", Label: "Parallel DNS lookups for the lookalike hunt (default 64)", Kind: "text"},
		{Env: "LOOKALIKE_TLDS", Label: "Lookalike TLDs (comma-separated)", Kind: "text"},
		{Env: "DNS_RESOLVER", Label: "DNS resolver", Kind: "select", Options: []string{"system", "doh"}, Default: "system"},
		{Env: "GITHUB_QUERY_TERMS", Label: "GitHub terms paired with each domain", Kind: "text"},
	}},
}

type settingFieldView struct {
	settingField
	Value    string // current value, non-secret
	Masked   string // masked current value, secret fields
	On       bool   // current state, bool fields
	Origin   string // originDefault, originEnv or originSettings
	Overlaid bool   // a Settings-page value hides a different .env value
}

type settingsGroupView struct {
	Name   string
	Fields []settingFieldView
}

type settingsData struct {
	Groups []settingsGroupView
	Err    string
}

// buildSettingsView shows each field's effective value and where it comes
// from: .env (or the environment), a Settings-page override, or the default.
func buildSettingsView(baseline, stored map[string]string) []settingsGroupView {
	var out []settingsGroupView
	for _, g := range settingGroups {
		gv := settingsGroupView{Name: g.Name}
		for _, f := range g.Fields {
			// The effective value is shown even when it is a default, so
			// saving the form never flips a default-on toggle off.
			cur, origin := resolveSetting(f, baseline, stored)
			fv := settingFieldView{settingField: f, Origin: origin,
				Overlaid: origin == originSettings && baseline[f.Env] != "" && cur != baseline[f.Env]}
			switch {
			case f.Secret:
				fv.Masked = config.Mask(cur)
			case f.Kind == "bool":
				fv.On = cur == "true"
			default:
				fv.Value = cur
			}
			gv.Fields = append(gv.Fields, fv)
		}
		out = append(out, gv)
	}
	return out
}

func (s *Server) settingsView() []settingsGroupView {
	stored, err := s.store.AllSettings()
	if err != nil {
		s.log.Warn("settings: read overrides failed", "err", err)
	}
	return buildSettingsView(s.baseline, stored)
}

func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	s.renderSettings(w, settingsData{Groups: s.settingsView()})
}

func (s *Server) renderSettings(w http.ResponseWriter, d settingsData) {
	s.render(w, "settings", pageData{
		Nav: "settings", Title: "Settings", Heading: "Settings",
		Description: "Edit configuration here — saving applies it and restarts the service.",
		Data:        d,
	})
}

func (s *Server) handleSettingsSave(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}

	// Validate before persisting anything.
	for env, val := range map[string]string{
		"WEBHOOK_MIN_SEVERITY": strings.TrimSpace(r.FormValue("WEBHOOK_MIN_SEVERITY")),
		"EMAIL_MIN_SEVERITY":   strings.TrimSpace(r.FormValue("EMAIL_MIN_SEVERITY")),
	} {
		if val != "" && !models.ValidSeverity(val) {
			s.settingsError(w, env+" is invalid")
			return
		}
	}
	if lvl := strings.TrimSpace(r.FormValue("LOG_LEVEL")); lvl != "" &&
		lvl != "debug" && lvl != "info" && lvl != "warn" && lvl != "error" {
		s.settingsError(w, "LOG_LEVEL is invalid")
		return
	}
	if port := strings.TrimSpace(r.FormValue("SMTP_PORT")); port != "" {
		if _, err := strconv.Atoi(port); err != nil {
			s.settingsError(w, "SMTP_PORT must be a number")
			return
		}
	}
	if err := collectors.ValidateProxySetting(r.FormValue("TELEGRAM_PROXY")); err != nil {
		s.settingsError(w, "TELEGRAM_PROXY: "+err.Error())
		return
	}
	if err := validateWebhookURL(r.FormValue("WEBHOOK_URL")); err != nil {
		s.settingsError(w, "WEBHOOK_URL: "+err.Error())
		return
	}
	if err := validateEmailList(r.FormValue("SMTP_TO")); err != nil {
		s.settingsError(w, "SMTP_TO: "+err.Error())
		return
	}
	if from := strings.TrimSpace(r.FormValue("SMTP_FROM")); from != "" {
		if err := validateEmailList(from); err != nil {
			s.settingsError(w, "SMTP_FROM: "+err.Error())
			return
		}
	}
	if win := strings.TrimSpace(r.FormValue("FETCH_WINDOW_DAYS")); win != "" {
		if n, err := strconv.Atoi(win); err != nil || n < 1 {
			s.settingsError(w, "FETCH_WINDOW_DAYS must be a positive number of days")
			return
		}
	}

	// Persist only the fields the request carries, so a partial save (a
	// script, or a forged request) never blanks unrelated settings. The form
	// sends every field; each bool is preceded by a hidden "false" so an
	// unchecked box is still present.
	//
	// Only real changes are stored. A value equal to what .env (or the
	// default) gives removes the override, so .env stays in charge of it and
	// a later edit to .env takes effect. "Reset to .env" removes it too.
	for _, g := range settingGroups {
		for _, f := range g.Fields {
			if r.PostForm.Get(f.Env+"__reset") != "" {
				if err := s.store.DeleteSetting(f.Env); err != nil {
					s.settingsError(w, err.Error())
					return
				}
				continue
			}
			clear := f.Secret && r.PostForm.Get(f.Env+"__clear") != ""
			vals, present := r.PostForm[f.Env]
			if !present && !clear {
				continue
			}
			v := ""
			if present {
				v = strings.TrimSpace(vals[len(vals)-1])
			}
			switch {
			case clear:
				v = "" // "Clear" ticked
			case f.Kind == "bool":
				if v != "true" {
					v = "false"
				}
			case f.Secret && v == "":
				continue // blank => keep current secret
			}
			var err error
			if v == baseValue(f, s.baseline) {
				err = s.store.DeleteSetting(f.Env)
			} else {
				// Includes a cleared secret that .env sets: the empty
				// override is what hides the .env value.
				err = s.store.PutSetting(f.Env, v)
			}
			if err != nil {
				s.settingsError(w, err.Error())
				return
			}
		}
	}

	if s.restart == nil {
		// No restart hook (e.g. tests) — just confirm.
		w.Header().Set("HX-Redirect", "/settings")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write([]byte(restartPage))
	go s.restart()
}

func (s *Server) settingsError(w http.ResponseWriter, msg string) {
	s.renderSettings(w, settingsData{Groups: s.settingsView(), Err: msg})
}

// restartPage is shown after a settings save; it reconnects once the service
// has restarted with the new configuration.
const restartPage = `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="color-scheme" content="dark">
<meta http-equiv="refresh" content="5; url=/settings">
<title>Restarting · openTIcollect</title>
<link rel="icon" href="/static/favicon.svg">
<link rel="stylesheet" href="/static/style.css">
</head><body><main class="container"><div class="page-head"><h1>Configuration saved</h1>
<p class="muted">Applying the new settings and restarting the service — this page reconnects in a few seconds.</p>
</div></main></body></html>`

func (s *Server) handleTestWebhook(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	wh := notifier.NewWebhookSink(s.cfg.WebhookURL, s.cfg.WebhookSecret,
		"info", collectors.DefaultHTTPClient())
	if wh == nil {
		w.Write([]byte(`<span class="status-err">WEBHOOK_URL not configured</span>`))
		return
	}
	if err := wh.Send(r.Context(), testFinding()); err != nil {
		w.Write([]byte(`<span class="status-err">` +
			template.HTMLEscapeString(err.Error()) + `</span>`))
		return
	}
	w.Write([]byte(`<span class="status-ok">Test webhook delivered</span>`))
}

func (s *Server) handleTestEmail(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	em := notifier.NewEmailSink(s.cfg.SMTPHost, s.cfg.SMTPPort, s.cfg.SMTPUser,
		s.cfg.SMTPPass, s.cfg.SMTPFrom, s.cfg.SMTPTo, "info")
	if em == nil {
		w.Write([]byte(`<span class="status-err">SMTP is not fully configured</span>`))
		return
	}
	if err := em.Send(r.Context(), testFinding()); err != nil {
		w.Write([]byte(`<span class="status-err">` +
			template.HTMLEscapeString(err.Error()) + `</span>`))
		return
	}
	w.Write([]byte(`<span class="status-ok">Test email delivered</span>`))
}

func testFinding() models.Finding {
	return models.Finding{
		Source:         "openticollect",
		MatchedKeyword: "test",
		Severity:       "info",
		Excerpt:        "This is a test alert from openTIcollect.",
	}
}

// validateWebhookURL accepts "" (off) or an absolute http(s) URL with a host.
func validateWebhookURL(v string) error {
	v = strings.TrimSpace(v)
	if v == "" {
		return nil
	}
	u, err := url.Parse(v)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("must be a full http:// or https:// address, such as https://hooks.example.com/otc")
	}
	return nil
}

// validateEmailList accepts "" or comma-separated email addresses.
func validateEmailList(v string) error {
	for _, a := range strings.Split(v, ",") {
		a = strings.TrimSpace(a)
		if a == "" {
			continue
		}
		if _, err := mail.ParseAddress(a); err != nil {
			return fmt.Errorf("%q is not an email address", a)
		}
	}
	return nil
}
