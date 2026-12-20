// Package config loads and validates runtime configuration from the environment.
package config

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/joho/godotenv"
	"openticollect/internal/models"
)

type Config struct {
	ListenAddr    string
	DatabasePath  string
	LogLevel      string
	BasicAuthUser string
	BasicAuthPass string
	// TLSCertFile and TLSKeyFile, set together, make the console serve HTTPS.
	TLSCertFile string
	TLSKeyFile  string
	APIKey      string

	WebhookURL         string
	WebhookSecret      string
	WebhookMinSeverity string
	SMTPHost           string
	SMTPPort           int
	SMTPUser           string
	SMTPPass           string
	SMTPFrom           string
	SMTPTo             []string
	EmailMinSeverity   string

	OTXAPIKey    string
	AbuseIPDBKey string
	AbuseCHKey   string
	PulsediveKey string
	IntelXKey    string
	NVDAPIKey    string

	WebscraperURLs   []string
	SecretScanURLs   []string
	RSSFeeds         []string
	TelegramChannels []string

	// X (Twitter) is read via Nitter, the keyless open-source front-end.
	XNitterInstances []string // Nitter base URLs, tried in order
	XAccounts        []string // optional X handles whose timelines are scanned

	TorProxy    string
	OnionURLs   []string
	EnableAhmia bool

	// Telegram crawl depth.
	TelegramBackfillPages int  // pages walked back the first time a channel is seen
	TelegramDiscovery     bool // follow forwards/links to find new public channels
	TelegramDiscoverMax   int  // cap on auto-discovered channels kept
	// TelegramProxy routes Telegram fetches through a proxy, for networks that
	// block t.me: an http, https, socks5 or socks5h URL, or "tor" for TOR_PROXY.
	TelegramProxy string
	// PastebinScrape lists Pastebin pastes through its scraping API (PRO
	// account and allowlisted IP) instead of the public archive page.
	PastebinScrape bool

	// Dark-web crawler.
	OnionSearchURLs        []string // extra onion search engines, "{q}" = query
	DarkwebMaxPages        int      // page budget per run over Tor
	DarkwebDepth           int      // same-site link depth from each seed
	TorConcurrency         int      // parallel Tor fetches
	DarkwebRansomwareSeeds bool     // seed the crawl with live ransomware leak sites

	// Brand and domain protection.
	EnableRansomware  bool     // ransomware leak-site victim monitoring
	EnableCertWatch   bool     // Certificate Transparency watch (crt.sh)
	EnableLookalike   bool     // typosquat / lookalike domain detection
	EnableDomainWatch bool     // DNS change, takeover and expiry watch on owned domains
	LookalikeMax      int      // max permutations checked per watched domain
	LookalikeWorkers  int      // parallel DNS lookups for the lookalike hunt
	RetentionDays     int      // days to keep reviewed/suppressed findings; 0 keeps all
	LookalikeTLDs     []string // extra TLDs tried for each watched domain
	DNSResolver       string   // "system" | "doh"
	GitHubToken       string   // GitHub code search for leaked secrets
	GitHubQueryTerms  []string // terms paired with each watched domain

	// UserAgent overrides the collectors' User-Agent when set.
	UserAgent string

	// FetchWindowDays is how far back time-windowed collectors look.
	FetchWindowDays int
}

// defaultRSSFeeds is the out-of-the-box watchlist: general security/breach
// reporting plus dedicated ransomware/data-leak trackers. Leak trackers are
// the highest-signal sources for the brand-protection mission.
const defaultRSSFeeds = "https://www.databreaches.net/feed/," +
	"https://krebsonsecurity.com/feed/," +
	"https://www.bleepingcomputer.com/feed/," +
	"https://feeds.feedburner.com/TheHackersNews," +
	"https://www.darkreading.com/rss.xml," +
	"https://therecord.media/feed/," +
	"https://ransomware.live/rss.xml," +
	"https://www.ransomlook.io/rss"

// defaultTelegramChannels is the out-of-the-box public Telegram watchlist. The
// telegram collector scrapes each channel's public t.me/s/ preview feed for
// watchlist-keyword mentions — leak/breach chatter naming a brand asset.
//
// Only channels verified live at the time of writing are listed: the criminal
// Telegram landscape is highly volatile (Telegram's 2025 enforcement removes
// 100k+ channels/day), so most published "leak channel" handles are already
// dead. Curate this list and add more on the Settings page as the ecosystem
// shifts — a dead channel is harmless (it is logged and skipped).
const defaultTelegramChannels = "vxunderground," + // malware & breach/ransomware intel
	"darkwebinformer_news," + // data-breach / leak / ransomware reporting
	"nusacloud" // credential-dump / stealer-log channel

// defaultLookalikeTLDs are the TLDs most abused for brand-lookalike
// registrations; each watched domain's own TLD is always tried as well.
const defaultLookalikeTLDs = "com,net,org,co,io,info,biz,xyz,online,site,app,shop,top,live,support"

// Load reads .env (if present) then the process environment.
func Load() (*Config, error) {
	_ = godotenv.Load() // absent .env is fine
	return loadFrom(getenvOS)
}

// loadFrom is the testable core; getenv resolves a single variable.
func loadFrom(getenv func(string) string) (*Config, error) {
	str := func(key, def string) string {
		if v := strings.TrimSpace(getenv(key)); v != "" {
			return v
		}
		return def
	}

	cfg := &Config{
		ListenAddr:    str("LISTEN_ADDR", "127.0.0.1:8080"),
		DatabasePath:  str("DATABASE_PATH", "./data/openticollect.db"),
		LogLevel:      str("LOG_LEVEL", "info"),
		BasicAuthUser: getenv("BASIC_AUTH_USER"),
		BasicAuthPass: getenv("BASIC_AUTH_PASS"),
		TLSCertFile:   strings.TrimSpace(getenv("TLS_CERT_FILE")),
		TLSKeyFile:    strings.TrimSpace(getenv("TLS_KEY_FILE")),
		APIKey:        getenv("API_KEY"),

		WebhookURL:         getenv("WEBHOOK_URL"),
		WebhookSecret:      getenv("WEBHOOK_SECRET"),
		WebhookMinSeverity: str("WEBHOOK_MIN_SEVERITY", "warn"),
		SMTPHost:           getenv("SMTP_HOST"),
		SMTPUser:           getenv("SMTP_USER"),
		SMTPPass:           getenv("SMTP_PASS"),
		SMTPFrom:           getenv("SMTP_FROM"),
		SMTPTo:             splitList(getenv("SMTP_TO")),
		EmailMinSeverity:   str("EMAIL_MIN_SEVERITY", "critical"),

		OTXAPIKey:    getenv("OTX_API_KEY"),
		AbuseIPDBKey: getenv("ABUSEIPDB_API_KEY"),
		AbuseCHKey:   getenv("ABUSECH_AUTH_KEY"),
		PulsediveKey: getenv("PULSEDIVE_API_KEY"),
		IntelXKey:    getenv("INTELX_API_KEY"),
		NVDAPIKey:    getenv("NVD_API_KEY"),

		WebscraperURLs:   splitList(getenv("WEBSCRAPER_URLS")),
		SecretScanURLs:   splitList(getenv("SECRETSCAN_URLS")),
		RSSFeeds:         splitList(str("RSS_FEEDS", defaultRSSFeeds)),
		TelegramChannels: splitList(str("TELEGRAM_CHANNELS", defaultTelegramChannels)),
		XNitterInstances: splitList(getenv("X_NITTER_INSTANCES")),
		XAccounts:        splitList(getenv("X_ACCOUNTS")),

		TorProxy:    getenv("TOR_PROXY"),
		OnionURLs:   splitList(getenv("ONION_URLS")),
		EnableAhmia: str("ENABLE_AHMIA", "true") == "true",

		TelegramDiscovery: str("TELEGRAM_DISCOVERY", "true") == "true",
		TelegramProxy:     strings.TrimSpace(getenv("TELEGRAM_PROXY")),
		PastebinScrape:    str("PASTEBIN_SCRAPE", "false") == "true",

		OnionSearchURLs:        splitList(getenv("ONION_SEARCH_URLS")),
		DarkwebRansomwareSeeds: str("DARKWEB_RANSOMWARE_SEEDS", "true") == "true",

		EnableRansomware:  str("ENABLE_RANSOMWARE", "true") == "true",
		EnableCertWatch:   str("ENABLE_CERTWATCH", "true") == "true",
		EnableLookalike:   str("ENABLE_LOOKALIKE", "true") == "true",
		EnableDomainWatch: str("ENABLE_DOMAINWATCH", "true") == "true",
		LookalikeTLDs:     splitList(str("LOOKALIKE_TLDS", defaultLookalikeTLDs)),
		DNSResolver:       str("DNS_RESOLVER", "system"),
		GitHubToken:       getenv("GITHUB_TOKEN"),
		GitHubQueryTerms:  splitList(str("GITHUB_QUERY_TERMS", "password,secret,api_key,token")),

		UserAgent: getenv("HTTP_USER_AGENT"),
	}

	ints := []struct {
		key  string
		def  int
		min  int
		dest *int
	}{
		{"TELEGRAM_BACKFILL_PAGES", 3, 1, &cfg.TelegramBackfillPages},
		{"TELEGRAM_DISCOVER_MAX", 30, 0, &cfg.TelegramDiscoverMax},
		{"DARKWEB_MAX_PAGES", 300, 1, &cfg.DarkwebMaxPages},
		{"DARKWEB_DEPTH", 2, 0, &cfg.DarkwebDepth},
		{"TOR_CONCURRENCY", 6, 1, &cfg.TorConcurrency},
		{"LOOKALIKE_MAX", 800, 10, &cfg.LookalikeMax},
		{"LOOKALIKE_WORKERS", 64, 1, &cfg.LookalikeWorkers},
		{"RETENTION_DAYS", 180, 0, &cfg.RetentionDays},
	}
	for _, it := range ints {
		n, err := strconv.Atoi(str(it.key, strconv.Itoa(it.def)))
		if err != nil {
			return nil, fmt.Errorf("config: %s invalid: %w", it.key, err)
		}
		if n < it.min {
			n = it.min
		}
		*it.dest = n
	}
	if cfg.LookalikeWorkers > 256 { // past this, resolvers rate-limit or drop queries
		cfg.LookalikeWorkers = 256
	}
	switch cfg.DNSResolver {
	case "system", "doh":
	default:
		return nil, fmt.Errorf("config: DNS_RESOLVER invalid: %q (system|doh)", cfg.DNSResolver)
	}

	port, err := strconv.Atoi(str("SMTP_PORT", "587"))
	if err != nil {
		return nil, fmt.Errorf("config: SMTP_PORT invalid: %w", err)
	}
	cfg.SMTPPort = port

	window, err := strconv.Atoi(str("FETCH_WINDOW_DAYS", "30"))
	if err != nil {
		return nil, fmt.Errorf("config: FETCH_WINDOW_DAYS invalid: %w", err)
	}
	if window < 1 {
		window = 1
	}
	cfg.FetchWindowDays = window

	if (cfg.TLSCertFile == "") != (cfg.TLSKeyFile == "") {
		return nil, fmt.Errorf("config: TLS_CERT_FILE and TLS_KEY_FILE must be set together")
	}

	switch cfg.LogLevel {
	case "debug", "info", "warn", "error":
	default:
		return nil, fmt.Errorf("config: LOG_LEVEL invalid: %q", cfg.LogLevel)
	}
	for key, val := range map[string]string{
		"WEBHOOK_MIN_SEVERITY": cfg.WebhookMinSeverity,
		"EMAIL_MIN_SEVERITY":   cfg.EmailMinSeverity,
	} {
		if !models.ValidSeverity(val) {
			return nil, fmt.Errorf("config: %s invalid: %q", key, val)
		}
	}
	return cfg, nil
}

// splitList parses a comma-separated value, trimming whitespace and dropping blanks.
func splitList(v string) []string {
	var out []string
	for _, part := range strings.Split(v, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// Mask renders a secret for display: last 4 chars, or "(not set)" when empty.
func Mask(secret string) string {
	if secret == "" {
		return "(not set)"
	}
	if len(secret) <= 4 {
		return "••••"
	}
	return "••••" + secret[len(secret)-4:]
}

// TLS reports whether the console serves HTTPS.
func (c *Config) TLS() bool { return c.TLSCertFile != "" && c.TLSKeyFile != "" }

// AuthEnabled reports whether basic auth guards the console.
func (c *Config) AuthEnabled() bool { return c.BasicAuthUser != "" && c.BasicAuthPass != "" }

// ExposedWithoutAuth reports whether the console listens beyond loopback with
// no password: anyone who can reach the port can read leaked credentials and
// change where alerts go.
func (c *Config) ExposedWithoutAuth() bool {
	return !c.AuthEnabled() && !loopbackAddr(c.ListenAddr)
}

// loopbackAddr reports whether a listen address only accepts local
// connections. An empty host (":8080") means every interface.
func loopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
