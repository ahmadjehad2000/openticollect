// Package collectors defines the Collector interface and the individual
// threat-intelligence source collectors.
package collectors

import (
	"context"
	"log/slog"
	"net/http"
	"slices"
	"sync/atomic"
	"time"

	"openticollect/internal/config"
	"openticollect/internal/models"
	"openticollect/internal/version"
)

// Collector is one threat-intelligence source.
type Collector interface {
	Name() string                           // stable id, e.g. "rssfeeds"
	Enabled(cfg *config.Config) bool        // true when MissingEnv is empty
	MissingEnv(cfg *config.Config) []string // env vars needed but unset
	Interval() time.Duration                // base interval; scheduler adds +/-10% jitter
	Run(ctx context.Context, in Input) (Result, error)
}

// Input is passed to every collector run.
type Input struct {
	Keywords []models.Keyword
	// Assets are the user's own and defensively registered domains.
	Assets []models.Asset
	HTTP   *http.Client
	Tor    *http.Client // nil if Tor disabled
	Logger *slog.Logger
	State  State // persistent per-collector memory; nil => throwaway
	// Shared is memory every collector can read and write, for facts one
	// collector learns and another uses (certwatch's hostnames for
	// domainwatch). nil => throwaway.
	Shared State
}

// Budgeted is implemented by collectors that need longer than the default
// per-run time budget (deep crawls, slow APIs).
type Budgeted interface {
	Timeout() time.Duration
}

// RunTimeout returns c's own time budget when it declares one, else def.
func RunTimeout(c Collector, def time.Duration) time.Duration {
	if b, ok := c.(Budgeted); ok && b.Timeout() > 0 {
		return b.Timeout()
	}
	return def
}

// Result is what a collector run produces.
type Result struct {
	ItemsFetched int
	Findings     []models.Finding
	// Warning reports a run that worked only in part: one of several sites
	// failed, or the upstream answered with stale data. The run is recorded
	// as OK (its findings are kept and it never counts towards auto-pause),
	// and the warning marks the source degraded in the UI.
	Warning string
}

// userAgent is sent on every request. It defaults to the openTIcollect
// version string; SetUserAgent overrides it (HTTP_USER_AGENT), which helps
// with sites that refuse non-browser clients. It is atomic because a settings
// restart sets it while the previous run's last requests may still be in flight.
var userAgent atomic.Pointer[string]

// SetUserAgent overrides the User-Agent for every collector request. An empty
// value restores the default, so clearing the setting takes effect on restart.
func SetUserAgent(ua string) {
	if ua == "" {
		userAgent.Store(nil)
		return
	}
	userAgent.Store(&ua)
}

// UserAgent reports the User-Agent collectors currently send.
func UserAgent() string {
	if p := userAgent.Load(); p != nil {
		return *p
	}
	return version.String()
}

// uaTransport injects the User-Agent on every request.
type uaTransport struct{ rt http.RoundTripper }

func (t uaTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r2 := r.Clone(r.Context())
	if r2.Header.Get("User-Agent") == "" {
		r2.Header.Set("User-Agent", UserAgent())
	}
	return t.rt.RoundTrip(r2)
}

// DefaultHTTPClient is the shared client: 30s timeout, custom User-Agent.
func DefaultHTTPClient() *http.Client {
	return &http.Client{
		Timeout:   30 * time.Second,
		Transport: uaTransport{rt: http.DefaultTransport},
	}
}

// All returns every collector, constructed against cfg.
func All(cfg *config.Config) []Collector {
	return []Collector{
		NewOTX(cfg),
		NewAbuseIPDB(cfg),
		NewAbuseCH(cfg),
		NewFeodo(cfg),
		NewPulsedive(cfg),
		NewIntelX(cfg),
		NewHIBP(cfg),
		NewNVD(cfg),
		NewCISAKEV(cfg),
		NewPastes(cfg),
		NewWebscraper(cfg),
		NewSecretScanner(cfg),
		NewRSSFeeds(cfg),
		NewTelegram(cfg),
		NewX(cfg),
		NewDarkweb(cfg),
		NewRansomware(cfg),
		NewCertWatch(cfg),
		NewLookalike(cfg),
		NewDomainWatch(cfg),
		NewGitHub(cfg),
	}
}

// KeywordsFor returns the keywords that apply to a collector: those with no
// collector scope, and those whose scope names it.
func KeywordsFor(kws []models.Keyword, collector string) []models.Keyword {
	out := make([]models.Keyword, 0, len(kws))
	for _, k := range kws {
		if len(k.Sources) == 0 || slices.Contains(k.Sources, collector) {
			out = append(out, k)
		}
	}
	return out
}
