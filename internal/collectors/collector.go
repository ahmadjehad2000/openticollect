// Package collectors defines the Collector interface and the individual
// threat-intelligence source collectors.
package collectors

import (
	"context"
	"log/slog"
	"net"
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

// ipv4Only makes every collector connection use IPv4 (NETWORK_IPV4_ONLY).
// Some networks hand out IPv6 addresses but drop or cut IPv6 traffic; then a
// connection to a dual-stack site fails with a timeout or "unexpected EOF".
// It is atomic for the same reason as userAgent.
var ipv4Only atomic.Bool

// SetIPv4Only turns IPv4-only connections on or off.
func SetIPv4Only(on bool) { ipv4Only.Store(on) }

var directDialer = &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}

// dialNetwork picks the network to dial: "tcp4" in IPv4-only mode.
func dialNetwork(network string) string {
	if ipv4Only.Load() && (network == "tcp" || network == "tcp6") {
		return "tcp4"
	}
	return network
}

func dialDirect(ctx context.Context, network, addr string) (net.Conn, error) {
	return directDialer.DialContext(ctx, dialNetwork(network), addr)
}

// baseTransport is http.DefaultTransport with a dialer that honours
// NETWORK_IPV4_ONLY. Clients share it, and so its connection pool.
var baseTransport = func() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.DialContext = dialDirect
	return t
}()

// DefaultHTTPClient is the shared client: 30s timeout, custom User-Agent.
func DefaultHTTPClient() *http.Client {
	return &http.Client{
		Timeout:   30 * time.Second,
		Transport: uaTransport{rt: baseTransport},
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
		NewDarkweb(cfg),
		NewRansomware(cfg),
		NewCertWatch(cfg),
		NewLookalike(cfg),
		NewPhishFeeds(cfg),
		NewURLScan(cfg),
		NewStealerExposure(cfg),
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
