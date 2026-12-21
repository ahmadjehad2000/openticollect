//go:build live

// Live checks against the real upstream services. They need network access
// and are excluded from normal runs:
//
//	go test -tags live -run Live -v ./internal/collectors/
//
// LIVE_DOMAIN (default paypal.com) is the domain keyword used.
package collectors

import (
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"openticollect/internal/config"
	"openticollect/internal/models"
)

func liveInput(t *testing.T) Input {
	d := os.Getenv("LIVE_DOMAIN")
	if d == "" {
		d = "paypal.com"
	}
	return Input{
		Keywords: []models.Keyword{kw(d, "warn")},
		HTTP:     DefaultHTTPClient(),
		Logger:   slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug})),
		State:    NewMemState(),
	}
}

func TestLiveCertWatch(t *testing.T) {
	cw := NewCertWatch(&config.Config{EnableCertWatch: true, FetchWindowDays: 30})
	in := liveInput(t)
	start := time.Now()
	res, err := cw.Run(t.Context(), in)
	t.Logf("certwatch: %s, err=%v, items=%d, findings=%d, warning=%q",
		time.Since(start).Round(time.Second), err, res.ItemsFetched, len(res.Findings), res.Warning)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range res.Findings[:min(5, len(res.Findings))] {
		t.Logf("  %s %s", f.Severity, f.Excerpt)
	}
}

func TestLivePastes(t *testing.T) {
	p := NewPastes(&config.Config{})
	in := liveInput(t)
	start := time.Now()
	res, err := p.Run(t.Context(), in)
	t.Logf("pastes: %s, err=%v, items=%d, findings=%d, warning=%q",
		time.Since(start).Round(time.Second), err, res.ItemsFetched, len(res.Findings), res.Warning)
	if err != nil {
		t.Fatal(err)
	}
	res2, _ := p.Run(t.Context(), in)
	t.Logf("pastes second run (seen pastes skipped): items=%d warning=%q", res2.ItemsFetched, res2.Warning)
}

// TestLiveLookalike times a full hunt over LIVE_DOMAINS (comma-separated,
// default 10 well-known domains), then a second run that uses the cache.
func TestLiveLookalike(t *testing.T) {
	list := os.Getenv("LIVE_DOMAINS")
	if list == "" {
		list = "paypal.com,fortinet.com,contoso.com,stripe.com,shopify.com,dropbox.com,zoom.us,okta.com,coinbase.com,slack.com"
	}
	var kws []models.Keyword
	for _, d := range strings.Split(list, ",") {
		kws = append(kws, kw(strings.TrimSpace(d), "warn"))
	}
	l := NewLookalike(&config.Config{EnableLookalike: true, LookalikeMax: 800, LookalikeWorkers: 64,
		DNSResolver: "system", LookalikeTLDs: strings.Split(defaultTestTLDs, ",")})
	in := liveInput(t)
	in.Keywords = kws
	for run := 1; run <= 2; run++ {
		start := time.Now()
		res, err := l.Run(t.Context(), in)
		t.Logf("lookalike run %d: %d domains, %s, err=%v, checked=%d, findings=%d",
			run, len(kws), time.Since(start).Round(time.Second), err, res.ItemsFetched, len(res.Findings))
	}
}

const defaultTestTLDs = "com,net,org,co,io,info,biz,xyz,online,site,app,shop,top,live,support"

func TestLiveDomainWatch(t *testing.T) {
	dw := NewDomainWatch(&config.Config{EnableDomainWatch: true, DNSResolver: "system"})
	in := liveInput(t)
	in.Shared = NewMemState()
	for run := 1; run <= 2; run++ {
		start := time.Now()
		res, err := dw.Run(t.Context(), in)
		t.Logf("domainwatch run %d: %s, err=%v, items=%d, findings=%d, warning=%q",
			run, time.Since(start).Round(time.Second), err, res.ItemsFetched, len(res.Findings), res.Warning)
		for _, f := range res.Findings {
			t.Logf("  %s %s", f.Severity, f.Excerpt)
		}
	}
	snap, _ := in.State.Get("dns:" + protectedDomains(in)[0].Domain)
	t.Logf("snapshot: %s", snap)
}

// TestLiveRansomwareIPv4 reads both ransomware trackers with
// NETWORK_IPV4_ONLY on, as on networks whose IPv6 is broken.
func TestLiveRansomwareIPv4(t *testing.T) {
	SetIPv4Only(true)
	t.Cleanup(func() { SetIPv4Only(false) })
	r := NewRansomware(&config.Config{EnableRansomware: true})
	start := time.Now()
	res, err := r.Run(t.Context(), liveInput(t))
	t.Logf("ransomware over IPv4: %s, err=%v, items=%d, warning=%q",
		time.Since(start).Round(time.Second), err, res.ItemsFetched, res.Warning)
	if err != nil {
		t.Fatal(err)
	}
	if res.ItemsFetched == 0 {
		t.Fatal("no victims read")
	}
}

// TestLiveStealerExposure uses contoso.com: paypal.com is too large for the
// free search and must come back as a warning, not a failure.
func TestLiveStealerExposure(t *testing.T) {
	in := liveInput(t)
	in.Keywords = []models.Keyword{kw("contoso.com", "warn"), kw("paypal.com", "warn")}
	res, err := NewStealerExposure(&config.Config{}).Run(t.Context(), in)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("items=%d warning=%q", res.ItemsFetched, res.Warning)
	for _, f := range res.Findings {
		t.Logf("[%s] %s", f.Severity, f.Excerpt)
	}
	if len(res.Findings) != 1 || !strings.Contains(res.Warning, "paypal.com") {
		t.Fatalf("want one contoso.com finding and a paypal.com warning")
	}
}

func TestLivePhishFeeds(t *testing.T) {
	in := liveInput(t)
	p := NewPhishFeeds(&config.Config{DNSResolver: "doh"})
	res, err := p.Run(t.Context(), in)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("items=%d findings=%d warning=%q", res.ItemsFetched, len(res.Findings), res.Warning)
	for i, f := range res.Findings {
		if i == 15 {
			break
		}
		t.Logf("[%s] %s", f.Severity, f.Excerpt)
	}
	if res.ItemsFetched < 10000 {
		t.Fatalf("the feeds and the day's new domains should give tens of thousands of entries, got %d", res.ItemsFetched)
	}
}

func TestLiveURLScan(t *testing.T) {
	in := liveInput(t)
	res, err := NewURLScan(&config.Config{}).Run(t.Context(), in)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("items=%d findings=%d warning=%q", res.ItemsFetched, len(res.Findings), res.Warning)
	for i, f := range res.Findings {
		if i == 15 {
			break
		}
		t.Logf("[%s] %s %s", f.Severity, f.SourceURL, f.Excerpt)
	}
}
