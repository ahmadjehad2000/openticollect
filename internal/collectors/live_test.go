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
