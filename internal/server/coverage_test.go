package server

import (
	"strings"
	"testing"
	"time"

	"openticollect/internal/models"
)

func TestCoveragePage(t *testing.T) {
	e := newTestEnv(t, nil)
	if _, body := e.do(t, "GET", "/coverage", nil); !strings.Contains(body, "Nothing to map yet") {
		t.Fatalf("an empty watchlist must say so: %.300s", body)
	}
	if _, err := e.store.CreateKeyword("acme.com", "literal", "warn"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.CreateAsset("acme-shop.com", "owned", ""); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if err := e.store.RecordRun("phishfeeds", now.Add(-time.Minute), now, true, 10, 1, ""); err != nil {
		t.Fatal(err)
	}
	if err := e.store.RecordRun("telegram", now.Add(-time.Minute), now, false, 0, 0, "t.me: connection refused"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.InsertFindings([]models.Finding{{Source: "phishfeeds", SourceURL: "https://urlscan.io/domain/acme-login.top",
		MatchedKeyword: "acme.com", Severity: "critical", Excerpt: "x", Hash: "h1", Status: "new"}}); err != nil {
		t.Fatal(err)
	}
	resp, body := e.do(t, "GET", "/coverage", nil)
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	for _, want := range []string{
		"acme.com", "acme-shop.com", "owned domain",
		`cov cov-covered`,                              // phishing has working sources
		"phishfeeds: working",                          // cell tooltip
		"telegram: failing (t.me: connection refused)", // a failing source is named
		`href="/findings?q=acme.com">1</a>`,
		"Not covered by design",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("coverage page lacks %q", want)
		}
	}
	if _, body := e.do(t, "GET", "/", nil); !strings.Contains(body, `href="/coverage#gaps"`) {
		t.Error("the dashboard must link to the coverage map once something is watched")
	}
}
