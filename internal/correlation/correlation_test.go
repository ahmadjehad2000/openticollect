package correlation

import (
	"fmt"
	"testing"
	"time"

	"openticollect/internal/models"
)

var now = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

func f(source, kw, sev string, age time.Duration) models.Finding {
	return models.Finding{Source: source, MatchedKeyword: kw, Severity: sev,
		SourceURL: "https://" + source + ".example/x", CreatedAt: now.Add(-age)}
}

func TestSmartCorrelateMultiSource(t *testing.T) {
	alerts := smartCorrelate([]models.Finding{
		f("telegram", "contoso.com", "warn", time.Hour),
		f("darkweb", "contoso.com", "critical", 2*time.Hour),
		f("rssfeeds", "other.example", "info", time.Hour),
	}, now)
	if len(alerts) != 1 {
		t.Fatalf("got %d alerts, want 1: %+v", len(alerts), alerts)
	}
	a := alerts[0]
	if a.Keyword != "contoso.com" || a.Severity != "critical" || len(a.Evidence) != 2 {
		t.Fatalf("alert = %+v; want contoso.com, critical (max severity), 2 evidence items", a)
	}
}

func TestSmartCorrelateBurstAndWindow(t *testing.T) {
	var fs []models.Finding
	for i := 0; i < burstThreshold; i++ {
		fs = append(fs, f("telegram", "burst.example", "info", time.Duration(i)*time.Minute))
	}
	if got := smartCorrelate(fs, now); len(got) != 1 {
		t.Fatalf("burst of %d from one source: got %d alerts, want 1", burstThreshold, len(got))
	}
	old := []models.Finding{f("telegram", "k", "warn", 48*time.Hour), f("darkweb", "k", "warn", 48*time.Hour)}
	if got := smartCorrelate(old, now); len(got) != 0 {
		t.Fatalf("findings outside the 24h window correlated: %+v", got)
	}
}

func TestCorrelationNeverCorrelatesItself(t *testing.T) {
	got := smartCorrelate([]models.Finding{
		f(Source, "k", "critical", time.Minute), f("telegram", "k", "warn", time.Minute),
	}, now)
	if len(got) != 0 {
		t.Fatalf("correlation output fed back into correlation: %+v", got)
	}
}

func TestCustomRuleThresholds(t *testing.T) {
	rule := models.CorrelationRule{Name: "r", Keyword: "contoso.com", MinSources: 3, MinCount: 3,
		WindowMinutes: 60, Severity: "critical", Enabled: true}
	two := []models.Finding{f("telegram", "contoso.com", "info", time.Minute), f("darkweb", "contoso.com", "info", time.Minute)}
	if got := customCorrelate(rule, two, now); len(got) != 0 {
		t.Fatalf("2 sources fired a 3-source rule: %+v", got)
	}
	three := append(two, f("github", "contoso.com", "info", time.Minute))
	got := customCorrelate(rule, three, now)
	if len(got) != 1 || got[0].Severity != "critical" || got[0].Rule != "r" {
		t.Fatalf("3 sources: got %+v, want one critical alert from rule r", got)
	}
	late := append(two, f("github", "contoso.com", "info", 2*time.Hour))
	if got := customCorrelate(rule, late, now); len(got) != 0 {
		t.Fatalf("finding outside the rule window counted: %+v", got)
	}
}

func TestAlertToFindingDedupesPerDay(t *testing.T) {
	a := Alert{Engine: "smart", Rule: "smart-correlation", Keyword: "k", Severity: "warn"}
	h1 := AlertToFinding(a, now).Hash
	h2 := AlertToFinding(a, now.Add(time.Hour)).Hash
	h3 := AlertToFinding(a, now.Add(24*time.Hour)).Hash
	if h1 != h2 || h1 == h3 {
		t.Fatalf("hash should repeat within a day and change the next day: %s %s %s", h1, h2, h3)
	}
}

// Nine pages of one website read by the site crawler are one thing, not an
// activity burst; nine Telegram posts still are.
func TestBurstCountsCrawledSiteOnce(t *testing.T) {
	var pages, posts []models.Finding
	for i := 0; i < 9; i++ {
		pages = append(pages, models.Finding{Source: "webscraper", MatchedKeyword: "zaintech", Severity: "critical",
			SourceURL: fmt.Sprintf("https://www.zaintech.com/page%d", i), CreatedAt: now.Add(-time.Minute)})
		posts = append(posts, models.Finding{Source: "telegram", MatchedKeyword: "zaintech", Severity: "warn",
			SourceURL: fmt.Sprintf("https://t.me/leaks/%d", 100+i), CreatedAt: now.Add(-time.Minute)})
	}
	if got := smartCorrelate(pages, now); len(got) != 0 {
		t.Fatalf("pages of one crawled site made a burst: %+v", got)
	}
	if got := smartCorrelate(posts, now); len(got) != 1 {
		t.Fatalf("9 Telegram posts: %d alerts, want 1", len(got))
	}
	var sites []models.Finding
	for i := 0; i < 5; i++ {
		sites = append(sites, models.Finding{Source: "webscraper", MatchedKeyword: "zaintech", Severity: "warn",
			SourceURL: fmt.Sprintf("https://forum%d-example.net/t", i), CreatedAt: now.Add(-time.Minute)})
	}
	if got := smartCorrelate(sites, now); len(got) != 1 {
		t.Fatalf("5 different crawled sites: %d alerts, want 1", len(got))
	}
}
