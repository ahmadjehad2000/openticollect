package coverage

import (
	"slices"
	"strings"
	"testing"
	"time"

	"openticollect/internal/collectors"
	"openticollect/internal/config"
)

// Every registered collector must be either mapped to categories or listed
// as context, and nothing may be mapped that does not exist: otherwise a new
// collector would silently be missing from the coverage map.
func TestEveryCollectorIsMapped(t *testing.T) {
	registered := map[string]bool{}
	for _, c := range collectors.All(&config.Config{}) {
		registered[c.Name()] = true
		_, mapped := Rules[c.Name()]
		if mapped == slices.Contains(Context, c.Name()) {
			t.Errorf("%s must be in exactly one of Rules and Context", c.Name())
		}
	}
	for name := range Rules {
		if !registered[name] {
			t.Errorf("Rules names %s, which is not a collector", name)
		}
	}
	for _, name := range Context {
		if !registered[name] {
			t.Errorf("Context names %s, which is not a collector", name)
		}
	}
	for name, r := range Rules {
		for _, c := range r.Categories {
			if !slices.ContainsFunc(Categories, func(k Category) bool { return k.ID == c }) {
				t.Errorf("%s: unknown category %q", name, c)
			}
		}
	}
}

func all(state string) map[string]Source {
	m := map[string]Source{}
	for name := range Rules {
		m[name] = Source{Name: name, State: state}
	}
	for _, name := range Context {
		m[name] = Source{Name: name, State: state}
	}
	return m
}

func cellOf(rep Report, row, cat string) Cell {
	for _, r := range rep.Rows {
		if r.Label != row {
			continue
		}
		for _, c := range r.Cells {
			if c.Category == cat {
				return c
			}
		}
	}
	return Cell{}
}

func TestBuildStates(t *testing.T) {
	src := all(SourceOK)
	failed := time.Date(2026, 12, 21, 14, 2, 0, 0, time.UTC)
	src["telegram"] = Source{Name: "telegram", State: SourceFailing, Detail: "t.me: connection refused", LastRun: &failed}
	src["darkweb"] = Source{Name: "darkweb", State: SourcePaused, Detail: "Tor proxy down"}
	src["ransomware"] = Source{Name: "ransomware", State: SourceOff}
	src["rssfeeds"] = Source{Name: "rssfeeds", State: SourceNeedsConfig, Detail: "needs RSS_FEEDS"}
	src["github"] = Source{Name: "github", State: SourceNeedsConfig, Detail: "needs GITHUB_TOKEN"}
	src["secretscanner"] = Source{Name: "secretscanner", State: SourceNeedsConfig, Detail: "needs SECRETSCAN_URLS"}
	src["pastes"] = Source{Name: "pastes", State: SourceOff}
	src["webscraper"] = Source{Name: "webscraper", State: SourceNeedsConfig, Detail: "needs WEBSCRAPER_URLS"}

	rows := []Row{
		{Label: "acme.com", Kind: "domain"},
		{Label: "Acme Corp", Kind: "text"},
		{Label: "acme-shop.com", Kind: "domain", FromAsset: true},
	}
	findings := map[[2]string]int{{"acme.com", "phishfeeds"}: 3, {"acme.com", "urlscan"}: 2, {"acme.com", "otx"}: 9}
	rep := Build(rows, src, findings)

	if c := cellOf(rep, "acme.com", "phishing"); c.State != Covered || c.Findings != 5 || c.Working != 4 {
		t.Errorf("phishing for a domain: want covered by 4 sources with 5 findings, got %+v", c)
	}
	if c := cellOf(rep, "acme.com", "extortion"); c.State != Degraded {
		t.Errorf("extortion: telegram failing, darkweb paused, the rest off: want degraded, got %s", c.State)
	}
	if c := cellOf(rep, "acme.com", "code"); c.State != Blind {
		t.Errorf("code: nothing configured or on: want blind, got %s", c.State)
	}
	if c := cellOf(rep, "Acme Corp", "phishing"); c.State != NA {
		t.Errorf("a phrase cannot be hunted in domain names: want n/a, got %s", c.State)
	}
	// An owned domain feeds only the collectors that read the asset list.
	if c := cellOf(rep, "acme-shop.com", "credentials"); c.State != Covered || len(c.Sources) != 1 || c.Sources[0].Name != "stealerexposure" {
		t.Errorf("owned domain credentials: want only stealerexposure, got %+v", c.Sources)
	}

	var codeGap, extortionGap *Gap
	for i, g := range rep.Gaps {
		switch {
		case g.Row == "acme.com" && g.Category == "Code & secrets":
			codeGap = &rep.Gaps[i]
		case g.Row == "acme.com" && g.Category == "Breach claims":
			extortionGap = &rep.Gaps[i]
		}
	}
	if codeGap == nil || !strings.Contains(codeGap.Text, "turn on pastes") || !strings.Contains(codeGap.Text, "needs GITHUB_TOKEN") {
		t.Errorf("blind code gap must name what to switch on and configure: %+v", codeGap)
	}
	if extortionGap == nil || !strings.Contains(extortionGap.Text, "telegram is failing since Dec 21 14:02 UTC: t.me: connection refused") {
		t.Errorf("degraded gap must say what broke and when: %+v", extortionGap)
	}
	if rep.Gaps[0].State != Blind {
		t.Errorf("blind spots must be listed first")
	}
	if len(rep.Context) != len(Context) {
		t.Errorf("context sources: %d", len(rep.Context))
	}
}

func TestScopedKeywordOnlyCountsItsSources(t *testing.T) {
	r := Row{Label: "acme", Kind: "brand", Scope: []string{"telegram"}}
	if Applies("pastes", r, "credentials") || !Applies("telegram", r, "credentials") {
		t.Error("a keyword scoped to telegram is watched by telegram alone")
	}
}
