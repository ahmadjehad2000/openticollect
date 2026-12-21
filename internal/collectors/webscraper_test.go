package collectors

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"openticollect/internal/models"
)

// The reported setup: WEBSCRAPER_URLS lists the user's own sites, and every
// page of them names the brand. Those pages must not become findings, while
// a third-party page that names the brand still does.
func TestWebscraperOwnSitesAreNotMentions(t *testing.T) {
	var mu sync.Mutex
	requested := map[string]bool{}
	page := func(body string) string {
		return "<html><head><title>Page</title></head><body>" + strings.Repeat("\n\t\t   \n", 400) + body + "</body></html>"
	}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requested[r.Header.Get("X-Host")+r.URL.Path] = true
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		switch r.Header.Get("X-Host") + r.URL.Path {
		case "www.zaintech.com/":
			fmt.Fprint(w, page(`ZainTech builds things. <a href="/about">About zaintech</a>
				<a href="/cdn-cgi/l/email-protection#abc">email</a>
				<script>var k = "AKIAABCDEFGHIJKLMNOP";</script>`))
		case "www.zaintech.com/about":
			fmt.Fprint(w, page(`About zaintech. Partner of medicalcircles.com.`))
		case "medicalcircles.com/":
			fmt.Fprint(w, page(`Welcome to MedicalCircles.com, a zaintech partner.`))
		case "forum.example.net/thread":
			fmt.Fprint(w, page(`Selling zaintech VPN access, DM me.`))
		default:
			http.NotFound(w, r)
		}
	})
	ws := &Webscraper{
		urls:     []string{"https://www.zaintech.com/", "https://medicalcircles.com/", "https://forum.example.net/thread"},
		maxDepth: 1, maxPerSeed: 8, maxTotal: 40,
	}
	in := testInput(clientFor(t, h), kw("zaintech", "critical"), kw("medicalcircles.com", "warn"))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res, err := ws.Run(ctx, in)
	if err != nil {
		t.Fatal(err)
	}

	var forum *models.Finding
	for i, f := range res.Findings {
		switch {
		case strings.Contains(f.SourceURL, "forum.example.net"):
			forum = &res.Findings[i]
		case strings.Contains(f.SourceURL, "medicalcircles.com"):
			t.Errorf("a page of a domain keyword became a finding: %s %q", f.SourceURL, f.MatchedKeyword)
		case strings.Contains(f.SourceURL, "zaintech.com") && f.MatchedKeyword == "zaintech":
			t.Errorf("the brand's own site matched its own name: %s", f.SourceURL)
		}
	}
	if forum == nil || forum.MatchedKeyword != "zaintech" || forum.Severity != "critical" {
		t.Fatalf("the third-party mention was lost: %+v", forum)
	}
	if !strings.Contains(forum.Excerpt, "Selling zaintech VPN access, DM me.") || strings.Contains(forum.Excerpt, "\t") || len(forum.Excerpt) > 120 {
		t.Errorf("excerpt is not the readable text: %q", forum.Excerpt)
	}

	// A cross-mention on the brand's own site is still matched...
	if findingFor(res.Findings, "medicalcircles.com") == nil {
		t.Error("zaintech.com naming medicalcircles.com was not reported")
	}
	// ...and a key in an inline script on your own site is reported.
	secret := findingFor(res.Findings, "AWS access key")
	if secret == nil || secret.Severity != "critical" || !strings.Contains(secret.Excerpt, "own site www.zaintech.com") {
		t.Errorf("own-site secret: %+v", secret)
	}
	if requested["www.zaintech.com/cdn-cgi/l/email-protection"] {
		t.Error("followed a Cloudflare /cdn-cgi/ link")
	}
}

func TestNamesake(t *testing.T) {
	for _, c := range []struct {
		host, keyword string
		want          bool
	}{
		{"www.zaintech.com", "zaintech", true},
		{"shop.zain-tech.co.uk", "ZainTech", true},
		{"zaintech-login.com", "zaintech", false}, // a lookalike, not the site
		{"blog.medicalcircles.com", "medicalcircles.com", true},
		{"medicalcircles.net", "medicalcircles.com", false},
		{"forum.example.net", "zaintech", false},
	} {
		if got := namesake(c.host, kw(c.keyword, "warn")); got != c.want {
			t.Errorf("namesake(%q, %q) = %v, want %v", c.host, c.keyword, got, c.want)
		}
	}
}
