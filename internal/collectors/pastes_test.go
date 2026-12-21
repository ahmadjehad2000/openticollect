package collectors

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"openticollect/internal/config"
)

// The archive markup below mirrors pastebin.com/archive as served in
// December 2026: paste links carry "?source=archive", which the old parser
// rejected, so every run silently fetched nothing.
const pastebinArchive = `<html><body>
<a href="/settings">Settings</a><a href="/archive/css">CSS</a>
<table class="maintable"><tbody>
<tr><td><a href="/Bikbs6XN?source=archive">admin password</a></td><td><a href="/archive/css">CSS</a></td></tr>
<tr><td><a href="/LjK4MJVR?source=archive">Free Crypto Method</a></td><td><a href="/archive/text">Text</a></td></tr>
</tbody></table></body></html>`

func testPasteSites() []pasteSite {
	return []pasteSite{{
		name:    "pastebin",
		listURL: "https://pastebin.test/archive",
		links:   "table.maintable td:first-child a[href]",
		keyRe:   regexp.MustCompile(`^/([A-Za-z0-9]{8})$`),
		rawURL:  func(k string) string { return "https://pastebin.test/raw/" + k },
		pageURL: func(k string) string { return "https://pastebin.test/" + k },
	}, {
		name:    "ideone",
		listURL: "https://ideone.test/recent",
		links:   ".source-view .header a[href]",
		keyRe:   regexp.MustCompile(`^/([A-Za-z0-9]{6})$`),
		rawURL:  func(k string) string { return "https://ideone.test/plain/" + k },
		pageURL: func(k string) string { return "https://ideone.test/" + k },
	}}
}

func TestPastesParsesArchiveAndSkipsSeen(t *testing.T) {
	var raws atomic.Int64
	client := clientFor(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("X-Host") + r.URL.Path {
		case "pastebin.test/archive":
			fmt.Fprint(w, pastebinArchive)
		case "pastebin.test/raw/Bikbs6XN":
			raws.Add(1)
			fmt.Fprint(w, "login for acme.com: admin / hunter2")
		case "pastebin.test/raw/LjK4MJVR":
			raws.Add(1)
			fmt.Fprint(w, "nothing to see")
		case "ideone.test/recent":
			fmt.Fprint(w, `<div class="source-view"><div class="header"><a href="/Ne4IDA">#Ne4IDA</a></div></div><a href="/recent">recent</a>`)
		case "ideone.test/plain/Ne4IDA":
			raws.Add(1)
			fmt.Fprint(w, "int main() {}")
		default:
			http.NotFound(w, r)
		}
	}))
	p := &Pastes{sites: testPasteSites(), maxPerSite: 10, seenMax: 100}
	in := testInput(client, kw("acme.com", "critical"))

	res, err := p.Run(t.Context(), in)
	if err != nil || res.Warning != "" {
		t.Fatalf("err=%v warning=%q", err, res.Warning)
	}
	if res.ItemsFetched != 3 || raws.Load() != 3 {
		t.Fatalf("fetched %d items with %d raw requests, want 3 and 3", res.ItemsFetched, raws.Load())
	}
	f := findingFor(res.Findings, "acme.com")
	if len(res.Findings) != 1 || f == nil || f.Source != "pastes" || f.SourceURL != "https://pastebin.test/Bikbs6XN" {
		t.Fatalf("findings = %+v", res.Findings)
	}

	res, err = p.Run(t.Context(), in)
	if err != nil || res.ItemsFetched != 0 || raws.Load() != 3 {
		t.Fatalf("second run must skip seen pastes: err=%v items=%d raws=%d", err, res.ItemsFetched, raws.Load())
	}
}

func TestPastesEmptyListIsAWarningNotSuccess(t *testing.T) {
	client := clientFor(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("X-Host") + r.URL.Path {
		case "pastebin.test/archive":
			fmt.Fprint(w, `<html><title>Just a moment...</title></html>`) // a block page
		case "ideone.test/recent":
			fmt.Fprint(w, `<div class="source-view"><div class="header"><a href="/Ne4IDA">#Ne4IDA</a></div></div>`)
		default:
			fmt.Fprint(w, "code")
		}
	}))
	p := &Pastes{sites: testPasteSites(), maxPerSite: 10, seenMax: 100}
	res, err := p.Run(t.Context(), testInput(client, kw("acme.com", "warn")))
	if err != nil {
		t.Fatalf("one working site must keep the run alive: %v", err)
	}
	if !strings.Contains(res.Warning, "pastebin: no paste links on https://pastebin.test/archive") {
		t.Fatalf("warning = %q", res.Warning)
	}
	if res.ItemsFetched != 1 {
		t.Fatalf("items = %d, want 1 from ideone", res.ItemsFetched)
	}
}

func TestPastesEverySiteFailingFailsTheRun(t *testing.T) {
	client := clientFor(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	p := &Pastes{sites: testPasteSites(), maxPerSite: 10, seenMax: 100}
	if _, err := p.Run(t.Context(), testInput(client, kw("acme.com", "warn"))); err == nil ||
		!strings.Contains(err.Error(), "every site failed") {
		t.Fatalf("err = %v", err)
	}
}

func TestPastesScrapingAPI(t *testing.T) {
	client := clientFor(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api_scraping.php":
			fmt.Fprint(w, `[{"key":"AbCdEfGh","full_url":"https://pastebin.com/AbCdEfGh"}]`)
		case "/api_scrape_item.php":
			if r.URL.Query().Get("i") != "AbCdEfGh" {
				http.NotFound(w, r)
				return
			}
			fmt.Fprint(w, "acme.com dump")
		default:
			http.NotFound(w, r)
		}
	}))
	p := &Pastes{sites: testPasteSites()[:1], maxPerSite: 10, seenMax: 100, scrapeURL: "https://scrape.test"}
	res, err := p.Run(t.Context(), testInput(client, kw("acme.com", "warn")))
	if err != nil || res.ItemsFetched != 1 || len(res.Findings) != 1 {
		t.Fatalf("err=%v items=%d findings=%d", err, res.ItemsFetched, len(res.Findings))
	}
}

// A dead site (the reported Pastebin archive) is paused after 3 failed runs
// instead of failing, and being logged, every minute; it is retried later.
func TestPastesDeadSiteBacksOff(t *testing.T) {
	var pastebinHits int
	client := clientFor(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("X-Host") + r.URL.Path {
		case "pastebin.test/archive":
			pastebinHits++
			w.WriteHeader(http.StatusNotFound)
		case "ideone.test/recent":
			fmt.Fprint(w, `<div class="source-view"><div class="header"><a href="/abc123">x</a></div></div>`)
		case "ideone.test/plain/abc123":
			fmt.Fprint(w, "nothing here")
		default:
			http.NotFound(w, r)
		}
	}))
	clock := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	p := &Pastes{sites: testPasteSites(), maxPerSite: 10, seenMax: 100, now: func() time.Time { return clock }}
	in := testInput(client, kw("acme.com", "warn"))
	for i := 1; i <= 3; i++ {
		res, err := p.Run(t.Context(), in)
		if err != nil || !strings.Contains(res.Warning, "pastebin") {
			t.Fatalf("run %d: err=%v warning=%q; want a pastebin warning", i, err, res.Warning)
		}
	}
	res, err := p.Run(t.Context(), in)
	if err != nil || res.Warning != "" || pastebinHits != 3 {
		t.Fatalf("while paused: err=%v warning=%q pastebin fetches=%d; want a clean run and no fetch", err, res.Warning, pastebinHits)
	}
	clock = clock.Add(backoffBase + time.Second)
	p.Run(t.Context(), in)
	if pastebinHits != 4 {
		t.Fatalf("not retried after the pause: %d fetches", pastebinHits)
	}
}

func TestPastebinOnlyWithScrapingAPI(t *testing.T) {
	for _, scrape := range []bool{false, true} {
		p := NewPastes(&config.Config{PastebinScrape: scrape})
		has := false
		for _, s := range p.sites {
			has = has || s.name == "pastebin"
		}
		if has != scrape {
			t.Errorf("PASTEBIN_SCRAPE=%v: pastebin in sites = %v", scrape, has)
		}
	}
}
