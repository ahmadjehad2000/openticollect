package collectors

import (
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"openticollect/internal/models"
)

func TestRansomwareEscalatesVictimIdentityOnly(t *testing.T) {
	client := clientFor(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v2/recentvictims":
			fmt.Fprint(w, `[{"victim":"Acme Industries","domain":"acme.com","group":"lockbit",
			  "url":"https://www.ransomware.live/id/x","claim_url":"http://abc.onion/acme",
			  "description":"manufacturer"},
			 {"victim":"Other Co","domain":"other.com","group":"akira",
			  "url":"https://www.ransomware.live/id/y","description":"supplier to Globex"}]`)
		case r.URL.Path == "/api/recent":
			fmt.Fprint(w, `[{"post_title":"Acme Industries","group_name":"lockbit","link":"http://abc.onion/acme"}]`)
		case strings.HasPrefix(r.URL.Path, "/v2/searchvictims/"):
			fmt.Fprint(w, `[]`)
		default:
			http.NotFound(w, r)
		}
	}))
	rw := &Ransomware{liveAPI: "https://api.test", lookAPI: "https://look.test", searchEvery: time.Hour}
	res, err := rw.Run(t.Context(), testInput(client, kw("acme.com", "warn"), kw("Globex", "warn")))
	if err != nil {
		t.Fatal(err)
	}
	acme := findingFor(res.Findings, "acme.com")
	if acme == nil || acme.Severity != "critical" {
		t.Fatalf("victim-domain hit must be critical: %+v", acme)
	}
	globex := findingFor(res.Findings, "Globex")
	if globex == nil || globex.Severity != "warn" {
		t.Fatalf("description-only hit must keep keyword severity: %+v", globex)
	}
	if !strings.Contains(acme.Raw, "abc.onion") {
		t.Fatal("claim URL should ride in Raw for IOC extraction")
	}
}

func TestCertWatchClassify(t *testing.T) {
	kws := []models.Keyword{kw("acme.com", "warn")}
	owned := watchedDomains(kws)
	now := time.Now()
	recent := now.Add(-48 * time.Hour).Format("2006-01-02T15:04:05")
	old := now.Add(-400 * 24 * time.Hour).Format("2006-01-02T15:04:05")
	entries := []crtEntry{
		{ID: 1, NameValue: "mail.acme.com\nacme.com", NotBefore: recent},            // owned
		{ID: 2, NameValue: "acme-login.com\nwww.acme-login.com", NotBefore: recent}, // phishing
		{ID: 3, NameValue: "acme.com.verify-account.net", NotBefore: recent},        // phishing
		{ID: 4, NameValue: "*.acme-login.com", NotBefore: recent},                   // same domain
		{ID: 5, NameValue: "acme-old.org", NotBefore: old},                          // outside window
	}
	cw := &CertWatch{}
	fs := cw.classify(brandTerms(kws)[0], entries, owned, now.Add(-30*24*time.Hour))
	var regs []string
	for _, f := range fs {
		regs = append(regs, f.Raw)
	}
	if len(fs) != 2 {
		t.Fatalf("want 2 lookalike domains, got %d: %v", len(fs), regs)
	}
	joined := strings.Join(regs, " ")
	if !strings.Contains(joined, `"acme-login.com"`) || !strings.Contains(joined, `"verify-account.net"`) {
		t.Fatalf("unexpected domains: %v", regs)
	}
}

func TestGitHubCodeSearch(t *testing.T) {
	var auth, accept, query string
	client := clientFor(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth, accept, query = r.Header.Get("Authorization"), r.Header.Get("Accept"), r.URL.Query().Get("q")
		fmt.Fprint(w, `{"items":[{"path":"config/prod.env","html_url":"https://github.com/x/y/blob/main/config/prod.env",
		  "repository":{"full_name":"x/y"},
		  "text_matches":[{"fragment":"DB_HOST=db.acme.com\nDB_PASSWORD=hunter2hunter2"}]}]}`)
	}))
	g := &GitHub{token: "tok", terms: []string{"password"}, apiURL: "https://api.test", perPage: 10}
	res, err := g.Run(t.Context(), testInput(client, kw("acme.com", "warn")))
	if err != nil {
		t.Fatal(err)
	}
	if auth != "Bearer tok" || !strings.Contains(accept, "text-match") || query != `"acme.com" password` {
		t.Fatalf("bad request: auth=%q accept=%q q=%q", auth, accept, query)
	}
	f := findingFor(res.Findings, "acme.com")
	if f == nil || !strings.Contains(f.Raw, "DB_PASSWORD") {
		t.Fatalf("expected finding with fragment in Raw: %+v", res.Findings)
	}
}

func TestDarkwebCrawlBudgetDepthAndDiscovery(t *testing.T) {
	const siteA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion"
	const siteB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.onion"
	var mu sync.Mutex
	fetched := map[string]int{}
	tor := clientFor(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		fetched[r.Header.Get("X-Host")+r.URL.Path]++
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/":
			fmt.Fprintf(w, `<a href="/leaks">leaks</a><a href="/files/dump.zip">zip</a>
			  <a href="http://%s/">partner</a>`, siteB)
		case "/leaks":
			fmt.Fprint(w, `<p>New: Acme Industries full database</p><a href="/leaks/deeper">more</a>`)
		case "/leaks/deeper":
			fmt.Fprint(w, `<a href="/leaks/deepest">deeper</a>`)
		default:
			fmt.Fprint(w, `nothing`)
		}
	}))
	d := &Darkweb{maxPages: 50, maxDepth: 2, perHost: 25, workers: 3, discoverMax: 100, rotateBatch: 10}
	in := testInput(nil, kw("Acme Industries", "warn"))
	in.Tor = tor
	in.HTTP = tor
	d.onionURLs = []string{"http://" + siteA + "/"}
	res, err := d.Run(t.Context(), in)
	if err != nil {
		t.Fatal(err)
	}
	if f := findingFor(res.Findings, "Acme Industries"); f == nil || !strings.HasSuffix(f.SourceURL, "/leaks") {
		t.Fatalf("expected hit on /leaks: %+v", res.Findings)
	}
	if fetched[siteA+"/leaks/deepest"] != 0 {
		t.Fatal("crawl exceeded depth 2")
	}
	if fetched[siteB+"/"] != 0 {
		t.Fatal("foreign onion must be remembered, not crawled in the same run")
	}
	if disc := stateStrings(in.State, "discovered"); len(disc) != 1 || disc[0] != siteB {
		t.Fatalf("discovered = %v", disc)
	}
	// Next run rotates the discovered site in as a seed.
	mu.Lock()
	fetched = map[string]int{}
	mu.Unlock()
	if _, err := d.Run(t.Context(), in); err != nil {
		t.Fatal(err)
	}
	if fetched[siteB+"/"] != 1 {
		t.Fatal("discovered onion was not crawled on the next run")
	}
}

func TestFetchPageSkipsBinary(t *testing.T) {
	client := clientFor(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/zip")
		w.Write([]byte("PK..."))
	}))
	if _, _, err := fetchPage(t.Context(), client, "http://x.onion/a.zip"); err == nil {
		t.Fatal("binary content must be refused")
	}
}

func TestCertWatchRetriesTransientErrors(t *testing.T) {
	var calls atomic.Int64
	client := clientFor(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) < 3 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		recent := time.Now().Add(-time.Hour).Format("2006-01-02T15:04:05")
		fmt.Fprintf(w, `[{"id":9,"name_value":"acme-verify.com","not_before":%q}]`, recent)
	}))
	cw := &CertWatch{baseURL: "https://crt.test", window: 30 * 24 * time.Hour, retry: time.Millisecond}
	res, err := cw.Run(t.Context(), testInput(client, kw("acme.com", "warn")))
	if err != nil || len(res.Findings) != 1 || calls.Load() != 3 {
		t.Fatalf("err=%v findings=%d calls=%d", err, len(res.Findings), calls.Load())
	}
}

func TestDoHResolverIgnoresNullMX(t *testing.T) {
	client := clientFor(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("name") + "/" + r.URL.Query().Get("type") {
		case "nomail.com/MX":
			fmt.Fprint(w, `{"Status":0,"Answer":[{"type":15,"data":"0 ."}]}`)
		case "mail.com/MX":
			fmt.Fprint(w, `{"Status":0,"Answer":[{"type":15,"data":"10 mx1.mail.com."}]}`)
		default:
			fmt.Fprint(w, `{"Status":0}`)
		}
	}))
	r := &resolver{doh: true, dohURL: "https://doh.test/dns-query", client: client}
	if mx, err := r.mx(t.Context(), "nomail.com"); err != nil || len(mx) != 0 {
		t.Fatalf("null MX must mean no mail: %v %v", mx, err)
	}
	if mx, _ := r.mx(t.Context(), "mail.com"); len(mx) != 1 || mx[0] != "mx1.mail.com" {
		t.Fatalf("mx = %v", mx)
	}
}
