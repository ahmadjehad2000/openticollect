package collectors

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"openticollect/internal/config"
	"openticollect/internal/models"
)

// ---- stealerexposure ----

func stealerServer(t *testing.T, body func(domain string) (int, string)) (*http.Client, func() []string) {
	var mu sync.Mutex
	var asked []string
	c := clientFor(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d := r.URL.Query().Get("domain")
		mu.Lock()
		asked = append(asked, d)
		mu.Unlock()
		code, b := body(d)
		w.WriteHeader(code)
		fmt.Fprint(w, b)
	}))
	return c, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), asked...)
	}
}

func stealerJSON(emp, users, third int, lastEmp string) string {
	return fmt.Sprintf(`{"total":%d,"employees":%d,"users":%d,"third_parties":%d,
	"last_employee_compromised":%q,"last_user_compromised":"2026-08-06T17:25:33.765Z",
	"data":{"employees_urls":[{"url":"https://vpn.acme.com","occurrence":4,"type":"Employee"},
	{"url":"https://sso.acme.com","occurrence":9,"type":"Employee"}],"clients_urls":[]},
	"stealerFamilies":{"total":29,"RedLine":18,"Lumma":3}}`, emp+users+third, emp, users, third, lastEmp)
}

func TestStealerExposureAlertsOnFirstSightAndOnRises(t *testing.T) {
	now := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	counts := [3]int{5, 26, 362}
	client, _ := stealerServer(t, func(string) (int, string) {
		return 200, stealerJSON(counts[0], counts[1], counts[2], "2026-12-01T09:29:00.000Z")
	})
	s := NewStealerExposure(&config.Config{DNSResolver: "doh"})
	s.baseURL = "https://hudsonrock.test/search"
	s.pause = 0
	s.now = func() time.Time { return now }
	in := testInput(client, kw("acme.com", "warn"))

	run := func() []models.Finding {
		t.Helper()
		res, err := s.Run(context.Background(), in)
		if err != nil {
			t.Fatal(err)
		}
		return res.Findings
	}
	fs := run()
	if len(fs) != 1 || fs[0].Severity != "critical" {
		t.Fatalf("first run: want one critical finding, got %+v", fs)
	}
	for _, want := range []string{"5 employee", "https://sso.acme.com (9), https://vpn.acme.com (4)", "RedLine 18, Lumma 3", "2026-12-01"} {
		if !strings.Contains(fs[0].Excerpt, want) {
			t.Errorf("excerpt lacks %q: %s", want, fs[0].Excerpt)
		}
	}
	if fs := run(); len(fs) != 0 {
		t.Fatalf("unchanged counts must not alert, got %+v", fs)
	}
	counts[2] = 365 // third-party drift is not news
	if fs := run(); len(fs) != 0 {
		t.Fatalf("small third-party drift must not alert, got %+v", fs)
	}
	counts[1] = 30
	if fs := run(); len(fs) != 1 || fs[0].Severity != "warn" || !strings.Contains(fs[0].Excerpt, "4 new compromised customer") {
		t.Fatalf("user rise: want one warn finding, got %+v", fs)
	}
	counts[0] = 7
	fs = run()
	if len(fs) != 1 || fs[0].Severity != "critical" || !strings.Contains(fs[0].Excerpt, "2 new compromised employee machine(s) for acme.com (5 → 7)") {
		t.Fatalf("employee rise: want one critical finding, got %+v", fs)
	}
}

func TestStealerExposureOldOrCustomerOnlyExposure(t *testing.T) {
	now := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	client, _ := stealerServer(t, func(d string) (int, string) {
		switch d {
		case "old.com":
			return 200, stealerJSON(2, 0, 0, "2024-01-01T00:00:00.000Z")
		case "clean.com":
			return 200, stealerJSON(0, 0, 4, "")
		}
		return 200, stealerJSON(0, 3, 0, "")
	})
	s := NewStealerExposure(&config.Config{DNSResolver: "doh"})
	s.pause = 0
	s.now = func() time.Time { return now }
	res, err := s.Run(context.Background(), testInput(client, kw("old.com", "warn"), kw("clean.com", "warn"), kw("shop.com", "warn")))
	if err != nil {
		t.Fatal(err)
	}
	sev := map[string]string{}
	for _, f := range res.Findings {
		sev[f.MatchedKeyword] = f.Severity
	}
	// shop.com's customer infection is from August: older than 90 days.
	if sev["old.com"] != "warn" || sev["shop.com"] != "info" || len(sev) != 2 {
		t.Fatalf("want old staff exposure warn, old customer exposure info, third-party only silent; got %v", sev)
	}
}

func TestStealerExposureSkipsDomainsTooLargeToSearch(t *testing.T) {
	now := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	client, asked := stealerServer(t, func(d string) (int, string) {
		if d == "huge.com" {
			return 400, "Cannot complete search for that domain."
		}
		return 200, stealerJSON(0, 0, 0, "")
	})
	s := NewStealerExposure(&config.Config{DNSResolver: "doh"})
	s.pause = 0
	s.now = func() time.Time { return now }
	in := testInput(client, kw("huge.com", "warn"), kw("acme.com", "warn"))
	res, err := s.Run(context.Background(), in)
	if err != nil || !strings.Contains(res.Warning, "huge.com: too large") {
		t.Fatalf("want a warning for huge.com and no error, got %v / %q", err, res.Warning)
	}
	if _, err := s.Run(context.Background(), in); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, d := range asked() {
		if d == "huge.com" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("huge.com must be skipped for a week after the refusal, asked %d times", n)
	}

	broken, _ := stealerServer(t, func(string) (int, string) { return 503, "down" })
	if _, err := s.Run(context.Background(), testInput(broken, kw("acme.com", "warn"))); err == nil {
		t.Fatal("every domain failing must fail the run")
	}
}

// ---- phishfeeds ----

func phishInput(client *http.Client) Input {
	in := testInput(client, kw("acme.com", "warn"), kw("zaintech", "critical"))
	in.Assets = []models.Asset{{Domain: "acme-shop.com", Kind: "defensive"}}
	return in
}

func TestPhishMatch(t *testing.T) {
	tg := newPhishTargets(phishInput(nil))
	cases := []struct {
		host, full string
		hit        bool
		strong     bool
	}{
		{"acme-login.top", "", true, true},
		{"support-wallet-acme-live.vercel.app", "", true, true},
		{"login.acme.com.secure-verify.xyz", "", true, true},
		{"evil.example", "https://evil.example/acme.com/login", true, true},
		{"acmme.xyz", "", true, true},        // typo, other suffix
		{"acrne.top", "", true, true},        // look-alike letters
		{"acme-verify.shop", "", true, true}, // brand + phishing word
		{"zaintechsecure.com", "", true, false},
		{"acmetools.com", "", false, false}, // 4-letter brand inside a word: chance
		{"www.acme.com", "", false, false},  // own
		{"acme-shop.com", "", false, false}, // defensive registration
		{"zaintech.com", "", false, false},  // the brand's own site
		{"zaintech.co.uk", "", false, false},
		{"acme.company.example", "https://acme.company.example/", true, true}, // the word, not the domain
		{"example.com", "https://example.com/?ref=xacme.com", false, false},
	}
	for _, c := range cases {
		h, ok := tg.match(c.host, c.full)
		if ok != c.hit || (ok && h.Strong != c.strong) {
			t.Errorf("%s %s: hit=%v strong=%v (%s), want hit=%v strong=%v", c.host, c.full, ok, h.Strong, h.Reason, c.hit, c.strong)
		}
	}
}

func TestContainsBoundedAndDefang(t *testing.T) {
	for s, want := range map[string]bool{
		"acme.com":                    true,
		"login.acme.com.evil.xyz":     true,
		"evil.xyz/acme.com":           true,
		"evil.xyz/?u=acme.com&x=1":    true,
		"acme.company":                false,
		"xacme.com":                   false,
		"notacme.com.evil.xyz/acme.c": false,
	} {
		if got := containsBounded(s, "acme.com"); got != want {
			t.Errorf("containsBounded(%q) = %v, want %v", s, got, want)
		}
	}
	for in, want := range map[string]string{
		"https://acme-login.top/a.php": "hxxps://acme-login[.]top/a.php",
		"acme-login.top":               "acme-login[.]top",
		"httpbin.example":              "httpbin[.]example",
	} {
		if got := defang(in); got != want {
			t.Errorf("defang(%q) = %q, want %q", in, got, want)
		}
	}
}

func zipOf(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	for name, body := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(body))
	}
	zw.Close()
	return b.Bytes()
}

func TestUnzipOne(t *testing.T) {
	if b, err := unzipOne(zipOf(t, map[string]string{"domain-names.txt": "a.com\n"}), 1<<20); err != nil || string(b) != "a.com\n" {
		t.Fatalf("got %q, %v", b, err)
	}
	if _, err := unzipOne(zipOf(t, map[string]string{"a": "x", "b": "y"}), 1<<20); err == nil {
		t.Error("two files must be refused")
	}
	if _, err := unzipOne(zipOf(t, map[string]string{"a": strings.Repeat("x", 2000)}), 1000); err == nil {
		t.Error("an archive unpacking past the limit must be refused")
	}
	if _, err := unzipOne([]byte("not a zip"), 1000); err == nil {
		t.Error("junk must be refused")
	}
}

func TestPhishFeedsRun(t *testing.T) {
	now := time.Date(2026, 12, 21, 3, 0, 0, 0, time.UTC)
	nrdPath := "/whois-database/newly-registered-domains/" +
		base64.StdEncoding.EncodeToString([]byte("2026-12-20.zip")) + "/nrd"
	nrd := zipOf(t, map[string]string{"domain-names.txt": "random-shop.com\nacme-payroll.top\nzaintech.com\n"})
	var mu sync.Mutex
	hits := map[string]int{}
	client := clientFor(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Header.Get("X-Host")
		mu.Lock()
		hits[host]++
		mu.Unlock()
		switch {
		case host == "openphish.com":
			fmt.Fprint(w, "https://acme-login.top/a.php\nhttps://acme-login.top/b.php\nhttps://other.example/x\nhttps://www.acme.com/real\n")
		case host == "raw.githubusercontent.com":
			w.WriteHeader(http.StatusBadGateway)
		case host == "phishing.army":
			fmt.Fprint(w, "# comment\nlogin.acme.com.verify-now.xyz\nunrelated.example\n")
		case host == "www.whoisds.com" && strings.HasSuffix(r.URL.Path, nrdPath):
			w.Write(nrd)
		case host == "doh.test":
			fmt.Fprint(w, `{"Status":3}`)
		default:
			http.NotFound(w, r)
		}
	}))
	p := NewPhishFeeds(&config.Config{DNSResolver: "doh"})
	p.resolver, p.dohURL = "doh", "https://doh.test/dns-query"
	p.now = func() time.Time { return now }
	in := phishInput(client)

	res, err := p.Run(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Warning, "phishingdb") {
		t.Errorf("a dead feed must be a warning, got %q", res.Warning)
	}
	if len(res.Findings) != 3 {
		t.Fatalf("want 3 findings (openphish host once, phishing army, nrd), got %d: %+v", len(res.Findings), res.Findings)
	}
	for _, f := range res.Findings {
		if strings.Contains(f.SourceURL, "acme-login.top/a.php") || !strings.HasPrefix(f.SourceURL, "https://urlscan.io/domain/") {
			t.Errorf("the source link must never be the phishing page itself: %s", f.SourceURL)
		}
		if strings.Contains(f.Excerpt, "acme-payroll.top") || strings.Contains(f.Excerpt, "https://") {
			t.Errorf("addresses in excerpts must be defanged: %s", f.Excerpt)
		}
		if strings.Contains(f.Excerpt, "newly registered") || strings.Contains(f.Excerpt, "Newly registered") {
			if f.Severity != "info" {
				t.Errorf("an unresolved new domain is info, got %s", f.Severity)
			}
		} else if f.Severity != "critical" {
			t.Errorf("a confirmed phishing entry naming the brand is critical, got %s: %s", f.Severity, f.Excerpt)
		}
	}

	// Nothing is due an hour later except the failing feed.
	now = now.Add(time.Hour)
	res, err = p.Run(context.Background(), in)
	if err == nil || len(res.Findings) != 0 {
		t.Fatalf("only the dead feed was due, so the run fails with no findings; got %v, %d", err, len(res.Findings))
	}
	if hits["openphish.com"] != 1 || hits["www.whoisds.com"] != 1 {
		t.Errorf("feeds must be read on their own schedule: %v", hits)
	}
	// A third failure rests the dead feed.
	now = now.Add(3 * time.Hour)
	p.Run(context.Background(), in)
	if feedReady(in.State, "phishingdb", now) {
		t.Error("a feed failing three runs in a row must be rested")
	}
}

// ---- urlscan ----

func urlscanResultJSON(id, url, host, title string, age int) string {
	return fmt.Sprintf(`{"_id":%q,"task":{"time":"2026-12-21T01:00:00Z"},"page":{"url":%q,"domain":%q,
	"title":%q,"apexDomainAgeDays":%d,"ip":"192.0.2.9","asnname":"EXAMPLE-AS","country":"NL"},
	"screenshot":"https://urlscan.io/screenshots/%s.png"}`, id, url, host, title, age, id)
}

func TestURLScanReportsOnlyBrandedPages(t *testing.T) {
	now := time.Date(2026, 12, 21, 3, 0, 0, 0, time.UTC)
	var queries []string
	limited := false
	client := clientFor(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if limited {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		q := r.URL.Query().Get("q")
		queries = append(queries, q)
		var results []string
		switch {
		case strings.HasPrefix(q, `page.title:"acme"`):
			results = []string{
				urlscanResultJSON("s1", "https://acme-sicherheit.com/login", "acme-sicherheit.com", "Acme | Sign in", 1),
				urlscanResultJSON("s2", "https://consult.example/", "consult.example", "Acme 365 consulting", 6),
				urlscanResultJSON("s3", "https://kit.example/", "kit.example", "Acme login", 2),
			}
		case strings.HasPrefix(q, "domain:acme.com"):
			results = []string{
				urlscanResultJSON("s4", "https://shop.example/", "shop.example", "My Store", 0),
				urlscanResultJSON("s5", "https://kit.example/x", "kit.example", "Acme login", 2),
				urlscanResultJSON("s6", "https://www.acme.com/", "www.acme.com", "Acme", 3000),
			}
		}
		fmt.Fprintf(w, `{"results":[%s]}`, strings.Join(results, ","))
	}))
	u := NewURLScan(&config.Config{DNSResolver: "doh"})
	u.pause = 0
	u.now = func() time.Time { return now }
	in := testInput(client, kw("acme.com", "warn"))

	res, err := u.Run(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	sev := map[string]string{}
	for _, f := range res.Findings {
		var host string
		fmt.Sscanf(f.SourceURL, "https://urlscan.io/result/%s", &host)
		sev[strings.TrimSuffix(host, "/")] = f.Severity
		if strings.Contains(f.Excerpt, "https://") {
			t.Errorf("excerpt must defang the page address: %s", f.Excerpt)
		}
	}
	want := map[string]string{"s1": "critical", "s2": "warn", "s3": "critical"}
	if fmt.Sprint(sev) != fmt.Sprint(want) {
		t.Fatalf("got %v, want %v (hotlink-only shop and own site dropped; kit that hotlinks and names the brand critical)", sev, want)
	}
	if len(queries) != 2 || !strings.Contains(queries[0], "apexDomainAgeDays:<30") || !strings.Contains(queries[0], "NOT page.apexDomain:acme.com") {
		t.Errorf("queries: %q", queries)
	}

	limited = true
	res, err = u.Run(context.Background(), in)
	if err == nil {
		t.Fatalf("a rate limit on every search is a failed run, got warning %q", res.Warning)
	}
	limited = false
	n := len(queries)
	res, err = u.Run(context.Background(), in)
	if err != nil || len(queries) != n || !strings.Contains(res.Warning, "rate limited") {
		t.Fatalf("after a rate limit the collector waits an hour: err=%v queries=%d->%d warning=%q", err, n, len(queries), res.Warning)
	}
}

func TestHasWord(t *testing.T) {
	for title, want := range map[string]bool{
		"Acme | Sign in": true, "acme-login": true, "ACME": true, "Acmecorp": false, "academy": false,
	} {
		if hasWord(title, "acme") != want {
			t.Errorf("hasWord(%q) != %v", title, want)
		}
	}
}
