package collectors

import (
	"context"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/PuerkitoBio/goquery"
	"openticollect/internal/config"
	"openticollect/internal/matcher"
	"openticollect/internal/models"
)

// maxAhmiaResults caps the Ahmia hits processed per keyword.
const maxAhmiaResults = 20

// Darkweb is a budgeted Tor crawler. Without Tor it still searches the Ahmia
// clear-net index. With TOR_PROXY set it crawls, concurrently and within a
// page budget, from these seeds in priority order:
//
//  1. ONION_URLS — the user's own watchlist (forums, markets, leak sites)
//  2. onion results of Ahmia and of any ONION_SEARCH_URLS engines
//  3. live ransomware data-leak sites, pulled fresh from ransomware.live
//  4. onion services discovered in earlier runs, rotated through over time
//
// From each seed it follows same-site links to DARKWEB_DEPTH. Links to other
// onion services are not followed immediately; they are remembered and enter
// later runs as seeds (4), so coverage grows run over run while each run
// stays bounded.
type Darkweb struct {
	ahmiaEnabled bool
	ahmiaURL     string
	onionURLs    []string
	searchURLs   []string
	ransomSeeds  bool
	groupsURL    string
	maxPages     int
	maxDepth     int
	perHost      int
	workers      int
	discoverMax  int
	rotateBatch  int
}

func NewDarkweb(cfg *config.Config) *Darkweb {
	return &Darkweb{
		ahmiaEnabled: cfg.EnableAhmia,
		ahmiaURL:     "https://ahmia.fi",
		onionURLs:    cfg.OnionURLs,
		searchURLs:   cfg.OnionSearchURLs,
		ransomSeeds:  cfg.DarkwebRansomwareSeeds,
		groupsURL:    "https://api.ransomware.live/v2/groups",
		maxPages:     cfg.DarkwebMaxPages,
		maxDepth:     cfg.DarkwebDepth,
		perHost:      25,
		workers:      cfg.TorConcurrency,
		discoverMax:  1000,
		rotateBatch:  30,
	}
}

func (d *Darkweb) Name() string            { return "darkweb" }
func (d *Darkweb) Interval() time.Duration { return 60 * time.Minute }
func (d *Darkweb) Timeout() time.Duration  { return 25 * time.Minute }

func (d *Darkweb) MissingEnv(cfg *config.Config) []string {
	if !cfg.EnableAhmia && len(cfg.OnionURLs) == 0 && cfg.TorProxy == "" {
		return []string{"ENABLE_AHMIA, ONION_URLS or TOR_PROXY"}
	}
	return nil
}

func (d *Darkweb) Enabled(cfg *config.Config) bool { return len(d.MissingEnv(cfg)) == 0 }

type onionHit struct {
	url   string
	title string
	desc  string
}

// onionHostRe matches v3 onion service hostnames.
var onionHostRe = regexp.MustCompile(`\b[a-z2-7]{56}\.onion\b`)

func (d *Darkweb) Run(ctx context.Context, in Input) (Result, error) {
	m := matcher.New(in.Keywords)
	st := stateOf(in)
	var res Result
	var seeds []string

	seeds = append(seeds, d.onionURLs...)

	if d.ahmiaEnabled {
		token, err := d.ahmiaToken(ctx, in.HTTP)
		if err != nil {
			in.Logger.Warn("darkweb: ahmia unavailable", "err", err)
		} else {
			seeds = append(seeds, d.searchAhmia(ctx, in, token, &res)...)
		}
	}

	if in.Tor == nil {
		if len(d.onionURLs) > 0 || len(d.searchURLs) > 0 {
			in.Logger.Warn("darkweb: TOR_PROXY unset; only Ahmia's index is searched")
		}
		return res, nil
	}

	seeds = append(seeds, d.searchEngines(ctx, in, m, &res)...)
	if d.ransomSeeds {
		dls, err := d.leakSites(ctx, in.HTTP)
		if err != nil {
			in.Logger.Warn("darkweb: ransomware leak-site seeds unavailable", "err", err)
		}
		seeds = append(seeds, dls...)
	}
	seeds = append(seeds, d.rotateDiscovered(st)...)

	found := d.crawl(ctx, in, m, seeds, &res)
	d.remember(st, found)
	return res, nil
}

// --- Ahmia (clear web) ---

// searchAhmia runs an Ahmia search per keyword and returns every result URL
// as a crawl seed. Ahmia's ranking is fuzzy (a search for a domain returns
// spam pages that never mention it), so a result becomes a finding only when
// the keyword really appears in its title, description or URL.
func (d *Darkweb) searchAhmia(ctx context.Context, in Input, token url.Values, res *Result) []string {
	var seeds []string
	for _, kw := range in.Keywords {
		if !kw.Enabled || kw.Kind != "literal" {
			continue
		}
		hits, err := d.ahmiaSearch(ctx, in.HTTP, token, kw.Value)
		if err != nil {
			in.Logger.Warn("darkweb: ahmia search failed", "term", kw.Value, "err", err)
			continue
		}
		m := matcher.New([]models.Keyword{kw})
		unrelated := 0
		for _, h := range hits {
			res.ItemsFetched++
			seeds = append(seeds, h.url)
			if len(m.Match(h.title+"\n"+h.desc+"\n"+h.url)) == 0 {
				unrelated++
				continue
			}
			res.Findings = append(res.Findings, models.Finding{
				Source:         "darkweb",
				SourceURL:      h.url,
				MatchedKeyword: kw.Value,
				Severity:       kw.Severity,
				Excerpt:        strings.TrimSpace(h.title + " — " + h.desc),
				Hash:           models.HashFinding("darkweb", h.url, kw.Value),
				Status:         "new",
			})
		}
		if unrelated > 0 {
			in.Logger.Debug("darkweb: ahmia results without the keyword skipped",
				"term", kw.Value, "skipped", unrelated, "kept", len(hits)-unrelated)
		}
	}
	return seeds
}

// ahmiaToken fetches Ahmia's home page and extracts the hidden form token that
// its search endpoint requires.
func (d *Darkweb) ahmiaToken(ctx context.Context, client *http.Client) (url.Values, error) {
	doc, err := fetchDoc(ctx, client, d.ahmiaURL+"/")
	if err != nil {
		return nil, fmt.Errorf("ahmia home: %w", err)
	}
	token := url.Values{}
	doc.Find("#searchForm input[type=hidden]").Each(func(_ int, s *goquery.Selection) {
		if name, ok := s.Attr("name"); ok && name != "" {
			val, _ := s.Attr("value")
			token.Set(name, val)
		}
	})
	return token, nil
}

// ahmiaSearch queries Ahmia for a keyword and returns the onion results.
func (d *Darkweb) ahmiaSearch(ctx context.Context, client *http.Client,
	token url.Values, keyword string) ([]onionHit, error) {
	q := url.Values{}
	q.Set("q", keyword)
	for k, vs := range token {
		for _, v := range vs {
			q.Add(k, v)
		}
	}
	doc, err := fetchDoc(ctx, client, d.ahmiaURL+"/search/?"+q.Encode())
	if err != nil {
		return nil, err
	}
	var hits []onionHit
	doc.Find("li.result").EachWithBreak(func(_ int, s *goquery.Selection) bool {
		a := s.Find("h4 a").First()
		title := strings.TrimSpace(a.Text())
		onion := ahmiaOnionURL(a.AttrOr("href", ""))
		if title != "" && onion != "" {
			hits = append(hits, onionHit{
				url:   onion,
				title: title,
				desc:  strings.TrimSpace(s.Find("p").First().Text()),
			})
		}
		return len(hits) < maxAhmiaResults
	})
	return hits, nil
}

// ahmiaOnionURL extracts the real .onion URL from an Ahmia result link, which
// is a /search/redirect?...&redirect_url=<onion> wrapper.
func ahmiaOnionURL(href string) string {
	u, err := url.Parse(href)
	if err != nil {
		return ""
	}
	if ru := u.Query().Get("redirect_url"); ru != "" {
		return ru
	}
	if strings.Contains(href, ".onion") {
		return href
	}
	return ""
}

// --- other seed sources ---

// searchEngines queries each ONION_SEARCH_URLS template ("{q}" = keyword),
// scans the result page itself, and returns every onion URL it links to.
func (d *Darkweb) searchEngines(ctx context.Context, in Input, m *matcher.Matcher,
	res *Result) []string {
	var seeds []string
	for _, tmpl := range d.searchURLs {
		if !strings.Contains(tmpl, "{q}") {
			continue
		}
		for _, kw := range in.Keywords {
			if !kw.Enabled || kw.Kind != "literal" {
				continue
			}
			u := strings.ReplaceAll(tmpl, "{q}", url.QueryEscape(kw.Value))
			client := in.HTTP
			if strings.Contains(u, ".onion") {
				client = in.Tor
			}
			body, _, err := fetchPage(ctx, client, u)
			if err != nil {
				in.Logger.Warn("darkweb: onion search engine failed", "url", u, "err", err)
				continue
			}
			res.ItemsFetched++
			seeds = append(seeds, onionURLsIn(body)...)
		}
	}
	return seeds
}

// leakSites returns the currently available ransomware data-leak-site URLs.
func (d *Darkweb) leakSites(ctx context.Context, client *http.Client) ([]string, error) {
	var groups []struct {
		Locations []struct {
			Slug      string `json:"slug"`
			FQDN      string `json:"fqdn"`
			Type      string `json:"type"`
			Available bool   `json:"available"`
			Enabled   bool   `json:"enabled"`
		} `json:"locations"`
	}
	if err := fetchJSON(ctx, client, http.MethodGet, d.groupsURL, nil, nil, &groups); err != nil {
		return nil, err
	}
	var out []string
	for _, g := range groups {
		for _, l := range g.Locations {
			if !l.Available || !strings.HasSuffix(l.FQDN, ".onion") {
				continue
			}
			if l.Type != "" && !strings.EqualFold(l.Type, "DLS") {
				continue
			}
			u := l.Slug
			if !strings.HasPrefix(u, "http") {
				u = "http://" + l.FQDN + "/"
			}
			out = append(out, u)
		}
	}
	return out, nil
}

// rotateDiscovered returns the next batch of remembered onion services,
// advancing a persisted offset so the whole set is covered over time.
func (d *Darkweb) rotateDiscovered(st State) []string {
	all := stateStrings(st, "discovered")
	if len(all) == 0 {
		return nil
	}
	off := int(stateInt(st, "rotate")) % len(all)
	var out []string
	for i := 0; i < d.rotateBatch && i < len(all); i++ {
		out = append(out, "http://"+all[(off+i)%len(all)]+"/")
	}
	setStateInt(st, "rotate", int64((off+d.rotateBatch)%len(all)))
	return out
}

// remember adds newly seen onion hosts to the persisted discovery set.
func (d *Darkweb) remember(st State, found map[string]bool) {
	all := stateStrings(st, "discovered")
	have := map[string]bool{}
	for _, h := range all {
		have[h] = true
	}
	for h := range found {
		if !have[h] && len(all) < d.discoverMax {
			have[h] = true
			all = append(all, h)
		}
	}
	setStateStrings(st, "discovered", all)
}

// --- crawler ---

type crawlTask struct {
	url   string
	depth int
}

// crawl fetches seeds and their same-site links level by level, concurrently,
// within the page and per-host budgets. It returns onion hosts seen in links
// to other sites, for discovery.
func (d *Darkweb) crawl(ctx context.Context, in Input, m *matcher.Matcher, seeds []string,
	res *Result) map[string]bool {
	var mu sync.Mutex
	visited := map[string]bool{}
	perHost := map[string]int{}
	found := map[string]bool{}
	pages, failures := 0, 0

	// admit reserves budget for a URL; it must be called with mu held.
	admit := func(raw string) (string, bool) {
		u, err := url.Parse(strings.TrimSpace(raw))
		if err != nil || !strings.HasSuffix(u.Hostname(), ".onion") {
			return "", false
		}
		if u.Scheme == "" {
			u.Scheme = "http"
		}
		u.Fragment = ""
		key := u.String()
		if visited[key] || perHost[u.Hostname()] >= d.perHost || len(visited) >= d.maxPages {
			return "", false
		}
		visited[key] = true
		perHost[u.Hostname()]++
		return key, true
	}

	var level []crawlTask
	mu.Lock()
	for _, s := range seeds {
		if u, ok := admit(s); ok {
			level = append(level, crawlTask{url: u})
		}
	}
	mu.Unlock()

	for depth := 0; len(level) > 0 && ctx.Err() == nil; depth++ {
		var next []crawlTask
		jobs := make(chan crawlTask)
		var wg sync.WaitGroup
		for w := 0; w < d.workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for t := range jobs {
					body, doc, err := fetchPage(ctx, in.Tor, t.url)
					if err != nil {
						mu.Lock()
						failures++
						mu.Unlock()
						in.Logger.Debug("darkweb: onion fetch failed", "url", t.url, "err", err)
						continue
					}
					base, _ := url.Parse(t.url)
					corpus := body
					var links []string
					if doc != nil {
						links = sameHostLinks(doc, base)
						corpus = extractCorpus(doc)
					}
					fs := scanText("darkweb", t.url, corpus, "", m)
					others := onionURLsIn(body)

					mu.Lock()
					pages++
					res.ItemsFetched++
					res.Findings = append(res.Findings, fs...)
					for _, h := range others {
						if host := hostOf(h); host != "" && host != base.Hostname() {
							found[host] = true
						}
					}
					if t.depth < d.maxDepth {
						for _, l := range links {
							if u, ok := admit(l); ok {
								next = append(next, crawlTask{url: u, depth: t.depth + 1})
							}
						}
					}
					mu.Unlock()
				}
			}()
		}
	feed:
		for _, t := range level {
			select {
			case <-ctx.Done():
				break feed
			case jobs <- t:
			}
		}
		close(jobs)
		wg.Wait()
		level = next
	}
	in.Logger.Info("darkweb: crawl complete", "seeds", len(seeds), "pages", pages,
		"failed", failures, "sites", len(perHost), "discovered_links", len(found))
	return found
}

// fetchPage GETs a URL and returns its text body, plus a parsed document when
// it is HTML. Binary content (archives, images) is refused unread.
func fetchPage(ctx context.Context, client *http.Client, u string) (string, *goquery.Document, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", nil, fmt.Errorf("%s: status %d", u, resp.StatusCode)
	}
	mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	isHTML := mt == "" || mt == "text/html" || mt == "application/xhtml+xml"
	if !isHTML && !strings.HasPrefix(mt, "text/") && mt != "application/json" {
		return "", nil, fmt.Errorf("%s: skipped content type %q", u, mt)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return "", nil, err
	}
	body := string(b)
	if !isHTML {
		return body, nil, nil
	}
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(body))
	if err != nil {
		return body, nil, nil
	}
	return body, doc, nil
}

// onionURLsIn returns a root URL for every v3 onion host mentioned in text.
func onionURLsIn(text string) []string {
	seen := map[string]bool{}
	var out []string
	for _, h := range onionHostRe.FindAllString(strings.ToLower(text), -1) {
		if !seen[h] {
			seen[h] = true
			out = append(out, "http://"+h+"/")
		}
	}
	return out
}

func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Hostname()
}
