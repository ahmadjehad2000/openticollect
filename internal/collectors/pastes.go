package collectors

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/PuerkitoBio/goquery"
	"openticollect/internal/config"
	"openticollect/internal/matcher"
)

// pasteSite is one paste service with a public list of recent pastes.
type pasteSite struct {
	name    string
	listURL string
	links   string         // CSS selector for paste links on the list page
	keyRe   *regexp.Regexp // matched against the link path; group 1 is the key
	rawURL  func(key string) string
	pageURL func(key string) string
}

// pastebinSite is Pastebin. Its public archive page (listURL) has served
// only pastes 42 days old, whose raw links answer 404, since December 2026,
// so Pastebin is read only through its scraping API (PASTEBIN_SCRAPE), which
// needs a PRO account and an allowlisted IP.
func pastebinSite() pasteSite {
	return pasteSite{
		name:    "pastebin",
		listURL: "https://pastebin.com/archive",
		links:   "table.maintable td:first-child a[href]",
		keyRe:   regexp.MustCompile(`^/([A-Za-z0-9]{8})$`),
		rawURL:  func(k string) string { return "https://pastebin.com/raw/" + k },
		pageURL: func(k string) string { return "https://pastebin.com/" + k },
	}
}

// defaultPasteSites are the paste services whose recent-paste lists are public
// and whose raw text is free to fetch (checked December 2026). rentry,
// pastes.io (raw is paid) and the rest have no usable public list.
func defaultPasteSites() []pasteSite {
	return []pasteSite{
		{
			name:    "dpaste",
			listURL: "https://dpaste.com/public/",
			links:   "li a[href]",
			keyRe:   regexp.MustCompile(`^/([A-Z0-9]{9})$`),
			rawURL:  func(k string) string { return "https://dpaste.com/" + k + ".txt" },
			pageURL: func(k string) string { return "https://dpaste.com/" + k },
		},
		{
			name:    "ideone",
			listURL: "https://ideone.com/recent",
			links:   ".source-view .header a[href]",
			keyRe:   regexp.MustCompile(`^/([A-Za-z0-9]{6})$`),
			rawURL:  func(k string) string { return "https://ideone.com/plain/" + k },
			pageURL: func(k string) string { return "https://ideone.com/" + k },
		},
	}
}

// Pastes watches public paste sites: each run reads every site's list of
// recent pastes and fetches the raw text of the ones it has not seen before.
// Sites run in parallel, each at its own polite pace.
type Pastes struct {
	sites      []pasteSite
	pause      time.Duration // delay between raw fetches on one site
	maxPerSite int           // new pastes fetched per site per run
	seenMax    int           // paste keys remembered per site

	// scrapeURL is Pastebin's scraping API (PRO account, allowlisted IP);
	// when set it replaces the Pastebin archive page.
	scrapeURL string

	now func() time.Time // the clock, for site backoff; time.Now when nil
}

func NewPastes(cfg *config.Config) *Pastes {
	p := &Pastes{
		sites:      defaultPasteSites(),
		pause:      time.Second,
		maxPerSite: 15,
		seenMax:    1000,
	}
	if cfg.PastebinScrape {
		p.scrapeURL = "https://scrape.pastebin.com"
		p.sites = append([]pasteSite{pastebinSite()}, p.sites...)
	}
	return p
}

// A paste site that fails backoffAfter runs in a row is skipped for a while,
// doubling from backoffBase up to backoffMax, so a dead site is not fetched
// and logged every minute.
const (
	backoffAfter = 3
	backoffBase  = 10 * time.Minute
	backoffMax   = 6 * time.Hour
)

func (p *Pastes) clock() time.Time {
	if p.now != nil {
		return p.now()
	}
	return time.Now()
}

func (p *Pastes) Name() string                           { return "pastes" }
func (p *Pastes) Interval() time.Duration                { return time.Minute }
func (p *Pastes) MissingEnv(cfg *config.Config) []string { return nil }
func (p *Pastes) Enabled(cfg *config.Config) bool        { return true }

type siteResult struct {
	res Result
	err error
}

func (p *Pastes) Run(ctx context.Context, in Input) (Result, error) {
	m := matcher.New(in.Keywords)
	st := stateOf(in)
	now := p.clock()

	results := make([]siteResult, len(p.sites))
	skipped := make([]bool, len(p.sites))
	var wg sync.WaitGroup
	for i, site := range p.sites {
		if until, _ := strconv.ParseInt(stateString(st, "skip-until:"+site.name), 10, 64); now.Unix() < until {
			skipped[i] = true // backing off after repeated failures
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, err := p.runSite(ctx, in, st, site, m)
			results[i] = siteResult{r, err}
		}()
	}
	wg.Wait()

	var res Result
	var failed, resting []string
	ran := 0
	for i, r := range results {
		site := p.sites[i].name
		if skipped[i] {
			resting = append(resting, site)
			continue
		}
		ran++
		res.ItemsFetched += r.res.ItemsFetched
		res.Findings = append(res.Findings, r.res.Findings...)
		fails, _ := strconv.Atoi(stateString(st, "fail:"+site))
		if r.err == nil {
			if fails > 0 {
				in.Logger.Info("pastes: site working again", "site", site, "failed_runs", fails)
				st.Delete("fail:" + site)
				st.Delete("skip-until:" + site)
			}
			continue
		}
		fails++
		st.Set("fail:"+site, strconv.Itoa(fails))
		failed = append(failed, fmt.Sprintf("%s: %v", site, r.err))
		switch {
		case fails >= backoffAfter:
			wait := backoffBase << min(fails-backoffAfter, 10)
			if wait > backoffMax {
				wait = backoffMax
			}
			st.Set("skip-until:"+site, strconv.FormatInt(now.Add(wait).Unix(), 10))
			in.Logger.Warn("pastes: site keeps failing; pausing it", "site", site,
				"failed_runs", fails, "retry_in", wait.String(), "err", r.err)
		case fails == 1:
			in.Logger.Warn("pastes: site failed", "site", site, "err", r.err)
		default:
			in.Logger.Debug("pastes: site failed again", "site", site, "failed_runs", fails, "err", r.err)
		}
	}
	if ran > 0 && len(failed) == ran {
		return res, fmt.Errorf("pastes: every site failed: %s", strings.Join(failed, "; "))
	}
	if ran == 0 {
		// Every site is resting after repeated failures: nothing is read.
		return res, fmt.Errorf("pastes: every site is paused after repeated failures (%s)", strings.Join(resting, ", "))
	}
	res.Warning = strings.Join(failed, "; ")
	return res, nil
}

// runSite lists one site's recent pastes and scans the new ones. A list with
// no paste links is an error: it means the page layout changed or the site
// served a block page, and saying "0 new pastes" would hide that.
func (p *Pastes) runSite(ctx context.Context, in Input, st State, site pasteSite,
	m *matcher.Matcher) (Result, error) {
	var res Result
	rawURL := site.rawURL
	var keys []string
	var err error
	if site.name == "pastebin" && p.scrapeURL != "" {
		keys, err = p.scrapeKeys(ctx, in.HTTP)
		rawURL = func(k string) string { return p.scrapeURL + "/api_scrape_item.php?i=" + k }
	} else {
		keys, err = listKeys(ctx, in.HTTP, site)
	}
	if err != nil {
		return res, err
	}

	seenKey := "seen:" + site.name
	seenList := stateStrings(st, seenKey)
	seen := make(map[string]bool, len(seenList))
	for _, k := range seenList {
		seen[k] = true
	}

	var fetched []string
	attempted := 0
	for _, key := range keys {
		if seen[key] {
			continue
		}
		if attempted >= p.maxPerSite {
			break
		}
		if attempted > 0 {
			pacePause(ctx, p.pause)
		}
		if ctx.Err() != nil {
			break
		}
		attempted++
		body, ferr := fetchText(ctx, in.HTTP, rawURL(key), nil)
		if ferr != nil {
			in.Logger.Debug("pastes: raw fetch failed", "site", site.name, "key", key, "err", ferr)
			continue
		}
		fetched = append(fetched, key)
		res.ItemsFetched++
		res.Findings = append(res.Findings, scanText("pastes", site.pageURL(key), body, "", m)...)
	}

	if len(fetched) > 0 {
		seenList = append(seenList, fetched...)
		if len(seenList) > p.seenMax {
			seenList = seenList[len(seenList)-p.seenMax:]
		}
		setStateStrings(st, seenKey, seenList)
	}
	if attempted > 0 && len(fetched) == 0 {
		return res, fmt.Errorf("all %d raw paste fetches failed", attempted)
	}
	return res, nil
}

// listKeys reads a site's recent-paste page and returns paste keys, newest
// first, in page order.
func listKeys(ctx context.Context, client *http.Client, site pasteSite) ([]string, error) {
	doc, err := fetchDoc(ctx, client, site.listURL)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var keys []string
	doc.Find(site.links).Each(func(_ int, s *goquery.Selection) {
		href, _ := s.Attr("href")
		u, err := url.Parse(href)
		if err != nil {
			return
		}
		mm := site.keyRe.FindStringSubmatch(u.Path)
		if mm == nil || seen[mm[1]] {
			return
		}
		seen[mm[1]] = true
		keys = append(keys, mm[1])
	})
	if len(keys) == 0 {
		return nil, fmt.Errorf("no paste links on %s (layout changed or blocked)", site.listURL)
	}
	return keys, nil
}

// scrapeKeys lists recent pastes through Pastebin's scraping API. It needs a
// PRO account with this machine's IP allowlisted; anything else answers with
// a plain-text refusal, reported as the error.
func (p *Pastes) scrapeKeys(ctx context.Context, client *http.Client) ([]string, error) {
	var items []struct {
		Key string `json:"key"`
	}
	if err := fetchJSON(ctx, client, http.MethodGet, p.scrapeURL+"/api_scraping.php?limit=100",
		nil, nil, &items); err != nil {
		return nil, fmt.Errorf("scraping API: %w (it needs Pastebin PRO and an allowlisted IP)", err)
	}
	keys := make([]string, 0, len(items))
	for _, it := range items {
		if it.Key != "" {
			keys = append(keys, it.Key)
		}
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("scraping API returned no pastes")
	}
	return keys, nil
}

// pacePause waits d, or returns early if ctx is cancelled.
func pacePause(ctx context.Context, d time.Duration) {
	if d <= 0 {
		return
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}
