package collectors

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"

	"openticollect/internal/config"
	"openticollect/internal/matcher"
	"openticollect/internal/models"
)

// URLScan searches urlscan.io, where security teams and tools submit millions
// of suspicious pages a day, for recent scans of pages that impersonate a
// watched brand. It runs two searches, both limited to pages on domains
// registered in the last 30 days, where nearly all phishing lives:
//
//   - pages whose title names a brand ("PayPal", "Microsoft 365 sign in");
//   - pages that load files from a watched domain: kits copy the real
//     site's logo and stylesheets by linking to them.
//
// Neither alone is proof: consultants put brands in their titles, and shops
// embed checkout widgets. So a page is reported only when its title names the
// brand (warn), and is critical when its host name imitates the brand too or
// when it also loads the brand's own files. Pages that only hotlink are not
// reported: for a brand that ships widgets that is thousands of shops a day.
//
// urlscan sees the searches, so it learns which brands are watched; see
// docs/collectors.md. URLSCAN_API_KEY is optional and raises the rate limit.
type URLScan struct {
	baseURL string
	key     string
	pause   time.Duration // between searches; the keyless limit is 30 a minute
	maxAge  int           // days
	now     func() time.Time
}

func NewURLScan(cfg *config.Config) *URLScan {
	return &URLScan{
		baseURL: "https://urlscan.io/api/v1/search/",
		key:     cfg.URLScanKey,
		pause:   2500 * time.Millisecond,
		maxAge:  30,
	}
}

func (u *URLScan) Name() string                           { return "urlscan" }
func (u *URLScan) Interval() time.Duration                { return 6 * time.Hour }
func (u *URLScan) Timeout() time.Duration                 { return 10 * time.Minute }
func (u *URLScan) MissingEnv(cfg *config.Config) []string { return nil }
func (u *URLScan) Enabled(cfg *config.Config) bool        { return true }

func (u *URLScan) clock() time.Time {
	if u.now != nil {
		return u.now()
	}
	return time.Now()
}

type urlscanResult struct {
	ID   string `json:"_id"`
	Task struct {
		Time string `json:"time"`
	} `json:"task"`
	Page struct {
		URL        string `json:"url"`
		Domain     string `json:"domain"`
		ApexDomain string `json:"apexDomain"`
		Title      string `json:"title"`
		AgeDays    *int   `json:"apexDomainAgeDays"`
		IP         string `json:"ip"`
		ASNName    string `json:"asnname"`
		Country    string `json:"country"`
	} `json:"page"`
	Screenshot string `json:"screenshot"`
}

var errRateLimited = errors.New("urlscan rate limit reached")

// urlscanTerms caps the title searches per run, so a long watchlist stays
// inside the keyless rate limit.
const urlscanTerms = 15

func (u *URLScan) Run(ctx context.Context, in Input) (Result, error) {
	var res Result
	st := stateOf(in)
	now := u.clock()
	if until := stateInt(st, "skip-until"); now.Unix() < until {
		res.Warning = "rate limited by urlscan; resuming at " + time.Unix(until, 0).UTC().Format("15:04 UTC")
		return res, nil
	}
	t := newPhishTargets(in)
	if len(t.terms) == 0 && len(t.protected) == 0 {
		in.Logger.Info("urlscan: no brand or domain keywords to search for")
		return res, nil
	}
	m := matcher.New(t.kws)

	type search struct {
		q       string
		hotlink bool // the page loads files from the watched domain
	}
	var searches []search
	for i, bt := range t.terms {
		if i == urlscanTerms {
			break
		}
		q := fmt.Sprintf(`page.title:%q AND page.apexDomainAgeDays:<%d`, bt.Term, u.maxAge)
		for _, d := range t.known {
			q += " AND NOT page.apexDomain:" + d.Domain
		}
		searches = append(searches, search{q: q})
	}
	for _, d := range t.protected {
		searches = append(searches, search{q: fmt.Sprintf(`domain:%s AND NOT page.apexDomain:%s AND page.apexDomainAgeDays:<%d`,
			d.Domain, d.Domain, u.maxAge), hotlink: true})
	}

	type page struct {
		r       urlscanResult
		hotlink bool
	}
	pages := map[string]*page{} // by page host: one finding per host
	var order []string
	var failed []string
	done := 0
	for i, s := range searches {
		if i > 0 {
			pacePause(ctx, u.pause)
		}
		if ctx.Err() != nil {
			break
		}
		results, err := u.search(ctx, in.HTTP, s.q)
		if errors.Is(err, errRateLimited) {
			setStateInt(st, "skip-until", now.Add(time.Hour).Unix())
			failed = append(failed, err.Error()+"; the rest waits an hour (a free URLSCAN_API_KEY raises the limit)")
			break
		}
		if err != nil {
			failed = append(failed, err.Error())
			continue
		}
		done++
		for _, r := range results {
			res.ItemsFetched++
			host := strings.ToLower(r.Page.Domain)
			if host == "" {
				continue
			}
			if p, ok := pages[host]; ok {
				p.hotlink = p.hotlink || s.hotlink
				continue
			}
			pages[host] = &page{r: r, hotlink: s.hotlink}
			order = append(order, host)
		}
	}
	if done == 0 && len(failed) > 0 {
		return res, fmt.Errorf("urlscan: %s", strings.Join(failed, "; "))
	}
	for _, host := range order {
		p := pages[host]
		if f, ok := u.finding(host, p.r, p.hotlink, t, m); ok {
			res.Findings = append(res.Findings, f)
		}
	}
	res.Warning = strings.Join(failed, "; ")
	return res, nil
}

func (u *URLScan) search(ctx context.Context, client *http.Client, q string) ([]urlscanResult, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		u.baseURL+"?size=100&q="+url.QueryEscape(q), nil)
	if err != nil {
		return nil, err
	}
	if u.key != "" {
		req.Header.Set("API-Key", u.key)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusTooManyRequests {
		return nil, errRateLimited
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Message string `json:"message"`
		}
		_ = json.Unmarshal(body, &e)
		return nil, fmt.Errorf("search status %d %s", resp.StatusCode, e.Message)
	}
	var out struct {
		Results []urlscanResult `json:"results"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("decode search: %w", err)
	}
	return out.Results, nil
}

// finding decides whether one scanned page is reported, and how loudly.
func (u *URLScan) finding(host string, r urlscanResult, hotlink bool, t *phishTargets,
	m *matcher.Matcher) (models.Finding, bool) {
	if isKnownHost(host, t.known) {
		return models.Finding{}, false
	}
	var kw models.Keyword
	var reasons []string
	named := false
	for _, hit := range m.Match(r.Page.Title) {
		if namesake(host, hit.Keyword) {
			continue
		}
		kw, named = hit.Keyword, true
		reasons = append(reasons, fmt.Sprintf("its title names %s", hit.Keyword.Value))
		break
	}
	// A watched domain's brand word ("acme" for acme.com) counts too: titles
	// name the brand, not the domain.
	for _, bt := range t.terms {
		if named {
			break
		}
		if !namesake(host, bt.Keyword) && hasWord(r.Page.Title, bt.Term) {
			kw, named = bt.Keyword, true
			reasons = append(reasons, fmt.Sprintf("its title names %s", bt.Term))
		}
	}
	imitates := false
	if h, ok := t.match(host, r.Page.URL); ok && h.Strong {
		if !named {
			kw = h.Keyword
		}
		imitates = true
		reasons = append(reasons, h.Reason)
	}
	if !named && !imitates {
		return models.Finding{}, false
	}
	sev := "warn"
	if imitates || (named && hotlink) {
		sev = "critical"
	}
	if hotlink {
		reasons = append(reasons, "it loads files from your site")
	}
	age := "a newly registered domain"
	if r.Page.AgeDays != nil {
		age = fmt.Sprintf("a domain %d day(s) old", *r.Page.AgeDays)
	}
	excerpt := fmt.Sprintf("urlscan.io saw %s on %s, titled %q: %s.",
		defang(r.Page.URL), age, strings.TrimSpace(r.Page.Title), strings.Join(reasons, "; "))
	if r.Page.IP != "" {
		excerpt += fmt.Sprintf(" Hosted at %s (%s, %s).", r.Page.IP, r.Page.ASNName, r.Page.Country)
	}
	raw, _ := json.Marshal(map[string]any{
		"scan": r.ID, "url": r.Page.URL, "host": host, "title": r.Page.Title,
		"apex_age_days": r.Page.AgeDays, "ip": r.Page.IP, "asn": r.Page.ASNName,
		"country": r.Page.Country, "hotlinks": hotlink, "screenshot": r.Screenshot,
		"scanned": r.Task.Time,
	})
	return models.Finding{
		Source:         "urlscan",
		SourceURL:      "https://urlscan.io/result/" + url.PathEscape(r.ID) + "/",
		MatchedKeyword: kw.Value,
		Severity:       sev,
		Excerpt:        excerpt,
		Raw:            string(raw),
		// One finding per host: rescans of the same phishing site add nothing.
		Hash:   models.HashFinding("urlscan", host, kw.Value),
		Status: "new",
	}, true
}

// hasWord reports whether text contains term as a whole word, ignoring case.
func hasWord(text, term string) bool {
	words := strings.FieldsFunc(strings.ToLower(text), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '-'
	})
	for _, w := range words {
		if w == term {
			return true
		}
		for _, part := range strings.Split(w, "-") {
			if part == term {
				return true
			}
		}
	}
	return false
}
