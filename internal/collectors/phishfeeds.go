package collectors

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"
	"openticollect/internal/config"
	"openticollect/internal/matcher"
	"openticollect/internal/models"
)

// phishFeed is one public list of phishing infrastructure.
type phishFeed struct {
	name  string // stable id, used in state keys and findings
	label string // shown in excerpts
	url   string // for kind "nrd", a function of the date fills it in
	every time.Duration
	kind  string // "urls" | "domains" | "nrd"
}

func defaultPhishFeeds() []phishFeed {
	return []phishFeed{
		{name: "openphish", label: "OpenPhish", url: "https://openphish.com/feed.txt",
			every: 6 * time.Hour, kind: "urls"},
		// The "NEW today" list restarts every UTC day, so it is read often
		// enough not to lose the evening's entries.
		{name: "phishingdb", label: "Phishing.Database",
			url:   "https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-links-NEW-today.txt",
			every: 2 * time.Hour, kind: "urls"},
		{name: "phishingarmy", label: "Phishing Army",
			url:   "https://phishing.army/download/phishing_army_blocklist.txt",
			every: 12 * time.Hour, kind: "domains"},
		{name: "nrd", label: "newly registered domains (WhoisDS)",
			url: "https://www.whoisds.com//whois-database/newly-registered-domains/%s/nrd", kind: "nrd"},
	}
}

// PhishFeeds reads public phishing feeds and the daily list of newly
// registered domains, and reports entries that impersonate a watched brand or
// domain. It finds what permutation-based lookalike hunting cannot predict:
// "acme-payroll-verify.top", "acme.com.secure-login.xyz", or a kit on a free
// host like "acme-login.vercel.app".
//
// Lists are downloaded whole, so no third party learns what is watched.
//
// Severity:
//   - a feed of confirmed phishing names the brand as a whole word, the
//     domain, or a typo of it                          -> critical
//   - a feed entry contains the brand inside a longer word -> warn
//   - a new domain matches                              -> info, raised to
//     warn when it has mail servers or a web site, and to critical when its
//     page names the brand
type PhishFeeds struct {
	feeds     []phishFeed
	resolver  string
	dohURL    string
	enrichMax int // newly registered matches resolved and probed per run
	now       func() time.Time
}

func NewPhishFeeds(cfg *config.Config) *PhishFeeds {
	return &PhishFeeds{
		feeds:     defaultPhishFeeds(),
		resolver:  cfg.DNSResolver,
		dohURL:    "https://cloudflare-dns.com/dns-query",
		enrichMax: 50,
	}
}

func (p *PhishFeeds) Name() string                           { return "phishfeeds" }
func (p *PhishFeeds) Interval() time.Duration                { return time.Hour }
func (p *PhishFeeds) Timeout() time.Duration                 { return 15 * time.Minute }
func (p *PhishFeeds) MissingEnv(cfg *config.Config) []string { return nil }
func (p *PhishFeeds) Enabled(cfg *config.Config) bool        { return true }

func (p *PhishFeeds) clock() time.Time {
	if p.now != nil {
		return p.now()
	}
	return time.Now()
}

// phishTargets is what feed entries are matched against.
type phishTargets struct {
	terms     []brandTerm
	protected []watchedDomain
	known     []watchedDomain
	kws       []models.Keyword
	perms     map[string]watchedDomain // typo labels ("acrne") -> the domain they imitate
}

func newPhishTargets(in Input) *phishTargets {
	kws := domainKeywords(in)
	t := &phishTargets{
		terms:     brandTerms(kws),
		protected: protectedDomains(in),
		known:     knownDomains(in),
		kws:       kws,
		perms:     map[string]watchedDomain{},
	}
	for _, d := range t.protected {
		for _, c := range permutations(d, []string{d.Suffix}, 3000) {
			lbl := strings.TrimSuffix(c, "."+d.Suffix)
			if lbl != d.Label && !strings.Contains(lbl, ".") {
				t.perms[lbl] = d
			}
		}
	}
	return t
}

// phishHit is why a feed entry was reported.
type phishHit struct {
	Keyword models.Keyword
	Reason  string
	Strong  bool // whole-word brand, the domain itself, or a typo of it
}

// match reports whether host (and the full URL, when the feed gives one)
// impersonates a watched brand or domain. The user's own hosts and a brand's
// own site never match.
func (t *phishTargets) match(host, full string) (phishHit, bool) {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	reg := registrable(host)
	if reg == "" || isKnownHost(host, t.known) {
		return phishHit{}, false
	}
	full = strings.ToLower(full)
	if full == "" {
		full = host
	}
	own := func(k models.Keyword) bool { return namesake(host, k) }

	// The watched domain inside someone else's address:
	// acme.com.secure-login.xyz, evil.example/acme.com/login.
	for _, d := range t.protected {
		if containsBounded(full, d.Domain) && !own(d.Keyword) {
			return phishHit{d.Keyword, fmt.Sprintf("the address contains %s", d.Domain), true}, true
		}
	}
	suffix, _ := publicsuffix.PublicSuffix(reg)
	// A typo of a watched domain, under any suffix: acrne.top for acme.com.
	if d, ok := t.perms[strings.TrimSuffix(reg, "."+suffix)]; ok && !own(d.Keyword) {
		return phishHit{d.Keyword, fmt.Sprintf("%s is a lookalike of %s", reg, d.Domain), true}, true
	}
	// The brand in the host's own labels (never in the public suffix).
	labels := strings.Split(strings.TrimSuffix(host, "."+suffix), ".")
	for _, bt := range t.terms {
		if own(bt.Keyword) {
			continue
		}
		for _, l := range labels {
			for _, tok := range strings.Split(l, "-") {
				if tok == bt.Term {
					return phishHit{bt.Keyword, fmt.Sprintf("the host name contains the word %q", bt.Term), true}, true
				}
			}
		}
		// Inside a longer word ("acmesecure") only for terms long enough not
		// to occur by chance.
		if len(bt.Term) >= 5 {
			for _, l := range labels {
				if strings.Contains(strings.ReplaceAll(l, "-", ""), bt.Term) {
					return phishHit{bt.Keyword, fmt.Sprintf("the host name contains %q", bt.Term), false}, true
				}
			}
		}
	}
	return phishHit{}, false
}

// containsBounded reports whether s contains sub as a whole DNS name: not as
// part of a longer label (xacme.com) or a longer name (acme.company).
func containsBounded(s, sub string) bool {
	for i := 0; ; {
		j := strings.Index(s[i:], sub)
		if j < 0 {
			return false
		}
		start, end := i+j, i+j+len(sub)
		before := start == 0 || strings.ContainsRune("./-_=@:", rune(s[start-1]))
		after := end == len(s) || strings.ContainsRune("./-_?#:&=", rune(s[end]))
		if before && after {
			return true
		}
		i = start + 1
	}
}

func (p *PhishFeeds) Run(ctx context.Context, in Input) (Result, error) {
	var res Result
	t := newPhishTargets(in)
	if len(t.terms) == 0 && len(t.protected) == 0 {
		in.Logger.Info("phishfeeds: no brand or domain keywords to match")
		return res, nil
	}
	st := stateOf(in)
	now := p.clock()
	var failed, resting []string
	ran := 0
	for _, f := range p.feeds {
		if ctx.Err() != nil {
			break
		}
		if !feedReady(st, f.name, now) {
			resting = append(resting, f.name)
			continue
		}
		var due bool
		var nrdDate string
		if f.kind == "nrd" {
			nrdDate = now.UTC().AddDate(0, 0, -1).Format("2006-01-02")
			due = stateString(st, "nrd-date") != nrdDate
		} else {
			due = stateDue(st, "last:"+f.name, f.every, now)
		}
		if !due {
			continue
		}
		ran++
		r, err := p.runFeed(ctx, in, f, nrdDate, t)
		if err != nil {
			feedFailed(st, in.Logger, "phishfeeds", f.name, err, now)
			failed = append(failed, fmt.Sprintf("%s: %v", f.name, err))
			continue
		}
		feedWorked(st, in.Logger, "phishfeeds", f.name)
		if f.kind == "nrd" {
			st.Set("nrd-date", nrdDate)
		} else {
			setStateInt(st, "last:"+f.name, now.Unix())
		}
		res.ItemsFetched += r.ItemsFetched
		res.Findings = append(res.Findings, r.Findings...)
	}
	if ran > 0 && len(failed) == ran {
		return res, fmt.Errorf("phishfeeds: every feed due failed: %s", strings.Join(failed, "; "))
	}
	if len(resting) > 0 {
		failed = append(failed, "paused after repeated failures: "+strings.Join(resting, ", "))
	}
	res.Warning = strings.Join(failed, "; ")
	return res, nil
}

func (p *PhishFeeds) runFeed(ctx context.Context, in Input, f phishFeed, nrdDate string,
	t *phishTargets) (Result, error) {
	var res Result
	src := f.url
	limit := int64(20 << 20)
	if f.kind == "nrd" {
		src = fmt.Sprintf(f.url, base64.StdEncoding.EncodeToString([]byte(nrdDate+".zip")))
		limit = 10 << 20
	}
	body, err := fetchBytes(ctx, in.HTTP, src, limit)
	if err != nil {
		return res, err
	}
	if f.kind == "nrd" {
		if body, err = unzipOne(body, 64<<20); err != nil {
			return res, err
		}
	}
	type hit struct {
		host, full string
		h          phishHit
	}
	var hits []hit
	seen := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(body))
	sc.Buffer(make([]byte, 64<<10), 64<<10)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		res.ItemsFetched++
		host, full := line, ""
		if f.kind == "urls" {
			u, err := url.Parse(line)
			if err != nil || u.Hostname() == "" {
				continue
			}
			host, full = u.Hostname(), line
		}
		host = strings.ToLower(host)
		if seen[host] {
			continue // one finding per host per feed, however many URLs it has
		}
		if h, ok := t.match(host, full); ok {
			seen[host] = true
			hits = append(hits, hit{host, full, h})
		}
	}
	if err := sc.Err(); err != nil {
		return res, fmt.Errorf("read list: %w", err)
	}
	if res.ItemsFetched == 0 {
		return res, fmt.Errorf("the list is empty")
	}
	for _, h := range hits {
		res.Findings = append(res.Findings, phishFinding(f, h.host, h.full, h.h))
	}
	if f.kind == "nrd" && len(res.Findings) > 0 {
		p.enrich(ctx, in, t, res.Findings)
	}
	return res, nil
}

func phishFinding(f phishFeed, host, full string, h phishHit) models.Finding {
	sev := "warn"
	if h.Strong {
		sev = "critical"
	}
	var excerpt string
	if f.kind == "nrd" {
		sev = "info"
		excerpt = fmt.Sprintf("Newly registered domain %s imitates %s: %s.",
			defang(host), h.Keyword.Value, h.Reason)
	} else {
		shown := full
		if shown == "" {
			shown = host
		}
		excerpt = fmt.Sprintf("%s lists %s as phishing, and it targets %s: %s.",
			f.label, defang(shown), h.Keyword.Value, h.Reason)
	}
	raw, _ := json.Marshal(map[string]any{
		"feed": f.name, "host": host, "url": full, "reason": h.Reason, "keyword": h.Keyword.Value,
	})
	return models.Finding{
		Source: "phishfeeds",
		// Never a link to the phishing page itself: urlscan's page for the
		// host is a safe place to look at it.
		SourceURL:      "https://urlscan.io/domain/" + host,
		MatchedKeyword: h.Keyword.Value,
		Severity:       sev,
		Excerpt:        excerpt,
		Raw:            string(raw),
		Hash:           models.HashFinding("phishfeeds", f.name+"|"+host, h.Keyword.Value),
		Status:         "new",
	}
}

// enrich resolves and probes newly registered matches: most new domains are
// parked, and mail servers or a page naming the brand are what make one a
// threat.
func (p *PhishFeeds) enrich(ctx context.Context, in Input, t *phishTargets, fs []models.Finding) {
	rv := checkedResolver(ctx, p.resolver, p.dohURL, in, "phishfeeds")
	m := matcher.New(t.kws)
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for i := range fs {
		if i >= p.enrichMax {
			break
		}
		var raw map[string]any
		if json.Unmarshal([]byte(fs[i].Raw), &raw) != nil {
			continue
		}
		host, _ := raw["host"].(string)
		wg.Add(1)
		sem <- struct{}{}
		go func(f *models.Finding) {
			defer wg.Done()
			defer func() { <-sem }()
			addrs, err := rv.host(ctx, host)
			if err != nil || len(addrs) == 0 {
				return
			}
			raw["addresses"] = addrs
			if mx := usableMX(must(rv.mx(ctx, host))); len(mx) > 0 {
				raw["mx"] = mx
				f.Severity = "warn"
				f.Excerpt += fmt.Sprintf(" It has mail servers (%s).", strings.Join(mx, ", "))
			}
			if pr, ok := probeSite(ctx, in.HTTP, host, m, t.known); ok {
				switch {
				case pr.defensive:
					f.Severity = "info"
					f.Excerpt += fmt.Sprintf(" It redirects to %s, which you own.", pr.finalHost)
				case pr.named:
					f.Severity = "critical"
					f.Excerpt += fmt.Sprintf(" Its web page %q names your brand.", pr.title)
				default:
					if f.Severity == "info" {
						f.Severity = "warn"
					}
					if pr.title != "" {
						f.Excerpt += fmt.Sprintf(" It serves a web page: %q.", pr.title)
					} else {
						f.Excerpt += " It serves a web page."
					}
				}
				raw["title"] = pr.title
			}
			b, _ := json.Marshal(raw)
			f.Raw = string(b)
		}(&fs[i])
	}
	wg.Wait()
}

func must[T any](v T, _ error) T { return v }

// defang makes an address safe to paste: hxxps://acme-login[.]top/.
func defang(s string) string {
	if u, err := url.Parse(s); err == nil && u.Host != "" {
		out := strings.Replace(s, u.Host, strings.ReplaceAll(u.Host, ".", "[.]"), 1)
		if strings.HasPrefix(out, "http") {
			out = "hxxp" + out[len("http"):]
		}
		return out
	}
	return strings.ReplaceAll(s, ".", "[.]")
}

// fetchBytes GETs url and returns at most limit bytes; a longer body is an
// error rather than a silently truncated list.
func fetchBytes(ctx context.Context, client *http.Client, src string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, src, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("larger than %d MB", limit>>20)
	}
	return b, nil
}

// unzipOne returns the only file in a zip archive, refusing archives with
// several files or one that unpacks past limit (a zip bomb).
func unzipOne(b []byte, limit int64) ([]byte, error) {
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		return nil, fmt.Errorf("not a zip archive: %w", err)
	}
	if len(zr.File) != 1 {
		return nil, fmt.Errorf("zip has %d files, want 1", len(zr.File))
	}
	rc, err := zr.File[0].Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	out, err := io.ReadAll(io.LimitReader(rc, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(out)) > limit {
		return nil, fmt.Errorf("zip unpacks past %d MB", limit>>20)
	}
	return out, nil
}

// feedReady reports whether a feed is not resting after repeated failures.
func feedReady(st State, name string, now time.Time) bool {
	until, _ := strconv.ParseInt(stateString(st, "skip-until:"+name), 10, 64)
	return now.Unix() >= until
}

// feedFailed counts a failure of one feed and, after backoffAfter in a row,
// rests it for a doubling while, as pastes does for its sites.
func feedFailed(st State, log *slog.Logger, who, name string, err error, now time.Time) {
	fails, _ := strconv.Atoi(stateString(st, "fail:"+name))
	fails++
	st.Set("fail:"+name, strconv.Itoa(fails))
	switch {
	case fails >= backoffAfter:
		wait := min(backoffBase<<min(fails-backoffAfter, 10), backoffMax)
		st.Set("skip-until:"+name, strconv.FormatInt(now.Add(wait).Unix(), 10))
		log.Warn(who+": feed keeps failing; pausing it", "feed", name,
			"failed_runs", fails, "retry_in", wait.String(), "err", err)
	case fails == 1:
		log.Warn(who+": feed failed", "feed", name, "err", err)
	default:
		log.Debug(who+": feed failed again", "feed", name, "failed_runs", fails, "err", err)
	}
}

func feedWorked(st State, log *slog.Logger, who, name string) {
	if fails := stateString(st, "fail:"+name); fails != "" {
		log.Info(who+": feed working again", "feed", name, "failed_runs", fails)
		st.Delete("fail:" + name)
		st.Delete("skip-until:" + name)
	}
}
