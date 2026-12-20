package collectors

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/PuerkitoBio/goquery"
	"openticollect/internal/config"
	"openticollect/internal/matcher"
	"openticollect/internal/models"
)

// Lookalike hunts registered typosquat and lookalike domains of every watched
// domain. It generates permutations (omission, repetition, transposition,
// keyboard slips, homoglyphs, bit flips, hyphenation, phishing affixes and TLD
// swaps), resolves them, and for each live one checks mail exchangers and
// whether the site itself names the brand.
//
// Severity is evidence-driven, so parked domains do not page anyone:
//   - resolves (usually parked or unrelated)        -> info
//   - has MX records (can send/receive phishing mail) -> warn
//   - its web page names the brand (impersonation)   -> critical
//   - redirects to a domain you own (defensive)       -> info
//
// Alerts dedupe per lookalike domain, so a domain registered next week alerts
// on the first run after it appears in DNS.
type Lookalike struct {
	max      int
	tlds     []string
	resolver string // "system" | "doh"
	dohURL   string
	workers  int
	probeMax int
	// rdapURL is the RDAP bootstrap service used to date registrations;
	// "" skips registration and hosting lookups.
	rdapURL   string
	enrichMax int // registered lookalikes looked up per run
}

func NewLookalike(cfg *config.Config) *Lookalike {
	return &Lookalike{
		max:       cfg.LookalikeMax,
		tlds:      cfg.LookalikeTLDs,
		resolver:  cfg.DNSResolver,
		dohURL:    "https://cloudflare-dns.com/dns-query",
		workers:   cfg.LookalikeWorkers,
		probeMax:  40,
		rdapURL:   "https://rdap.org",
		enrichMax: 50,
	}
}

func (l *Lookalike) Name() string            { return "lookalike" }
func (l *Lookalike) Interval() time.Duration { return 12 * time.Hour }
func (l *Lookalike) Timeout() time.Duration  { return 25 * time.Minute }

func (l *Lookalike) MissingEnv(cfg *config.Config) []string {
	if !cfg.EnableLookalike {
		return []string{"ENABLE_LOOKALIKE"}
	}
	return nil
}

func (l *Lookalike) Enabled(cfg *config.Config) bool { return len(l.MissingEnv(cfg)) == 0 }

type dnsResult struct {
	domain string
	addrs  []string
	mx     []string
}

func (l *Lookalike) Run(ctx context.Context, in Input) (Result, error) {
	var res Result
	targets := protectedDomains(in)
	owned := knownDomains(in)
	if len(targets) == 0 {
		in.Logger.Info("lookalike: no domain keywords to protect; add e.g. acme.com")
		return res, nil
	}
	m := matcher.New(domainKeywords(in))
	rv := checkedResolver(ctx, l.resolver, l.dohURL, in, "lookalike")

	st := stateOf(in)
	probes, enriched := 0, 0
	for _, d := range targets {
		if ctx.Err() != nil {
			break
		}
		all := permutations(d, l.tlds, l.max)
		cache := loadAbsent(st, d.Domain)
		now := time.Now()
		cands := cache.due(all, now)
		res.ItemsFetched += len(cands)
		live, absent := l.resolveAll(ctx, rv, cands)
		cache.save(live, absent, now)
		in.Logger.Info("lookalike: scan complete", "domain", d.Domain,
			"candidates", len(all), "checked", len(cands), "registered", len(live))
		// Web probes and registration lookups are network-bound and slow (up
		// to 12s each), so they run a few at a time; the budgets still count
		// in result order.
		type job struct {
			f             models.Finding
			r             dnsResult
			probe, enrich bool
		}
		var jobs []job
		for _, r := range live {
			if ownedBy(r.domain, owned) {
				continue
			}
			j := job{f: l.finding(d, r), r: r}
			if probes < l.probeMax {
				probes++
				j.probe = true
			}
			if enriched < l.enrichMax && l.rdapURL != "" {
				enriched++
				j.enrich = true
			}
			jobs = append(jobs, j)
		}
		sem := make(chan struct{}, 8)
		var wg sync.WaitGroup
		for i := range jobs {
			if !jobs[i].probe && !jobs[i].enrich {
				continue
			}
			wg.Add(1)
			sem <- struct{}{}
			go func(j *job) {
				defer wg.Done()
				defer func() { <-sem }()
				defensive := false
				if j.probe {
					if pr, ok := l.probe(ctx, in.HTTP, j.r.domain, m, owned); ok {
						switch {
						case pr.defensive:
							defensive = true
							j.f.Severity = "info"
							j.f.Excerpt += fmt.Sprintf(" It redirects to %s, which you own: "+
								"likely a defensive registration.", pr.finalHost)
						case pr.named:
							j.f.Severity = "critical"
							j.f.Excerpt += fmt.Sprintf(" Web page %q names your brand: "+
								"likely impersonation.", pr.title)
						case pr.title != "":
							j.f.Excerpt += fmt.Sprintf(" Web page title: %q.", pr.title)
						}
					}
				}
				if j.enrich {
					l.enrich(ctx, in, st, rv, &j.f, j.r, defensive)
				}
			}(&jobs[i])
		}
		wg.Wait()
		for _, j := range jobs {
			res.Findings = append(res.Findings, j.f)
		}
	}
	return res, nil
}

// enrich adds registration and hosting data to a lookalike finding. A domain
// registered in the last 30 days is raised one severity level: fresh
// registrations are where phishing campaigns start.
func (l *Lookalike) enrich(ctx context.Context, in Input, st State, rv *resolver,
	f *models.Finding, r dnsResult, defensive bool) {
	ip := ""
	for _, a := range r.addrs {
		if net.ParseIP(a).To4() != nil {
			ip = a
			break
		}
	}
	now := time.Now()
	info, ok := cachedDomainInfo(ctx, st, in.HTTP, rv, l.rdapURL, r.domain, ip, now)
	if !ok {
		in.Logger.Debug("lookalike: no registration data", "domain", r.domain)
		return
	}
	if d := info.describe(now); d != "" {
		f.Excerpt += " " + d
	}
	if info.isNew(now) && !defensive {
		f.Severity = raiseSeverity(f.Severity)
		f.Excerpt = "Newly registered. " + f.Excerpt
	}
	var raw map[string]any
	if json.Unmarshal([]byte(f.Raw), &raw) == nil {
		raw["registration"] = info
		raw["newly_registered"] = info.isNew(now)
		b, _ := json.Marshal(raw)
		f.Raw = string(b)
	}
}

func (l *Lookalike) finding(d watchedDomain, r dnsResult) models.Finding {
	sev := "info"
	excerpt := fmt.Sprintf("Lookalike of %s is registered and resolves: %s -> %s.",
		d.Domain, r.domain, strings.Join(r.addrs, ", "))
	if len(r.mx) > 0 {
		excerpt += fmt.Sprintf(" It has mail servers (%s), so it can send phishing "+
			"or receive misdirected mail.", strings.Join(r.mx, ", "))
		sev = "warn"
	}
	raw, _ := json.Marshal(map[string]any{
		"lookalike": r.domain, "protects": d.Domain, "addresses": r.addrs, "mx": r.mx,
	})
	return models.Finding{
		Source:         "lookalike",
		SourceURL:      "http://" + r.domain + "/",
		MatchedKeyword: d.Keyword.Value,
		Severity:       sev,
		Excerpt:        excerpt,
		Raw:            string(raw),
		Hash:           models.HashFinding("lookalike", r.domain, d.Keyword.Value),
		Status:         "new",
	}
}

// probeResult is what the lookalike's web page revealed.
type probeResult struct {
	title     string
	named     bool   // page text names a watched keyword
	defensive bool   // redirected onto an owned domain: the brand's own registration
	finalHost string // where redirects ended up
}

// probe fetches the lookalike's home page, following redirects. Landing on
// an owned domain marks it a defensive registration; otherwise a page that
// names the brand is likely impersonation.
func (l *Lookalike) probe(ctx context.Context, client *http.Client, domain string,
	m *matcher.Matcher, owned []watchedDomain) (probeResult, bool) {
	pctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	for _, scheme := range []string{"https://", "http://"} {
		req, err := http.NewRequestWithContext(pctx, http.MethodGet, scheme+domain+"/", nil)
		if err != nil {
			return probeResult{}, false
		}
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		final := resp.Request.URL.Hostname()
		pr := probeResult{finalHost: final, defensive: ownedBy(final, owned)}
		if !pr.defensive && resp.StatusCode < 400 {
			if doc, err := goquery.NewDocumentFromReader(io.LimitReader(resp.Body, 2<<20)); err == nil {
				pr.title = strings.TrimSpace(doc.Find("title").First().Text())
				if len(pr.title) > 120 {
					pr.title = pr.title[:120]
				}
				pr.named = len(m.Match(extractCorpus(doc))) > 0
			}
		}
		resp.Body.Close()
		return pr, true
	}
	return probeResult{}, false
}

// resolveAll resolves candidates concurrently and returns the registered ones.
func (l *Lookalike) resolveAll(ctx context.Context, rv *resolver, cands []string) ([]dnsResult, []string) {
	jobs := make(chan string)
	var mu sync.Mutex
	var out []dnsResult
	var absent []string
	var wg sync.WaitGroup
	workers := l.workers
	if workers <= 0 {
		workers = 64
	}
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for d := range jobs {
				addrs, err := rv.host(ctx, d)
				if err != nil || len(addrs) == 0 {
					if definitelyAbsent(err) && ctx.Err() == nil {
						mu.Lock()
						absent = append(absent, d)
						mu.Unlock()
					}
					continue
				}
				mx, _ := rv.mx(ctx, d)
				mx = usableMX(mx)
				mu.Lock()
				out = append(out, dnsResult{domain: d, addrs: addrs, mx: mx})
				mu.Unlock()
			}
		}()
	}
feed:
	for _, c := range cands {
		select {
		case <-ctx.Done():
			break feed
		case jobs <- c:
		}
	}
	close(jobs)
	wg.Wait()
	sort.Slice(out, func(i, j int) bool { return out[i].domain < out[j].domain })
	return out, absent
}

// errNXDomain is a DNS-over-HTTPS answer that the name does not exist.
var errNXDomain = errors.New("NXDOMAIN")

// definitelyAbsent reports whether a lookup proved the name has no address:
// NXDOMAIN, or an empty answer. Timeouts and server failures prove nothing
// and are never cached.
func definitelyAbsent(err error) bool {
	if err == nil || errors.Is(err, errNXDomain) {
		return true
	}
	var de *net.DNSError
	return errors.As(err, &de) && de.IsNotFound
}

// absentRecheck is how long a candidate that did not resolve is skipped.
const absentRecheck = 7 * 24 * time.Hour

// absentCache remembers, per protected domain, candidates that did not
// resolve, so a run only re-resolves them once a week. Most of the ~800
// candidates per domain never exist; skipping them is what lets one run cover
// many domains.
type absentCache struct {
	st  State
	key string
	m   map[string]int64 // candidate -> unix time it was last absent
}

func loadAbsent(st State, domain string) *absentCache {
	c := &absentCache{st: st, key: "absent:" + domain, m: map[string]int64{}}
	if v, ok := st.Get(c.key); ok {
		_ = json.Unmarshal([]byte(v), &c.m)
	}
	return c
}

// due drops candidates checked absent within the recheck period.
func (c *absentCache) due(cands []string, now time.Time) []string {
	var out []string
	for _, d := range cands {
		if t, ok := c.m[d]; ok && now.Sub(time.Unix(t, 0)) < absentRecheck {
			continue
		}
		out = append(out, d)
	}
	return out
}

func (c *absentCache) save(live []dnsResult, absent []string, now time.Time) {
	for _, r := range live {
		delete(c.m, r.domain)
	}
	for _, d := range absent {
		c.m[d] = now.Unix()
	}
	for d, t := range c.m {
		if now.Sub(time.Unix(t, 0)) >= 2*absentRecheck {
			delete(c.m, d)
		}
	}
	b, _ := json.Marshal(c.m)
	_ = c.st.Set(c.key, string(b))
}

// usableMX drops MX targets that cannot receive mail: "localhost" and
// loopback or unspecified addresses are a common parking trick.
func usableMX(hosts []string) []string {
	var out []string
	for _, h := range hosts {
		h = strings.ToLower(strings.TrimSuffix(h, "."))
		if h == "" || h == "localhost" || strings.HasSuffix(h, ".localhost") {
			continue
		}
		if ip := net.ParseIP(h); ip != nil && (ip.IsLoopback() || ip.IsUnspecified()) {
			continue
		}
		out = append(out, h)
	}
	return out
}

// dnsCanary always has A and MX records; it proves a resolver answers both.
const dnsCanary = "gmail.com"

// --- resolver: system DNS or DNS-over-HTTPS (JSON API) ---

type resolver struct {
	doh    bool
	dohURL string
	client *http.Client
	sys    *net.Resolver
}

// checkedResolver returns the configured resolver ("system" or "doh"). The
// system resolver is health-checked for both record types against a canary
// that always has them: filtered networks often answer A but not MX, which
// would silently drop the strongest signals, so it falls back to
// DNS-over-HTTPS instead.
func checkedResolver(ctx context.Context, mode, dohURL string, in Input, who string) *resolver {
	rv := &resolver{doh: mode == "doh", dohURL: dohURL, client: in.HTTP, sys: net.DefaultResolver}
	if mode == "system" {
		_, herr := rv.host(ctx, dnsCanary)
		mx, merr := rv.mx(ctx, dnsCanary)
		if herr != nil || merr != nil || len(mx) == 0 {
			in.Logger.Warn(who+": system DNS incomplete; using DNS-over-HTTPS",
				"a_err", herr, "mx_err", merr)
			rv = &resolver{doh: true, dohURL: dohURL, client: in.HTTP}
		}
	}
	return rv
}

// ns returns a domain's name servers, lowercase, without the trailing dot.
func (r *resolver) ns(ctx context.Context, name string) ([]string, error) {
	if !r.doh {
		c, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		recs, err := r.sys.LookupNS(c, name)
		var out []string
		for _, n := range recs {
			out = append(out, strings.ToLower(strings.TrimSuffix(n.Host, ".")))
		}
		return out, err
	}
	out, err := r.query(ctx, name, "NS")
	for i := range out {
		out[i] = strings.ToLower(out[i])
	}
	return out, err
}

// cname returns name's CNAME target, or "" when it has none.
func (r *resolver) cname(ctx context.Context, name string) (string, error) {
	if !r.doh {
		c, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		t, err := r.sys.LookupCNAME(c, name)
		t = strings.ToLower(strings.TrimSuffix(t, "."))
		if err != nil || t == strings.ToLower(name) {
			return "", err
		}
		return t, nil
	}
	out, err := r.query(ctx, name, "CNAME")
	if err != nil || len(out) == 0 {
		return "", err
	}
	return strings.ToLower(out[0]), nil
}

func (r *resolver) host(ctx context.Context, name string) ([]string, error) {
	if !r.doh {
		c, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		return r.sys.LookupHost(c, name)
	}
	var out []string
	for _, t := range []string{"A", "AAAA"} {
		ans, err := r.query(ctx, name, t)
		if err != nil {
			return nil, err
		}
		out = append(out, ans...)
	}
	return out, nil
}

// txt returns TXT records. The system resolver is tried first; on a failure
// other than "no such name" the query goes over DNS-over-HTTPS, since many
// networks filter TXT lookups to unusual zones.
func (r *resolver) txt(ctx context.Context, name string) ([]string, error) {
	if !r.doh && r.sys != nil {
		c, cancel := context.WithTimeout(ctx, 5*time.Second)
		recs, err := r.sys.LookupTXT(c, name)
		cancel()
		var de *net.DNSError
		if err == nil || (errors.As(err, &de) && de.IsNotFound) || r.dohURL == "" {
			return recs, err
		}
	}
	return r.query(ctx, name, "TXT")
}

func (r *resolver) mx(ctx context.Context, name string) ([]string, error) {
	if !r.doh {
		c, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		recs, err := r.sys.LookupMX(c, name)
		if err != nil {
			return nil, err
		}
		var out []string
		for _, m := range recs {
			if h := strings.TrimSuffix(m.Host, "."); h != "" {
				out = append(out, h)
			}
		}
		return out, nil
	}
	return r.query(ctx, name, "MX")
}

// query runs one DoH JSON lookup and returns answers of the asked type.
func (r *resolver) query(ctx context.Context, name, typ string) ([]string, error) {
	var resp struct {
		Status int `json:"Status"`
		Answer []struct {
			Type int    `json:"type"`
			Data string `json:"data"`
		} `json:"Answer"`
	}
	u := r.dohURL + "?name=" + url.QueryEscape(name) + "&type=" + typ
	if err := fetchJSON(ctx, r.client, http.MethodGet, u, nil,
		map[string]string{"Accept": "application/dns-json"}, &resp); err != nil {
		return nil, err
	}
	if resp.Status == 3 { // NXDOMAIN
		return nil, errNXDomain
	}
	want := map[string]int{"A": 1, "AAAA": 28, "MX": 15, "TXT": 16, "CNAME": 5, "NS": 2}[typ]
	var out []string
	for _, a := range resp.Answer {
		if a.Type != want {
			continue
		}
		v := a.Data
		if typ == "TXT" { // quoted, possibly split into several strings
			v = strings.ReplaceAll(strings.Trim(v, `"`), `" "`, "")
		}
		if typ == "MX" { // "10 mx.example.com."
			if f := strings.Fields(v); len(f) == 2 {
				v = f[1]
			}
		}
		// A null MX ("0 .", RFC 7505) declares that the domain takes no mail.
		if typ != "TXT" {
			v = strings.TrimSuffix(v, ".")
		}
		if v != "" {
			out = append(out, v)
		}
	}
	return out, nil
}

// --- permutation engine ---

var keyboardAdjacent = map[rune]string{
	'q': "12wa", 'w': "23qeas", 'e': "34wrsd", 'r': "45etdf", 't': "56ryfg",
	'y': "67tugh", 'u': "78yihj", 'i': "89uojk", 'o': "90ipkl", 'p': "0ol",
	'a': "qwsz", 's': "weadzx", 'd': "erfcxs", 'f': "rtgvcd", 'g': "tyhbvf",
	'h': "yujnbg", 'j': "uikmnh", 'k': "iolmj", 'l': "opk",
	'z': "asx", 'x': "zsdc", 'c': "xdfv", 'v': "cfgb", 'b': "vghn",
	'n': "bhjm", 'm': "njk",
	'1': "2q", '2': "13wq", '3': "24ew", '4': "35re", '5': "46tr",
	'6': "57yt", '7': "68uy", '8': "79iu", '9': "80oi", '0': "9po",
}

// homoglyphSwaps are visually confusable ASCII substitutions.
var homoglyphSwaps = [][2]string{
	{"m", "rn"}, {"rn", "m"}, {"w", "vv"}, {"vv", "w"}, {"d", "cl"}, {"cl", "d"},
	{"l", "1"}, {"1", "l"}, {"l", "i"}, {"i", "l"}, {"i", "1"}, {"o", "0"},
	{"0", "o"}, {"e", "3"}, {"a", "4"}, {"s", "5"}, {"g", "q"}, {"q", "g"},
	{"b", "6"}, {"u", "v"}, {"v", "u"}, {"n", "m"}, {"m", "n"},
}

// phishingAffixes are words attackers bolt onto a brand: acme-login.com,
// secure-acme.com, acmesupport.com.
var phishingAffixes = []string{
	"login", "secure", "account", "verify", "support", "help", "auth", "sso",
	"portal", "my", "online", "web", "mail", "pay", "billing", "update",
	"service", "app", "id", "signin", "wallet", "official", "team", "hr",
}

const labelChars = "abcdefghijklmnopqrstuvwxyz0123456789-"

// permutations returns up to max candidate lookalike domains for d, most
// likely first (same TLD before TLD swaps). d.Domain itself is excluded.
func permutations(d watchedDomain, tlds []string, max int) []string {
	label := d.Label
	seen := map[string]bool{d.Domain: true}
	var out []string
	add := func(lbl, suffix string) {
		lbl = strings.Trim(lbl, "-")
		if lbl == "" || len(lbl) > 63 || strings.Contains(lbl, "--") && !strings.Contains(label, "--") {
			return
		}
		for _, r := range lbl {
			if !strings.ContainsRune(labelChars, r) && r != '.' {
				return
			}
		}
		full := lbl + "." + suffix
		if !seen[full] && len(out) < max {
			seen[full] = true
			out = append(out, full)
		}
	}

	// Candidates are generated in three tiers, most abused first, so the
	// per-domain cap drops the least likely ones: brand plus a phishing word
	// and look-alike glyphs (what phishing kits register), then simple typos,
	// then keyboard slips, bit flips and vowel swaps.
	var top, mid, low []string
	n := len(label)
	for _, a := range phishingAffixes {
		top = append(top, label+"-"+a, a+"-"+label, label+a, a+label)
	}
	for _, h := range homoglyphSwaps {
		for i := 0; i+len(h[0]) <= n; i++ {
			if label[i:i+len(h[0])] == h[0] {
				top = append(top, label[:i]+h[1]+label[i+len(h[0]):])
			}
		}
	}
	for i := 0; i < n; i++ {
		mid = append(mid, label[:i]+label[i+1:])                // omission
		mid = append(mid, label[:i]+string(label[i])+label[i:]) // repetition
		if i+1 < n {
			mid = append(mid, label[:i]+string(label[i+1])+string(label[i])+label[i+2:]) // transposition
		}
		if i > 0 {
			mid = append(mid, label[:i]+"-"+label[i:]) // hyphenation
		}
		for _, k := range keyboardAdjacent[rune(label[i])] {
			low = append(low, label[:i]+string(k)+label[i+1:]) // replacement
			low = append(low, label[:i]+string(k)+label[i:])   // insertion
		}
		for b := uint(0); b < 8; b++ { // bit flips that stay valid characters
			c := label[i] ^ (1 << b)
			if c < 128 && strings.ContainsRune(labelChars, rune(c)) {
				low = append(low, label[:i]+string(c)+label[i+1:])
			}
		}
		if strings.ContainsRune("aeiou", rune(label[i])) { // vowel swap
			for _, v := range "aeiou" {
				low = append(low, label[:i]+string(v)+label[i+1:])
			}
		}
	}
	labels := append(append(top, mid...), low...)

	// Same suffix first: the most convincing lookalikes.
	add(label, "com") // brand on .com when the real one is elsewhere
	for _, l := range labels {
		add(l, d.Suffix)
	}
	// TLD swaps of the exact brand, then of the strongest permutations.
	for _, t := range tlds {
		add(label, t)
	}
	for _, t := range tlds {
		for _, l := range labels {
			add(l, t)
		}
	}
	return out
}
