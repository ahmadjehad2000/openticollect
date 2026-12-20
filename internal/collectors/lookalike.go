package collectors

import (
	"context"
	"encoding/json"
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
}

func NewLookalike(cfg *config.Config) *Lookalike {
	return &Lookalike{
		max:      cfg.LookalikeMax,
		tlds:     cfg.LookalikeTLDs,
		resolver: cfg.DNSResolver,
		dohURL:   "https://cloudflare-dns.com/dns-query",
		workers:  24,
		probeMax: 40,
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
	owned := watchedDomains(in.Keywords)
	if len(owned) == 0 {
		in.Logger.Info("lookalike: no domain keywords to protect; add e.g. acme.com")
		return res, nil
	}
	m := matcher.New(in.Keywords)
	rv := l.newResolver(in.HTTP)

	// Health-check the system resolver for both record types against a canary
	// that always has them. Filtered networks often answer A but not MX; that
	// would silently drop the strongest phishing signal, so fall back to
	// DNS-over-HTTPS instead.
	if l.resolver == "system" {
		_, herr := rv.host(ctx, dnsCanary)
		mx, merr := rv.mx(ctx, dnsCanary)
		if herr != nil || merr != nil || len(mx) == 0 {
			in.Logger.Warn("lookalike: system DNS incomplete; using DNS-over-HTTPS",
				"a_err", herr, "mx_err", merr)
			rv = &resolver{doh: true, dohURL: l.dohURL, client: in.HTTP}
		}
	}

	probes := 0
	for _, d := range owned {
		cands := permutations(d, l.tlds, l.max)
		res.ItemsFetched += len(cands)
		live := l.resolveAll(ctx, rv, cands)
		in.Logger.Info("lookalike: scan complete", "domain", d.Domain,
			"candidates", len(cands), "registered", len(live))
		for _, r := range live {
			if ownedBy(r.domain, owned) {
				continue
			}
			f := l.finding(d, r)
			if probes < l.probeMax {
				probes++
				if pr, ok := l.probe(ctx, in.HTTP, r.domain, m, owned); ok {
					switch {
					case pr.defensive:
						f.Severity = "info"
						f.Excerpt += fmt.Sprintf(" It redirects to %s, which you own: "+
							"likely a defensive registration.", pr.finalHost)
					case pr.named:
						f.Severity = "critical"
						f.Excerpt += fmt.Sprintf(" Web page %q names your brand: "+
							"likely impersonation.", pr.title)
					case pr.title != "":
						f.Excerpt += fmt.Sprintf(" Web page title: %q.", pr.title)
					}
				}
			}
			res.Findings = append(res.Findings, f)
		}
	}
	return res, nil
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
func (l *Lookalike) resolveAll(ctx context.Context, rv *resolver, cands []string) []dnsResult {
	jobs := make(chan string)
	var mu sync.Mutex
	var out []dnsResult
	var wg sync.WaitGroup
	for i := 0; i < l.workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for d := range jobs {
				addrs, err := rv.host(ctx, d)
				if err != nil || len(addrs) == 0 {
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
	return out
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

func (l *Lookalike) newResolver(client *http.Client) *resolver {
	return &resolver{doh: l.resolver == "doh", dohURL: l.dohURL, client: client,
		sys: net.DefaultResolver}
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
	want := map[string]int{"A": 1, "AAAA": 28, "MX": 15}[typ]
	var out []string
	for _, a := range resp.Answer {
		if a.Type != want {
			continue
		}
		v := a.Data
		if typ == "MX" { // "10 mx.example.com."
			if f := strings.Fields(v); len(f) == 2 {
				v = f[1]
			}
		}
		// A null MX ("0 .", RFC 7505) declares that the domain takes no mail.
		if v = strings.TrimSuffix(v, "."); v != "" {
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

	var labels []string
	addL := func(s string) { labels = append(labels, s) }
	n := len(label)
	for i := 0; i < n; i++ {
		addL(label[:i] + label[i+1:])                  // omission
		addL(label[:i] + string(label[i]) + label[i:]) // repetition
		if i+1 < n {
			addL(label[:i] + string(label[i+1]) + string(label[i]) + label[i+2:]) // transposition
		}
		for _, k := range keyboardAdjacent[rune(label[i])] {
			addL(label[:i] + string(k) + label[i+1:]) // replacement
			addL(label[:i] + string(k) + label[i:])   // insertion
		}
		if i > 0 {
			addL(label[:i] + "-" + label[i:]) // hyphenation
		}
		for b := uint(0); b < 8; b++ { // bit flips that stay valid characters
			c := label[i] ^ (1 << b)
			if c < 128 && strings.ContainsRune(labelChars, rune(c)) {
				addL(label[:i] + string(c) + label[i+1:])
			}
		}
		if strings.ContainsRune("aeiou", rune(label[i])) { // vowel swap
			for _, v := range "aeiou" {
				addL(label[:i] + string(v) + label[i+1:])
			}
		}
	}
	for _, h := range homoglyphSwaps {
		for i := 0; i+len(h[0]) <= n; i++ {
			if label[i:i+len(h[0])] == h[0] {
				addL(label[:i] + h[1] + label[i+len(h[0]):])
			}
		}
	}
	for _, a := range phishingAffixes {
		addL(label + "-" + a)
		addL(a + "-" + label)
		addL(label + a)
		addL(a + label)
	}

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
