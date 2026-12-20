package collectors

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"openticollect/internal/config"
	"openticollect/internal/models"
)

// SharedStateName is the collector_state scope of Input.Shared.
const SharedStateName = "_shared"

// DomainWatch watches the user's own domains for changes an attacker makes
// or an expired service leaves behind:
//
//   - DNS snapshot diff: name servers or mail servers changed (critical: the
//     classic signs of a hijacked registrar account), SPF or DMARC changed
//     (warn), addresses changed (info; CDNs rotate them constantly).
//   - Dangling CNAMEs: a subdomain pointing at a name that no longer exists,
//     or at a cloud service that answers "no such bucket/site/app". Whoever
//     claims that name serves content on your domain (subdomain takeover).
//   - Registration expiring within 30 days (warn).
//   - Missing or permissive SPF and DMARC (info; "+all" is warn).
//
// The first run records the DNS baseline without reporting changes.
type DomainWatch struct {
	resolver   string
	dohURL     string
	rdapURL    string
	workers    int
	maxSubs    int // subdomains checked per domain per run
	commonSubs []string
}

func NewDomainWatch(cfg *config.Config) *DomainWatch {
	return &DomainWatch{
		resolver:   cfg.DNSResolver,
		dohURL:     "https://cloudflare-dns.com/dns-query",
		rdapURL:    "https://rdap.org",
		workers:    16,
		maxSubs:    300,
		commonSubs: commonSubdomains,
	}
}

// commonSubdomains are names worth checking even before CT has shown them.
var commonSubdomains = []string{
	"www", "mail", "webmail", "smtp", "autodiscover", "blog", "shop", "store",
	"dev", "staging", "stage", "test", "qa", "uat", "demo", "beta", "api",
	"app", "apps", "cdn", "static", "assets", "img", "images", "media",
	"files", "download", "docs", "help", "support", "status", "portal",
	"login", "auth", "sso", "id", "admin", "vpn", "remote", "careers", "jobs",
	"news", "events", "go", "links", "info", "marketing", "email", "m",
}

func (d *DomainWatch) Name() string            { return "domainwatch" }
func (d *DomainWatch) Interval() time.Duration { return 6 * time.Hour }
func (d *DomainWatch) Timeout() time.Duration  { return 10 * time.Minute }

func (d *DomainWatch) MissingEnv(cfg *config.Config) []string {
	if !cfg.EnableDomainWatch {
		return []string{"ENABLE_DOMAINWATCH"}
	}
	return nil
}

func (d *DomainWatch) Enabled(cfg *config.Config) bool { return len(d.MissingEnv(cfg)) == 0 }

// dnsSnapshot is the DNS state of one domain that matters for hijacking.
type dnsSnapshot struct {
	A     []string `json:"a"`
	AAAA  []string `json:"aaaa"`
	MX    []string `json:"mx"`
	NS    []string `json:"ns"`
	SPF   string   `json:"spf"`
	DMARC string   `json:"dmarc"`
}

func (d *DomainWatch) Run(ctx context.Context, in Input) (Result, error) {
	var res Result
	targets := protectedDomains(in)
	if len(targets) == 0 {
		in.Logger.Info("domainwatch: no domains to watch; add your domain as a keyword or under Domains you own")
		return res, nil
	}
	rv := checkedResolver(ctx, d.resolver, d.dohURL, in, "domainwatch")
	st := stateOf(in)
	shared := sharedOf(in)
	now := time.Now()

	ok := 0
	var failed []string
	for _, t := range targets {
		if ctx.Err() != nil {
			break
		}
		snap, err := d.snapshot(ctx, rv, t.Domain)
		if errors.Is(err, errNXDomain) {
			// The domain itself is gone from DNS: that is the finding, not a
			// collector failure.
			ok++
			res.ItemsFetched++
			res.Findings = append(res.Findings, missingDomainFinding(t))
			continue
		}
		if err != nil {
			in.Logger.Warn("domainwatch: DNS snapshot failed", "domain", t.Domain, "err", err)
			failed = append(failed, t.Domain)
			continue
		}
		ok++
		res.ItemsFetched++
		res.Findings = append(res.Findings, d.diff(st, t, snap)...)
		res.Findings = append(res.Findings, mailAuthFindings(t, snap)...)

		subs := d.subdomains(shared, t.Domain)
		res.ItemsFetched += len(subs)
		res.Findings = append(res.Findings, d.dangling(ctx, in.HTTP, rv, t, subs)...)

		if d.rdapURL != "" {
			if info, ok := cachedDomainInfo(ctx, st, in.HTTP, nil, d.rdapURL, t.Domain, "", now); ok {
				if f, hit := expiryFinding(t, info, now); hit {
					res.Findings = append(res.Findings, f)
				}
			}
		}
	}
	if ok == 0 {
		return res, fmt.Errorf("domainwatch: DNS lookups failed for every domain (%s)", strings.Join(failed, ", "))
	}
	if len(failed) > 0 {
		res.Warning = "DNS lookups failed for " + strings.Join(failed, ", ")
	}
	return res, nil
}

// snapshot reads the records worth watching. It fails only when the name
// servers cannot be read, since every domain has those.
func (d *DomainWatch) snapshot(ctx context.Context, rv *resolver, domain string) (dnsSnapshot, error) {
	var s dnsSnapshot
	ns, err := rv.ns(ctx, domain)
	if err != nil && definitelyAbsent(err) && !errors.Is(err, errNXDomain) {
		err = errNXDomain // the system resolver's "no such host"
	}
	if errors.Is(err, errNXDomain) {
		return s, errNXDomain
	}
	if err != nil || len(ns) == 0 {
		return s, fmt.Errorf("NS lookup: %v", err)
	}
	s.NS = sortedSet(ns)
	if a, err := rv.query4or6(ctx, domain, "A"); err == nil {
		s.A = sortedSet(a)
	}
	if a, err := rv.query4or6(ctx, domain, "AAAA"); err == nil {
		s.AAAA = sortedSet(a)
	}
	if mx, err := rv.mx(ctx, domain); err == nil {
		for i := range mx {
			mx[i] = strings.ToLower(mx[i])
		}
		s.MX = sortedSet(mx)
	}
	if txt, err := rv.txt(ctx, domain); err == nil {
		s.SPF = pickTXT(txt, "v=spf1")
	}
	if txt, err := rv.txt(ctx, "_dmarc."+domain); err == nil {
		s.DMARC = pickTXT(txt, "v=dmarc1")
	}
	return s, nil
}

// query4or6 looks up only A or only AAAA records.
func (r *resolver) query4or6(ctx context.Context, name, typ string) ([]string, error) {
	if !r.doh {
		c, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		network := "ip4"
		if typ == "AAAA" {
			network = "ip6"
		}
		ips, err := r.sys.LookupIP(c, network, name)
		var out []string
		for _, ip := range ips {
			out = append(out, ip.String())
		}
		return out, err
	}
	return r.query(ctx, name, typ)
}

func pickTXT(recs []string, prefix string) string {
	for _, r := range recs {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(r)), prefix) {
			return strings.TrimSpace(r)
		}
	}
	return ""
}

func sortedSet(in []string) []string {
	out := slices.Clone(in)
	sort.Strings(out)
	return slices.Compact(out)
}

// diff compares snap with the stored snapshot and stores snap. The first
// snapshot of a domain is a baseline and reports nothing.
func (d *DomainWatch) diff(st State, t watchedDomain, snap dnsSnapshot) []models.Finding {
	key := "dns:" + t.Domain
	b, _ := json.Marshal(snap)
	prevRaw, had := st.Get(key)
	_ = st.Set(key, string(b))
	if !had {
		return nil
	}
	var prev dnsSnapshot
	if json.Unmarshal([]byte(prevRaw), &prev) != nil {
		return nil
	}
	type field struct {
		name, sev, why string
		old, new       string
	}
	join := func(v []string) string { return strings.Join(v, ", ") }
	fields := []field{
		{"name servers (NS)", "critical", "A name-server change moves control of the whole domain; check it was planned.", join(prev.NS), join(snap.NS)},
		{"mail servers (MX)", "critical", "A mail-server change redirects your incoming mail; check it was planned.", join(prev.MX), join(snap.MX)},
		{"SPF record", "warn", "SPF decides who may send mail as your domain.", prev.SPF, snap.SPF},
		{"DMARC record", "warn", "DMARC decides what receivers do with mail that fails SPF and DKIM.", prev.DMARC, snap.DMARC},
		{"IPv4 addresses (A)", "info", "", join(prev.A), join(snap.A)},
		{"IPv6 addresses (AAAA)", "info", "", join(prev.AAAA), join(snap.AAAA)},
	}
	var out []models.Finding
	for _, f := range fields {
		if f.old == f.new {
			continue
		}
		show := func(v string) string {
			if v == "" {
				return "(none)"
			}
			return v
		}
		excerpt := fmt.Sprintf("The %s of %s changed from %s to %s.", f.name, t.Domain, show(f.old), show(f.new))
		if f.why != "" {
			excerpt += " " + f.why
		}
		raw, _ := json.Marshal(map[string]any{"domain": t.Domain, "record": f.name, "old": f.old, "new": f.new})
		out = append(out, models.Finding{
			Source:         "domainwatch",
			SourceURL:      "dns:" + t.Domain,
			MatchedKeyword: t.Keyword.Value,
			Severity:       f.sev,
			Excerpt:        excerpt,
			Raw:            string(raw),
			Hash:           models.HashFinding("domainwatch-dns", t.Domain+"|"+f.name, f.new),
			Status:         "new",
		})
	}
	return out
}

// mailAuthFindings reports missing or permissive SPF and DMARC. Each issue
// raises one finding, until the record changes.
func mailAuthFindings(t watchedDomain, snap dnsSnapshot) []models.Finding {
	type issue struct{ sev, text string }
	var issues []issue
	spf := strings.ToLower(snap.SPF)
	switch {
	case spf == "":
		issues = append(issues, issue{"info", "has no SPF record, so anyone can send mail that claims to come from it"})
	case strings.Contains(spf, "+all"):
		issues = append(issues, issue{"warn", "has an SPF record ending in +all, which authorises every server on the internet to send as it"})
	case strings.Contains(spf, "?all"):
		issues = append(issues, issue{"info", "has an SPF record ending in ?all, which tells receivers nothing"})
	}
	dmarc := strings.ToLower(strings.ReplaceAll(snap.DMARC, " ", ""))
	switch {
	case dmarc == "":
		issues = append(issues, issue{"info", "has no DMARC record, so receivers have no policy for spoofed mail"})
	case strings.Contains(dmarc, "p=none"):
		issues = append(issues, issue{"info", "has a DMARC policy of p=none, which only monitors and lets spoofed mail through"})
	}
	var out []models.Finding
	for _, is := range issues {
		raw, _ := json.Marshal(map[string]any{"domain": t.Domain, "spf": snap.SPF, "dmarc": snap.DMARC})
		out = append(out, models.Finding{
			Source:         "domainwatch",
			SourceURL:      "dns:" + t.Domain,
			MatchedKeyword: t.Keyword.Value,
			Severity:       is.sev,
			Excerpt:        t.Domain + " " + is.text + ".",
			Raw:            string(raw),
			Hash:           models.HashFinding("domainwatch-mailauth", t.Domain, is.text+"|"+snap.SPF+"|"+snap.DMARC),
			Status:         "new",
		})
	}
	return out
}

// subdomains merges the common list with hostnames CT has shown for domain.
func (d *DomainWatch) subdomains(shared State, domain string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(h string) {
		h = strings.ToLower(strings.TrimSuffix(h, "."))
		if h == "" || h == domain || seen[h] || !strings.HasSuffix(h, "."+domain) || len(out) >= d.maxSubs {
			return
		}
		seen[h] = true
		out = append(out, h)
	}
	for _, s := range d.commonSubs {
		add(s + "." + domain)
	}
	for _, h := range stateStrings(shared, "hosts:"+domain) {
		add(h)
	}
	return out
}

// takeoverService is a cloud service whose unclaimed resources answer with a
// recognisable error page.
type takeoverService struct {
	name     string
	suffixes []string
	body     string // text on the "unclaimed" page
}

var takeoverServices = []takeoverService{
	{"Amazon S3", []string{".s3.amazonaws.com", ".s3-website", "amazonaws.com"}, "NoSuchBucket"},
	{"GitHub Pages", []string{".github.io"}, "There isn't a GitHub Pages site here"},
	{"Heroku", []string{".herokuapp.com", ".herokudns.com"}, "no-such-app"},
	{"Azure", []string{".azurewebsites.net", ".cloudapp.net", ".cloudapp.azure.com", ".trafficmanager.net", ".blob.core.windows.net"}, "404 Web Site not found"},
}

// dangling checks each subdomain's CNAME: a target that does not exist, or a
// cloud service showing its "unclaimed" page, can be taken over.
func (d *DomainWatch) dangling(ctx context.Context, client *http.Client, rv *resolver,
	t watchedDomain, subs []string) []models.Finding {
	jobs := make(chan string)
	var mu sync.Mutex
	var out []models.Finding
	var wg sync.WaitGroup
	for i := 0; i < max(d.workers, 1); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for sub := range jobs {
				if f, ok := d.checkSub(ctx, client, rv, t, sub); ok {
					mu.Lock()
					out = append(out, f)
					mu.Unlock()
				}
			}
		}()
	}
feed:
	for _, s := range subs {
		select {
		case <-ctx.Done():
			break feed
		case jobs <- s:
		}
	}
	close(jobs)
	wg.Wait()
	sort.Slice(out, func(i, j int) bool { return out[i].SourceURL < out[j].SourceURL })
	return out
}

func (d *DomainWatch) checkSub(ctx context.Context, client *http.Client, rv *resolver,
	t watchedDomain, sub string) (models.Finding, bool) {
	target, err := rv.cname(ctx, sub)
	if err != nil || target == "" || strings.HasSuffix(target, "."+t.Domain) || target == t.Domain {
		return models.Finding{}, false
	}
	reason := ""
	addrs, herr := rv.host(ctx, target)
	if herr != nil || len(addrs) == 0 {
		if definitelyAbsent(herr) && ctx.Err() == nil {
			reason = fmt.Sprintf("its CNAME target %s does not exist", target)
		}
	} else {
		for _, svc := range takeoverServices {
			if !hasAnySuffixOrPart(target, svc.suffixes) {
				continue
			}
			if body := fetchSnippet(ctx, client, "http://"+sub+"/"); strings.Contains(body, svc.body) {
				reason = fmt.Sprintf("its CNAME target %s is an unclaimed %s resource (%q)", target, svc.name, svc.body)
			}
			break
		}
	}
	if reason == "" {
		return models.Finding{}, false
	}
	raw, _ := json.Marshal(map[string]any{"subdomain": sub, "cname": target, "reason": reason})
	return models.Finding{
		Source:         "domainwatch",
		SourceURL:      "http://" + sub + "/",
		MatchedKeyword: t.Keyword.Value,
		Severity:       "critical",
		Excerpt: fmt.Sprintf("Subdomain takeover risk: %s points to %s, but %s. "+
			"Whoever registers or claims it can serve pages and cookies on your domain. "+
			"Remove the DNS record or reclaim the resource.", sub, target, reason),
		Raw:    string(raw),
		Hash:   models.HashFinding("domainwatch-dangling", sub, target),
		Status: "new",
	}, true
}

func hasAnySuffixOrPart(host string, parts []string) bool {
	for _, p := range parts {
		if strings.HasSuffix(host, p) || strings.Contains(host, p) {
			return true
		}
	}
	return false
}

// fetchSnippet returns the first 64 KB of a page, or "" on any error.
func fetchSnippet(ctx context.Context, client *http.Client, u string) string {
	c, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(c, http.MethodGet, u, nil)
	if err != nil {
		return ""
	}
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	return string(b)
}

// missingDomainFinding reports a protected domain that does not exist in DNS:
// expired and deleted, or a typo on the watchlist.
func missingDomainFinding(t watchedDomain) models.Finding {
	return models.Finding{
		Source:         "domainwatch",
		SourceURL:      "https://rdap.org/domain/" + t.Domain,
		MatchedKeyword: t.Keyword.Value,
		Severity:       "warn",
		Excerpt: fmt.Sprintf("%s does not exist in DNS (NXDOMAIN). If it is yours, its registration may "+
			"have expired or been deleted, and anyone can register it; if it is a typo on the watchlist, fix it there.", t.Domain),
		Hash:   models.HashFinding("domainwatch-nxdomain", t.Domain, ""),
		Status: "new",
	}
}

// expiryFinding warns when the registration ends within 30 days.
func expiryFinding(t watchedDomain, info domainInfo, now time.Time) (models.Finding, bool) {
	if info.Expires.IsZero() || info.Expires.Sub(now) > 30*24*time.Hour {
		return models.Finding{}, false
	}
	days := int(info.Expires.Sub(now).Hours() / 24)
	when := fmt.Sprintf("expires on %s, in %d days", info.Expires.Format("2006-01-02"), days)
	if days < 0 {
		when = fmt.Sprintf("expired on %s", info.Expires.Format("2006-01-02"))
	}
	raw, _ := json.Marshal(map[string]any{"domain": t.Domain, "expires": info.Expires, "registrar": info.Registrar})
	return models.Finding{
		Source:         "domainwatch",
		SourceURL:      "https://rdap.org/domain/" + t.Domain,
		MatchedKeyword: t.Keyword.Value,
		Severity:       "warn",
		Excerpt: fmt.Sprintf("The registration of %s %s. An expired domain can be registered by anyone, "+
			"with your mail and logins. Renew it or turn on auto-renew.", t.Domain, when),
		Raw:    string(raw),
		Hash:   models.HashFinding("domainwatch-expiry", t.Domain, info.Expires.Format("2006-01-02")),
		Status: "new",
	}, true
}
