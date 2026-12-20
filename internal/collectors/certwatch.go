package collectors

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"openticollect/internal/config"
	"openticollect/internal/models"
)

// CertWatch monitors Certificate Transparency logs (via crt.sh) for TLS
// certificates whose names contain a watched brand term but sit outside the
// user's own domains. Attackers need a certificate for a convincing phishing
// site, and every publicly trusted certificate is logged — so this sees
// "acme-login.com" or "acme.com.verify-account.net" around the time it goes
// live, usually before the first victim does.
//
// Only certificates issued inside the fetch window are reported, and alerts
// are deduplicated per foreign registrable domain, so one phishing domain
// raises one alert however many certificates it rotates through.
//
// crt.sh is the only free CT search that matches a substring ("%acme%"), but
// its index can lag weeks behind the logs. When it does, the run says so
// (a "stale data" warning) instead of looking healthy while seeing nothing.
//
// For the user's own domains, certwatch also asks Cert Spotter (fresh, free,
// exact-domain only) for new certificates and reports hostnames never seen
// before: a new subdomain in CT is shadow IT, a forgotten staging site, or an
// attacker who got a certificate for your name.
type CertWatch struct {
	baseURL       string
	certSpotter   string
	window        time.Duration
	pause         time.Duration
	retry         time.Duration // base backoff between crt.sh retries
	csMaxPages    int           // Cert Spotter pages per domain per run
	staleMinCerts int           // certificates needed before "stale" is judged
}

func NewCertWatch(cfg *config.Config) *CertWatch {
	return &CertWatch{
		baseURL:       "https://crt.sh",
		certSpotter:   "https://api.certspotter.com",
		window:        fetchWindow(cfg.FetchWindowDays),
		pause:         5 * time.Second,
		csMaxPages:    20,
		staleMinCerts: 20,
	}
}

func (c *CertWatch) Name() string            { return "certwatch" }
func (c *CertWatch) Interval() time.Duration { return 2 * time.Hour }
func (c *CertWatch) Timeout() time.Duration  { return 12 * time.Minute }

func (c *CertWatch) MissingEnv(cfg *config.Config) []string {
	if !cfg.EnableCertWatch {
		return []string{"ENABLE_CERTWATCH"}
	}
	return nil
}

func (c *CertWatch) Enabled(cfg *config.Config) bool { return len(c.MissingEnv(cfg)) == 0 }

type crtEntry struct {
	ID         int64  `json:"id"`
	IssuerName string `json:"issuer_name"`
	CommonName string `json:"common_name"`
	NameValue  string `json:"name_value"`
	NotBefore  string `json:"not_before"`
}

func (c *CertWatch) Run(ctx context.Context, in Input) (Result, error) {
	var res Result
	terms := brandTerms(domainKeywords(in))
	if len(terms) == 0 {
		in.Logger.Info("certwatch: no domain or brand keywords to watch; add e.g. acme.com")
		return res, nil
	}
	owned := protectedDomains(in)
	known := knownDomains(in)
	cutoff := time.Now().Add(-c.window)

	ok, total := 0, 0
	var newest time.Time
	for i, t := range terms {
		if i > 0 {
			pacePause(ctx, c.pause)
		}
		entries, err := c.query(ctx, in.HTTP, t.Term)
		if err != nil {
			in.Logger.Warn("certwatch: crt.sh query failed", "term", t.Term, "err", err)
			continue
		}
		ok++
		total += len(entries)
		if nb := newestNotBefore(entries); nb.After(newest) {
			newest = nb
		}
		res.ItemsFetched += len(entries)
		res.Findings = append(res.Findings, c.classify(t, entries, known, cutoff)...)
	}

	var warnings []string
	if ok == 0 {
		warnings = append(warnings, "crt.sh unreachable for every term")
	} else if total > 0 && total >= c.staleMinCerts && newest.Before(cutoff) {
		// Many current certificates and not one issued inside the window: the
		// index is behind the logs, not the brand quiet.
		warnings = append(warnings, fmt.Sprintf(
			"crt.sh returned stale data (newest certificate %s); lookalike certificates issued since then are not visible yet",
			newest.Format("2006-01-02")))
	}

	ctOK, ctErr := c.ownedHosts(ctx, in, owned, &res)
	if ctErr != "" {
		warnings = append(warnings, ctErr)
	}

	if ok == 0 && !ctOK {
		return res, fmt.Errorf("certwatch: %s", strings.Join(warnings, "; "))
	}
	res.Warning = strings.Join(warnings, "; ")
	return res, nil
}

// newestNotBefore is the latest issue date among entries (zero if none parse).
func newestNotBefore(entries []crtEntry) time.Time {
	var newest time.Time
	for _, e := range entries {
		if nb, err := time.Parse("2006-01-02T15:04:05", e.NotBefore); err == nil && nb.After(newest) {
			newest = nb
		}
	}
	return newest
}

// query asks crt.sh for certificates whose identity contains term. crt.sh is
// a shared free service that answers 404/429/502 under load, so transient
// failures are retried with backoff. "exclude=expired" is required: without
// it crt.sh answers broad terms from a truncated set of old certificates
// (measured December 2026: newest certificate for %paypal% from 2016; with
// it, 1,301 current certificates).
func (c *CertWatch) query(ctx context.Context, client *http.Client, term string) ([]crtEntry, error) {
	q := url.Values{}
	q.Set("q", "%"+term+"%")
	q.Set("output", "json")
	q.Set("exclude", "expired")
	// crt.sh is slow for broad terms; give it far longer than the default.
	cl := *client
	cl.Timeout = 3 * time.Minute

	var lastErr error
	for attempt := 0; attempt < c.attempts(); attempt++ {
		if attempt > 0 {
			pacePause(ctx, time.Duration(attempt)*c.retryWait())
			if ctx.Err() != nil {
				break
			}
		}
		out, retry, err := c.queryOnce(ctx, &cl, c.baseURL+"/?"+q.Encode())
		if err == nil {
			return out, nil
		}
		lastErr = err
		if !retry {
			break
		}
	}
	return nil, lastErr
}

func (c *CertWatch) attempts() int { return 4 }

func (c *CertWatch) retryWait() time.Duration {
	if c.retry > 0 {
		return c.retry
	}
	return 15 * time.Second
}

func (c *CertWatch) queryOnce(ctx context.Context, client *http.Client, u string) ([]crtEntry, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, false, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, true, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		transient := resp.StatusCode == http.StatusNotFound ||
			resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500
		return nil, transient, fmt.Errorf("crt.sh: status %d", resp.StatusCode)
	}
	var out []crtEntry
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<20)).Decode(&out); err != nil {
		return nil, true, fmt.Errorf("crt.sh: decode: %w", err)
	}
	return out, false, nil
}

// classify keeps recent certificates naming a host that contains the term but
// is not owned, grouped per foreign registrable domain.
func (c *CertWatch) classify(t brandTerm, entries []crtEntry, owned []watchedDomain,
	cutoff time.Time) []models.Finding {
	type hit struct {
		hosts  map[string]bool
		latest crtEntry
		seen   time.Time
	}
	byDomain := map[string]*hit{}
	for _, e := range entries {
		nb, err := time.Parse("2006-01-02T15:04:05", e.NotBefore)
		if err != nil || nb.Before(cutoff) {
			continue
		}
		for _, name := range strings.Split(e.NameValue+"\n"+e.CommonName, "\n") {
			host := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(name)), "*.")
			if host == "" || !strings.Contains(host, t.Term) || ownedBy(host, owned) {
				continue
			}
			reg := registrable(host)
			if reg == "" {
				continue
			}
			h := byDomain[reg]
			if h == nil {
				h = &hit{hosts: map[string]bool{}}
				byDomain[reg] = h
			}
			h.hosts[host] = true
			if nb.After(h.seen) {
				h.seen, h.latest = nb, e
			}
		}
	}

	var out []models.Finding
	for reg, h := range byDomain {
		hosts := make([]string, 0, len(h.hosts))
		for x := range h.hosts {
			hosts = append(hosts, x)
		}
		sort.Strings(hosts)
		if len(hosts) > 15 {
			hosts = hosts[:15]
		}
		excerpt := fmt.Sprintf(
			"New TLS certificate for %s contains brand term %q outside your domains. "+
				"Hosts: %s. Issuer: %s. Valid from %s.",
			reg, t.Term, strings.Join(hosts, ", "), h.latest.IssuerName,
			h.seen.Format("2006-01-02"))
		raw, _ := json.Marshal(map[string]any{
			"registrable_domain": reg, "hosts": hosts, "crtsh_id": h.latest.ID,
			"issuer": h.latest.IssuerName, "not_before": h.latest.NotBefore,
		})
		out = append(out, models.Finding{
			Source:         "certwatch",
			SourceURL:      fmt.Sprintf("https://crt.sh/?id=%d", h.latest.ID),
			MatchedKeyword: t.Keyword.Value,
			Severity:       t.Keyword.Severity,
			Excerpt:        excerpt,
			Raw:            string(raw),
			Hash:           models.HashFinding("certwatch", reg, t.Keyword.Value),
			Status:         "new",
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].SourceURL < out[j].SourceURL })
	return out
}
