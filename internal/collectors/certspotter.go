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

	"openticollect/internal/models"
)

// csIssuance is one certificate from Cert Spotter's issuances API, with
// dns_names and issuer expanded.
type csIssuance struct {
	ID         string   `json:"id"`
	CertSHA256 string   `json:"cert_sha256"`
	DNSNames   []string `json:"dns_names"`
	NotBefore  string   `json:"not_before"`
	Issuer     struct {
		FriendlyName string `json:"friendly_name"`
		Name         string `json:"name"`
	} `json:"issuer"`
}

// csMaxKnownHosts bounds the per-domain memory of hostnames seen in CT.
const csMaxKnownHosts = 5000

// csPause spaces Cert Spotter requests: the free API allows only a handful
// of queries per minute without a key.
var csPause = 6 * time.Second

// ownedHosts asks Cert Spotter for certificates issued under each owned domain
// since the last run and reports hostnames CT has never shown before. The
// first run for a domain only records a baseline, so adding acme.com does not
// raise one finding per existing subdomain. It reports whether at least one
// domain was checked, and a warning when some could not be.
func (c *CertWatch) ownedHosts(ctx context.Context, in Input, owned []watchedDomain,
	res *Result) (bool, string) {
	if c.certSpotter == "" || len(owned) == 0 {
		return false, ""
	}
	st := stateOf(in)
	ok := 0
	var failed []string
	for i, d := range owned {
		if i > 0 {
			pacePause(ctx, csPause)
		}
		if err := c.ownedDomain(ctx, in, st, d, res); err != nil {
			in.Logger.Warn("certwatch: cert spotter query failed", "domain", d.Domain, "err", err)
			failed = append(failed, d.Domain)
			if ctx.Err() != nil {
				break
			}
			continue
		}
		ok++
	}
	if len(failed) == 0 {
		return ok > 0, ""
	}
	return ok > 0, fmt.Sprintf("Cert Spotter unavailable for %s", strings.Join(failed, ", "))
}

func (c *CertWatch) ownedDomain(ctx context.Context, in Input, st State, d watchedDomain,
	res *Result) error {
	afterKey, hostsKey := "cs:after:"+d.Domain, "cs:hosts:"+d.Domain
	after, _ := st.Get(afterKey)
	baseline := after == ""

	known := map[string]bool{}
	for _, h := range stateStrings(st, hostsKey) {
		known[h] = true
	}

	for page := 0; page < c.csMaxPages; page++ {
		if page > 0 {
			pacePause(ctx, csPause)
		}
		batch, err := c.csQuery(ctx, in.HTTP, d.Domain, after)
		if err != nil {
			if page == 0 {
				return err
			}
			break // keep what the earlier pages gave; the cursor resumes next run
		}
		res.ItemsFetched += len(batch)
		for _, is := range batch {
			var fresh []string
			for _, name := range is.DNSNames {
				host := strings.TrimSuffix(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(name)), "*."), ".")
				if host == "" || host == d.Domain || known[host] || registrable(host) != d.Domain {
					continue
				}
				known[host] = true
				fresh = append(fresh, host)
			}
			if !baseline && len(fresh) > 0 {
				res.Findings = append(res.Findings, newHostFinding(d, is, fresh))
			}
		}
		if len(batch) > 0 {
			after = batch[len(batch)-1].ID
		}
		if len(batch) < 100 { // a short page is the last one
			break
		}
	}

	if after != "" {
		_ = st.Set(afterKey, after)
	}
	hosts := make([]string, 0, len(known))
	for h := range known {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	if len(hosts) > csMaxKnownHosts {
		hosts = hosts[:csMaxKnownHosts]
	}
	setStateStrings(st, hostsKey, hosts)
	if in.Shared != nil {
		setStateStrings(in.Shared, "hosts:"+d.Domain, hosts) // domainwatch checks these for takeover
	}
	return nil
}

func (c *CertWatch) csQuery(ctx context.Context, client *http.Client, domain, after string) ([]csIssuance, error) {
	q := url.Values{}
	q.Set("domain", domain)
	q.Set("include_subdomains", "true")
	q.Add("expand", "dns_names")
	q.Add("expand", "issuer")
	if after != "" {
		q.Set("after", after)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.certSpotter+"/v1/issuances?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
		return nil, fmt.Errorf("cert spotter: status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var out []csIssuance
	if err := json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(&out); err != nil {
		return nil, fmt.Errorf("cert spotter: decode: %w", err)
	}
	return out, nil
}

func newHostFinding(d watchedDomain, is csIssuance, fresh []string) models.Finding {
	sort.Strings(fresh)
	shown := fresh
	if len(shown) > 15 {
		shown = shown[:15]
	}
	issuer := is.Issuer.FriendlyName
	if issuer == "" {
		issuer = is.Issuer.Name
	}
	valid := is.NotBefore
	if t, err := time.Parse(time.RFC3339, is.NotBefore); err == nil {
		valid = t.Format("2006-01-02")
	}
	excerpt := fmt.Sprintf(
		"New hostname in a certificate for %s: %s. Not seen in Certificate Transparency before; "+
			"check that it is yours. Issuer: %s. Valid from %s.",
		d.Domain, strings.Join(shown, ", "), issuer, valid)
	raw, _ := json.Marshal(map[string]any{
		"domain": d.Domain, "new_hosts": fresh, "cert_sha256": is.CertSHA256,
		"issuer": is.Issuer.Name, "not_before": is.NotBefore, "certspotter_id": is.ID,
	})
	return models.Finding{
		Source:         "certwatch",
		SourceURL:      "https://crt.sh/?sha256=" + strings.ToUpper(is.CertSHA256),
		MatchedKeyword: d.Keyword.Value,
		Severity:       "info",
		Excerpt:        excerpt,
		Raw:            string(raw),
		Hash:           models.HashFinding("certwatch-host", d.Domain, strings.Join(fresh, ",")),
		Status:         "new",
	}
}
