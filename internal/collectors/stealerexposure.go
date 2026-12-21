package collectors

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"openticollect/internal/config"
	"openticollect/internal/models"
)

// StealerExposure watches infostealer-log exposure of each protected domain
// through Hudson Rock's free OSINT API: how many infected machines hold
// credentials for the domain, split into the domain's own staff (employees),
// its customers (users) and other companies' staff who log in to it (third
// parties). Stealer logs carry live session cookies and SSO passwords, so a new
// infected employee is one of the most direct initial-access signals there is.
//
// The API gives counts, not the credentials. A finding is raised on the first
// run when staff or customers are exposed, and afterwards only when a count
// rises. Hudson Rock sees which domains are queried; see docs/collectors.md.
type StealerExposure struct {
	baseURL string
	pause   time.Duration // between domains
	now     func() time.Time
}

func NewStealerExposure(cfg *config.Config) *StealerExposure {
	return &StealerExposure{
		baseURL: "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-domain",
		pause:   3 * time.Second,
	}
}

func (s *StealerExposure) Name() string                           { return "stealerexposure" }
func (s *StealerExposure) Interval() time.Duration                { return 24 * time.Hour }
func (s *StealerExposure) Timeout() time.Duration                 { return 10 * time.Minute }
func (s *StealerExposure) MissingEnv(cfg *config.Config) []string { return nil }
func (s *StealerExposure) Enabled(cfg *config.Config) bool        { return true }

func (s *StealerExposure) clock() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

// stealerCounts is what is remembered per domain between runs.
type stealerCounts struct {
	Employees    int `json:"employees"`
	Users        int `json:"users"`
	ThirdParties int `json:"third_parties"`
}

type stealerURL struct {
	URL        string `json:"url"`
	Occurrence int    `json:"occurrence"`
}

// stealerReport is the part of the API answer that is used.
type stealerReport struct {
	Total        int    `json:"total"`
	Employees    int    `json:"employees"`
	Users        int    `json:"users"`
	ThirdParties int    `json:"third_parties"`
	LastEmployee string `json:"last_employee_compromised"`
	LastUser     string `json:"last_user_compromised"`
	Data         struct {
		EmployeeURLs []stealerURL `json:"employees_urls"`
		ClientURLs   []stealerURL `json:"clients_urls"`
	} `json:"data"`
	Families map[string]any `json:"stealerFamilies"`
}

// errStealerTooBig is the API's refusal for very large domains.
var errStealerTooBig = errors.New("hudson rock does not search domains this large")

// stealerSkip is how long a domain the API refuses is left alone.
const stealerSkip = 7 * 24 * time.Hour

func (s *StealerExposure) Run(ctx context.Context, in Input) (Result, error) {
	var res Result
	st := stateOf(in)
	now := s.clock()
	domains := protectedDomains(in)
	if len(domains) == 0 {
		return res, nil
	}
	var warns, failed []string
	tried := 0
	for i, d := range domains {
		if until, _ := strconv.ParseInt(stateString(st, "skip-until:"+d.Domain), 10, 64); now.Unix() < until {
			warns = append(warns, d.Domain+": too large for the free search")
			continue
		}
		if i > 0 && tried > 0 {
			pacePause(ctx, s.pause)
		}
		if ctx.Err() != nil {
			break
		}
		tried++
		rep, raw, err := s.fetch(ctx, in.HTTP, d.Domain)
		switch {
		case err == errStealerTooBig:
			st.Set("skip-until:"+d.Domain, strconv.FormatInt(now.Add(stealerSkip).Unix(), 10))
			warns = append(warns, d.Domain+": too large for the free search")
			continue
		case err != nil:
			failed = append(failed, fmt.Sprintf("%s: %v", d.Domain, err))
			continue
		}
		res.ItemsFetched++
		if f, ok := s.compare(st, d, rep, raw, now); ok {
			res.Findings = append(res.Findings, f)
		}
	}
	if tried > 0 && len(failed) == tried {
		return res, fmt.Errorf("stealerexposure: %s", strings.Join(failed, "; "))
	}
	res.Warning = strings.Join(append(failed, warns...), "; ")
	return res, nil
}

func (s *StealerExposure) fetch(ctx context.Context, client *http.Client, domain string) (stealerReport, string, error) {
	var rep stealerReport
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.baseURL+"?domain="+url.QueryEscape(domain), nil)
	if err != nil {
		return rep, "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return rep, "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return rep, "", err
	}
	if resp.StatusCode == http.StatusBadRequest && strings.Contains(strings.ToLower(string(body)), "cannot complete search") {
		return rep, "", errStealerTooBig
	}
	if resp.StatusCode != http.StatusOK {
		return rep, "", fmt.Errorf("status %d", resp.StatusCode)
	}
	if err := json.Unmarshal(body, &rep); err != nil {
		return rep, "", fmt.Errorf("decode: %w", err)
	}
	return rep, string(body), nil
}

// recentStealer is how fresh a compromise must be for a first-run report of
// it to be critical rather than a warning.
const recentStealer = 90 * 24 * time.Hour

// compare stores the new counts and returns a finding when they call for one.
func (s *StealerExposure) compare(st State, d watchedDomain, rep stealerReport, raw string,
	now time.Time) (models.Finding, bool) {
	cur := stealerCounts{rep.Employees, rep.Users, rep.ThirdParties}
	key := "counts:" + d.Domain
	prevRaw, seenBefore := st.Get(key)
	var prev stealerCounts
	if seenBefore && json.Unmarshal([]byte(prevRaw), &prev) != nil {
		seenBefore = false
	}
	b, _ := json.Marshal(cur)
	st.Set(key, string(b))

	var sev string
	var lines []string
	if !seenBefore {
		switch {
		case cur.Employees > 0:
			sev = "warn"
			if recentDate(rep.LastEmployee, now) {
				sev = "critical"
			}
		case cur.Users > 0:
			sev = "info"
			if recentDate(rep.LastUser, now) {
				sev = "warn"
			}
		default:
			return models.Finding{}, false
		}
		lines = append(lines, fmt.Sprintf("%s appears in infostealer logs: %d employee and %d customer "+
			"machines, %d third-party.", d.Domain, cur.Employees, cur.Users, cur.ThirdParties))
	} else {
		if cur.Employees > prev.Employees {
			sev = "critical"
			lines = append(lines, fmt.Sprintf("%d new compromised employee machine(s) for %s (%d → %d).",
				cur.Employees-prev.Employees, d.Domain, prev.Employees, cur.Employees))
		}
		if cur.Users > prev.Users {
			if sev == "" {
				sev = "warn"
			}
			lines = append(lines, fmt.Sprintf("%d new compromised customer machine(s) for %s (%d → %d).",
				cur.Users-prev.Users, d.Domain, prev.Users, cur.Users))
		}
		// Third-party counts drift by a few every day; only a real jump counts.
		if grow := cur.ThirdParties - prev.ThirdParties; grow > 0 && grow*10 >= max(prev.ThirdParties, 10) {
			if sev == "" {
				sev = "info"
			}
			lines = append(lines, fmt.Sprintf("Third-party exposure for %s rose %d → %d.",
				d.Domain, prev.ThirdParties, cur.ThirdParties))
		}
		if sev == "" {
			return models.Finding{}, false
		}
	}
	if rep.LastEmployee != "" {
		lines = append(lines, "Latest employee infection: "+shortDate(rep.LastEmployee)+".")
	}
	if rep.LastUser != "" {
		lines = append(lines, "Latest customer infection: "+shortDate(rep.LastUser)+".")
	}
	if u := topURLs(rep.Data.EmployeeURLs, 5); u != "" {
		lines = append(lines, "Employee logins exposed: "+u+".")
	}
	if u := topURLs(rep.Data.ClientURLs, 3); u != "" {
		lines = append(lines, "Customer logins exposed: "+u+".")
	}
	if fam := families(rep.Families, 4); fam != "" {
		lines = append(lines, "Stealer families: "+fam+".")
	}
	// The API answer itself is the evidence; Hudson Rock has no stable
	// per-domain web page to link to.
	src := s.baseURL + "?domain=" + url.QueryEscape(d.Domain)
	return models.Finding{
		Source:         "stealerexposure",
		SourceURL:      src,
		MatchedKeyword: d.Keyword.Value,
		Severity:       sev,
		Excerpt:        strings.Join(lines, " "),
		Raw:            raw,
		// The counts are in the hash, so the same numbers never alert twice
		// and every rise is a finding of its own.
		Hash: models.HashFinding("stealerexposure",
			fmt.Sprintf("%s#%d/%d/%d", d.Domain, cur.Employees, cur.Users, cur.ThirdParties), d.Keyword.Value),
		Status: "new",
	}, true
}

func recentDate(s string, now time.Time) bool {
	t, err := time.Parse(time.RFC3339, s)
	return err == nil && now.Sub(t) < recentStealer
}

func shortDate(s string) string {
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC().Format("2006-01-02")
	}
	return s
}

// topURLs lists the most frequent exposed login URLs, most frequent first.
func topURLs(us []stealerURL, n int) string {
	us = append([]stealerURL(nil), us...)
	sort.SliceStable(us, func(i, j int) bool { return us[i].Occurrence > us[j].Occurrence })
	var out []string
	for _, u := range us {
		if len(out) == n {
			break
		}
		if u.URL != "" {
			out = append(out, fmt.Sprintf("%s (%d)", u.URL, u.Occurrence))
		}
	}
	return strings.Join(out, ", ")
}

// families names the most common stealer families, skipping the "total" key.
func families(m map[string]any, n int) string {
	type fam struct {
		name string
		n    int
	}
	var fs []fam
	for k, v := range m {
		f, ok := v.(float64)
		if !ok || k == "total" {
			continue
		}
		fs = append(fs, fam{k, int(f)})
	}
	sort.Slice(fs, func(i, j int) bool {
		if fs[i].n != fs[j].n {
			return fs[i].n > fs[j].n
		}
		return fs[i].name < fs[j].name
	})
	var out []string
	for i, f := range fs {
		if i == n {
			break
		}
		out = append(out, fmt.Sprintf("%s %d", f.name, f.n))
	}
	return strings.Join(out, ", ")
}
