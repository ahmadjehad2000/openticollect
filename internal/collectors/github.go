package collectors

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"openticollect/internal/config"
	"openticollect/internal/matcher"
	"openticollect/internal/models"
)

// GitHub searches public code on GitHub for each watched domain paired with
// secret-bearing terms ("acme.com" password, "acme.com" api_key, ...). This is
// where employees and contractors leak internal hostnames, connection strings
// and credentials. Matching fragments are scanned like any other text, and
// the enrichment pass extracts and masks any credentials they contain, which
// escalates the finding to critical when the credential names the brand.
//
// GitHub requires authentication for code search: set GITHUB_TOKEN (a
// fine-grained token with no permissions is enough for public code). The code
// search rate limit is 10 requests a minute, so queries are paced.
type GitHub struct {
	token   string
	terms   []string
	apiURL  string
	pause   time.Duration
	perPage int
}

func NewGitHub(cfg *config.Config) *GitHub {
	return &GitHub{
		token:   cfg.GitHubToken,
		terms:   cfg.GitHubQueryTerms,
		apiURL:  "https://api.github.com",
		pause:   7 * time.Second,
		perPage: 50,
	}
}

func (g *GitHub) Name() string            { return "github" }
func (g *GitHub) Interval() time.Duration { return 6 * time.Hour }
func (g *GitHub) Timeout() time.Duration  { return 15 * time.Minute }

func (g *GitHub) MissingEnv(cfg *config.Config) []string {
	if cfg.GitHubToken == "" {
		return []string{"GITHUB_TOKEN"}
	}
	return nil
}

func (g *GitHub) Enabled(cfg *config.Config) bool { return len(g.MissingEnv(cfg)) == 0 }

type ghCodeResult struct {
	Items []struct {
		Path       string `json:"path"`
		HTMLURL    string `json:"html_url"`
		Repository struct {
			FullName string `json:"full_name"`
		} `json:"repository"`
		TextMatches []struct {
			Fragment string `json:"fragment"`
		} `json:"text_matches"`
	} `json:"items"`
}

// queries builds the search strings: each watched domain alone (exact
// phrase) and with each secret term.
func (g *GitHub) queries(kws []models.Keyword) []string {
	var out []string
	for _, d := range watchedDomains(kws) {
		for _, t := range g.terms {
			out = append(out, fmt.Sprintf("%q %s", d.Domain, t))
		}
	}
	return out
}

func (g *GitHub) Run(ctx context.Context, in Input) (Result, error) {
	var res Result
	qs := g.queries(domainKeywords(in))
	if len(qs) == 0 {
		in.Logger.Info("github: no domain keywords to search for; add e.g. acme.com")
		return res, nil
	}
	m := matcher.New(domainKeywords(in))
	var domains []string
	for _, d := range watchedDomains(domainKeywords(in)) {
		domains = append(domains, d.Domain)
	}
	dropped := 0
	headers := map[string]string{
		"Authorization":        "Bearer " + g.token,
		"Accept":               "application/vnd.github.text-match+json",
		"X-GitHub-Api-Version": "2022-11-28",
	}

	ok := 0
	for i, q := range qs {
		if i > 0 {
			pacePause(ctx, g.pause)
		}
		u := fmt.Sprintf("%s/search/code?per_page=%d&q=%s", g.apiURL, g.perPage, url.QueryEscape(q))
		var r ghCodeResult
		if err := fetchJSON(ctx, in.HTTP, http.MethodGet, u, nil, headers, &r); err != nil {
			in.Logger.Warn("github: code search failed", "query", q, "err", err)
			if strings.Contains(err.Error(), "status 401") {
				return res, fmt.Errorf("github: token rejected (401)")
			}
			continue
		}
		ok++
		for _, it := range r.Items {
			res.ItemsFetched++
			var frags []string
			for _, tm := range it.TextMatches {
				if g.leakLike(tm.Fragment, domains) {
					frags = append(frags, tm.Fragment)
				}
			}
			if len(frags) == 0 {
				// GitHub matched the domain and the secret word somewhere in
				// the file, not together: a domain list, a changelog.
				dropped++
				continue
			}
			text := it.Repository.FullName + "/" + it.Path + "\n" + strings.Join(frags, "\n…\n")
			raw, _ := json.Marshal(map[string]any{
				"repository": it.Repository.FullName, "path": it.Path,
				"query": q, "fragments": frags,
			})
			res.Findings = append(res.Findings,
				scanText("github", it.HTMLURL, text, string(raw), m)...)
		}
	}
	if dropped > 0 {
		in.Logger.Info("github: ignored results where the domain and secret word were not together", "files", dropped)
	}
	if ok == 0 {
		return res, fmt.Errorf("github: every code search failed")
	}
	return res, nil
}

var (
	// listLine is a line holding one domain name and nothing else, maybe
	// numbered or quoted: the shape of domain lists and blocklists.
	listLine = regexp.MustCompile(`^[\s\d.,;:#*"'\-|\[\]]*[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+[\s,;"'|\]]*$`)
	// secretWord names a credential in code or config. Letters and digits
	// bound a word but "_" does not, so DB_PASSWORD counts and
	// passwordreset.com does not.
	secretWord = regexp.MustCompile(`(?i)(?:^|[^a-z0-9])(?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key|access[_-]?key|auth|credentials?|private[_-]?key|conn(?:ection)?[_-]?string)(?:$|[^a-z0-9])`)
)

// leakLike reports whether a code fragment looks like a leak: a line naming
// one of the domains has, on it or the line next to it, a configured search
// term, a credential word or a secret pattern. Fragments that are mostly
// bare domain names, such as expired-domain and blocklists, never count.
func (g *GitHub) leakLike(frag string, domains []string) bool {
	var lines []string
	listish := 0
	for _, l := range strings.Split(frag, "\n") {
		if strings.TrimSpace(l) == "" {
			continue
		}
		lines = append(lines, l)
		if listLine.MatchString(l) {
			listish++
		}
	}
	if len(lines) >= 3 && listish*5 >= len(lines)*4 {
		return false
	}
	terms := make([]*regexp.Regexp, 0, len(g.terms))
	for _, t := range g.terms {
		if t = strings.TrimSpace(t); t != "" {
			terms = append(terms, regexp.MustCompile(`(?i)(?:^|[^a-z0-9])`+regexp.QuoteMeta(t)+`(?:$|[^a-z0-9])`))
		}
	}
	for i, l := range lines {
		low := strings.ToLower(l)
		named := false
		for _, d := range domains {
			if strings.Contains(low, strings.ToLower(d)) {
				named = true
				break
			}
		}
		if !named {
			continue
		}
		window := strings.Join(lines[max(0, i-1):min(len(lines), i+2)], "\n")
		if secretWord.MatchString(window) {
			return true
		}
		for _, t := range terms {
			if t.MatchString(window) {
				return true
			}
		}
		for _, p := range secretPatterns {
			if p.re.MatchString(window) {
				return true
			}
		}
	}
	return false
}
