package collectors

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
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
				frags = append(frags, tm.Fragment)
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
	if ok == 0 {
		return res, fmt.Errorf("github: every code search failed")
	}
	return res, nil
}
