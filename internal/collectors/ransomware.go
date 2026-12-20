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

// Ransomware watches ransomware data-leak-site (DLS) victim postings, as
// indexed by two independent public trackers: ransomware.live and RansomLook.
// Each new victim post is matched against the watchlist. A hit on the victim
// name or victim domain itself (not merely the description) is escalated to
// critical — it means a watched brand is being extorted publicly.
//
// Once a day it also runs a historical search per literal keyword, so a
// listing posted before openTIcollect was deployed is still found.
type Ransomware struct {
	liveAPI     string
	lookAPI     string
	searchEvery time.Duration
}

func NewRansomware(cfg *config.Config) *Ransomware {
	return &Ransomware{
		liveAPI:     "https://api.ransomware.live",
		lookAPI:     "https://www.ransomlook.io",
		searchEvery: 24 * time.Hour,
	}
}

func (r *Ransomware) Name() string            { return "ransomware" }
func (r *Ransomware) Interval() time.Duration { return 20 * time.Minute }
func (r *Ransomware) Timeout() time.Duration  { return 6 * time.Minute }

func (r *Ransomware) MissingEnv(cfg *config.Config) []string {
	if !cfg.EnableRansomware {
		return []string{"ENABLE_RANSOMWARE"}
	}
	return nil
}

func (r *Ransomware) Enabled(cfg *config.Config) bool { return len(r.MissingEnv(cfg)) == 0 }

// victim is one normalized leak-site posting from either tracker.
type victim struct {
	Tracker  string `json:"tracker"`
	Group    string `json:"group"`
	Victim   string `json:"victim"`
	Domain   string `json:"domain,omitempty"`
	Country  string `json:"country,omitempty"`
	Activity string `json:"activity,omitempty"`
	Date     string `json:"date,omitempty"`
	ClaimURL string `json:"claim_url,omitempty"` // the .onion post itself
	InfoURL  string `json:"info_url,omitempty"`  // tracker page
	Desc     string `json:"description,omitempty"`
}

type liveVictim struct {
	Victim      string `json:"victim"`
	Domain      string `json:"domain"`
	Group       string `json:"group"`
	Country     string `json:"country"`
	Activity    string `json:"activity"`
	AttackDate  string `json:"attackdate"`
	Discovered  string `json:"discovered"`
	ClaimURL    string `json:"claim_url"`
	URL         string `json:"url"`
	Description string `json:"description"`
}

func (v liveVictim) norm() victim {
	date := v.AttackDate
	if date == "" {
		date = v.Discovered
	}
	return victim{Tracker: "ransomware.live", Group: v.Group, Victim: v.Victim,
		Domain: v.Domain, Country: v.Country, Activity: v.Activity, Date: date,
		ClaimURL: v.ClaimURL, InfoURL: v.URL, Desc: v.Description}
}

type lookVictim struct {
	PostTitle   string `json:"post_title"`
	Group       string `json:"group_name"`
	Discovered  string `json:"discovered"`
	Description string `json:"description"`
	Link        string `json:"link"`
}

func (v lookVictim) norm() victim {
	return victim{Tracker: "ransomlook", Group: v.Group, Victim: v.PostTitle,
		Date: v.Discovered, ClaimURL: v.Link,
		InfoURL: "https://www.ransomlook.io/group/" + url.PathEscape(v.Group),
		Desc:    v.Description}
}

func (r *Ransomware) Run(ctx context.Context, in Input) (Result, error) {
	m := matcher.New(in.Keywords)
	st := stateOf(in)
	var res Result
	ok := 0

	var live []liveVictim
	if err := fetchJSON(ctx, in.HTTP, http.MethodGet, r.liveAPI+"/v2/recentvictims",
		nil, nil, &live); err != nil {
		in.Logger.Warn("ransomware: ransomware.live recent failed", "err", err)
	} else {
		ok++
		for _, v := range live {
			r.match(v.norm(), m, &res)
		}
	}

	var look []lookVictim
	if err := fetchJSON(ctx, in.HTTP, http.MethodGet, r.lookAPI+"/api/recent",
		nil, nil, &look); err != nil {
		in.Logger.Warn("ransomware: ransomlook recent failed", "err", err)
	} else {
		ok++
		for _, v := range look {
			r.match(v.norm(), m, &res)
		}
	}

	// Historical search, once per searchEvery per keyword.
	now := time.Now()
	for _, kw := range in.Keywords {
		if !kw.Enabled || kw.Kind != "literal" || len(kw.Value) < 3 {
			continue
		}
		key := "searched:" + strings.ToLower(kw.Value)
		if !stateDue(st, key, r.searchEvery, now) {
			continue
		}
		var hist []liveVictim
		err := fetchJSON(ctx, in.HTTP, http.MethodGet,
			r.liveAPI+"/v2/searchvictims/"+url.PathEscape(kw.Value), nil, nil, &hist)
		if err != nil {
			in.Logger.Warn("ransomware: victim search failed", "term", kw.Value, "err", err)
			continue
		}
		ok++
		setStateInt(st, key, now.Unix())
		for _, v := range hist {
			r.match(v.norm(), m, &res)
		}
		pacePause(ctx, time.Second)
	}

	if ok == 0 {
		return res, fmt.Errorf("ransomware: all trackers unreachable")
	}
	return res, nil
}

// match turns one victim posting into findings. The finding links to the
// tracker page (clear web, safe to open); the .onion claim URL rides in Raw so
// IOC extraction records it.
func (r *Ransomware) match(v victim, m *matcher.Matcher, res *Result) {
	res.ItemsFetched++
	identity := v.Victim + "\n" + v.Domain
	who := fmt.Sprintf("%q", v.Victim)
	if v.Domain != "" {
		who += " (" + strings.TrimSuffix(v.Domain, "/") + ")"
	}
	text := strings.TrimSpace(fmt.Sprintf("Ransomware group %q listed victim %s on its leak site. %s %s\n%s",
		v.Group, who, v.Country, v.Activity, v.Desc))
	raw, _ := json.Marshal(v)
	link := v.InfoURL
	if link == "" {
		link = v.ClaimURL
	}
	// One finding per (group, victim, keyword): the same posting seen via both
	// trackers or via search dedupes to a single alert.
	dedupeURL := "dls://" + strings.ToLower(v.Group) + "/" + strings.ToLower(v.Victim)

	identityHits := map[string]bool{}
	for _, h := range m.Match(identity) {
		identityHits[h.Keyword.Value] = true
	}
	for _, h := range m.Match(text) {
		sev := h.Keyword.Severity
		if identityHits[h.Keyword.Value] {
			sev = "critical"
		}
		res.Findings = append(res.Findings, models.Finding{
			Source:         "ransomware",
			SourceURL:      link,
			MatchedKeyword: h.Keyword.Value,
			Severity:       sev,
			Excerpt:        matcher.Excerpt(text, h.Index, len(h.Keyword.Value)),
			Raw:            string(raw),
			Hash:           models.HashFinding("ransomware", dedupeURL, h.Keyword.Value),
			Status:         "new",
		})
	}
}
