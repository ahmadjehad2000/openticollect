// Package coverage answers the collection-management question a threat-intel
// team asks first: for each thing we protect and each kind of threat, is
// anything actually looking right now, and if not, why not?
//
// It maps every collector to the threat categories it can see and the kinds
// of watchlist entry it can use, then combines that with each source's live
// health. A cell is covered when at least one applicable source is working,
// degraded when the applicable sources exist but are all failing, paused or
// stale, and blind when none of them is turned on.
package coverage

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"
)

// Category is a kind of threat to the user's names and domains.
type Category struct {
	ID    string
	Label string
	Blurb string
}

// Categories in display order.
var Categories = []Category{
	{"credentials", "Credentials", "Infected machines, leaked passwords and combo lists naming you"},
	{"extortion", "Breach claims", "Ransomware leak sites, extortion and breach chatter naming you"},
	{"phishing", "Phishing", "Lookalike domains, phishing kits and pages posing as you"},
	{"dns", "DNS & certs", "Changes to your own DNS records and newly issued certificates"},
	{"code", "Code & secrets", "Source code, keys and config exposed in public"},
}

// Rule says what one collector can see.
type Rule struct {
	Categories []string
	// Which watchlist entries it can use: domains (acme.com), brand words
	// (acme) and free text (phrases, regexes, emails).
	Domain, Brand, Text bool
	// Assets: it also reads the domains listed under "Domains you own".
	Assets bool
}

// Rules covers every collector that looks for the user's own names. Context
// collectors are listed in Context instead; a test keeps both in step with
// the registered collectors.
var Rules = map[string]Rule{
	"stealerexposure": {Categories: []string{"credentials"}, Domain: true, Assets: true},
	"hibp":            {Categories: []string{"credentials"}, Domain: true, Brand: true, Text: true},
	"intelx":          {Categories: []string{"credentials"}, Domain: true, Brand: true, Text: true},
	"pastes":          {Categories: []string{"credentials", "code"}, Domain: true, Brand: true, Text: true},
	"telegram":        {Categories: []string{"credentials", "extortion"}, Domain: true, Brand: true, Text: true},
	"darkweb":         {Categories: []string{"credentials", "extortion"}, Domain: true, Brand: true, Text: true},
	"webscraper":      {Categories: []string{"credentials", "code"}, Domain: true, Brand: true, Text: true},
	"ransomware":      {Categories: []string{"extortion"}, Domain: true, Brand: true, Text: true},
	"rssfeeds":        {Categories: []string{"extortion"}, Domain: true, Brand: true, Text: true},
	"phishfeeds":      {Categories: []string{"phishing"}, Domain: true, Brand: true, Assets: true},
	"urlscan":         {Categories: []string{"phishing"}, Domain: true, Brand: true, Assets: true},
	"lookalike":       {Categories: []string{"phishing"}, Domain: true, Assets: true},
	"certwatch":       {Categories: []string{"phishing", "dns"}, Domain: true, Brand: true, Assets: true},
	"domainwatch":     {Categories: []string{"dns"}, Domain: true, Assets: true},
	"github":          {Categories: []string{"code"}, Domain: true, Assets: true},
	"secretscanner":   {Categories: []string{"code"}, Domain: true, Brand: true, Text: true},
}

// Context collectors bring general threat context (vulnerabilities, malware
// infrastructure, reputation) rather than watching the user's names.
var Context = []string{"otx", "abuseipdb", "abusech", "feodo", "pulsedive", "nvd", "cisakev"}

// Source states, from the source's own health.
const (
	SourceOK          = "ok"
	SourcePending     = "pending" // on, has not run yet
	SourceFailing     = "failing"
	SourceStale       = "stale" // on, but has not run for far longer than its interval
	SourcePaused      = "paused"
	SourceOff         = "off"
	SourceNeedsConfig = "needs-config"
)

// Source is one collector's live health.
type Source struct {
	Name    string
	State   string
	Detail  string // error, pause reason, or the settings it needs
	LastRun *time.Time
}

func (s Source) working() bool { return s.State == SourceOK || s.State == SourcePending }
func (s Source) broken() bool {
	return s.State == SourceFailing || s.State == SourceStale || s.State == SourcePaused
}

// Row is one protected thing: a watchlist entry or an owned domain.
type Row struct {
	Label     string
	Kind      string   // "domain" | "brand" | "text"
	FromAsset bool     // an owned domain that is not also a keyword
	Scope     []string // the keyword's collector scope; empty means all
}

// Cell states.
const (
	Covered  = "covered"
	Degraded = "degraded"
	Blind    = "blind"
	NA       = "na" // no collector can see this category for this kind of entry
)

// Cell is one row × category.
type Cell struct {
	Category string
	State    string
	Sources  []Source // the applicable sources
	Working  int      // how many of them work
	Findings int      // in the window
	Title    string   // one line per source, for a tooltip
}

// RowView is a row and its cells, in Categories order.
type RowView struct {
	Row
	Cells    []Cell
	Findings int
}

// Gap is a cell that is not covered, explained in one sentence.
type Gap struct {
	Row      string
	Category string
	State    string
	Text     string
	Fix      string // what to do
	Link     string // where to do it
}

// Report is the whole coverage picture.
type Report struct {
	Categories []Category
	Rows       []RowView
	Gaps       []Gap
	Context    []Source
	Covered    int
	Cells      int // cells that apply (not NA)
}

// Build combines rows, source health and finding counts (keyed by keyword
// and source) into a report.
func Build(rows []Row, sources map[string]Source, findings map[[2]string]int) Report {
	rep := Report{Categories: Categories}
	for _, r := range rows {
		rv := RowView{Row: r}
		for _, cat := range Categories {
			c := cell(r, cat, sources, findings)
			rv.Findings += c.Findings
			rv.Cells = append(rv.Cells, c)
			if c.State == NA {
				continue
			}
			rep.Cells++
			if c.State == Covered {
				rep.Covered++
				continue
			}
			rep.Gaps = append(rep.Gaps, gap(r, cat, c))
		}
		rep.Rows = append(rep.Rows, rv)
	}
	for _, name := range Context {
		if s, ok := sources[name]; ok {
			rep.Context = append(rep.Context, s)
		}
	}
	// Blind spots first: nothing is even trying there.
	sort.SliceStable(rep.Gaps, func(i, j int) bool {
		return rep.Gaps[i].State == Blind && rep.Gaps[j].State != Blind
	})
	return rep
}

// Applies reports whether collector name can see category cat for row r.
func Applies(name string, r Row, cat string) bool {
	rule, ok := Rules[name]
	if !ok || !slices.Contains(rule.Categories, cat) {
		return false
	}
	if r.FromAsset && !rule.Assets {
		return false
	}
	if len(r.Scope) > 0 && !slices.Contains(r.Scope, name) {
		return false
	}
	switch r.Kind {
	case "domain":
		return rule.Domain
	case "brand":
		return rule.Brand
	default:
		return rule.Text
	}
}

func cell(r Row, cat Category, sources map[string]Source, findings map[[2]string]int) Cell {
	c := Cell{Category: cat.ID, State: NA}
	names := make([]string, 0, len(Rules))
	for name := range Rules {
		names = append(names, name)
	}
	sort.Strings(names)
	broken := 0
	var lines []string
	for _, name := range names {
		if !Applies(name, r, cat.ID) {
			continue
		}
		s, ok := sources[name]
		if !ok {
			continue // not registered in this build
		}
		c.Sources = append(c.Sources, s)
		c.Findings += findings[[2]string{r.Label, name}]
		switch {
		case s.working():
			c.Working++
		case s.broken():
			broken++
		}
		line := name + ": " + stateText(s.State)
		if s.Detail != "" && !s.working() {
			line += " (" + trim(s.Detail, 80) + ")"
		}
		lines = append(lines, line)
	}
	c.Title = strings.Join(lines, "\n")
	switch {
	case len(c.Sources) == 0:
		c.State = NA
	case c.Working > 0:
		c.State = Covered
	case broken > 0:
		c.State = Degraded
	default:
		c.State = Blind
	}
	return c
}

func gap(r Row, cat Category, c Cell) Gap {
	g := Gap{Row: r.Label, Category: cat.Label, State: c.State}
	var broken, off, needs []string
	var env []string
	for _, s := range c.Sources {
		switch {
		case s.broken():
			d := s.Name + " is " + stateText(s.State)
			if s.LastRun != nil && s.State == SourceFailing {
				d += " since " + s.LastRun.UTC().Format("Jan 2 15:04") + " UTC"
			}
			if s.Detail != "" {
				d += ": " + trim(s.Detail, 100)
			}
			broken = append(broken, d)
		case s.State == SourceNeedsConfig:
			needs = append(needs, s.Name)
			if s.Detail != "" {
				env = append(env, s.Detail)
			}
		default:
			off = append(off, s.Name)
		}
	}
	switch c.State {
	case Degraded:
		g.Text = fmt.Sprintf("%s for %s: every source that could see it is down. %s.",
			cat.Label, r.Label, strings.Join(broken, "; "))
		g.Fix, g.Link = "Check Sources", "/sources"
	default:
		g.Text = fmt.Sprintf("%s for %s: nothing is looking.", cat.Label, r.Label)
		var fixes []string
		if len(off) > 0 {
			fixes = append(fixes, "turn on "+list(off))
		}
		if len(needs) > 0 {
			f := "configure " + list(needs)
			if len(env) > 0 {
				f += " (" + strings.Join(dedupe(env), "; ") + ")"
			}
			fixes = append(fixes, f)
		}
		if len(fixes) > 0 {
			g.Text += " To cover it, " + strings.Join(fixes, ", or ") + "."
		}
		g.Fix, g.Link = "Open Sources", "/sources"
		if len(off) == 0 && len(needs) > 0 {
			g.Fix, g.Link = "Open Settings", "/settings"
		}
	}
	return g
}

func stateText(s string) string {
	switch s {
	case SourceOK:
		return "working"
	case SourcePending:
		return "waiting for its first run"
	case SourceFailing:
		return "failing"
	case SourceStale:
		return "overdue"
	case SourcePaused:
		return "auto-paused"
	case SourceOff:
		return "turned off"
	case SourceNeedsConfig:
		return "not configured"
	}
	return s
}

func list(names []string) string {
	if len(names) <= 1 {
		return strings.Join(names, "")
	}
	return strings.Join(names[:len(names)-1], ", ") + " or " + names[len(names)-1]
}

func dedupe(in []string) []string {
	var out []string
	for _, s := range in {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

func trim(s string, n int) string {
	r := []rune(strings.Join(strings.Fields(s), " "))
	if len(r) <= n {
		return string(r)
	}
	return string(r[:n-1]) + "…"
}

// StateText is the source's state in words, for display.
func (s Source) StateText() string { return stateText(s.State) }

// Class is the coverage style for a context source: working, broken, or
// simply not set up (context feeds are optional, so that is not an alarm).
func (s Source) Class() string {
	switch {
	case s.working():
		return Covered
	case s.broken():
		return Degraded
	}
	return NA
}
