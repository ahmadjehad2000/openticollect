package server

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"
	"openticollect/internal/ioc"
	"openticollect/internal/models"
	"openticollect/internal/notifier"
	"openticollect/internal/store"
)

const findingsPerPage = 50

type findingsData struct {
	Findings   []models.Finding
	Filter     filterState
	Sources    []sourceCheck
	SourcesOn  int    // number of sources selected in the filter
	BasePath   string // "/findings" or "/archive"
	RefreshURL string // current view URL, for the refresh button
	CSVURL     string // CSV export of the current view, without paging
	Page       int
	TotalPages int
	Total      int
	HasPrev    bool
	HasNext    bool
	PrevURL    string
	NextURL    string
	Err        string
}

type filterState struct {
	Search, Severity, Sort string
	MinRisk                int
}

type sourceCheck struct {
	Name    string
	Checked bool
}

// handleFindings lists active (status=new) findings.
func (s *Server) handleFindings(w http.ResponseWriter, r *http.Request) {
	s.findingList(w, r, "/findings", "findings", "Findings",
		"Active keyword matches across all sources.", []string{"new"})
}

// handleArchive lists reviewed and suppressed findings.
func (s *Server) handleArchive(w http.ResponseWriter, r *http.Request) {
	s.findingList(w, r, "/archive", "archive", "Archive",
		"Findings you have reviewed or suppressed.", []string{"reviewed", "suppressed"})
}

func (s *Server) findingList(w http.ResponseWriter, r *http.Request,
	base, nav, heading, desc string, statuses []string) {
	q := r.URL.Query()
	page := 1
	if p, err := strconv.Atoi(q.Get("page")); err == nil && p > 1 {
		page = p
	}
	selected := q["source"]
	minRisk, _ := strconv.Atoi(q.Get("minrisk"))
	filter := store.FindingFilter{
		Sources:  selected,
		Severity: q.Get("severity"),
		Search:   strings.TrimSpace(q.Get("q")),
		Statuses: statuses,
		MinRisk:  minRisk,
		Sort:     q.Get("sort"),
		Limit:    findingsPerPage,
		Offset:   (page - 1) * findingsPerPage,
	}

	d := findingsData{
		Filter:     filterState{Search: filter.Search, Severity: filter.Severity, Sort: filter.Sort, MinRisk: minRisk},
		BasePath:   base,
		RefreshURL: r.URL.RequestURI(),
		CSVURL:     csvExportURL(base, q),
		Page:       page,
	}
	for _, c := range s.cols {
		on := contains(selected, c.Name())
		if on {
			d.SourcesOn++
		}
		d.Sources = append(d.Sources, sourceCheck{Name: c.Name(), Checked: on})
	}

	render := func() {
		s.render(w, "findings", pageData{
			Nav: nav, Title: heading, Heading: heading, Description: desc, Data: d,
			AutoRefresh: true,
		})
	}

	findings, total, err := s.store.ListFindings(filter)
	if err != nil {
		d.Err = "Failed to load findings: " + err.Error()
		render()
		return
	}
	d.Findings = findings
	d.Total = total
	d.TotalPages = (total + findingsPerPage - 1) / findingsPerPage
	if d.TotalPages < 1 {
		d.TotalPages = 1
	}
	d.HasPrev = page > 1
	d.HasNext = page < d.TotalPages
	d.PrevURL = pageURL(base, q, page-1)
	d.NextURL = pageURL(base, q, page+1)
	render()
}

type findingPanelData struct {
	models.Finding
	Indicators  []models.Indicator
	Credentials []ioc.Credential
	Events      []models.FindingEvent
	// Host and Domain of the source URL, offered as "Suppress similar" scopes.
	Host, Domain string
}

// renderFindingPanel renders the detail drawer for finding id.
func (s *Server) renderFindingPanel(w http.ResponseWriter, id int64) {
	f, err := s.store.GetFinding(id)
	if err != nil {
		http.Error(w, "finding not found", http.StatusNotFound)
		return
	}
	inds, _ := s.store.IndicatorsForFinding(id)
	events, _ := s.store.FindingEvents(id)
	d := findingPanelData{Finding: f, Indicators: inds, Events: events,
		Credentials: ioc.ExtractCredentials(f.Excerpt + "\n" + f.Raw)}
	if u, err := url.Parse(f.SourceURL); err == nil && u.Hostname() != "" && (u.Scheme == "http" || u.Scheme == "https") {
		d.Host = strings.ToLower(u.Hostname())
		if reg, err := publicsuffix.EffectiveTLDPlusOne(d.Host); err == nil && reg != d.Host {
			d.Domain = reg
		}
	}
	s.renderPartial(w, "finding_panel", d)
}

// actor names who made a change, for finding history: the basic-auth user,
// or "local" when the console has no login.
func actor(r *http.Request) string {
	if u, _, ok := r.BasicAuth(); ok && u != "" {
		return u
	}
	return "local"
}

func (s *Server) handleFindingDetail(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.Error(w, "bad id", http.StatusBadRequest)
		return
	}
	s.renderFindingPanel(w, id)
}

// handleFindingNote adds a note and re-renders the drawer with it.
func (s *Server) handleFindingNote(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.Error(w, "bad id", http.StatusBadRequest)
		return
	}
	if err := s.store.AddFindingNote(id, actor(r), r.FormValue("note")); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.renderFindingPanel(w, id)
}

// handleSuppressSimilar turns a finding into a suppression rule, applies it
// to the active findings it covers, and suppresses the finding itself.
func (s *Server) handleSuppressSimilar(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.Error(w, "bad id", http.StatusBadRequest)
		return
	}
	f, err := s.store.GetFinding(id)
	if err != nil {
		http.Error(w, "finding not found", http.StatusNotFound)
		return
	}
	rule := models.SuppressRule{Scope: r.FormValue("scope"), Note: r.FormValue("note"), CreatedBy: actor(r)}
	switch rule.Scope {
	case "host", "domain":
		rule.Value = f.SourceURL
	case "text":
		rule.Value = r.FormValue("text")
	}
	if r.FormValue("same_source") == "on" {
		rule.Source = f.Source
	}
	if r.FormValue("same_keyword") == "on" {
		rule.Keyword = f.MatchedKeyword
	}
	if days, _ := strconv.Atoi(r.FormValue("days")); days > 0 {
		t := time.Now().Add(time.Duration(days) * 24 * time.Hour)
		rule.ExpiresAt = &t
	}
	ruleID, err := s.store.CreateSuppressRule(rule)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	n, err := s.store.ApplySuppressRule(ruleID, actor(r))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if err := s.store.ChangeFindingStatus(id, "suppressed", actor(r),
		fmt.Sprintf("with rule #%d", ruleID)); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if n == 0 {
		n = 1 // the finding itself, when it was not active
	}
	// No body: the client re-fetches the view (which also closes the
	// drawer) and confirms with a toast, as for bulk actions.
	setTrigger(w, "findingsChanged", fmt.Sprintf("Rule #%d added; %d %s suppressed", ruleID, n, plural(n, "finding", "findings")))
	w.WriteHeader(http.StatusNoContent)
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func (s *Server) handleSuppressRuleDelete(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.Error(w, "bad id", http.StatusBadRequest)
		return
	}
	if err := s.store.DeleteSuppressRule(id); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
}

// handleFindingStatus changes a finding's status. Because the change moves the
// finding between the Findings and Archive lists, the response removes the row
// from the current view and clears the detail panel.
func (s *Server) handleFindingStatus(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.Error(w, "bad id", http.StatusBadRequest)
		return
	}
	if err := s.store.ChangeFindingStatus(id, r.FormValue("status"), actor(r), ""); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	setTrigger(w, "toast", fmt.Sprintf("Finding #%d %s", id, statusVerb(r.FormValue("status"))))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write([]byte(`<div id="finding-panel" hx-swap-oob="true"></div>`))
}

// handleFindingsBulk applies one status change to every selected finding.
func (s *Server) handleFindingsBulk(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	action := r.FormValue("action")
	if action != "new" && action != "reviewed" && action != "suppressed" {
		http.Error(w, "bad action", http.StatusBadRequest)
		return
	}
	done := 0
	for _, idStr := range r.PostForm["id"] {
		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			continue
		}
		if err := s.store.ChangeFindingStatus(id, action, actor(r), "(bulk)"); err != nil {
			s.log.Warn("server: bulk status update failed", "id", id, "err", err)
			continue
		}
		done++
	}
	// The affected findings moved between the Findings and Archive lists.
	// The client re-fetches the current view in place and confirms with a
	// toast, instead of a full page reload.
	setTrigger(w, "findingsChanged", bulkMessage(action, done))
	w.WriteHeader(http.StatusNoContent)
}

// statusVerb is the past-tense label for a status change, as shown to users.
func statusVerb(status string) string {
	switch status {
	case "reviewed":
		return "marked reviewed"
	case "suppressed":
		return "suppressed"
	default:
		return "restored to active"
	}
}

func bulkMessage(action string, n int) string {
	if n == 0 {
		return "No findings selected"
	}
	noun := "findings"
	if n == 1 {
		noun = "finding"
	}
	return fmt.Sprintf("%d %s %s", n, noun, statusVerb(action))
}

// setTrigger asks htmx to fire a client event carrying a user-facing
// message, via the HX-Trigger response header.
func setTrigger(w http.ResponseWriter, event, message string) {
	b, _ := json.Marshal(map[string]map[string]string{event: {"message": message}})
	w.Header().Set("HX-Trigger", string(b))
}

func (s *Server) handleFindingResend(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.Error(w, "bad id", http.StatusBadRequest)
		return
	}
	f, err := s.store.GetFinding(id)
	if err != nil {
		http.Error(w, "finding not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	sinks := s.buildSinks()
	if len(sinks) == 0 {
		w.Write([]byte(`<span class="status-err">No notifiers configured</span>`))
		return
	}
	notifier.New(s.log, sinks...).Dispatch(r.Context(), []models.Finding{f})
	w.Write([]byte(`<span class="status-ok">Alert re-dispatched</span>`))
}

// pageURL rebuilds base's query with a new page number.
func pageURL(base string, q url.Values, page int) string {
	c := url.Values{}
	for k, v := range q {
		if k != "page" {
			c[k] = v
		}
	}
	c.Set("page", strconv.Itoa(page))
	return base + "?" + c.Encode()
}

func contains(ss []string, target string) bool {
	for _, s := range ss {
		if s == target {
			return true
		}
	}
	return false
}

// exportMax bounds one CSV export.
const exportMax = 50000

// writeFindingsCSV streams findings matching f as CSV. Cells that a
// spreadsheet would run as a formula are neutralised.
func (s *Server) writeFindingsCSV(w http.ResponseWriter, f store.FindingFilter) {
	f.Limit, f.Offset = exportMax, 0
	findings, _, err := s.store.ListFindings(f)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="openticollect-findings-%s.csv"`,
		time.Now().UTC().Format("2006-01-02")))
	cw := csv.NewWriter(w)
	cw.Write([]string{"id", "created_at", "status", "severity", "risk", "source", "keyword", "source_url", "excerpt"})
	for _, x := range findings {
		cw.Write([]string{strconv.FormatInt(x.ID, 10), x.CreatedAt.UTC().Format(time.RFC3339), x.Status,
			x.Severity, strconv.Itoa(x.RiskScore), x.Source, csvSafe(x.MatchedKeyword),
			csvSafe(x.SourceURL), csvSafe(x.Excerpt)})
	}
	cw.Flush()
}

// exportStatuses maps the CSV "view" parameter to finding statuses.
func exportStatuses(view string) []string {
	switch view {
	case "archive":
		return []string{"reviewed", "suppressed"}
	case "all":
		return nil
	default:
		return []string{"new"}
	}
}

// handleFindingsCSV exports the current Findings or Archive view (same
// filters as the page, without paging).
func (s *Server) handleFindingsCSV(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	minRisk, _ := strconv.Atoi(q.Get("minrisk"))
	s.writeFindingsCSV(w, store.FindingFilter{
		Sources:  q["source"],
		Severity: q.Get("severity"),
		Search:   strings.TrimSpace(q.Get("q")),
		Statuses: exportStatuses(q.Get("view")),
		MinRisk:  minRisk,
		Sort:     q.Get("sort"),
	})
}

// csvExportURL is the CSV link for the list being shown.
func csvExportURL(base string, q url.Values) string {
	v := url.Values{}
	for k, vals := range q {
		if k != "page" {
			v[k] = vals
		}
	}
	if base == "/archive" {
		v.Set("view", "archive")
	}
	if enc := v.Encode(); enc != "" {
		return "/findings.csv?" + enc
	}
	return "/findings.csv"
}
