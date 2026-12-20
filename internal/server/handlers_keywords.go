package server

import (
	"encoding/csv"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"strconv"
	"strings"

	"openticollect/internal/matcher"
	"openticollect/internal/models"
	"openticollect/internal/store"
)

type keywordsData struct {
	Keywords []keywordView
	Assets   []models.Asset
	Rules    []models.SuppressRule
	// Collectors are the collector names, offered for keyword scope.
	Collectors []string
	Err        string
}

// keywordView flags a stored keyword that can never match (an invalid regex
// saved before validation existed), so it doesn't look active while dead.
type keywordView struct {
	models.Keyword
	Invalid string
}

func (s *Server) handleKeywords(w http.ResponseWriter, r *http.Request) {
	var d keywordsData
	kws, err := s.store.ListKeywords()
	if err != nil {
		d.Err = "Failed to load keywords: " + err.Error()
	}
	for _, k := range kws {
		v := keywordView{Keyword: k}
		if err := matcher.Validate(k.Value, k.Kind); err != nil {
			v.Invalid = err.Error()
		}
		d.Keywords = append(d.Keywords, v)
	}
	if as, err := s.store.ListAssets(); err != nil {
		d.Err = "Failed to load domains: " + err.Error()
	} else {
		d.Assets = as
	}
	for _, c := range s.cols {
		d.Collectors = append(d.Collectors, c.Name())
	}
	if rs, err := s.store.ListSuppressRules(); err != nil {
		d.Err = "Failed to load suppression rules: " + err.Error()
	} else {
		d.Rules = rs
	}
	s.render(w, "keywords", pageData{
		Nav: "keywords", Title: "Keywords", Heading: "Keywords",
		Description: "What to look for, and which domains are yours.", Data: d,
	})
}

func (s *Server) handleKeywordAdd(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	k := models.Keyword{
		Value:    strings.TrimSpace(r.FormValue("value")),
		Kind:     r.FormValue("kind"),
		Severity: r.FormValue("severity"),
		Enabled:  true,
		Exclude:  store.SplitList(r.FormValue("exclude")),
		Sources:  store.SplitList(r.FormValue("sources")),
	}
	if err := s.checkSources(k.Sources); err != nil {
		w.Write([]byte(`<div class="error-banner">` + template.HTMLEscapeString(err.Error()) + `</div>`))
		return
	}
	if _, err := s.store.CreateKeywordFull(k); err != nil {
		w.Write([]byte(`<div class="error-banner">` +
			template.HTMLEscapeString(err.Error()) + `</div>`))
		return
	}
	// Full reload so the form clears and the new row appears.
	w.Header().Set("HX-Redirect", "/keywords")
}

// checkSources refuses collector names that do not exist, so a typo does not
// silently switch a keyword off everywhere.
func (s *Server) checkSources(names []string) error {
	for _, n := range names {
		if s.collectorByName(n) == nil {
			var all []string
			for _, c := range s.cols {
				all = append(all, c.Name())
			}
			return fmt.Errorf("unknown collector %q; use any of: %s", n, strings.Join(all, ", "))
		}
	}
	return nil
}

// parseKeywordLine reads one bulk-add line: "acme.com", "regex:acme-?corp",
// "Acme Corp|critical".
func parseKeywordLine(line string) (models.Keyword, bool) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return models.Keyword{}, false
	}
	k := models.Keyword{Kind: "literal", Severity: "warn", Enabled: true}
	if i := strings.LastIndex(line, "|"); i >= 0 {
		if sev := strings.ToLower(strings.TrimSpace(line[i+1:])); models.ValidSeverity(sev) {
			k.Severity = sev
			line = strings.TrimSpace(line[:i])
		}
	}
	if rest, ok := strings.CutPrefix(line, "regex:"); ok {
		k.Kind, line = "regex", strings.TrimSpace(rest)
	}
	k.Value = line
	return k, true
}

// handleKeywordBulk adds one keyword per line and reports what failed.
func (s *Server) handleKeywordBulk(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	added := 0
	var problems []string
	for n, line := range strings.Split(r.FormValue("lines"), "\n") {
		k, ok := parseKeywordLine(line)
		if !ok {
			continue
		}
		if _, err := s.store.CreateKeywordFull(k); err != nil {
			problems = append(problems, fmt.Sprintf("line %d (%s): %s", n+1, k.Value, err))
			continue
		}
		added++
	}
	if len(problems) == 0 {
		w.Header().Set("HX-Redirect", "/keywords")
		return
	}
	var b strings.Builder
	fmt.Fprintf(&b, `<div class="error-banner">Added %d. Not added:<ul>`, added)
	for _, p := range problems {
		b.WriteString("<li>" + template.HTMLEscapeString(p) + "</li>")
	}
	b.WriteString(`</ul><a href="/keywords">Reload the list</a></div>`)
	w.Write([]byte(b.String()))
}

var keywordCSVHeader = []string{"value", "kind", "severity", "enabled", "exclude", "sources"}

// handleKeywordExport downloads the watchlist as CSV.
func (s *Server) handleKeywordExport(w http.ResponseWriter, r *http.Request) {
	kws, err := s.store.ListKeywords()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="openticollect-keywords.csv"`)
	cw := csv.NewWriter(w)
	cw.Write(keywordCSVHeader)
	for _, k := range kws {
		cw.Write([]string{csvSafe(k.Value), k.Kind, k.Severity, strconv.FormatBool(k.Enabled),
			csvSafe(strings.Join(k.Exclude, ",")), strings.Join(k.Sources, ",")})
	}
	cw.Flush()
}

// csvSafe stops spreadsheet apps from running a cell as a formula.
func csvSafe(v string) string {
	if v != "" && strings.ContainsRune("=+-@\t\r", rune(v[0])) {
		return "'" + v
	}
	return v
}

// handleKeywordImport merges a CSV watchlist: new keywords are added, and
// existing ones (same value and kind) take the file's severity, state,
// exclusions and scope. Nothing is deleted.
func (s *Server) handleKeywordImport(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fail := func(msg string) {
		w.Write([]byte(`<div class="error-banner">` + template.HTMLEscapeString(msg) + `</div>`))
	}
	file, _, err := r.FormFile("file")
	if err != nil {
		fail("Choose a CSV file exported from openTIcollect.")
		return
	}
	defer file.Close()
	rows, err := csv.NewReader(io.LimitReader(file, 2<<20)).ReadAll()
	if err != nil || len(rows) == 0 {
		fail("The file is not valid CSV.")
		return
	}
	col := map[string]int{}
	for i, h := range rows[0] {
		col[strings.ToLower(strings.TrimSpace(h))] = i
	}
	if _, ok := col["value"]; !ok {
		fail(`The first row must be a header with at least a "value" column.`)
		return
	}
	get := func(row []string, name, def string) string {
		if i, ok := col[name]; ok && i < len(row) && strings.TrimSpace(row[i]) != "" {
			return strings.TrimSpace(row[i])
		}
		return def
	}
	added, updated := 0, 0
	var problems []string
	for n, row := range rows[1:] {
		k := models.Keyword{
			Value:    strings.TrimPrefix(get(row, "value", ""), "'"),
			Kind:     get(row, "kind", "literal"),
			Severity: get(row, "severity", "warn"),
			Enabled:  get(row, "enabled", "true") != "false",
			Exclude:  store.SplitList(strings.TrimPrefix(get(row, "exclude", ""), "'")),
			Sources:  store.SplitList(get(row, "sources", "")),
		}
		if k.Value == "" {
			continue
		}
		err := s.checkSources(k.Sources)
		var isNew bool
		if err == nil {
			isNew, err = s.store.UpsertKeyword(k)
		}
		switch {
		case err != nil:
			problems = append(problems, fmt.Sprintf("row %d (%s): %s", n+2, k.Value, err))
		case isNew:
			added++
		default:
			updated++
		}
	}
	msg := fmt.Sprintf("Imported: %d added, %d updated.", added, updated)
	if len(problems) == 0 {
		w.Write([]byte(`<div class="ok-banner">` + msg + ` <a href="/keywords">Reload the list</a></div>`))
		return
	}
	var b strings.Builder
	b.WriteString(`<div class="error-banner">` + msg + ` Skipped:<ul>`)
	for _, p := range problems {
		b.WriteString("<li>" + template.HTMLEscapeString(p) + "</li>")
	}
	b.WriteString(`</ul><a href="/keywords">Reload the list</a></div>`)
	w.Write([]byte(b.String()))
}

func (s *Server) handleKeywordToggle(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.Error(w, "bad id", http.StatusBadRequest)
		return
	}
	kw, err := s.keywordByID(id)
	if err != nil {
		http.Error(w, "keyword not found", http.StatusNotFound)
		return
	}
	if err := s.store.SetKeywordEnabled(id, !kw.Enabled); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	kw.Enabled = !kw.Enabled
	v := keywordView{Keyword: kw}
	if err := matcher.Validate(kw.Value, kw.Kind); err != nil {
		v.Invalid = err.Error()
	}
	s.renderPartial(w, "keyword_row", v)
}

func (s *Server) handleKeywordDelete(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.Error(w, "bad id", http.StatusBadRequest)
		return
	}
	if err := s.store.DeleteKeyword(id); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	// Empty 200 body: the htmx outerHTML swap removes the row.
}

func (s *Server) keywordByID(id int64) (models.Keyword, error) {
	kws, err := s.store.ListKeywords()
	if err != nil {
		return models.Keyword{}, err
	}
	for _, k := range kws {
		if k.ID == id {
			return k, nil
		}
	}
	return models.Keyword{}, fmt.Errorf("keyword %d not found", id)
}

func (s *Server) handleAssetAdd(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if _, err := s.store.CreateAsset(r.FormValue("domain"), r.FormValue("kind"), r.FormValue("note")); err != nil {
		w.Write([]byte(`<div class="error-banner">` + template.HTMLEscapeString(err.Error()) + `</div>`))
		return
	}
	w.Header().Set("HX-Redirect", "/keywords")
}

func (s *Server) handleAssetDelete(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.Error(w, "bad id", http.StatusBadRequest)
		return
	}
	if err := s.store.DeleteAsset(id); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
}
