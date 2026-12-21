package server

import (
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"strings"
	"time"

	"openticollect/internal/models"
	"openticollect/internal/version"
)

// backupFile is the portable configuration: everything a user built up in
// the console, without findings and without secrets.
type backupFile struct {
	Format           string            `json:"format"` // "openticollect-backup/1"
	Version          string            `json:"version"`
	Exported         time.Time         `json:"exported"`
	Keywords         []backupKeyword   `json:"keywords"`
	Assets           []backupAsset     `json:"assets"`
	CorrelationRules []backupCorrRule  `json:"correlation_rules"`
	SuppressRules    []backupSuppress  `json:"suppression_rules"`
	Settings         map[string]string `json:"settings"`
}

type backupKeyword struct {
	Value    string   `json:"value"`
	Kind     string   `json:"kind"`
	Severity string   `json:"severity"`
	Enabled  bool     `json:"enabled"`
	Exclude  []string `json:"exclude,omitempty"`
	Sources  []string `json:"sources,omitempty"`
}

type backupAsset struct {
	Domain string `json:"domain"`
	Kind   string `json:"kind"`
	Note   string `json:"note,omitempty"`
}

type backupCorrRule struct {
	Name          string `json:"name"`
	Keyword       string `json:"keyword,omitempty"`
	MinSources    int    `json:"min_sources"`
	MinCount      int    `json:"min_count"`
	WindowMinutes int    `json:"window_minutes"`
	Severity      string `json:"severity"`
	Enabled       bool   `json:"enabled"`
}

type backupSuppress struct {
	Source    string     `json:"source,omitempty"`
	Keyword   string     `json:"keyword,omitempty"`
	Scope     string     `json:"scope"`
	Value     string     `json:"value"`
	Note      string     `json:"note,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

const backupFormat = "openticollect-backup/1"

// handleBackupExport downloads the configuration as JSON. Secret settings
// are left out: the file is meant to be stored and shared safely.
func (s *Server) handleBackupExport(w http.ResponseWriter, r *http.Request) {
	b := backupFile{Format: backupFormat, Version: version.Version, Exported: time.Now().UTC(),
		Settings: map[string]string{}}
	kws, err := s.store.ListKeywords()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	for _, k := range kws {
		b.Keywords = append(b.Keywords, backupKeyword{k.Value, k.Kind, k.Severity, k.Enabled, k.Exclude, k.Sources})
	}
	assets, _ := s.store.ListAssets()
	for _, a := range assets {
		b.Assets = append(b.Assets, backupAsset{a.Domain, a.Kind, a.Note})
	}
	rules, _ := s.store.ListCorrelationRules()
	for _, c := range rules {
		b.CorrelationRules = append(b.CorrelationRules, backupCorrRule{c.Name, c.Keyword, c.MinSources,
			c.MinCount, c.WindowMinutes, c.Severity, c.Enabled})
	}
	sup, _ := s.store.ListSuppressRules()
	for _, r := range sup {
		b.SuppressRules = append(b.SuppressRules, backupSuppress{r.Source, r.Keyword, r.Scope, r.Value, r.Note, r.ExpiresAt})
	}
	stored, _ := s.store.AllSettings()
	for _, g := range settingGroups {
		for _, f := range g.Fields {
			if v, ok := stored[f.Env]; ok && !f.Secret {
				b.Settings[f.Env] = v
			}
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition",
		fmt.Sprintf(`attachment; filename="openticollect-backup-%s.json"`, time.Now().UTC().Format("2006-01-02")))
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.Encode(b)
}

// handleBackupImport merges a backup into this instance: keywords are added
// or updated, domains, rules and suppression rules are added when missing,
// and non-secret settings are applied (which restarts the service). Nothing
// is deleted.
func (s *Server) handleBackupImport(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fail := func(msg string) {
		w.Write([]byte(`<div class="error-banner">` + template.HTMLEscapeString(msg) + `</div>`))
	}
	file, _, err := r.FormFile("file")
	if err != nil {
		fail("Choose a backup file exported from openTIcollect.")
		return
	}
	defer file.Close()
	var b backupFile
	if err := json.NewDecoder(io.LimitReader(file, 8<<20)).Decode(&b); err != nil || b.Format != backupFormat {
		fail("This is not an openTIcollect backup file.")
		return
	}

	var added, updated, skipped int
	var problems []string
	note := func(what string, err error) {
		problems = append(problems, fmt.Sprintf("%s: %s", what, err))
	}
	for _, k := range b.Keywords {
		isNew, err := s.store.UpsertKeyword(models.Keyword{Value: k.Value, Kind: k.Kind, Severity: k.Severity,
			Enabled: k.Enabled, Exclude: k.Exclude, Sources: k.Sources})
		switch {
		case err != nil:
			note("keyword "+k.Value, err)
		case isNew:
			added++
		default:
			updated++
		}
	}

	haveAssets := map[string]bool{}
	if as, err := s.store.ListAssets(); err == nil {
		for _, a := range as {
			haveAssets[a.Domain] = true
		}
	}
	for _, a := range b.Assets {
		if haveAssets[a.Domain] {
			skipped++
			continue
		}
		if _, err := s.store.CreateAsset(a.Domain, a.Kind, a.Note); err != nil {
			note("domain "+a.Domain, err)
			continue
		}
		added++
	}

	haveCorr := map[string]bool{}
	if cs, err := s.store.ListCorrelationRules(); err == nil {
		for _, c := range cs {
			haveCorr[strings.ToLower(c.Name)] = true
		}
	}
	for _, c := range b.CorrelationRules {
		if haveCorr[strings.ToLower(c.Name)] {
			skipped++
			continue
		}
		id, err := s.store.CreateCorrelationRule(c.Name, c.Keyword, c.MinSources, c.MinCount, c.WindowMinutes, c.Severity)
		if err != nil {
			note("correlation rule "+c.Name, err)
			continue
		}
		if !c.Enabled {
			s.store.SetCorrelationRuleEnabled(id, false)
		}
		added++
	}

	haveSup := map[string]bool{}
	if ss, err := s.store.ListSuppressRules(); err == nil {
		for _, r := range ss {
			haveSup[r.Source+"|"+r.Keyword+"|"+r.Scope+"|"+r.Value] = true
		}
	}
	for _, sr := range b.SuppressRules {
		if haveSup[sr.Source+"|"+sr.Keyword+"|"+sr.Scope+"|"+sr.Value] {
			skipped++
			continue
		}
		if _, err := s.store.CreateSuppressRule(models.SuppressRule{Source: sr.Source, Keyword: sr.Keyword,
			Scope: sr.Scope, Value: sr.Value, Note: sr.Note, ExpiresAt: sr.ExpiresAt, CreatedBy: actor(r) + " (import)"}); err != nil {
			note("suppression rule "+sr.Value, err)
			continue
		}
		added++
	}

	settingsChanged := 0
	known := map[string]settingField{}
	for _, g := range settingGroups {
		for _, f := range g.Fields {
			known[f.Env] = f
		}
	}
	current, _ := s.store.AllSettings()
	for env, v := range b.Settings {
		f, ok := known[env]
		if !ok || f.Secret {
			continue // unknown keys and secrets are never imported
		}
		cur, had := current[env]
		if had && cur == v {
			continue
		}
		if v == baseValue(f, s.baseline) {
			// .env already gives this value: drop any override instead of
			// storing a copy that would hide later .env edits.
			if !had {
				continue
			}
			if err := s.store.DeleteSetting(env); err != nil {
				note("setting "+env, err)
				continue
			}
			settingsChanged++
			continue
		}
		if err := s.store.PutSetting(env, v); err != nil {
			note("setting "+env, err)
			continue
		}
		settingsChanged++
	}

	msg := fmt.Sprintf("Backup imported: %d added, %d updated, %d already present, %d settings changed.",
		added, updated, skipped, settingsChanged)
	s.log.Info("backup imported", "added", added, "updated", updated, "skipped", skipped,
		"settings", settingsChanged, "problems", len(problems))
	if settingsChanged > 0 && s.restart != nil && len(problems) == 0 {
		w.Write([]byte(`<div class="ok-banner">` + template.HTMLEscapeString(msg) +
			` Restarting to apply the settings; <a href="/settings">reload this page</a> in a few seconds.</div>`))
		go s.restart()
		return
	}
	cls := "ok-banner"
	if len(problems) > 0 {
		cls = "error-banner"
	}
	var out strings.Builder
	out.WriteString(`<div class="` + cls + `">` + template.HTMLEscapeString(msg))
	if len(problems) > 0 {
		out.WriteString(" Not imported:<ul>")
		for _, p := range problems {
			out.WriteString("<li>" + template.HTMLEscapeString(p) + "</li>")
		}
		out.WriteString("</ul>")
	}
	if settingsChanged > 0 {
		out.WriteString(" Settings apply after the next save or restart.")
	}
	out.WriteString(`</div>`)
	w.Write([]byte(out.String()))
}
