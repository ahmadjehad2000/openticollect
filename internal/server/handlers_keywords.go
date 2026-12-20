package server

import (
	"fmt"
	"html/template"
	"net/http"
	"strconv"
	"strings"

	"openticollect/internal/matcher"
	"openticollect/internal/models"
)

type keywordsData struct {
	Keywords []keywordView
	Assets   []models.Asset
	Err      string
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
	s.render(w, "keywords", pageData{
		Nav: "keywords", Title: "Keywords", Heading: "Keywords",
		Description: "What to look for, and which domains are yours.", Data: d,
	})
}

func (s *Server) handleKeywordAdd(w http.ResponseWriter, r *http.Request) {
	value := strings.TrimSpace(r.FormValue("value"))
	kind := r.FormValue("kind")
	severity := r.FormValue("severity")

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if _, err := s.store.CreateKeyword(value, kind, severity); err != nil {
		w.Write([]byte(`<div class="error-banner">` +
			template.HTMLEscapeString(err.Error()) + `</div>`))
		return
	}
	// Full reload so the form clears and the new row appears.
	w.Header().Set("HX-Redirect", "/keywords")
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
