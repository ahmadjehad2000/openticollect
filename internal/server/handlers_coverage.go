package server

import (
	"net/http"
	"strings"
	"time"

	"openticollect/internal/collectors"
	"openticollect/internal/coverage"
	"openticollect/internal/models"
)

// coverageWindowDays is how far back finding counts on the coverage map go.
const coverageWindowDays = 30

type coverageData struct {
	coverage.Report
	Err        string
	WindowDays int
}

func (s *Server) handleCoverage(w http.ResponseWriter, r *http.Request) {
	rep, err := s.coverageReport()
	d := coverageData{Report: rep, WindowDays: coverageWindowDays}
	if err != nil {
		d.Err = err.Error()
	}
	s.render(w, "coverage", pageData{
		Nav: "coverage", Title: "Coverage", Heading: "Coverage",
		Description: "What is watched, for which threats, and where you are blind.",
		Data:        d, AutoRefresh: true,
	})
}

// coverageReport builds the coverage map from the watchlist, the owned
// domains and every collector's live health.
func (s *Server) coverageReport() (coverage.Report, error) {
	kws, err := s.store.EnabledKeywords()
	if err != nil {
		return coverage.Report{}, err
	}
	assets, err := s.store.ListAssets()
	if err != nil {
		return coverage.Report{}, err
	}
	var rows []coverage.Row
	seen := map[string]bool{}
	for _, k := range kws {
		kind := collectors.TargetKind(k)
		rows = append(rows, coverage.Row{Label: k.Value, Kind: kind, Scope: k.Sources})
		if kind == "domain" {
			seen[strings.ToLower(strings.TrimPrefix(k.Value, "www."))] = true
		}
	}
	for _, a := range assets {
		if a.Kind == "owned" && !seen[strings.ToLower(a.Domain)] {
			rows = append(rows, coverage.Row{Label: a.Domain, Kind: "domain", FromAsset: true})
		}
	}

	now := time.Now()
	sources := map[string]coverage.Source{}
	for _, c := range s.cols {
		sources[c.Name()] = coverageSource(s.collectorStatus(c), c.Interval(), now)
	}
	findings, err := s.store.FindingCountsByKeywordSource(coverageWindowDays)
	if err != nil {
		return coverage.Report{}, err
	}
	return coverage.Build(rows, sources, findings), nil
}

// coverageSource turns a collector's status into its coverage state. A source
// that is on but has not finished a run in over twice its interval is
// treated as broken: it is not watching anything.
func coverageSource(st models.SourceStatus, every time.Duration, now time.Time) coverage.Source {
	src := coverage.Source{Name: st.Name, LastRun: st.LastRun}
	switch {
	case st.Status == "misconfigured":
		src.State = coverage.SourceNeedsConfig
		if len(st.MissingEnv) > 0 {
			src.Detail = "needs " + strings.Join(st.MissingEnv, ", ")
		}
	case st.PausedReason != "":
		src.State, src.Detail = coverage.SourcePaused, st.PausedReason
	case st.Status == "disabled":
		src.State = coverage.SourceOff
	case st.LastRun == nil:
		src.State = coverage.SourcePending
	case st.LastError != "":
		src.State, src.Detail = coverage.SourceFailing, st.LastError
	case now.Sub(*st.LastRun) > 2*every+time.Hour && st.RunningSince == nil:
		src.State = coverage.SourceStale
		src.Detail = "last ran " + st.LastRun.UTC().Format("Jan 2 15:04") + " UTC"
	default:
		src.State = coverage.SourceOK
	}
	return src
}
