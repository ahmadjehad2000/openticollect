package server

import (
	"net/http"
	"time"

	"openticollect/internal/models"
	"openticollect/internal/store"
)

type dashboardData struct {
	KPIs      kpiData
	Recent    []models.Finding
	Activity  []activityItem
	Attention []attentionItem
	Coverage  coverageSummary
	Err       string
}

// coverageSummary is the dashboard's line about the coverage map.
type coverageSummary struct {
	Rows, Covered, Cells, Blind, Degraded int
}

type kpiData struct {
	TotalFindings  int
	OpenCritical   int // critical findings awaiting triage
	Last24h        int
	ActiveSources  int
	HealthySources int // active sources whose latest run succeeded and that need no attention
	WatchlistSize  int
}

type activityItem struct {
	Name    string
	HasRun  bool
	OK      bool
	LastRun *time.Time
	// RunningSince is set while a scheduled run is in progress.
	RunningSince *time.Time
	// Attention is "paused", "failing" or "degraded" when the source is on
	// the Needs attention list.
	Attention string
}

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	var d dashboardData

	total, err := s.store.CountFindings()
	if err != nil {
		d.Err = "Failed to load dashboard: " + err.Error()
		s.renderDashboard(w, d)
		return
	}
	d.KPIs.TotalFindings = total
	if n, err := s.store.CountFindingsSince24h(); err == nil {
		d.KPIs.Last24h = n
	}
	if kws, err := s.store.ListKeywords(); err == nil {
		d.KPIs.WatchlistSize = len(kws)
	}
	if _, n, err := s.store.ListFindings(store.FindingFilter{
		Severity: "critical", Statuses: []string{"new"}, Limit: 1,
	}); err == nil {
		d.KPIs.OpenCritical = n
	}
	if recent, _, err := s.store.ListFindings(store.FindingFilter{
		Statuses: []string{"new"}, Limit: 25,
	}); err == nil {
		d.Recent = recent
	}

	d.Attention = s.needsAttention()
	if rep, err := s.coverageReport(); err == nil {
		d.Coverage = coverageSummary{Rows: len(rep.Rows), Covered: rep.Covered, Cells: rep.Cells}
		for _, g := range rep.Gaps {
			if g.State == "blind" {
				d.Coverage.Blind++
			} else {
				d.Coverage.Degraded++
			}
		}
	}
	attention := map[string]string{}
	for _, a := range d.Attention {
		attention[a.Name] = a.Kind
	}
	for _, c := range s.cols {
		item := activityItem{Name: c.Name(), Attention: attention[c.Name()]}
		if t, ok := s.sched.Running(c.Name()); ok {
			item.RunningSince = &t
		}
		enabled, _ := s.store.SourceEnabled(c.Name())
		active := c.Enabled(s.cfg) && enabled
		if active {
			d.KPIs.ActiveSources++
		}
		if run, err := s.store.LatestRun(c.Name()); err == nil && run != nil {
			item.HasRun = true
			item.OK = run.OK
			item.LastRun = run.FinishedAt
			if item.LastRun == nil {
				item.LastRun = &run.StartedAt
			}
			if active && run.OK && item.Attention == "" {
				d.KPIs.HealthySources++
			}
		}
		d.Activity = append(d.Activity, item)
	}
	s.renderDashboard(w, d)
}

func (s *Server) renderDashboard(w http.ResponseWriter, d dashboardData) {
	s.render(w, "dashboard", pageData{
		Nav: "", Title: "Dashboard", Heading: "Dashboard",
		Description: "What needs attention now, and how collection is running.", Data: d,
		AutoRefresh: true,
	})
}
