package server

import (
	"net/http"

	"openticollect/internal/store"
)

type chartBar struct {
	Label string
	Count int
	Pct   int // bar width as a percentage of the longest bar
}

type chartView struct {
	Title string
	Empty string
	Bars  []chartBar
}

type analyticsData struct {
	Daily    chartView
	BySource chartView
	ByKind   chartView
	Err      string
}

// makeChart scales a set of counts into relative bar widths.
func makeChart(title, empty string, counts []store.Count) chartView {
	cv := chartView{Title: title, Empty: empty}
	max := 0
	for _, c := range counts {
		if c.Count > max {
			max = c.Count
		}
	}
	for _, c := range counts {
		pct := 0
		if max > 0 {
			pct = c.Count * 100 / max
		}
		if pct < 1 && c.Count > 0 {
			pct = 1
		}
		cv.Bars = append(cv.Bars, chartBar{Label: c.Label, Count: c.Count, Pct: pct})
	}
	return cv
}

func (s *Server) handleAnalytics(w http.ResponseWriter, r *http.Request) {
	var d analyticsData
	daily, err := s.store.FindingsPerDay(30)
	if err != nil {
		d.Err = "Failed to load analytics: " + err.Error()
		s.render(w, "analytics", pageData{Nav: "analytics", Title: "Analytics",
			Heading: "Analytics", Description: "Collection activity and yield.", Data: d})
		return
	}
	bySource, _ := s.store.FindingsBySource()
	byKind, _ := s.store.IndicatorsByKind()
	d.Daily = makeChart("Findings per day (last 30 days)", "No findings yet.", daily)
	d.BySource = makeChart("Findings by source", "No findings yet.", bySource)
	d.ByKind = makeChart("Extracted indicators by type", "No indicators yet.", byKind)
	s.render(w, "analytics", pageData{
		Nav: "analytics", Title: "Analytics", Heading: "Analytics",
		Description: "Collection activity, source yield, and indicator mix.", Data: d,
	})
}
