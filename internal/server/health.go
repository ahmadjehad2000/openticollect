package server

import (
	"fmt"

	"openticollect/internal/models"
)

// degradedAfter is how many OK-but-empty runs in a row, after a source has
// returned items before, mark it degraded.
const degradedAfter = 3

// degradedReason explains why a source looks blind from its recent runs
// (newest first), or returns "". A source that has always returned nothing
// is idle by design (for example certwatch with no domain keywords), not
// degraded; a source that used to return items and now returns none is.
func degradedReason(runs []models.Run) string {
	if len(runs) < degradedAfter {
		return ""
	}
	for _, r := range runs[:degradedAfter] {
		if !r.OK || r.ItemsFetched > 0 {
			return ""
		}
	}
	for _, r := range runs[degradedAfter:] {
		if r.ItemsFetched > 0 {
			return fmt.Sprintf("returned nothing for the last %d runs, after returning %d items before; the source may have changed or be blocking requests",
				degradedAfter, r.ItemsFetched)
		}
	}
	return ""
}

// attentionItem is one source the dashboard flags.
type attentionItem struct {
	Name   string
	Kind   string // "paused" | "failing" | "degraded"
	Detail string
}

// needsAttention lists sources that are auto-paused, whose last run failed,
// or that look blind, so silent coverage loss is visible on the dashboard.
func (s *Server) needsAttention() []attentionItem {
	var out []attentionItem
	for _, c := range s.cols {
		st := s.collectorStatus(c)
		switch {
		case st.PausedReason != "":
			out = append(out, attentionItem{c.Name(), "paused", st.PausedReason})
		case st.Status != "enabled":
		case st.LastError != "":
			out = append(out, attentionItem{c.Name(), "failing", "last run failed: " + st.LastError})
		case st.Degraded != "":
			out = append(out, attentionItem{c.Name(), "degraded", st.Degraded})
		}
	}
	return out
}
