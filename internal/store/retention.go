package store

import (
	"fmt"
	"time"
)

// PruneResult counts what one retention pass removed.
type PruneResult struct {
	Findings, Indicators, Events, Runs int64
	Vacuumed                           bool
}

// vacuumAfter is how many deleted rows justify rewriting the database file.
const vacuumAfter = 10000

// Prune deletes reviewed and suppressed findings created before findingsBefore
// (with their indicators and history), and source runs started before
// runsBefore. Active findings are never pruned, however old. A zero
// findingsBefore keeps every finding.
func (s *Store) Prune(findingsBefore, runsBefore time.Time) (PruneResult, error) {
	var res PruneResult
	tx, err := s.db.Begin()
	if err != nil {
		return res, fmt.Errorf("store: prune: %w", err)
	}
	defer tx.Rollback()

	if !findingsBefore.IsZero() {
		cutoff := findingsBefore.UTC().Format("2006-01-02 15:04:05")
		old := `SELECT id FROM findings WHERE status IN ('reviewed','suppressed') AND created_at < ?`
		for _, q := range []struct {
			n   *int64
			sql string
		}{
			{&res.Indicators, `DELETE FROM indicators WHERE finding_id IN (` + old + `)`},
			{&res.Events, `DELETE FROM finding_events WHERE finding_id IN (` + old + `)`},
			{&res.Findings, `DELETE FROM findings WHERE id IN (` + old + `)`},
		} {
			r, err := tx.Exec(q.sql, cutoff)
			if err != nil {
				return res, fmt.Errorf("store: prune: %w", err)
			}
			*q.n, _ = r.RowsAffected()
		}
	}
	if !runsBefore.IsZero() {
		r, err := tx.Exec(`DELETE FROM source_runs WHERE started_at < ?`, runsBefore)
		if err != nil {
			return res, fmt.Errorf("store: prune runs: %w", err)
		}
		res.Runs, _ = r.RowsAffected()
	}
	if err := tx.Commit(); err != nil {
		return res, fmt.Errorf("store: prune: %w", err)
	}
	if res.Findings+res.Indicators+res.Events+res.Runs > vacuumAfter {
		if _, err := s.db.Exec(`VACUUM`); err != nil {
			return res, fmt.Errorf("store: vacuum: %w", err)
		}
		res.Vacuumed = true
	}
	return res, nil
}
