package store

import (
	"testing"
	"time"

	"openticollect/internal/ioc"
	"openticollect/internal/models"
)

func TestPruneKeepsActiveFindings(t *testing.T) {
	st := openTest(t)
	in, _ := st.InsertFindings([]models.Finding{
		fnd("pastes", "https://p.example/1", "acme", "old reviewed", "1"),
		fnd("pastes", "https://p.example/2", "acme", "old active", "2"),
		fnd("pastes", "https://p.example/3", "acme", "recent reviewed", "3"),
	})
	st.ChangeFindingStatus(in[0].ID, "reviewed", "alice", "")
	st.ChangeFindingStatus(in[2].ID, "reviewed", "alice", "")
	st.InsertIndicators(in[0].ID, []ioc.Indicator{{Kind: "domain", Value: "p.example"}})
	old := time.Now().Add(-400 * 24 * time.Hour).UTC().Format("2006-01-02 15:04:05")
	st.db.Exec(`UPDATE findings SET created_at = ? WHERE id IN (?, ?)`, old, in[0].ID, in[1].ID)
	now := time.Now()
	st.RecordRun("pastes", now.Add(-40*24*time.Hour), now.Add(-40*24*time.Hour), true, 1, 0, "")
	st.RecordRun("pastes", now.Add(-time.Hour), now.Add(-time.Hour), true, 1, 0, "")

	res, err := st.Prune(now.Add(-180*24*time.Hour), now.Add(-30*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if res.Findings != 1 || res.Indicators != 1 || res.Events != 1 || res.Runs != 1 {
		t.Fatalf("pruned %+v; want 1 finding, 1 indicator, 1 event, 1 run", res)
	}
	left, _, _ := st.ListFindings(FindingFilter{Limit: 10})
	if len(left) != 2 {
		t.Fatalf("left %d findings, want the old active one and the recent one", len(left))
	}

	// RETENTION_DAYS=0: findings are kept whatever their age.
	st.ChangeFindingStatus(in[1].ID, "suppressed", "alice", "")
	if res, _ := st.Prune(time.Time{}, now.Add(-30*24*time.Hour)); res.Findings != 0 {
		t.Fatalf("zero cutoff pruned %d findings", res.Findings)
	}
}
