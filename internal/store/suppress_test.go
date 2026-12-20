package store

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"openticollect/internal/models"
)

func openTest(t *testing.T) *Store {
	t.Helper()
	st, err := Open(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func fnd(src, u, kw, excerpt, hash string) models.Finding {
	return models.Finding{Source: src, SourceURL: u, MatchedKeyword: kw, Severity: "warn",
		Excerpt: excerpt, Hash: hash, Status: "new"}
}

func TestSuppressRuleScopes(t *testing.T) {
	f := fnd("pastes", "https://Paste.Example.co.uk/abc", "acme", "Acme press release reposted", "h")
	cases := []struct {
		r    models.SuppressRule
		want bool
	}{
		{models.SuppressRule{Scope: "host", Value: "paste.example.co.uk"}, true},
		{models.SuppressRule{Scope: "host", Value: "other.example.co.uk"}, false},
		{models.SuppressRule{Scope: "domain", Value: "example.co.uk"}, true},
		{models.SuppressRule{Scope: "text", Value: "PRESS RELEASE"}, true},
		{models.SuppressRule{Scope: "text", Value: "press release", Source: "telegram"}, false},
		{models.SuppressRule{Scope: "text", Value: "press release", Keyword: "ACME"}, true},
		{models.SuppressRule{Scope: "text", Value: "press release", Keyword: "globex"}, false},
	}
	for i, c := range cases {
		if got := RuleMatches(c.r, f); got != c.want {
			t.Errorf("case %d %+v: got %v", i, c.r, got)
		}
	}
}

func TestRulesSuppressOnArrival(t *testing.T) {
	st := openTest(t)
	id, err := st.CreateSuppressRule(models.SuppressRule{Scope: "domain", Value: "https://www.news.example/x",
		Source: "rssfeeds", CreatedBy: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-time.Hour)
	if _, err := st.CreateSuppressRule(models.SuppressRule{Scope: "text", Value: "expired rule", ExpiresAt: &past}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateSuppressRule(models.SuppressRule{Scope: "text", Value: "ab"}); err == nil {
		t.Fatal("a 2-character text rule would suppress nearly everything; must be refused")
	}

	in, err := st.InsertFindings([]models.Finding{
		fnd("rssfeeds", "https://feeds.news.example/item/1", "acme", "Acme mentioned", "a"),
		fnd("pastes", "https://feeds.news.example/item/2", "acme", "Acme mentioned", "b"), // other collector
		fnd("rssfeeds", "https://blog.example/1", "acme", "an expired rule text", "c"),
	})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, f := range in {
		got[f.Hash] = f.Status
	}
	if got["a"] != "suppressed" || got["b"] != "new" || got["c"] != "new" {
		t.Fatalf("statuses = %v", got)
	}
	rules, _ := st.ListSuppressRules()
	for _, r := range rules {
		if r.ID == id && (r.Hits != 1 || r.Value != "news.example") {
			t.Fatalf("rule = %+v; want 1 hit on news.example", r)
		}
	}
	ev, _ := st.FindingEvents(in[0].ID)
	if len(ev) != 1 || ev[0].Actor != "rule" || !strings.Contains(ev[0].Note, "rule #") {
		t.Fatalf("events = %+v", ev)
	}
}

func TestStatusHistoryAndNotes(t *testing.T) {
	st := openTest(t)
	in, _ := st.InsertFindings([]models.Finding{fnd("pastes", "https://p.example/1", "acme", "x", "h1")})
	id := in[0].ID
	if err := st.ChangeFindingStatus(id, "reviewed", "alice", ""); err != nil {
		t.Fatal(err)
	}
	if err := st.ChangeFindingStatus(id, "reviewed", "bob", ""); err != nil { // no change: no event
		t.Fatal(err)
	}
	if err := st.AddFindingNote(id, "bob", "checked with the comms team; old press release"); err != nil {
		t.Fatal(err)
	}
	if err := st.AddFindingNote(id, "bob", "   "); err == nil {
		t.Fatal("empty note accepted")
	}
	ev, _ := st.FindingEvents(id)
	if len(ev) != 2 || ev[0].Actor != "alice" || ev[0].Note != "new → reviewed" ||
		ev[1].Action != "note" || ev[1].Actor != "bob" {
		t.Fatalf("events = %+v", ev)
	}
}

func TestApplySuppressRuleToExisting(t *testing.T) {
	st := openTest(t)
	st.InsertFindings([]models.Finding{
		fnd("pastes", "https://p.example/1", "acme", "lorem acme ipsum", "1"),
		fnd("pastes", "https://p.example/2", "acme", "lorem acme ipsum", "2"),
		fnd("pastes", "https://q.example/3", "acme", "lorem acme ipsum", "3"),
	})
	id, _ := st.CreateSuppressRule(models.SuppressRule{Scope: "host", Value: "p.example"})
	n, err := st.ApplySuppressRule(id, "alice")
	if err != nil || n != 2 {
		t.Fatalf("applied to %d, err %v; want 2", n, err)
	}
	fs, _, _ := st.ListFindings(FindingFilter{Statuses: []string{"new"}, Limit: 10})
	if len(fs) != 1 || fs[0].Hash != "3" {
		t.Fatalf("still active = %+v", fs)
	}
}
