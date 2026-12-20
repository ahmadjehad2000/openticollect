package server

import (
	"encoding/base64"
	"fmt"
	"net/url"
	"strings"
	"testing"

	"openticollect/internal/config"
	"openticollect/internal/models"
	"openticollect/internal/store"
)

func TestTriageNotesHistoryAndSuppressSimilar(t *testing.T) {
	e := newTestEnv(t, func(c *config.Config) { c.BasicAuthUser, c.BasicAuthPass = "alice", "pw" })
	auth := "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:pw"))
	in, err := e.store.InsertFindings([]models.Finding{
		{Source: "pastes", SourceURL: "https://spam.example.net/1", MatchedKeyword: "acme", Severity: "warn", Excerpt: "acme spam", Hash: "1", Status: "new"},
		{Source: "pastes", SourceURL: "https://spam.example.net/2", MatchedKeyword: "acme", Severity: "warn", Excerpt: "acme spam", Hash: "2", Status: "new"},
		{Source: "pastes", SourceURL: "https://real.example.org/3", MatchedKeyword: "acme", Severity: "warn", Excerpt: "acme leak", Hash: "3", Status: "new"},
	})
	if err != nil {
		t.Fatal(err)
	}
	id := in[0].ID

	_, panel := e.do(t, "GET", fmt.Sprintf("/findings/%d", id), nil, "Authorization", auth)
	if !strings.Contains(panel, "Notes and history") || !strings.Contains(panel, "from host <code>spam.example.net</code>") ||
		!strings.Contains(panel, "any host under <code>example.net</code>") {
		t.Fatal("drawer lacks the history section or the suppress-similar scopes")
	}

	_, panel = e.do(t, "POST", fmt.Sprintf("/findings/%d/notes", id), url.Values{"note": {"spam network, not a leak"}}, "Authorization", auth)
	if !strings.Contains(panel, "spam network, not a leak") || !strings.Contains(panel, "alice") {
		t.Fatal("note not shown with its author")
	}

	resp, _ := e.do(t, "POST", fmt.Sprintf("/findings/%d/suppress-similar", id),
		url.Values{"scope": {"host"}, "same_source": {"on"}, "same_keyword": {"on"}, "days": {"30"}, "note": {"spam"}},
		"Authorization", auth)
	if resp.StatusCode != 204 || !strings.Contains(resp.Header.Get("HX-Trigger"), "2 findings suppressed") {
		t.Fatalf("suppress-similar: %d %q", resp.StatusCode, resp.Header.Get("HX-Trigger"))
	}
	active, _, _ := e.store.ListFindings(storeFilterNew())
	if len(active) != 1 || active[0].Hash != "3" {
		t.Fatalf("active after rule = %+v", active)
	}
	ev, _ := e.store.FindingEvents(in[1].ID)
	if len(ev) != 1 || ev[0].Actor != "alice" || !strings.Contains(ev[0].Note, "by rule #") {
		t.Fatalf("history of the other suppressed finding = %+v", ev)
	}

	// A new finding from the same host arrives already suppressed.
	later, _ := e.store.InsertFindings([]models.Finding{{Source: "pastes", SourceURL: "https://spam.example.net/9",
		MatchedKeyword: "acme", Severity: "critical", Excerpt: "acme spam again", Hash: "9", Status: "new"}})
	if len(later) != 1 || later[0].Status != "suppressed" {
		t.Fatalf("new finding from a suppressed host = %+v", later)
	}

	_, kw := e.do(t, "GET", "/keywords", nil, "Authorization", auth)
	if !strings.Contains(kw, "host <code>spam.example.net</code>") || !strings.Contains(kw, "by alice") {
		t.Fatal("Keywords page doesn't list the rule")
	}
	rules, _ := e.store.ListSuppressRules()
	if len(rules) != 1 || rules[0].Hits != 3 || rules[0].ExpiresAt == nil {
		t.Fatalf("rule = %+v; want 3 hits and an expiry", rules)
	}
	e.do(t, "POST", fmt.Sprintf("/suppress-rules/%d/delete", rules[0].ID), nil, "Authorization", auth)
	if rules, _ = e.store.ListSuppressRules(); len(rules) != 0 {
		t.Fatal("rule not deleted")
	}
}

func storeFilterNew() store.FindingFilter {
	return store.FindingFilter{Statuses: []string{"new"}, Limit: 100}
}
