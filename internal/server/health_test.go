package server

import (
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"openticollect/internal/models"
)

func runs(items ...int) []models.Run { // newest first; -1 = failed run
	var out []models.Run
	for _, n := range items {
		out = append(out, models.Run{OK: n >= 0, ItemsFetched: max(n, 0)})
	}
	return out
}

func TestDegradedReason(t *testing.T) {
	cases := []struct {
		name     string
		runs     []models.Run
		degraded bool
	}{
		{"dropped to zero", runs(0, 0, 0, 120, 140), true},
		{"idle by design (always zero)", runs(0, 0, 0, 0, 0), false},
		{"recovered", runs(5, 0, 0, 120), false},
		{"too few runs", runs(0, 0), false},
		{"failures are reported separately", runs(-1, 0, 0, 120), false},
	}
	for _, c := range cases {
		got := degradedReason(c.runs)
		if (got != "") != c.degraded {
			t.Errorf("%s: %q, want degraded=%v", c.name, got, c.degraded)
		}
	}
}

// BLIND-3: an auto-paused source says so on Sources and the dashboard, and the
// user's switch clears it.
func TestAutoPausedSourceIsVisible(t *testing.T) {
	e := newTestEnv(t, nil)
	if err := e.store.PauseSource("rssfeeds", "auto-paused after 12 failed runs in a row; last error: status 503"); err != nil {
		t.Fatal(err)
	}
	_, src := e.do(t, "GET", "/sources", nil)
	if !strings.Contains(src, "Auto-paused") || !strings.Contains(src, "status 503") {
		t.Error("Sources page doesn't show the auto-pause and its reason")
	}
	_, dash := e.do(t, "GET", "/", nil)
	if !strings.Contains(dash, "Needs attention") || !strings.Contains(dash, "auto-paused") {
		t.Error("dashboard doesn't list the auto-paused source")
	}
	e.do(t, "POST", "/sources/rssfeeds/toggle", nil)
	if reason, _ := e.store.SourceDisabledReason("rssfeeds"); reason != "" {
		t.Errorf("switching the source back on left reason %q", reason)
	}
	if on, _ := e.store.SourceEnabled("rssfeeds"); !on {
		t.Error("toggle did not re-enable the paused source")
	}
}

func TestPartialRunWarningShowsDegraded(t *testing.T) {
	e := newTestEnv(t, nil)
	now := time.Now()
	warning := "crt.sh returned stale data (newest certificate 2026-10-01)"
	if err := e.store.RecordRun("certwatch", now.Add(-time.Minute), now, true, 1301, 0, warning); err != nil {
		t.Fatal(err)
	}
	_, src := e.do(t, "GET", "/sources", nil)
	if !strings.Contains(src, "Degraded") || !strings.Contains(src, "stale data") {
		t.Error("Sources page doesn't show the partial-run warning as degraded")
	}
	if strings.Contains(src, "Last error: crt.sh") {
		t.Error("an OK run's warning must not be shown as a failure")
	}
	_, dash := e.do(t, "GET", "/", nil)
	if !strings.Contains(dash, "Needs attention") || !strings.Contains(dash, "stale data") {
		t.Error("dashboard doesn't list the degraded source")
	}
}

func TestOwnedDomainsSection(t *testing.T) {
	e := newTestEnv(t, nil)
	resp, body := e.do(t, "POST", "/assets", url.Values{"domain": {"https://shop.acme.de/x"}, "kind": {"owned"}, "note": {"EU shop"}})
	if resp.StatusCode != 200 || strings.Contains(body, "error-banner") {
		t.Fatalf("add: %d %s", resp.StatusCode, body)
	}
	_, body = e.do(t, "POST", "/assets", url.Values{"domain": {"acme"}, "kind": {"owned"}})
	if !strings.Contains(body, "not a registrable domain") {
		t.Fatalf("a bare word must be refused: %s", body)
	}
	_, page := e.do(t, "GET", "/keywords", nil)
	if !strings.Contains(page, "Domains you own") || !strings.Contains(page, "acme.de") || !strings.Contains(page, "EU shop") {
		t.Fatal("Keywords page doesn't list the owned domain")
	}
	as, _ := e.store.ListAssets()
	if len(as) != 1 {
		t.Fatalf("assets = %+v", as)
	}
	e.do(t, "POST", fmt.Sprintf("/assets/%d/delete", as[0].ID), nil)
	if as, _ = e.store.ListAssets(); len(as) != 0 {
		t.Fatalf("delete left %+v", as)
	}
}
