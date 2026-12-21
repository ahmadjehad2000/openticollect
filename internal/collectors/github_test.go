package collectors

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
)

// The reported false positives: expired-domain lists that contain the
// domain, and elsewhere a word like "password", matched GitHub's query.
func TestGitHubKeepsOnlyLeakLikeFragments(t *testing.T) {
	type tm struct {
		Fragment string `json:"fragment"`
	}
	item := func(repo, path string, frags ...string) map[string]any {
		var ms []tm
		for _, f := range frags {
			ms = append(ms, tm{f})
		}
		return map[string]any{"path": path, "html_url": "https://github.com/" + repo + "/blob/main/" + path,
			"repository": map[string]string{"full_name": repo}, "text_matches": ms}
	}
	items := []map[string]any{
		item("cirosantilli/expired-domain-names-by-day-2026", "2026-11-03",
			"medicalchoice.net\nmedicalcircles.com\nmedicalclinicnearme.org\npasswordresetnow.com\nmedicalcloud.io"),
		item("someco/pay-gateway", "config/prod.yaml",
			"db:\n  host: db.medicalcircles.com\n  password: hunter2-prod"),
		item("someco/site", "README.md", "Built for MedicalCircles.com patients.\nSee docs for setup."),
	}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"items": items})
	})
	g := &GitHub{token: "x", terms: []string{"password"}, apiURL: "https://api.github.com", perPage: 50}
	res, err := g.Run(context.Background(), testInput(clientFor(t, h), kw("medicalcircles.com", "warn")))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 {
		for _, f := range res.Findings {
			t.Logf("finding: %s", f.SourceURL)
		}
		t.Fatalf("got %d findings, want only the config file", len(res.Findings))
	}
	if res.Findings[0].SourceURL != "https://github.com/someco/pay-gateway/blob/main/config/prod.yaml" {
		t.Errorf("kept %s", res.Findings[0].SourceURL)
	}
}
