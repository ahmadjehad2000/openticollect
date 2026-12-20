package server

import (
	"bytes"
	"encoding/csv"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"openticollect/internal/config"
	"openticollect/internal/models"
)

func TestBackupRoundTrip(t *testing.T) {
	src := newTestEnv(t, nil)
	src.store.CreateKeywordFull(models.Keyword{Value: "acme.com", Kind: "literal", Severity: "critical", Enabled: true,
		Exclude: []string{"acme brick"}, Sources: []string{"pastes"}})
	src.store.CreateAsset("acme-login.com", "defensive", "bought 2025")
	src.store.CreateCorrelationRule("multi-source", "acme.com", 2, 2, 60, "critical")
	src.store.CreateSuppressRule(models.SuppressRule{Scope: "host", Value: "spam.example.net", Source: "pastes"})
	src.store.PutSetting("LOG_LEVEL", "debug")
	src.store.PutSetting("WEBHOOK_SECRET", "do-not-export-me")

	resp, body := src.do(t, "GET", "/backup.json", nil)
	if resp.Header.Get("Content-Type") != "application/json" || !strings.Contains(body, `"format": "openticollect-backup/1"`) {
		t.Fatalf("export: %s", body)
	}
	if strings.Contains(body, "do-not-export-me") || strings.Contains(body, "WEBHOOK_SECRET") {
		t.Fatal("a secret setting was exported")
	}

	dst := newTestEnv(t, nil)
	dst.store.CreateKeyword("acme.com", "literal", "info") // exists: gets updated
	restore := func(content string) string {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		fw, _ := mw.CreateFormFile("file", "backup.json")
		io.WriteString(fw, content)
		mw.Close()
		req, _ := http.NewRequest("POST", dst.http.URL+"/backup", &buf)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(r.Body)
		r.Body.Close()
		return string(b)
	}
	if out := restore(body); !strings.Contains(out, "3 added, 1 updated, 0 already present, 1 settings changed") {
		t.Fatalf("restore: %s", out)
	}
	kws, _ := dst.store.ListKeywords()
	if len(kws) != 1 || kws[0].Severity != "critical" || strings.Join(kws[0].Exclude, ",") != "acme brick" {
		t.Fatalf("keywords after restore: %+v", kws)
	}
	if as, _ := dst.store.ListAssets(); len(as) != 1 || as[0].Kind != "defensive" {
		t.Fatalf("assets: %+v", as)
	}
	all, _ := dst.store.AllSettings()
	if all["LOG_LEVEL"] != "debug" || all["WEBHOOK_SECRET"] != "" {
		t.Fatalf("settings: %v", all)
	}
	// Restoring twice changes nothing.
	if out := restore(body); !strings.Contains(out, "0 added, 1 updated, 3 already present, 0 settings changed") {
		t.Fatalf("second restore: %s", out)
	}
	if out := restore(`{"keywords":[]}`); !strings.Contains(out, "not an openTIcollect backup") {
		t.Fatalf("foreign file: %s", out)
	}
	// Cross-site restore is refused like every other change.
	if r, _ := dst.do(t, "POST", "/backup", url.Values{}, "Origin", "https://evil.example"); r.StatusCode != 403 {
		t.Fatalf("cross-site restore: %d", r.StatusCode)
	}
}

func TestFindingsCSVExport(t *testing.T) {
	e := newTestEnv(t, func(c *config.Config) { c.APIKey = "k" })
	in, _ := e.store.InsertFindings([]models.Finding{
		{Source: "pastes", SourceURL: "https://p.example/1", MatchedKeyword: "acme", Severity: "critical", Excerpt: "=HYPERLINK(\"x\") acme dump", Hash: "1", Status: "new"},
		{Source: "telegram", SourceURL: "https://t.me/s/x/2", MatchedKeyword: "acme", Severity: "warn", Excerpt: "acme, with \"quotes\"\nand a newline", Hash: "2", Status: "new"},
		{Source: "pastes", SourceURL: "https://p.example/3", MatchedKeyword: "acme", Severity: "info", Excerpt: "old", Hash: "3", Status: "new"},
	})
	e.store.ChangeFindingStatus(in[2].ID, "reviewed", "alice", "")

	_, page := e.do(t, "GET", "/findings?severity=critical&page=2", nil)
	if !strings.Contains(page, `href="/findings.csv?severity=critical"`) {
		t.Fatal("Findings page lacks an Export CSV link carrying its filters (without the page)")
	}
	_, archive := e.do(t, "GET", "/archive", nil)
	if !strings.Contains(archive, `href="/findings.csv?view=archive"`) {
		t.Fatal("Archive export link must export the archive")
	}

	resp, body := e.do(t, "GET", "/findings.csv?source=pastes", nil)
	rows, err := csv.NewReader(strings.NewReader(body)).ReadAll()
	if err != nil || resp.Header.Get("Content-Type") != "text/csv; charset=utf-8" {
		t.Fatalf("csv: %v %q", err, body)
	}
	if len(rows) != 2 || rows[1][3] != "critical" || !strings.HasPrefix(rows[1][8], "'=HYPERLINK") {
		t.Fatalf("rows = %q; want the one active pastes finding, formula neutralised", rows)
	}
	_, body = e.do(t, "GET", "/findings.csv?view=all", nil)
	if rows, _ = csv.NewReader(strings.NewReader(body)).ReadAll(); len(rows) != 4 || !strings.Contains(body, "and a newline") {
		t.Fatalf("view=all rows = %d", len(rows))
	}

	if r, _ := e.do(t, "GET", "/api/findings.csv", nil); r.StatusCode != 401 {
		t.Fatalf("API CSV without a key: %d", r.StatusCode)
	}
	_, body = e.do(t, "GET", "/api/findings.csv?status=reviewed", nil, "Authorization", "Bearer k")
	if rows, _ = csv.NewReader(strings.NewReader(body)).ReadAll(); len(rows) != 2 || rows[1][2] != "reviewed" {
		t.Fatalf("API CSV rows = %q", rows)
	}
}
