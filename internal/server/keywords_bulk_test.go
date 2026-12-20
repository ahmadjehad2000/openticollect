package server

import (
	"bytes"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestKeywordBulkAddAndScope(t *testing.T) {
	e := newTestEnv(t, nil)
	resp, body := e.do(t, "POST", "/keywords/bulk", url.Values{"lines": {
		"acme.com|critical\n# a comment\n\nAcme Corp\nregex:acme-?(corp|inc)|info\nregex:(\nx\n"}})
	if !strings.Contains(body, "Added 3.") || !strings.Contains(body, "line 6 ((): invalid regular expression: missing closing ): `(`") || !strings.Contains(body, "line 7 (x)") {
		t.Fatalf("bulk result: %d %s", resp.StatusCode, body)
	}
	kws, _ := e.store.ListKeywords()
	got := map[string]string{}
	for _, k := range kws {
		got[k.Kind+":"+k.Value] = k.Severity
	}
	if got["literal:acme.com"] != "critical" || got["literal:Acme Corp"] != "warn" || got["regex:acme-?(corp|inc)"] != "info" {
		t.Fatalf("keywords = %v", got)
	}

	_, body = e.do(t, "POST", "/keywords", url.Values{"value": {"Globex"}, "kind": {"literal"}, "severity": {"warn"},
		"exclude": {"globex logistics, "}, "sources": {"pastes, nosuchcollector"}})
	if !strings.Contains(body, `unknown collector &#34;nosuchcollector&#34;`) {
		t.Fatalf("a misspelt collector must be refused: %s", body)
	}
	e.do(t, "POST", "/keywords", url.Values{"value": {"Globex"}, "kind": {"literal"}, "severity": {"warn"},
		"exclude": {"globex logistics, "}, "sources": {"pastes, telegram"}})
	_, page := e.do(t, "GET", "/keywords", nil)
	if !strings.Contains(page, "unless: globex logistics") || !strings.Contains(page, "only in: pastes, telegram") {
		t.Fatal("keyword row doesn't show its exclusions and scope")
	}
}

func TestKeywordCSVRoundTrip(t *testing.T) {
	e := newTestEnv(t, nil)
	e.do(t, "POST", "/keywords/bulk", url.Values{"lines": {"acme.com|critical\n=cmd|warn"}})
	resp, csvBody := e.do(t, "GET", "/keywords.csv", nil)
	if resp.Header.Get("Content-Type") != "text/csv; charset=utf-8" ||
		!strings.HasPrefix(csvBody, "value,kind,severity,enabled,exclude,sources\n") {
		t.Fatalf("export: %q %q", resp.Header.Get("Content-Type"), csvBody)
	}
	if !strings.Contains(csvBody, "'=cmd,literal") {
		t.Fatalf("a cell starting with = must be neutralised for spreadsheets: %s", csvBody)
	}

	// Edit the file: raise =cmd, scope acme.com, add a new keyword.
	edited := "value,kind,severity,enabled,exclude,sources\n" +
		"acme.com,literal,critical,true,acme.com.au,\"pastes,github\"\n" +
		"'=cmd,literal,critical,false,,\n" +
		"Initech,literal,info,true,,\n" +
		"x,literal,warn,true,,\n"
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, _ := mw.CreateFormFile("file", "kw.csv")
	io.WriteString(fw, edited)
	mw.Close()
	req, _ := http.NewRequest("POST", e.http.URL+"/keywords/import", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	r, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(r.Body)
	r.Body.Close()
	if !strings.Contains(string(b), "1 added, 2 updated") || !strings.Contains(string(b), "row 5 (x)") {
		t.Fatalf("import result: %s", b)
	}
	kws, _ := e.store.ListKeywords()
	byVal := map[string]int{}
	for i, k := range kws {
		byVal[k.Value] = i
	}
	a := kws[byVal["acme.com"]]
	c := kws[byVal["=cmd"]]
	if strings.Join(a.Sources, ",") != "pastes,github" || strings.Join(a.Exclude, ",") != "acme.com.au" ||
		c.Severity != "critical" || c.Enabled || len(kws) != 3 {
		t.Fatalf("after import: %+v", kws)
	}
}
