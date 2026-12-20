package collectors

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

func crtEntries(n int, age time.Duration) string {
	nb := time.Now().Add(-age).Format("2006-01-02T15:04:05")
	parts := make([]string, n)
	for i := range parts {
		parts[i] = fmt.Sprintf(`{"id":%d,"name_value":"acme-%d.example","not_before":%q}`, i+1, i, nb)
	}
	return "[" + strings.Join(parts, ",") + "]"
}

func TestCertWatchFlagsStaleIndex(t *testing.T) {
	var query string
	client := clientFor(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query = r.URL.RawQuery
		fmt.Fprint(w, crtEntries(25, 90*24*time.Hour))
	}))
	cw := &CertWatch{baseURL: "https://crt.test", window: 30 * 24 * time.Hour, staleMinCerts: 20}
	res, err := cw.Run(t.Context(), testInput(client, kw("acme.com", "warn")))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(query, "exclude=expired") {
		t.Fatalf("crt.sh must be asked for current certificates only: %s", query)
	}
	want := "crt.sh returned stale data (newest certificate " + time.Now().Add(-90*24*time.Hour).Format("2006-01-02") + ")"
	if !strings.Contains(res.Warning, want) {
		t.Fatalf("warning = %q, want it to contain %q", res.Warning, want)
	}
	if len(res.Findings) != 0 {
		t.Fatalf("old certificates must not become findings: %d", len(res.Findings))
	}
}

func TestCertWatchQuietBrandIsNotStale(t *testing.T) {
	client := clientFor(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, crtEntries(3, 200*24*time.Hour)) // a small brand with old certificates
	}))
	cw := &CertWatch{baseURL: "https://crt.test", window: 30 * 24 * time.Hour, staleMinCerts: 20}
	res, err := cw.Run(t.Context(), testInput(client, kw("acme.com", "warn")))
	if err != nil || res.Warning != "" {
		t.Fatalf("err=%v warning=%q; a handful of old certificates is not a stale index", err, res.Warning)
	}
}

// csServer fakes crt.sh (empty) and Cert Spotter; issuances returns the
// Cert Spotter page for the given "after" cursor.
func csServer(t *testing.T, issuances func(after string) (int, string), afters *[]string) *http.Client {
	return clientFor(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Host") == "crt.test" {
			fmt.Fprint(w, "[]")
			return
		}
		after := r.URL.Query().Get("after")
		*afters = append(*afters, after)
		code, body := issuances(after)
		w.WriteHeader(code)
		fmt.Fprint(w, body)
	}))
}

func TestCertWatchNewOwnedHostnames(t *testing.T) {
	old := csPause
	csPause = 0
	t.Cleanup(func() { csPause = old })

	pages := map[string]string{
		"": `[{"id":"10","cert_sha256":"aa","dns_names":["acme.com","www.acme.com","*.api.acme.com"],"not_before":"2026-01-01T00:00:00Z","issuer":{"friendly_name":"Let's Encrypt"}}]`,
		"10": `[{"id":"11","cert_sha256":"bb","dns_names":["www.acme.com","staging-login.acme.com","evil.other.com"],"not_before":"2026-12-01T00:00:00Z","issuer":{"friendly_name":"Sectigo"}},
		        {"id":"12","cert_sha256":"cc","dns_names":["www.acme.com"],"not_before":"2026-12-02T00:00:00Z","issuer":{"friendly_name":"Sectigo"}}]`,
	}
	var afters []string
	client := csServer(t, func(after string) (int, string) {
		if p, ok := pages[after]; ok {
			return 200, p
		}
		return 200, "[]"
	}, &afters)
	cw := &CertWatch{baseURL: "https://crt.test", certSpotter: "https://cs.test",
		window: 30 * 24 * time.Hour, csMaxPages: 5}
	in := testInput(client, kw("acme.com", "warn"))

	res, err := cw.Run(t.Context(), in)
	if err != nil || res.Warning != "" {
		t.Fatalf("first run: err=%v warning=%q", err, res.Warning)
	}
	if len(res.Findings) != 0 {
		t.Fatalf("first run must only record a baseline, got %d findings", len(res.Findings))
	}

	res, err = cw.Run(t.Context(), in)
	if err != nil {
		t.Fatal(err)
	}
	if afters[len(afters)-1] != "10" {
		t.Fatalf("second run must resume after the stored cursor, queried after=%v", afters)
	}
	if len(res.Findings) != 1 {
		t.Fatalf("want 1 finding for the new hostname, got %d: %+v", len(res.Findings), res.Findings)
	}
	f := res.Findings[0]
	if !strings.Contains(f.Excerpt, "staging-login.acme.com") || strings.Contains(f.Excerpt, "www.acme.com") ||
		strings.Contains(f.Excerpt, "evil.other.com") || f.Severity != "info" || f.Source != "certwatch" {
		t.Fatalf("finding = %+v", f)
	}
	if cur, _ := in.State.Get("cs:after:acme.com"); cur != "12" {
		t.Fatalf("cursor = %q, want 12", cur)
	}
}

func TestCertWatchCertSpotterFailureIsAWarning(t *testing.T) {
	old := csPause
	csPause = 0
	t.Cleanup(func() { csPause = old })
	var afters []string
	client := csServer(t, func(string) (int, string) { return 429, `{"message":"rate limited"}` }, &afters)
	cw := &CertWatch{baseURL: "https://crt.test", certSpotter: "https://cs.test",
		window: 30 * 24 * time.Hour, csMaxPages: 5}
	in := testInput(client, kw("acme.com", "warn"))
	res, err := cw.Run(t.Context(), in)
	if err != nil {
		t.Fatalf("crt.sh worked, so the run must not fail: %v", err)
	}
	if !strings.Contains(res.Warning, "Cert Spotter unavailable for acme.com") {
		t.Fatalf("warning = %q", res.Warning)
	}
	if _, ok := in.State.Get("cs:after:acme.com"); ok {
		t.Fatal("a failed query must not move the cursor")
	}
}
