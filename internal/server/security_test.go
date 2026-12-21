package server

import (
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"openticollect/internal/config"
)

func keywordCount(t *testing.T, e *testEnv) int {
	t.Helper()
	ks, err := e.store.ListKeywords()
	if err != nil {
		t.Fatal(err)
	}
	return len(ks)
}

// SEC-1: every write route refuses a cross-site browser request and changes
// nothing; same-origin and header-less (script) requests still work.
func TestCrossSiteWritesRefused(t *testing.T) {
	e := newTestEnv(t, nil)
	add := url.Values{"value": {"csrf.example"}, "kind": {"literal"}, "severity": {"warn"}}

	cases := []struct {
		name    string
		headers []string
		allowed bool
	}{
		{"cross-site fetch metadata", []string{"Sec-Fetch-Site", "cross-site"}, false},
		{"same-site subdomain", []string{"Sec-Fetch-Site", "same-site"}, false},
		{"foreign Origin", []string{"Origin", "https://evil.example"}, false},
		{"null Origin", []string{"Origin", "null"}, false},
		{"foreign Referer only", []string{"Referer", "https://evil.example/page"}, false},
		{"same-origin fetch metadata", []string{"Sec-Fetch-Site", "same-origin"}, true},
		{"matching Origin", []string{"Origin", e.http.URL}, true},
		{"script without browser headers", nil, true},
	}
	for _, c := range cases {
		before := keywordCount(t, e)
		resp, _ := e.do(t, "POST", "/keywords", add, c.headers...)
		after := keywordCount(t, e)
		if c.allowed {
			if resp.StatusCode == 403 {
				t.Errorf("%s: refused (403), want allowed", c.name)
			}
		} else if resp.StatusCode != 403 || after != before {
			t.Errorf("%s: status %d, keywords %d -> %d; want 403 and no change", c.name, resp.StatusCode, before, after)
		}
		if after > before { // clean up so the next case can add it again
			ks, _ := e.store.ListKeywords()
			_ = e.store.DeleteKeyword(ks[len(ks)-1].ID)
		}
	}
	for _, path := range []string{"/settings", "/findings/bulk", "/sources/rssfeeds/toggle", "/correlation", "/keywords/1/delete"} {
		if resp, _ := e.do(t, "POST", path, url.Values{}, "Origin", "https://evil.example"); resp.StatusCode != 403 {
			t.Errorf("cross-site POST %s = %d, want 403", path, resp.StatusCode)
		}
	}
}

// SEC-3: the 10th wrong password locks the client out; it unlocks later and a
// correct password then works.
func TestLoginThrottle(t *testing.T) {
	e := newTestEnv(t, func(c *config.Config) { c.BasicAuthUser, c.BasicAuthPass = "admin", "right" })
	clock := time.Now()
	e.srv.limiter.now = func() time.Time { return clock }
	get := func(pass string) int { return e.doAuth(t, "admin", pass) }
	for i := 1; i <= maxFails; i++ {
		if s := get("wrong" + strconv.Itoa(i)); s != 401 {
			t.Fatalf("failure %d: status %d, want 401", i, s)
		}
	}
	if s := get("right"); s != 429 {
		t.Fatalf("after %d failures even the right password got %d, want 429 (locked)", maxFails, s)
	}
	clock = clock.Add(lockBase + time.Second)
	if s := get("right"); s != 200 {
		t.Fatalf("after the lock expired: status %d, want 200", s)
	}
	if s := get("wrong-again"); s != 401 {
		t.Fatalf("success should reset the counter; got %d", s)
	}
}

// SET-1: a partial save leaves every field it didn't send untouched.
func TestPartialSettingsSaveKeepsOtherFields(t *testing.T) {
	e := newTestEnv(t, nil)
	if err := e.store.PutSetting("SMTP_HOST", "mail.example"); err != nil {
		t.Fatal(err)
	}
	if err := e.store.PutSetting("ENABLE_AHMIA", "true"); err != nil {
		t.Fatal(err)
	}
	if resp, body := e.do(t, "POST", "/settings", url.Values{"LOG_LEVEL": {"debug"}}); resp.StatusCode != 200 {
		t.Fatalf("save: %d %.200s", resp.StatusCode, body)
	}
	all, _ := e.store.AllSettings()
	if all["LOG_LEVEL"] != "debug" || all["SMTP_HOST"] != "mail.example" || all["ENABLE_AHMIA"] != "true" {
		t.Fatalf("after partial save: %v; want LOG_LEVEL=debug and SMTP_HOST, ENABLE_AHMIA untouched", all)
	}
	// The form's hidden "false" then the checkbox: unchecked stays false.
	e.do(t, "POST", "/settings", url.Values{"ENABLE_AHMIA": {"false"}})
	if all, _ = e.store.AllSettings(); all["ENABLE_AHMIA"] != "false" {
		t.Fatalf("unchecked bool saved as %q", all["ENABLE_AHMIA"])
	}
	// Checked is the default (on), so the override goes and the default applies.
	e.do(t, "POST", "/settings", url.Values{"ENABLE_AHMIA": {"false", "true"}})
	if all, _ = e.store.AllSettings(); all["ENABLE_AHMIA"] != "" {
		t.Fatalf("checking a default-on bool stored %q; want no override", all["ENABLE_AHMIA"])
	}
}

// SEC-2: the banner shows only when listening beyond loopback without auth.
func TestInsecureBanner(t *testing.T) {
	open := newTestEnv(t, func(c *config.Config) { c.ListenAddr = ":8080" })
	if _, body := open.do(t, "GET", "/", nil); !strings.Contains(body, "insecure-banner") {
		t.Error("no banner on :8080 without auth")
	}
	local := newTestEnv(t, nil)
	if _, body := local.do(t, "GET", "/", nil); strings.Contains(body, "insecure-banner") {
		t.Error("banner shown on the loopback default")
	}
}

// KW-1, KW-2: the form refuses keywords that could never match or would
// match everything, and says why.
func TestKeywordValidation(t *testing.T) {
	e := newTestEnv(t, nil)
	for _, c := range []struct{ value, kind, msg string }{
		{"([a-z", "regex", "invalid regular expression"},
		{"x*", "regex", "matches empty text"},
		{"a", "literal", "at least 2 characters"},
	} {
		before := keywordCount(t, e)
		_, body := e.do(t, "POST", "/keywords", url.Values{"value": {c.value}, "kind": {c.kind}, "severity": {"warn"}})
		if keywordCount(t, e) != before || !strings.Contains(body, c.msg) {
			t.Errorf("%s %q: stored=%v body=%.120q; want rejected with %q", c.kind, c.value, keywordCount(t, e) != before, body, c.msg)
		}
	}
	if resp, _ := e.do(t, "POST", "/keywords", url.Values{"value": {"CPAY-[0-9]{4}"}, "kind": {"regex"}, "severity": {"warn"}}); resp.Header.Get("HX-Redirect") != "/keywords" {
		t.Error("a valid regex was not accepted")
	}
	// The toggle re-renders the row; it must still render with the view model.
	ks, _ := e.store.ListKeywords()
	if resp, body := e.do(t, "POST", "/keywords/"+strconv.FormatInt(ks[0].ID, 10)+"/toggle", url.Values{}); resp.StatusCode != 200 || !strings.Contains(body, "keyword-") {
		t.Errorf("toggle: %d %.120s", resp.StatusCode, body)
	}
}

func TestSecretClearAndAddressValidation(t *testing.T) {
	t.Setenv("SMTP_PASS", "from-dot-env") // .env sets it, so Clear must hide it
	e := newTestEnv(t, nil)
	e.store.PutSetting("WEBHOOK_SECRET", "s3cret-value")
	e.store.PutSetting("SMTP_PASS", "mail-pass")

	// Blank keeps, Clear empties, and only the ticked secret is touched.
	e.do(t, "POST", "/settings", url.Values{"WEBHOOK_SECRET": {""}, "SMTP_PASS": {""}, "SMTP_PASS__clear": {"1"}})
	all, _ := e.store.AllSettings()
	if all["WEBHOOK_SECRET"] != "s3cret-value" || all["SMTP_PASS"] != "" {
		t.Fatalf("after save: WEBHOOK_SECRET=%q SMTP_PASS=%q", all["WEBHOOK_SECRET"], all["SMTP_PASS"])
	}
	if _, ok := all["SMTP_PASS"]; !ok {
		t.Fatal("a cleared secret must be stored empty, so a .env value cannot come back")
	}

	for field, bad := range map[string]string{
		"WEBHOOK_URL": "hooks.example.com/otc",
		"SMTP_TO":     "soc@example.com, not an address",
		"SMTP_FROM":   "nobody",
	} {
		_, body := e.do(t, "POST", "/settings", url.Values{field: {bad}})
		if !strings.Contains(body, field+":") {
			t.Errorf("%s=%q was accepted", field, bad)
		}
		if all, _ := e.store.AllSettings(); all[field] == bad {
			t.Errorf("%s=%q was stored", field, bad)
		}
	}
	e.do(t, "POST", "/settings", url.Values{"WEBHOOK_URL": {"https://hooks.example.com/otc"}, "SMTP_TO": {"soc@example.com, Ana <ana@example.com>"}})
	if all, _ := e.store.AllSettings(); all["WEBHOOK_URL"] != "https://hooks.example.com/otc" || !strings.Contains(all["SMTP_TO"], "ana@example.com") {
		t.Fatalf("valid values rejected: %v", all)
	}
}

type proxyDownSched struct{ fakeSched }

func (proxyDownSched) ProxyProblems() []string {
	return []string{"The Tor proxy at 127.0.0.1:9050 is not answering, so Telegram and dark-web crawling is stopped."}
}

func TestProxyDownBanner(t *testing.T) {
	e := newTestEnv(t, nil)
	if _, body := e.do(t, "GET", "/", nil); strings.Contains(body, "Collection stopped") {
		t.Fatal("banner shown with no proxy problem")
	}
	e.srv.sched = proxyDownSched{}
	_, body := e.do(t, "GET", "/sources", nil)
	if !strings.Contains(body, "Collection stopped.</strong> The Tor proxy at 127.0.0.1:9050 is not answering") {
		t.Error("no banner while the Tor proxy is down")
	}
}
