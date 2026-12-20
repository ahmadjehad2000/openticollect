package collectors

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// dohServer answers DoH JSON: names in live resolve, "timeout" names fail
// with a server error, everything else is NXDOMAIN. It counts A lookups.
func dohServer(t *testing.T, live map[string]bool) (*http.Client, func() map[string]int) {
	var mu sync.Mutex
	asked := map[string]int{}
	client := clientFor(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name, typ := r.URL.Query().Get("name"), r.URL.Query().Get("type")
		if typ == "A" {
			mu.Lock()
			asked[name]++
			mu.Unlock()
		}
		switch {
		case strings.HasPrefix(name, "timeout"):
			w.WriteHeader(http.StatusBadGateway)
		case live[name] && typ == "A":
			fmt.Fprint(w, `{"Status":0,"Answer":[{"type":1,"data":"203.0.113.7"}]}`)
		case live[name]:
			fmt.Fprint(w, `{"Status":0}`)
		default:
			fmt.Fprint(w, `{"Status":3}`)
		}
	}))
	return client, func() map[string]int {
		mu.Lock()
		defer mu.Unlock()
		out := map[string]int{}
		for k, v := range asked {
			out[k] = v
		}
		return out
	}
}

func TestLookalikeSkipsKnownAbsentCandidates(t *testing.T) {
	client, asked := dohServer(t, map[string]bool{"acme-login.com": true})
	l := &Lookalike{max: 50, resolver: "doh", dohURL: "https://doh.test/dns-query", workers: 8}
	in := testInput(client, kw("acme.com", "warn"))

	res, err := l.Run(t.Context(), in)
	if err != nil {
		t.Fatal(err)
	}
	if f := findingFor(res.Findings, "acme.com"); f == nil || !strings.Contains(f.Excerpt, "acme-login.com") {
		t.Fatalf("registered lookalike not reported: %+v", res.Findings)
	}
	first := asked()
	if res.ItemsFetched != 50 || len(first) != 50 {
		t.Fatalf("first run checked %d (asked %d), want all 50", res.ItemsFetched, len(first))
	}

	res, err = l.Run(t.Context(), in)
	if err != nil {
		t.Fatal(err)
	}
	second := asked()
	if res.ItemsFetched != 1 || second["acme-login.com"] != 2 {
		t.Fatalf("second run checked %d candidates; only the registered one should be re-resolved (asked %v)",
			res.ItemsFetched, second["acme-login.com"])
	}
	if len(res.Findings) != 1 {
		t.Fatalf("second run findings = %d", len(res.Findings))
	}
}

func TestAbsentCacheExpiresAndIgnoresFailures(t *testing.T) {
	st := NewMemState()
	now := time.Now()
	c := loadAbsent(st, "acme.com")
	c.save(nil, []string{"acme-pay.com", "acmee.com"}, now.Add(-8*24*time.Hour))
	c = loadAbsent(st, "acme.com")
	c.save(nil, []string{"acme-pay.com"}, now)
	c = loadAbsent(st, "acme.com")
	due := c.due([]string{"acme-pay.com", "acmee.com", "acne.com"}, now)
	if strings.Join(due, ",") != "acmee.com,acne.com" {
		t.Fatalf("due = %v; a week-old absence must be rechecked, a fresh one skipped", due)
	}
	if definitelyAbsent(errors.New("context deadline exceeded")) {
		t.Fatal("a timeout must never be cached as absent")
	}
	if !definitelyAbsent(errNXDomain) || !definitelyAbsent(nil) {
		t.Fatal("NXDOMAIN and empty answers are absent")
	}
}

func TestPermutationsRiskOrder(t *testing.T) {
	d := watchedDomains(testInput(nil, kw("acme.com", "warn")).Keywords)[0]
	got := permutations(d, nil, 12)
	if got[0] != "acme-login.com" || got[1] != "login-acme.com" {
		t.Fatalf("phishing-word candidates must come first, got %v", got[:4])
	}
	for _, c := range got {
		if c == "acmw.com" { // keyboard slip: lowest tier
			t.Fatalf("a keyboard slip survived a tight cap: %v", got)
		}
	}
}

func TestLookalikeEnrichment(t *testing.T) {
	created := time.Now().Add(-5 * 24 * time.Hour).UTC().Format(time.RFC3339)
	var rdapCalls int
	client := clientFor(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Host") == "rdap.test" {
			rdapCalls++
			fmt.Fprintf(w, `{"events":[{"eventAction":"registration","eventDate":%q},
				{"eventAction":"expiration","eventDate":"2027-12-01T00:00:00Z"}],
				"entities":[{"roles":["registrar"],"vcardArray":["vcard",[["version",{},"text","4.0"],["fn",{},"text","Cheap Names LLC"]]]}]}`, created)
			return
		}
		name, typ := r.URL.Query().Get("name"), r.URL.Query().Get("type")
		switch {
		case name == "acme-login.com" && typ == "A":
			fmt.Fprint(w, `{"Status":0,"Answer":[{"type":1,"data":"203.0.113.7"}]}`)
		case name == "acme-login.com" && typ == "MX":
			fmt.Fprint(w, `{"Status":0,"Answer":[{"type":15,"data":"10 mx.acme-login.com."}]}`)
		case name == "7.113.0.203.origin.asn.cymru.com":
			fmt.Fprint(w, `{"Status":0,"Answer":[{"type":16,"data":"\"64500 | 203.0.113.0/24 | ZZ | test | 2020-01-01\""}]}`)
		case name == "AS64500.asn.cymru.com":
			fmt.Fprint(w, `{"Status":0,"Answer":[{"type":16,"data":"\"64500 | ZZ | test | 2020-01-01 | BULLETPROOF-NET, ZZ\""}]}`)
		case typ == "A":
			fmt.Fprint(w, `{"Status":3}`)
		default:
			fmt.Fprint(w, `{"Status":0}`)
		}
	}))
	l := &Lookalike{max: 10, resolver: "doh", dohURL: "https://doh.test/dns-query", workers: 4,
		rdapURL: "https://rdap.test", enrichMax: 5}
	in := testInput(client, kw("acme.com", "warn"))
	res, err := l.Run(t.Context(), in)
	if err != nil || len(res.Findings) != 1 {
		t.Fatalf("err=%v findings=%+v", err, res.Findings)
	}
	f := res.Findings[0]
	if f.Severity != "critical" {
		t.Errorf("a 5-day-old lookalike with mail servers must be raised from warn to critical, got %s", f.Severity)
	}
	for _, want := range []string{"Newly registered.", "(5 days ago) via Cheap Names LLC", "hosted on AS64500 BULLETPROOF-NET, ZZ"} {
		if !strings.Contains(f.Excerpt, want) {
			t.Errorf("excerpt %q lacks %q", f.Excerpt, want)
		}
	}
	if !strings.Contains(f.Raw, `"newly_registered":true`) {
		t.Errorf("raw = %s", f.Raw)
	}
	l.Run(t.Context(), in)
	if rdapCalls != 1 {
		t.Errorf("registration data must be cached, RDAP called %d times", rdapCalls)
	}
}
