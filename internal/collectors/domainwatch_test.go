package collectors

import (
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeDNS serves DoH JSON from a mutable record table; names not in it are
// NXDOMAIN. Keys are "name/TYPE".
type fakeDNS struct {
	mu   sync.Mutex
	recs map[string][]string
}

func (f *fakeDNS) set(key string, vals ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.recs[key] = vals
}

func (f *fakeDNS) handler(w http.ResponseWriter, r *http.Request) {
	name, typ := r.URL.Query().Get("name"), r.URL.Query().Get("type")
	code := map[string]int{"A": 1, "AAAA": 28, "MX": 15, "TXT": 16, "CNAME": 5, "NS": 2}[typ]
	f.mu.Lock()
	vals, ok := f.recs[name+"/"+typ]
	exists := ok
	for k := range f.recs {
		exists = exists || strings.HasPrefix(k, name+"/")
	}
	f.mu.Unlock()
	if !exists {
		fmt.Fprint(w, `{"Status":3}`)
		return
	}
	var ans []string
	for _, v := range vals {
		if typ == "TXT" {
			v = fmt.Sprintf(`\"%s\"`, v)
		}
		ans = append(ans, fmt.Sprintf(`{"type":%d,"data":"%s"}`, code, v))
	}
	fmt.Fprintf(w, `{"Status":0,"Answer":[%s]}`, strings.Join(ans, ","))
}

func TestDomainWatch(t *testing.T) {
	dns := &fakeDNS{recs: map[string][]string{
		"acme.com/NS":         {"ns1.registrar.example.", "ns2.registrar.example."},
		"acme.com/MX":         {"10 mx.acme.com."},
		"acme.com/A":          {"192.0.2.10"},
		"acme.com/TXT":        {"v=spf1 include:_spf.mail.example -all"},
		"_dmarc.acme.com/TXT": {"v=DMARC1; p=none; rua=mailto:d@acme.com"},
		// dangling: points at a name that no longer exists
		"old-campaign.acme.com/CNAME": {"acme-campaign.oldhost.example."},
		// unclaimed S3 bucket: target resolves, page says NoSuchBucket
		"files.acme.com/CNAME":          {"acme-files.s3.amazonaws.com."},
		"acme-files.s3.amazonaws.com/A": {"198.51.100.5"},
		"www.acme.com/CNAME":            {"acme.com."}, // in-zone: fine
		"shop.acme.com/CNAME":           {"shops.example-cdn.net."},
		"shops.example-cdn.net/A":       {"198.51.100.9"},
	}}
	expires := time.Now().Add(12 * 24 * time.Hour).UTC().Format(time.RFC3339)
	client := clientFor(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("X-Host") {
		case "rdap.test":
			fmt.Fprintf(w, `{"events":[{"eventAction":"expiration","eventDate":%q}]}`, expires)
		case "files.acme.com":
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `<Error><Code>NoSuchBucket</Code></Error>`)
		default:
			dns.handler(w, r)
		}
	}))
	dw := &DomainWatch{resolver: "doh", dohURL: "https://doh.test/dns-query", rdapURL: "https://rdap.test",
		workers: 4, maxSubs: 50, commonSubs: []string{"www", "shop", "files"}}
	in := testInput(client, kw("acme.com", "warn"))
	in.Shared = NewMemState()
	setStateStrings(in.Shared, "hosts:acme.com", []string{"old-campaign.acme.com"})

	res, err := dw.Run(t.Context(), in)
	if err != nil || res.Warning != "" {
		t.Fatalf("err=%v warning=%q", err, res.Warning)
	}
	want := map[string]string{
		"old-campaign.acme.com points to acme-campaign.oldhost.example, but its CNAME target acme-campaign.oldhost.example does not exist": "critical",
		"files.acme.com points to acme-files.s3.amazonaws.com, but its CNAME target acme-files.s3.amazonaws.com is an unclaimed Amazon S3": "critical",
		"The registration of acme.com expires on": "warn",
		"has a DMARC policy of p=none":            "info",
	}
	for text, sev := range want {
		found := false
		for _, f := range res.Findings {
			if strings.Contains(f.Excerpt, text) {
				found = true
				if f.Severity != sev {
					t.Errorf("%q: severity %s, want %s", text, f.Severity, sev)
				}
			}
		}
		if !found {
			t.Errorf("no finding containing %q", text)
		}
	}
	for _, f := range res.Findings {
		if strings.Contains(f.Excerpt, "changed from") {
			t.Errorf("the first run is a baseline, got change finding %q", f.Excerpt)
		}
		if strings.Contains(f.Excerpt, "shop.acme.com") || strings.Contains(f.Excerpt, "www.acme.com") {
			t.Errorf("a healthy CNAME was flagged: %q", f.Excerpt)
		}
	}

	// An attacker who got into the registrar account moves mail.
	dns.set("acme.com/MX", "10 mx.attacker.example.")
	res, err = dw.Run(t.Context(), in)
	if err != nil {
		t.Fatal(err)
	}
	var mx []string
	for _, f := range res.Findings {
		if strings.Contains(f.Excerpt, "changed from") {
			mx = append(mx, f.Severity+": "+f.Excerpt)
		}
	}
	if len(mx) != 1 || !strings.HasPrefix(mx[0], "critical: The mail servers (MX) of acme.com changed from mx.acme.com to mx.attacker.example.") {
		t.Fatalf("change findings = %v", mx)
	}
}

func TestMailAuthFindings(t *testing.T) {
	d := watchedDomain{Keyword: kw("acme.com", "warn"), Domain: "acme.com"}
	cases := map[string]struct {
		spf, dmarc string
		want       []string
	}{
		"strict":     {"v=spf1 -all", "v=DMARC1; p=reject", nil},
		"none":       {"", "", []string{"info:has no SPF", "info:has no DMARC"}},
		"permissive": {"v=spf1 +all", "v=DMARC1; p=quarantine", []string{"warn:+all"}},
	}
	for name, c := range cases {
		fs := mailAuthFindings(d, dnsSnapshot{SPF: c.spf, DMARC: c.dmarc})
		if len(fs) != len(c.want) {
			t.Errorf("%s: %d findings, want %d", name, len(fs), len(c.want))
			continue
		}
		for i, w := range c.want {
			sev, text, _ := strings.Cut(w, ":")
			if fs[i].Severity != sev || !strings.Contains(fs[i].Excerpt, text) {
				t.Errorf("%s: finding %d = %s %q, want %s %q", name, i, fs[i].Severity, fs[i].Excerpt, sev, text)
			}
		}
	}
}

func TestDomainWatchMissingDomain(t *testing.T) {
	dns := &fakeDNS{recs: map[string][]string{"acme.com/NS": {"ns1.example."}}}
	client := clientFor(t, http.HandlerFunc(dns.handler))
	dw := &DomainWatch{resolver: "doh", dohURL: "https://doh.test/dns-query", workers: 2, maxSubs: 5}
	res, err := dw.Run(t.Context(), testInput(client, kw("acme.com", "warn"), kw("acme-gone.com", "warn")))
	if err != nil || res.Warning != "" {
		t.Fatalf("err=%v warning=%q; a vanished domain is a finding, not a failure", err, res.Warning)
	}
	found := false
	for _, f := range res.Findings {
		found = found || (strings.Contains(f.Excerpt, "acme-gone.com does not exist in DNS") && f.Severity == "warn")
	}
	if !found {
		t.Fatalf("findings = %+v", res.Findings)
	}
}
