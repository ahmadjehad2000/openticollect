package collectors

import (
	"strings"
	"testing"

	"openticollect/internal/models"
)

func TestWatchedDomainsAndBrandTerms(t *testing.T) {
	kws := []models.Keyword{
		kw("acme.com", "warn"), kw("www.acme.com", "warn"), kw("shop.example.co.uk", "warn"),
		kw("acme corp", "warn"), kw("Globex", "warn"), kw("ab", "warn"), kw("acme.local", "warn"),
		{Value: `acme\d+`, Kind: "regex", Severity: "warn", Enabled: true},
	}
	ds := watchedDomains(kws)
	var got []string
	for _, d := range ds {
		got = append(got, d.Domain+"|"+d.Label+"|"+d.Suffix)
	}
	want := "acme.com|acme|com,example.co.uk|example|co.uk"
	if strings.Join(got, ",") != want {
		t.Fatalf("watchedDomains = %v, want %s", got, want)
	}
	var terms []string
	for _, b := range brandTerms(kws) {
		terms = append(terms, b.Term)
	}
	if strings.Join(terms, ",") != "acme,example,globex" {
		t.Fatalf("brandTerms = %v", terms)
	}
	if !ownedBy("login.acme.com", ds) || ownedBy("acme-login.com", ds) {
		t.Fatal("ownedBy misclassified")
	}
}

func TestPermutations(t *testing.T) {
	d := watchedDomains([]models.Keyword{kw("acme.com", "warn")})[0]
	p := permutations(d, []string{"com", "net"}, 5000)
	set := map[string]bool{}
	for _, c := range p {
		set[c] = true
		if c == "acme.com" {
			t.Fatal("original domain must not be a candidate")
		}
		if strings.HasPrefix(c, "-") || strings.Contains(c, "-.") {
			t.Fatalf("invalid candidate %q", c)
		}
	}
	for _, want := range []string{
		"acne.com",       // keyboard slip m->n
		"acrne.com",      // homoglyph m->rn
		"amce.com",       // transposition
		"acmme.com",      // repetition
		"ame.com",        // omission
		"acme-login.com", // phishing affix
		"secureacme.com", // phishing affix
		"acme.net",       // TLD swap
		"a-cme.com",      // hyphenation
	} {
		if !set[want] {
			t.Errorf("missing candidate %s", want)
		}
	}
	if capped := permutations(d, []string{"com"}, 25); len(capped) != 25 {
		t.Fatalf("cap not honored: %d", len(capped))
	}
}

func TestUsableMX(t *testing.T) {
	got := usableMX([]string{"localhost", "127.0.0.1", "0.0.0.0", "mx.evil.com.", ""})
	if len(got) != 1 || got[0] != "mx.evil.com" {
		t.Fatalf("usableMX = %v", got)
	}
}
