package collectors

import (
	"strings"
	"testing"
	"time"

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

func TestAssetsJoinDomainMonitoring(t *testing.T) {
	in := testInput(nil, kw("acme.com", "critical"), kw("Acme Corp", "warn"))
	in.Assets = []models.Asset{
		{Domain: "acme.com", Kind: "owned"},     // duplicate of a keyword: the keyword wins
		{Domain: "acme-shop.de", Kind: "owned"}, // protected without being a keyword
		{Domain: "acme-login.com", Kind: "defensive"},
	}
	prot := protectedDomains(in)
	if len(prot) != 2 || prot[0].Domain != "acme.com" || prot[0].Keyword.Severity != "critical" ||
		prot[1].Domain != "acme-shop.de" {
		t.Fatalf("protected = %+v", prot)
	}
	known := knownDomains(in)
	if !ownedBy("www.acme-login.com", known) || ownedBy("www.acme-login.com", prot) {
		t.Fatal("a defensive registration must be known as ours but not protected")
	}
	cw := &CertWatch{}
	entries := []crtEntry{{ID: 1, NameValue: "acme-login.com", NotBefore: "2026-12-01T00:00:00"},
		{ID: 2, NameValue: "acme-shop.net", NotBefore: "2026-12-01T00:00:00"}}
	fs := cw.classify(brandTerm{Keyword: kw("acme.com", "warn"), Term: "acme"}, entries, known,
		time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC))
	if len(fs) != 1 || !strings.Contains(fs[0].Excerpt, "acme-shop.net") {
		t.Fatalf("certwatch must skip the defensive registration only: %+v", fs)
	}
	terms := brandTerms(domainKeywords(in))
	found := false
	for _, bt := range terms {
		found = found || bt.Term == "acme-shop"
	}
	if !found {
		t.Fatalf("owned asset label missing from brand terms: %+v", terms)
	}
}

func TestKeywordsForCollector(t *testing.T) {
	all := []models.Keyword{kw("acme.com", "warn"), {Value: "acme", Kind: "literal", Sources: []string{"pastes", "telegram"}}}
	if got := KeywordsFor(all, "pastes"); len(got) != 2 {
		t.Fatalf("pastes gets %d keywords, want 2", len(got))
	}
	if got := KeywordsFor(all, "lookalike"); len(got) != 1 || got[0].Value != "acme.com" {
		t.Fatalf("lookalike gets %+v, want only the unscoped keyword", got)
	}
}
