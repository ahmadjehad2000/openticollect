package matcher

import (
	"strings"
	"testing"
	"unicode/utf8"

	"openticollect/internal/models"
)

func kw(v, kind string) models.Keyword {
	return models.Keyword{ID: 1, Value: v, Kind: kind, Severity: "warn", Enabled: true}
}

func TestMatchSemantics(t *testing.T) {
	cases := []struct {
		kw, kind, text string
		want           bool
	}{
		// case and boundaries
		{"contoso.com", "literal", "creds for CONTOSO.COM leaked", true},
		{"contoso.com", "literal", "login at sso.contoso.com today", true},
		{"contoso.com", "literal", "notcontoso.com is different", false},
		{"Contoso", "literal", "ContosoPay merchant", false},
		{"Contoso", "literal", "contoso's breach", true},
		{"pay", "literal", "paypal account", false},
		{"contoso.com", "literal", "user@contoso.com:pass", true},
		// DET-3: defanged indicators
		{"contoso.com", "literal", "contoso[.]com defanged", true},
		{"contoso.com", "literal", "contoso(.)com defanged", true},
		{"contoso.com", "literal", "contoso{.}com defanged", true},
		{"contoso.com", "literal", "contoso[dot]com defanged", true},
		{"contoso.com", "literal", "hxxps://contoso[.]com/login", true},
		{"ops@contoso.com", "literal", "mail ops[@]contoso[.]com", true},
		// KW-3: whitespace and accents
		{"Rocky View County", "literal", "Rocky  View\nCounty data", true},
		{"Rocky View County", "literal", "Rocky\tView \r\n County", true},
		{"Zürich Bank", "literal", "Zurich Bank leak", true},
		{"Zurich Bank", "literal", "ZÜRICH BANK leak", true},
		{"Société Générale", "literal", "societe generale", true},
		// homoglyphs and full-width
		{"contoso.com", "literal", "сontoso.com (Cyrillic с)", true},
		{"contoso", "literal", "ｃｏｎｔｏｓｏ full-width", true},
		// KW-5: regex is case-insensitive and sees normalized text
		{"CPAY-[0-9]{4}", "regex", "cpay-1234 lowercase", true},
		{`contoso\.com`, "regex", "contoso[.]com", true},
		{"[A-Z]{2}-[0-9]+", "regex", "ab-77", true},
	}
	for _, c := range cases {
		hits := New([]models.Keyword{kw(c.kw, c.kind)}).Match(c.text)
		if got := len(hits) > 0; got != c.want {
			t.Errorf("%s %q in %q = %v, want %v", c.kind, c.kw, c.text, got, c.want)
		}
	}
}

func TestHitIndexPointsIntoOriginalText(t *testing.T) {
	text := "header «Zürich» then contoso[.]com later"
	hits := New([]models.Keyword{kw("contoso.com", "literal")}).Match(text)
	if len(hits) != 1 || !strings.HasPrefix(text[hits[0].Index:], "contoso[.]com") {
		t.Fatalf("hits %+v: index must point at the original defanged text", hits)
	}
	hits = New([]models.Keyword{kw("zurich", "literal")}).Match(text)
	if len(hits) != 1 || !strings.HasPrefix(text[hits[0].Index:], "Zürich") {
		t.Fatalf("hits %+v: index must point at the accented original", hits)
	}
}

func TestDisabledAndInvalidKeywordsDropped(t *testing.T) {
	off := kw("contoso", "literal")
	off.Enabled = false
	if len(New([]models.Keyword{off, kw("([a-z", "regex")}).Match("contoso ([a-z")) != 0 {
		t.Fatal("a disabled literal or an invalid regex matched")
	}
}

func TestValidate(t *testing.T) {
	for _, c := range []struct {
		v, kind string
		ok      bool
	}{
		{"acme.com", "literal", true},
		{"Rocky View County", "literal", true},
		{"HP", "literal", true},
		{"a", "literal", false},
		{" a ", "literal", false},
		{"   ", "literal", false},
		{"CPAY-[0-9]{4}", "regex", true},
		{"([a-z", "regex", false},
		{"x*", "regex", false},
		{"|", "regex", false},
	} {
		err := Validate(c.v, c.kind)
		if (err == nil) != c.ok {
			t.Errorf("Validate(%q, %s) = %v, want ok=%v", c.v, c.kind, err, c.ok)
		}
	}
}

func TestKeywordExclusions(t *testing.T) {
	m := New([]models.Keyword{{Value: "acme", Kind: "literal", Severity: "warn", Enabled: true,
		Exclude: []string{"Acme Brick", "anvil"}},
		{Value: `acme-?corp`, Kind: "regex", Severity: "warn", Enabled: true, Exclude: []string{"careers"}}})
	cases := map[string]int{
		"acme customer data for sale":               1,
		"ACME   brick company quarterly report":     0, // exclusion matches through case and spacing
		"acme anvils, wholesale":                    0,
		"acme-corp leak":                            2,
		"acme-corp careers page":                    1, // only the regex keyword is excluded
		"defanged acme[.]com mentioned beside acme": 1,
	}
	for text, want := range cases {
		if got := len(m.Match(text)); got != want {
			t.Errorf("%q: %d hits, want %d", text, got, want)
		}
	}
}

// A match deep in a page of layout whitespace still yields a readable
// excerpt that contains the keyword (findings 18 and 19 showed blank).
func TestExcerptSkipsLayoutWhitespace(t *testing.T) {
	text := strings.Repeat("\n\t\t    \n", 900) + "Contact sales at zaintech today" + strings.Repeat("\n \n", 900)
	m := New([]models.Keyword{{Value: "zaintech", Kind: "literal", Severity: "warn", Enabled: true}})
	hits := m.Match(text)
	if len(hits) != 1 {
		t.Fatalf("hits = %d", len(hits))
	}
	ex := Excerpt(text, hits[0].Index, len("zaintech"))
	if ex != "Contact sales at zaintech today" {
		t.Errorf("excerpt = %q", ex)
	}
}

func TestExcerptKeepsLinesAndRunes(t *testing.T) {
	text := "user1:pass1\nuser2@acme.com:pass2\n\n\n\nüñí"
	ex := Excerpt(text, strings.Index(text, "acme"), 4)
	if !strings.Contains(ex, "user1:pass1\nuser2@acme.com:pass2\nüñí") {
		t.Errorf("excerpt = %q", ex)
	}
	if !utf8.ValidString(Excerpt(strings.Repeat("ü", 3000)+"acme", 6000, 4)) {
		t.Error("excerpt cut a character in half")
	}
}
