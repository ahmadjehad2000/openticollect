// Package matcher scans text for watchlist keyword hits. Regex keywords are
// compiled once at construction; literals match after Unicode folding (case,
// full-width forms, and common Cyrillic/Greek homoglyphs).
package matcher

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"openticollect/internal/models"
)

const maxExcerpt = 2048

// Hit is a single keyword match within a piece of text.
type Hit struct {
	Keyword models.Keyword
	Index   int // byte offset of the match in the scanned text
}

type Matcher struct {
	literals []foldedLiteral
	regexes  []compiledRegex
}

// foldedLiteral pairs a keyword with its folded, lowercased form.
type foldedLiteral struct {
	keyword models.Keyword
	folded  string
	exclude []string // normalized terms that cancel a hit
}

type compiledRegex struct {
	keyword models.Keyword
	re      *regexp.Regexp
	exclude []string
}

// excludeTerms normalizes a keyword's exclusions the same way as text.
func excludeTerms(k models.Keyword) []string {
	var out []string
	for _, t := range k.Exclude {
		if n := normalizeKeyword(t); n != "" {
			out = append(out, n)
		}
	}
	return out
}

// excluded reports whether normalized text contains any exclusion term.
func excluded(normalized string, terms []string) bool {
	for _, t := range terms {
		if strings.Contains(normalized, t) {
			return true
		}
	}
	return false
}

// New builds a Matcher. Disabled keywords and regexes that fail to compile are
// dropped; the Keywords page refuses invalid regexes up front (Validate).
func New(keywords []models.Keyword) *Matcher {
	m := &Matcher{}
	for _, k := range keywords {
		if !k.Enabled {
			continue
		}
		switch k.Kind {
		case "regex":
			re, err := compileRegex(k.Value)
			if err != nil {
				continue
			}
			m.regexes = append(m.regexes, compiledRegex{keyword: k, re: re, exclude: excludeTerms(k)})
		default: // "literal"
			m.literals = append(m.literals, foldedLiteral{
				keyword: k, folded: normalizeKeyword(k.Value), exclude: excludeTerms(k),
			})
		}
	}
	return m
}

// Match returns every keyword hit in text. Text is normalized first (see
// normalize): defanged indicators, whitespace runs, accents, case, full-width
// forms and homoglyphs no longer hide a match. Literal keywords then match
// whole words only, so "acme" never hits "acmecorp" and "book" never hits
// "facebook". Regex keywords run case-insensitively over the same normalized
// text. A keyword's exclusion terms anywhere in the text cancel its hit
// ("acme" unless "acme brick"). Hit.Index is a byte offset in the original text.
func (m *Matcher) Match(text string) []Hit {
	var hits []Hit
	normalized, offsets := normalize(text)
	for _, lk := range m.literals {
		if lk.folded == "" {
			continue
		}
		if idx := indexWholeWord(normalized, lk.folded); idx >= 0 && !excluded(normalized, lk.exclude) {
			hits = append(hits, Hit{Keyword: lk.keyword, Index: offsets[idx]})
		}
	}
	for _, cr := range m.regexes {
		if loc := cr.re.FindStringIndex(normalized); loc != nil && !excluded(normalized, cr.exclude) {
			hits = append(hits, Hit{Keyword: cr.keyword, Index: offsets[loc[0]]})
		}
	}
	return hits
}

// compileRegex compiles a regex keyword case-insensitively. A pattern that
// sets its own flags ("(?s)...") keeps them, with i added.
func compileRegex(pattern string) (*regexp.Regexp, error) {
	return regexp.Compile("(?i)" + pattern)
}

// MinLiteralLen is the shortest literal keyword accepted. Single characters
// match common words everywhere; two is allowed for brands like HP or 3M.
const MinLiteralLen = 2

// Validate checks a keyword before it is saved: literals need MinLiteralLen
// characters, and a regex must compile and must not match empty text.
func Validate(value, kind string) error {
	value = strings.TrimSpace(value)
	switch kind {
	case "regex":
		re, err := compileRegex(value)
		if err != nil {
			// Report the error against the pattern as typed, without the
			// (?i) prefix compileRegex adds.
			if _, perr := regexp.Compile(value); perr != nil {
				err = perr
			}
			return fmt.Errorf("invalid regular expression: %s", strings.TrimPrefix(err.Error(), "error parsing regexp: "))
		}
		if re.MatchString("") {
			return fmt.Errorf("regular expression matches empty text, so it would match everything")
		}
	default:
		if utf8.RuneCountInString(strings.ReplaceAll(normalizeKeyword(value), " ", "")) < MinLiteralLen {
			return fmt.Errorf("keywords need at least %d characters; a single character matches common words everywhere", MinLiteralLen)
		}
	}
	return nil
}

// Excerpt returns a context window around a match, capped at maxExcerpt bytes.
func Excerpt(text string, at, length int) string {
	pad := (maxExcerpt - length) / 2
	if pad < 0 {
		pad = 0
	}
	start := at - pad
	if start < 0 {
		start = 0
	}
	end := at + length + pad
	if end > len(text) {
		end = len(text)
	}
	// Never cut a multi-byte character in half.
	for start > 0 && !utf8.RuneStart(text[start]) {
		start--
	}
	for end < len(text) && !utf8.RuneStart(text[end]) {
		end++
	}
	ex := tidyExcerpt(text[start:end])
	if len(ex) > maxExcerpt {
		cut := maxExcerpt
		for cut > 0 && !utf8.RuneStart(ex[cut]) {
			cut--
		}
		ex = ex[:cut]
	}
	return ex
}

var (
	spaceRun = regexp.MustCompile(`[ \t\f\v\r]{2,}`)
	blankRun = regexp.MustCompile(`\n[ \t\f\v\r]*(?:\n[ \t\f\v\r]*)+`)
)

// tidyExcerpt removes layout whitespace from an excerpt while keeping single
// line breaks, which stealer logs and combo lists rely on. A window of a web
// page could otherwise be blank lines only, and show as an empty excerpt.
func tidyExcerpt(s string) string {
	s = blankRun.ReplaceAllString(s, "\n")
	s = spaceRun.ReplaceAllString(s, " ")
	return strings.TrimSpace(s)
}

// indexWholeWord returns the byte offset of the first whole-word occurrence of
// sub within s, or -1 when there is none. An occurrence is a whole word when
// the runes immediately before and after it are not alphanumeric (the start
// and end of the string also count as boundaries). This keeps a literal
// keyword from matching as a fragment of a larger word.
//
// Non-alphanumeric characters inside sub itself (e.g. the dot in "acme.com")
// are matched literally — only the two edges of the occurrence are checked.
func indexWholeWord(s, sub string) int {
	if sub == "" {
		return -1
	}
	for from := 0; from <= len(s)-len(sub); {
		i := strings.Index(s[from:], sub)
		if i < 0 {
			return -1
		}
		at := from + i
		if !wordRuneBefore(s, at) && !wordRuneAfter(s, at+len(sub)) {
			return at
		}
		from = at + 1
	}
	return -1
}

// wordRuneBefore reports whether the rune ending just before byte offset at is
// alphanumeric. A string-start (at <= 0) is treated as a boundary (false).
func wordRuneBefore(s string, at int) bool {
	if at <= 0 {
		return false
	}
	r, _ := utf8.DecodeLastRuneInString(s[:at])
	return isWordRune(r)
}

// wordRuneAfter reports whether the rune starting at byte offset end is
// alphanumeric. A string-end (end >= len) is treated as a boundary (false).
func wordRuneAfter(s string, end int) bool {
	if end >= len(s) {
		return false
	}
	r, _ := utf8.DecodeRuneInString(s[end:])
	return isWordRune(r)
}

// isWordRune reports whether r is a letter or digit — the character class that
// defines a "word" for whole-word matching.
func isWordRune(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r)
}

// confusables maps common Cyrillic/Greek homoglyphs to their Latin look-alike.
// Keys are lowercase; foldRune lowercases before lookup.
var confusables = map[rune]rune{
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c',
	'х': 'x', 'у': 'y', 'і': 'i', 'ј': 'j', 'ѕ': 's',
	'һ': 'h', 'ԁ': 'd', 'ԛ': 'q', 'ɡ': 'g',
	'α': 'a', 'ο': 'o', 'ρ': 'p', 'ε': 'e', 'ν': 'v',
	'τ': 't', 'κ': 'k', 'ι': 'i', 'υ': 'u', 'χ': 'x',
}
