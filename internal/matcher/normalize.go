package matcher

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"

	"openticollect/internal/ioc"
)

// normalize prepares text for matching. In one pass it:
//   - refangs indicators ("acme[.]com" -> "acme.com", "hxxp" -> "http"),
//   - collapses every run of whitespace to one space ("Rocky  View\nCounty"),
//   - strips accents ("Zürich" -> "zurich"),
//   - lowercases, and folds full-width forms and Cyrillic/Greek homoglyphs.
//
// It also returns, for every byte of the result, the byte offset in s it came
// from, so a match found in the normalized text maps back to the original for
// excerpting.
func normalize(s string) (string, []int) {
	var b strings.Builder
	b.Grow(len(s))
	offsets := make([]int, 0, len(s))
	emit := func(str string, from int) {
		start := b.Len()
		b.WriteString(str)
		for j := start; j < b.Len(); j++ {
			offsets = append(offsets, from)
		}
	}
	for i := 0; i < len(s); {
		if d, ok := defangAt(s, i); ok {
			emit(strings.ToLower(d.To), i)
			i += len(d.From)
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if unicode.IsSpace(r) {
			if b.Len() == 0 || !strings.HasSuffix(b.String(), " ") {
				emit(" ", i)
			}
			i += size
			continue
		}
		emit(foldRune(r), i)
		i += size
	}
	return b.String(), offsets
}

// defangAt reports the defang token starting at s[i], if any.
func defangAt(s string, i int) (struct{ From, To string }, bool) {
	switch s[i] {
	case '[', '(', '{', 'h', 'H':
		for _, d := range ioc.Defangs {
			if strings.HasPrefix(s[i:], d.From) {
				return d, true
			}
		}
	}
	return struct{ From, To string }{}, false
}

// normalizeKeyword applies the same normalization to a keyword value.
func normalizeKeyword(s string) string {
	out, _ := normalize(strings.TrimSpace(s))
	return out
}

// foldRune lowercases one rune, strips its accents, collapses full-width
// ASCII forms, and maps known homoglyphs to their Latin look-alike.
func foldRune(r rune) string {
	r = unicode.ToLower(r)
	if r >= 0xFF01 && r <= 0xFF5E { // full-width '!'..'~'
		r -= 0xFEE0
	}
	if c, ok := confusables[r]; ok {
		return string(c)
	}
	if r < utf8.RuneSelf {
		return string(r)
	}
	var out []rune
	for _, d := range norm.NFD.String(string(r)) {
		if !unicode.Is(unicode.Mn, d) {
			out = append(out, d)
		}
	}
	return string(out)
}
