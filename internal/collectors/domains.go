package collectors

import (
	"strings"
	"unicode"

	"golang.org/x/net/publicsuffix"
	"openticollect/internal/models"
)

// watchedDomain is a watchlist keyword that names a registrable domain the
// user owns, e.g. "acme.com" (label "acme", suffix "com").
type watchedDomain struct {
	Keyword models.Keyword
	Domain  string // registrable domain, lowercase: "acme.co.uk"
	Label   string // the part before the public suffix: "acme"
	Suffix  string // the public suffix: "co.uk"
}

// watchedDomains returns the enabled literal keywords that are registrable
// domains under an ICANN public suffix. "acme.com" and "www.acme.com" both
// yield acme.com; "acme" and "acme.local" yield nothing.
func watchedDomains(kws []models.Keyword) []watchedDomain {
	seen := map[string]bool{}
	var out []watchedDomain
	for _, k := range kws {
		if !k.Enabled || k.Kind != "literal" {
			continue
		}
		reg := registrable(k.Value)
		if reg == "" || seen[reg] {
			continue
		}
		suffix, icann := publicsuffix.PublicSuffix(reg)
		if !icann {
			continue
		}
		seen[reg] = true
		out = append(out, watchedDomain{
			Keyword: k,
			Domain:  reg,
			Label:   strings.TrimSuffix(reg, "."+suffix),
			Suffix:  suffix,
		})
	}
	return out
}

// domainKeywords is the watchlist plus one literal keyword per owned asset,
// so a domain listed under "Domains you own" drives the same monitoring as a
// domain keyword. Keywords come first, so their severity wins.
func domainKeywords(in Input) []models.Keyword {
	out := append([]models.Keyword(nil), in.Keywords...)
	for _, a := range in.Assets {
		if a.Kind == "owned" {
			out = append(out, models.Keyword{Value: a.Domain, Kind: "literal", Severity: "warn", Enabled: true})
		}
	}
	return out
}

// protectedDomains are the domains to defend: domain keywords and owned assets.
func protectedDomains(in Input) []watchedDomain { return watchedDomains(domainKeywords(in)) }

// knownDomains are every domain that is the user's: protected domains plus
// defensive registrations. Hosts under them are never reported as threats.
func knownDomains(in Input) []watchedDomain {
	out := protectedDomains(in)
	for _, a := range in.Assets {
		if a.Kind == "defensive" {
			out = append(out, watchedDomains([]models.Keyword{{Value: a.Domain, Kind: "literal", Enabled: true}})...)
		}
	}
	return out
}

// registrable returns the eTLD+1 of host ("login.acme.co.uk" -> "acme.co.uk"),
// or "" when host is not a plausible DNS name.
func registrable(host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	h = strings.TrimPrefix(h, "*.")
	h = strings.TrimSuffix(h, ".")
	if h == "" || !strings.Contains(h, ".") || strings.ContainsAny(h, " /:@") {
		return ""
	}
	for _, r := range h {
		if !(r == '.' || r == '-' || unicode.IsLetter(r) || unicode.IsDigit(r)) {
			return ""
		}
	}
	reg, err := publicsuffix.EffectiveTLDPlusOne(h)
	if err != nil {
		return ""
	}
	return reg
}

// brandTerm is a word whose appearance in a foreign domain name suggests
// impersonation: a watched domain's label, or a single-token brand keyword.
type brandTerm struct {
	Keyword models.Keyword
	Term    string // lowercase, e.g. "acme"
}

// brandTerms returns the terms worth hunting for inside other people's domain
// names. Short or multi-word terms are skipped: "ab" matches everything, and
// "acme corp" can never appear in a hostname.
func brandTerms(kws []models.Keyword) []brandTerm {
	seen := map[string]bool{}
	var out []brandTerm
	add := func(k models.Keyword, t string) {
		t = strings.ToLower(strings.TrimSpace(t))
		if len(t) < 4 || seen[t] {
			return
		}
		for _, r := range t {
			if !(r == '-' || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')) {
				return
			}
		}
		seen[t] = true
		out = append(out, brandTerm{Keyword: k, Term: t})
	}
	for _, d := range watchedDomains(kws) {
		add(d.Keyword, d.Label)
	}
	for _, k := range kws {
		if k.Enabled && k.Kind == "literal" && !strings.Contains(k.Value, ".") {
			add(k, k.Value)
		}
	}
	return out
}

// ownedBy reports whether host is one of the watched domains or a subdomain
// of one. Owned hosts are never reported as lookalikes.
func ownedBy(host string, owned []watchedDomain) bool {
	reg := registrable(host)
	for _, d := range owned {
		if reg == d.Domain {
			return true
		}
	}
	return false
}

// isKnownHost reports whether host sits under one of the user's domains.
func isKnownHost(host string, known []watchedDomain) bool {
	reg := registrable(host)
	if reg == "" {
		return false
	}
	for _, d := range known {
		if d.Domain == reg {
			return true
		}
	}
	return false
}

// namesake reports whether host is the keyword's own site: zaintech.com (or
// shop.zaintech.co.uk, zain-tech.com) for the keyword "zaintech", or a host
// under the domain keyword itself. Every page of such a site names the
// keyword, so a match there says nothing.
func namesake(host string, k models.Keyword) bool {
	if k.Kind != "literal" {
		return false
	}
	reg := registrable(host)
	if reg == "" {
		return false
	}
	if kr := registrable(k.Value); kr != "" && strings.Contains(k.Value, ".") {
		return kr == reg
	}
	squash := func(s string) string {
		return strings.NewReplacer(" ", "", "-", "", "_", "", ".", "").Replace(strings.ToLower(strings.TrimSpace(s)))
	}
	suffix, _ := publicsuffix.PublicSuffix(reg)
	return squash(strings.TrimSuffix(reg, "."+suffix)) == squash(k.Value)
}

// TargetKind says how collectors can use a keyword: "domain" for a
// registrable domain (acme.com), "brand" for a single word that can be hunted
// inside other people's domain names (acme), "text" for anything else
// (phrases, regexes, email addresses), which only text-matching sources use.
func TargetKind(k models.Keyword) string {
	k.Enabled = true
	if len(watchedDomains([]models.Keyword{k})) > 0 {
		return "domain"
	}
	if len(brandTerms([]models.Keyword{k})) > 0 {
		return "brand"
	}
	return "text"
}
