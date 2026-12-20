// Package ioc extracts structured indicators of compromise — IPs, domains,
// URLs, emails, file hashes, CVE IDs and cryptocurrency addresses — from the
// free text of a finding. It is pure: no I/O, no globals mutated.
package ioc

import (
	"net/netip"
	"regexp"
	"sort"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// Kind is an indicator category. Values are stable: they are persisted and
// emitted in the API and STIX export.
type Kind string

const (
	KindIPv4   Kind = "ipv4"
	KindIPv6   Kind = "ipv6"
	KindDomain Kind = "domain"
	KindURL    Kind = "url"
	KindEmail  Kind = "email"
	KindMD5    Kind = "md5"
	KindSHA1   Kind = "sha1"
	KindSHA256 Kind = "sha256"
	KindCVE    Kind = "cve"
	KindBTC    Kind = "btc"
	KindETH    Kind = "eth"
)

// Indicator is one extracted, normalized indicator.
type Indicator struct {
	Kind  Kind
	Value string
}

var (
	reURL    = regexp.MustCompile(`(?i)\bhttps?://[^\s"'<>)\]}]+`)
	reEmail  = regexp.MustCompile(`(?i)\b[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,24}\b`)
	reDomain = regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b`)
	reIPv4   = regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b`)
	reIPv6   = regexp.MustCompile(`(?i)\b(?:[a-f0-9]{1,4}:){3,7}[a-f0-9]{1,4}\b`)
	reMD5    = regexp.MustCompile(`(?i)\b[a-f0-9]{32}\b`)
	reSHA1   = regexp.MustCompile(`(?i)\b[a-f0-9]{40}\b`)
	reSHA256 = regexp.MustCompile(`(?i)\b[a-f0-9]{64}\b`)
	reCVE    = regexp.MustCompile(`(?i)\bCVE-\d{4}-\d{4,7}\b`)
	reETH    = regexp.MustCompile(`(?i)\b0x[a-f0-9]{40}\b`)
	reBTC    = regexp.MustCompile(`\b(?:bc1[ac-hj-np-z02-9]{11,71}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b`)
)

// fileExts are last labels that look like a domain TLD but are file names.
var fileExts = map[string]bool{
	"php": true, "html": true, "htm": true, "txt": true, "json": true,
	"xml": true, "css": true, "js": true, "png": true, "jpg": true,
	"jpeg": true, "gif": true, "svg": true, "exe": true, "zip": true,
	"pdf": true, "doc": true, "md": true, "csv": true, "go": true,
}

// Defangs lists the obfuscations threat-intel writers use for indicators and
// what each stands for. The matcher applies the same list, so a keyword like
// "acme.com" still matches "acme[.]com" in a forum post.
var Defangs = []struct{ From, To string }{
	{"hxxp", "http"}, {"hXXp", "http"}, {"HXXP", "HTTP"},
	{"[.]", "."}, {"(.)", "."}, {"{.}", "."}, {"[dot]", "."}, {"(dot)", "."},
	{"[:]", ":"}, {"[@]", "@"}, {"[at]", "@"}, {"(at)", "@"},
}

var refanger = func() *strings.Replacer {
	var pairs []string
	for _, d := range Defangs {
		pairs = append(pairs, d.From, d.To)
	}
	return strings.NewReplacer(pairs...)
}()

// Refang reverses common "defanging" so obfuscated indicators still extract.
func Refang(s string) string { return refanger.Replace(s) }

// Extract returns every distinct indicator found in text. Values are
// normalized (lowercased for hosts/hashes/cve; URLs keep their path case)
// and deduplicated. A nil slice is returned when nothing is found.
func Extract(text string) []Indicator {
	text = Refang(text)
	seen := map[string]bool{}
	var out []Indicator
	add := func(k Kind, v string) {
		key := string(k) + "\x00" + v
		if v == "" || seen[key] {
			return
		}
		seen[key] = true
		out = append(out, Indicator{Kind: k, Value: v})
	}

	urls := reURL.FindAllString(text, -1)
	for _, u := range urls {
		add(KindURL, strings.TrimRight(u, ".,;:!?\"')]}"))
	}
	for _, e := range reEmail.FindAllString(text, -1) {
		add(KindEmail, strings.ToLower(e))
	}
	for _, ip := range reIPv4.FindAllString(text, -1) {
		if publicIP(ip) {
			add(KindIPv4, ip)
		}
	}
	for _, ip := range reIPv6.FindAllString(text, -1) {
		if publicIP(ip) {
			add(KindIPv6, strings.ToLower(ip))
		}
	}
	for _, h := range reSHA256.FindAllString(text, -1) {
		add(KindSHA256, strings.ToLower(h))
	}
	for _, h := range reSHA1.FindAllString(text, -1) {
		add(KindSHA1, strings.ToLower(h))
	}
	for _, h := range reMD5.FindAllString(text, -1) {
		add(KindMD5, strings.ToLower(h))
	}
	for _, c := range reCVE.FindAllString(text, -1) {
		add(KindCVE, strings.ToLower(c))
	}
	for _, a := range reETH.FindAllString(text, -1) {
		add(KindETH, strings.ToLower(a))
	}
	for _, a := range reBTC.FindAllString(text, -1) {
		add(KindBTC, a)
	}
	// Domains last: skip any that is a substring of an extracted email value,
	// and any whose final label is a known file extension.
	for _, d := range reDomain.FindAllString(text, -1) {
		d = strings.ToLower(d)
		labels := strings.Split(d, ".")
		if fileExts[labels[len(labels)-1]] || !realDomain(d) {
			continue
		}
		if isInExtracted(d, out) {
			continue
		}
		add(KindDomain, d)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].Value < out[j].Value
	})
	return out
}

// techTokens look like domains in prose but name software, not hosts.
var techTokens = map[string]bool{
	"asp.net": true, "vb.net": true, "ado.net": true, "http.sys": true,
}

// realDomain keeps only names under a real public suffix, so file names and
// jargon ("config.env", "500.official", "http.sys") are not reported as
// domains. Tor v3 and v2 onion addresses are kept: .onion is special-use, not
// in the public-suffix list, but it is one of the most valuable indicators.
func realDomain(d string) bool {
	if techTokens[d] {
		return false
	}
	labels := strings.Split(d, ".")
	if labels[len(labels)-1] == "onion" {
		host := labels[len(labels)-2]
		return len(host) == 56 || len(host) == 16
	}
	suffix, icann := publicsuffix.PublicSuffix(d)
	return icann && suffix != d
}

// publicIP drops addresses that identify nothing outside the poster's own
// network: loopback, private, link-local, unspecified and multicast.
func publicIP(s string) bool {
	ip, err := netip.ParseAddr(s)
	if err != nil {
		return false
	}
	return !(ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast())
}

// isInExtracted reports whether domain d appears inside an already-extracted
// email value, which would mean emitting it as a bare domain too would
// double-count it. Domains that appear inside a URL are intentionally kept as
// separate indicators and are not suppressed here.
func isInExtracted(d string, out []Indicator) bool {
	for _, in := range out {
		if in.Kind == KindEmail {
			if strings.Contains(strings.ToLower(in.Value), d) {
				return true
			}
		}
	}
	return false
}
