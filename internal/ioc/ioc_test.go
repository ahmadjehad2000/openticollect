package ioc

import (
	"strings"
	"testing"
)

func values(text string, k Kind) []string {
	var out []string
	for _, i := range Extract(text) {
		if i.Kind == k {
			out = append(out, i.Value)
		}
	}
	return out
}

// DET-2: strings seen as fake indicators in a live run are not reported.
func TestJunkDomainsDropped(t *testing.T) {
	text := "Edit config.env and restart http.sys. Built on ASP.NET. Error 500.official ltd.official readme.md"
	if got := values(text, KindDomain); len(got) != 0 {
		t.Fatalf("junk reported as domains: %v", got)
	}
}

func TestRealDomainsKept(t *testing.T) {
	text := "phish at login-contoso.online and contoso.co.uk, mirror " +
		"vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopnpyyd.onion, old facebookcorewwwi.onion, defanged evil[.]example.com"
	got := strings.Join(values(text, KindDomain), " ")
	for _, want := range []string{"login-contoso.online", "contoso.co.uk",
		"vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopnpyyd.onion", "facebookcorewwwi.onion", "evil.example.com"} {
		if !strings.Contains(" "+got+" ", " "+want+" ") {
			t.Errorf("missing domain %q in %q", want, got)
		}
	}
}

func TestPrivateAndLoopbackIPsDropped(t *testing.T) {
	text := "c2 at 198.51.100.24 and 8.8.8.8; local 127.0.0.1 10.0.0.5 192.168.1.1 172.16.4.4 169.254.1.1 0.0.0.0 224.0.0.1; v6 ::1 fe80::1:2:3:4 2001:4860:4860::8888"
	v4 := strings.Join(values(text, KindIPv4), " ")
	if v4 != "198.51.100.24 8.8.8.8" {
		t.Errorf("ipv4 = %q, want only the two public addresses", v4)
	}
	for _, v := range values(text, KindIPv6) {
		if strings.HasPrefix(v, "fe80") || v == "::1" {
			t.Errorf("non-public ipv6 kept: %s", v)
		}
	}
}

func TestEmailsHashesCVEsStillExtract(t *testing.T) {
	text := "user a.lee@contoso.com, CVE-2026-12345, sha256 9f2c4e1a7b3d5f60c8a91e2d4b6f8031a5c7e9d2b4f6a8c0e1d3f5a7b9c2e4f6"
	for k, want := range map[Kind]string{KindEmail: "a.lee@contoso.com", KindCVE: "cve-2026-12345",
		KindSHA256: "9f2c4e1a7b3d5f60c8a91e2d4b6f8031a5c7e9d2b4f6a8c0e1d3f5a7b9c2e4f6"} {
		if got := values(text, k); len(got) != 1 || got[0] != want {
			t.Errorf("%s = %v, want [%s]", k, got, want)
		}
	}
}
