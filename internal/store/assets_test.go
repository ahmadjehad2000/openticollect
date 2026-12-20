package store

import (
	"path/filepath"
	"testing"
)

func TestNormalizeAssetDomain(t *testing.T) {
	ok := map[string]string{
		"acme.com":                       "acme.com",
		"  ACME.com. ":                   "acme.com",
		"https://login.acme.co.uk/a?b=1": "acme.co.uk",
		"*.acme.io":                      "acme.io",
		"user@mail.acme.com:8443":        "acme.com",
		"xn--bcher-kva.de":               "xn--bcher-kva.de",
	}
	for in, want := range ok {
		if got, err := NormalizeAssetDomain(in); err != nil || got != want {
			t.Errorf("NormalizeAssetDomain(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "acme", "com", "co.uk", "acme.local", "ac me.com", "bücher.de"} {
		if got, err := NormalizeAssetDomain(bad); err == nil {
			t.Errorf("NormalizeAssetDomain(%q) = %q, want an error", bad, got)
		}
	}
}

func TestAssetsCRUD(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.CreateAsset("www.acme.com", "owned", "main site"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateAsset("acme.com", "defensive", ""); err == nil {
		t.Fatal("duplicate domain accepted")
	}
	if _, err := st.CreateAsset("acme-login.com", "parked", ""); err == nil {
		t.Fatal("invalid kind accepted")
	}
	id, err := st.CreateAsset("acme.net", "defensive", "")
	if err != nil {
		t.Fatal(err)
	}
	as, _ := st.ListAssets()
	if len(as) != 2 || as[0].Domain != "acme.com" || as[0].Kind != "owned" || as[0].Note != "main site" {
		t.Fatalf("assets = %+v", as)
	}
	if err := st.DeleteAsset(id); err != nil {
		t.Fatal(err)
	}
	if as, _ = st.ListAssets(); len(as) != 1 {
		t.Fatalf("after delete: %+v", as)
	}
}
