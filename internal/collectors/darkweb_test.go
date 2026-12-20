package collectors

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// DET-1: Ahmia returns fuzzy results; only those that really contain the
// keyword become findings, while every result is still a crawl seed.
func TestAhmiaKeepsOnlyResultsContainingKeyword(t *testing.T) {
	results := []struct{ onion, title, desc string }{
		{"http://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion/", "Cheap bitcoin today", "best rates hoy"},
		{"http://bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.onion/", "Leak index", "dump of hoy-voy.com customers"},
		{"http://cccccccccccccccccccccccccccccccccccccccccccccccccccccccc.onion/hoy-voy[.]com", "Files", "no description"},
		{"http://dddddddddddddddddddddddddddddddddddddddddddddddddddddddd.onion/", "Car listing", "2023 SUV for sale"},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b strings.Builder
		b.WriteString(`<ol>`)
		for _, res := range results {
			fmt.Fprintf(&b, `<li class="result"><h4><a href="/search/redirect?redirect_url=%s">%s</a></h4><p>%s</p></li>`,
				url.QueryEscape(res.onion), res.title, res.desc)
		}
		b.WriteString(`</ol>`)
		fmt.Fprint(w, b.String())
	}))
	defer srv.Close()

	d := &Darkweb{ahmiaEnabled: true, ahmiaURL: srv.URL}
	in := testInput(srv.Client(), kw("hoy-voy.com", "critical"))
	var res Result
	seeds := d.searchAhmia(context.Background(), in, url.Values{}, &res)

	if len(seeds) != 4 || res.ItemsFetched != 4 {
		t.Fatalf("seeds=%d items=%d; every result should still be a crawl seed", len(seeds), res.ItemsFetched)
	}
	if len(res.Findings) != 2 {
		t.Fatalf("findings = %d, want 2 (the description match and the defanged URL match)", len(res.Findings))
	}
	for _, f := range res.Findings {
		if strings.Contains(f.Excerpt, "bitcoin") || strings.Contains(f.Excerpt, "SUV") {
			t.Errorf("unrelated result became a finding: %q", f.Excerpt)
		}
	}
}
