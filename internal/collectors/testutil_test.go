package collectors

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"openticollect/internal/models"
)

func kw(value, sev string) models.Keyword {
	return models.Keyword{Value: value, Kind: "literal", Severity: sev, Enabled: true}
}

func testInput(client *http.Client, kws ...models.Keyword) Input {
	return Input{
		Keywords: kws,
		HTTP:     client,
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
		State:    NewMemState(),
	}
}

// rewriteTransport sends every request, whatever its host (including .onion
// hosts), to one httptest server, preserving the original host in X-Host.
type rewriteTransport struct{ target *url.URL }

func (t rewriteTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r2 := r.Clone(r.Context())
	r2.Header.Set("X-Host", r.URL.Host)
	r2.URL.Scheme = t.target.Scheme
	r2.URL.Host = t.target.Host
	return http.DefaultTransport.RoundTrip(r2)
}

func clientFor(t *testing.T, h http.Handler) *http.Client {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	return &http.Client{Transport: rewriteTransport{target: u}}
}

func findingFor(fs []models.Finding, keyword string) *models.Finding {
	for i := range fs {
		if fs[i].MatchedKeyword == keyword {
			return &fs[i]
		}
	}
	return nil
}
