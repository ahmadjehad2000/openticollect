package server

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"openticollect/internal/collectors"
	"openticollect/internal/config"
	"openticollect/internal/logbuf"
	"openticollect/internal/store"
)

// fakeSched satisfies NextRunner without a live scheduler.
type fakeSched struct{ running map[string]time.Time }

func (f fakeSched) NextRun(string) (time.Time, bool) { return time.Time{}, false }
func (f fakeSched) Running(n string) (time.Time, bool) {
	t, ok := f.running[n]
	return t, ok
}
func (f fakeSched) RunningNames() []string {
	var out []string
	for n := range f.running {
		out = append(out, n)
	}
	return out
}

type testEnv struct {
	srv   *Server
	store *store.Store
	http  *httptest.Server
}

// newTestEnv builds a Server over a temp database. mut may adjust the config.
func newTestEnv(t *testing.T, mut func(*config.Config)) *testEnv {
	t.Helper()
	t.Setenv("DATABASE_PATH", filepath.Join(t.TempDir(), "t.db"))
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	if mut != nil {
		mut(cfg)
	}
	st, err := store.Open(cfg.DatabasePath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	s, err := New(cfg, st, fakeSched{}, collectors.All(cfg), log, logbuf.New(10))
	if err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewServer(s)
	t.Cleanup(hs.Close)
	return &testEnv{srv: s, store: st, http: hs}
}

// do sends a request; form, when non-nil, is sent url-encoded. Header pairs
// are applied in order ("Origin", "https://x", ...).
func (e *testEnv) do(t *testing.T, method, path string, form url.Values, headers ...string) (*http.Response, string) {
	t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequest(method, e.http.URL+path, body)
	if err != nil {
		t.Fatal(err)
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(b)
}

func TestEveryPageRenders(t *testing.T) {
	e := newTestEnv(t, nil)
	for _, p := range []string{"/", "/findings", "/archive", "/correlation", "/analytics", "/sources", "/coverage", "/keywords", "/settings", "/logs", "/pulse", "/healthz"} {
		resp, body := e.do(t, "GET", p, nil)
		if resp.StatusCode != 200 {
			t.Errorf("GET %s = %d: %.120s", p, resp.StatusCode, body)
		}
	}
	if resp, _ := e.do(t, "GET", "/nope", nil); resp.StatusCode != 404 {
		t.Errorf("unknown path = %d, want 404", resp.StatusCode)
	}
}

// doAuth GETs / with basic-auth credentials and returns the status.
func (e *testEnv) doAuth(t *testing.T, user, pass string) int {
	t.Helper()
	req, _ := http.NewRequest("GET", e.http.URL+"/", nil)
	req.SetBasicAuth(user, pass)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}
