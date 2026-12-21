package scheduler

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"openticollect/internal/collectors"
	"openticollect/internal/config"
	"openticollect/internal/models"
	"openticollect/internal/notifier"
	"openticollect/internal/store"
)

type captureSink struct {
	mu   sync.Mutex
	sent []models.Finding
}

func (*captureSink) Name() string        { return "capture" }
func (*captureSink) MinSeverity() string { return "warn" }
func (c *captureSink) Send(_ context.Context, f models.Finding) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sent = append(c.sent, f)
	return nil
}
func (c *captureSink) texts() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []string
	for _, f := range c.sent {
		out = append(out, f.Excerpt)
	}
	return out
}

// flakyCollector fails while *fail is true.
type flakyCollector struct{ fail *bool }

func (flakyCollector) Name() string                       { return "telegram" }
func (flakyCollector) Enabled(*config.Config) bool        { return true }
func (flakyCollector) MissingEnv(*config.Config) []string { return nil }
func (flakyCollector) Interval() time.Duration            { return time.Hour }
func (c flakyCollector) Run(context.Context, collectors.Input) (collectors.Result, error) {
	if *c.fail {
		return collectors.Result{}, errors.New("TLS handshake timeout")
	}
	return collectors.Result{}, nil
}

func healthScheduler(t *testing.T, st *store.Store, cfg *config.Config, c collectors.Collector) (*Scheduler, *captureSink) {
	sink := &captureSink{}
	return New(cfg, st, notifier.New(nil, sink), []collectors.Collector{c}, nil, nil, nil, nil), sink
}

// One message when a source goes down, none while it stays down (even
// across a restart), and one when it works again.
func TestSourceHealthMessagesOnChangeOnly(t *testing.T) {
	st, err := store.Open(t.TempDir() + "/h.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	fail := true
	c := flakyCollector{&fail}
	s, sink := healthScheduler(t, st, &config.Config{}, c)
	for i := 0; i < 4; i++ {
		s.runCollector(context.Background(), c)
	}
	s2, sink2 := healthScheduler(t, st, &config.Config{}, c) // a settings restart
	s2.runCollector(context.Background(), c)
	fail = false
	s2.runCollector(context.Background(), c)
	s2.runCollector(context.Background(), c)

	down := sink.texts()
	if len(down) != 1 || !strings.Contains(down[0], "Source telegram has failed 3 runs in a row") ||
		!strings.Contains(down[0], "TLS handshake timeout") {
		t.Fatalf("before the restart: %q; want one down message after the 3rd failure", down)
	}
	if got := sink2.texts(); len(got) != 1 || got[0] != "Source telegram is working again." {
		t.Fatalf("after the restart: %q; want only the recovery message", got)
	}
	if sink.sent[0].Severity != "warn" || sink2.sent[0].Severity != "warn" || sink.sent[0].Source != HealthSource {
		t.Errorf("down and recovery must share a severity and be marked as health: %+v %+v", sink.sent[0], sink2.sent[0])
	}
	if fs, _, _ := st.ListFindings(store.FindingFilter{Limit: 10}); len(fs) != 0 {
		t.Errorf("health messages were stored as findings: %+v", fs)
	}
}

// The reported failure: Tor stopped after a reboot and nothing said so.
func TestTorProxyWatchdog(t *testing.T) {
	st, err := store.Open(t.TempDir() + "/p.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })

	// A port nothing listens on: reserve one, then close it.
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := l.Addr().String()
	l.Close()

	cfg := &config.Config{TorProxy: "socks5://" + addr, TelegramProxy: "tor"}
	s, sink := healthScheduler(t, st, cfg, stubCollector{})
	watched := s.watchedProxies()
	if len(watched) != 1 || watched[0].affects != "Telegram and dark-web crawling" {
		t.Fatalf("watched = %+v", watched)
	}
	s.checkWatchedProxy(context.Background(), watched[0])
	s.checkWatchedProxy(context.Background(), watched[0])
	if msgs := sink.texts(); len(msgs) != 1 || !strings.Contains(msgs[0], "Tor proxy (TOR_PROXY="+addr+") is not answering") {
		t.Fatalf("down messages = %q", msgs)
	}
	if p := s.ProxyProblems(); len(p) != 1 || !strings.Contains(p[0], "Telegram and dark-web crawling is stopped") {
		t.Fatalf("banner = %q", p)
	}

	// Tor is back: a minimal SOCKS5 server on the same port.
	l, err = net.Listen("tcp", addr)
	if err != nil {
		t.Skipf("port %s was taken meanwhile: %v", addr, err)
	}
	defer l.Close()
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			buf := make([]byte, 4)
			conn.Read(buf)
			conn.Write([]byte{5, 0})
			conn.Close()
		}
	}()
	s.checkWatchedProxy(context.Background(), watched[0])
	if msgs := sink.texts(); len(msgs) != 2 || !strings.Contains(msgs[1], "answers again") {
		t.Fatalf("messages = %q; want a recovery message", msgs)
	}
	if p := s.ProxyProblems(); len(p) != 0 {
		t.Fatalf("banner still shown: %q", p)
	}
}

func TestCheckProxyRejectsNonSOCKS(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	defer l.Close()
	go func() {
		conn, err := l.Accept()
		if err == nil {
			conn.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
			conn.Close()
		}
	}()
	if err := checkProxy(context.Background(), l.Addr().String(), true); err == nil {
		t.Error("an HTTP server passed as a SOCKS5 proxy")
	}
}

// While Tor is down, Telegram (which goes through it) failing is the same
// problem: no second message.
func TestNoSourceMessageWhileItsProxyIsDown(t *testing.T) {
	st, err := store.Open(t.TempDir() + "/q.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := l.Addr().String()
	l.Close()
	fail := true
	c := flakyCollector{&fail} // named "telegram"
	s, sink := healthScheduler(t, st, &config.Config{TorProxy: "socks5://" + addr, TelegramProxy: "tor"}, c)
	s.checkWatchedProxy(context.Background(), s.watchedProxies()[0])
	for i := 0; i < 5; i++ {
		s.runCollector(context.Background(), c)
	}
	if msgs := sink.texts(); len(msgs) != 1 || !strings.Contains(msgs[0], "Tor proxy") {
		t.Fatalf("messages = %q; want only the Tor message", msgs)
	}
}
