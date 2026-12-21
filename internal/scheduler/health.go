package scheduler

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"openticollect/internal/models"
)

// Health messages tell you that collection itself broke: a source that keeps
// failing, or the proxy that Telegram and the dark web go through. They go to
// the same webhook and email as findings, once when the problem starts and
// once when it is over, and are never stored as findings.

const (
	// downAfterFailures failed runs in a row make a source "down".
	downAfterFailures = 3
	// healthState is the collector_state namespace remembering which
	// problems were announced, so a restart does not announce them again.
	healthState = "_health"
	// HealthSource and HealthKeyword mark health messages in webhook payloads.
	HealthSource  = "openticollect"
	HealthKeyword = "source-health"
)

var proxyCheckEvery = time.Minute

// sendHealth dispatches one health message to the notifiers.
func (s *Scheduler) sendHealth(ctx context.Context, severity, text string) {
	if s.notifier == nil {
		return
	}
	s.notifier.Dispatch(ctx, []models.Finding{{
		Source: HealthSource, MatchedKeyword: HealthKeyword, Severity: severity,
		Excerpt: text, Status: "new", CreatedAt: time.Now().UTC(),
	}})
}

// announce records that problem key is announced with severity, and sends
// text, unless the same problem at the same severity was already announced.
func (s *Scheduler) announce(ctx context.Context, key, severity, text string) {
	st := s.store.StateFor(healthState)
	if prev, ok := st.Get(key); ok && prev == severity {
		return
	}
	if err := st.Set(key, severity); err != nil {
		s.log.Warn("health: record state failed", "key", key, "err", err)
	}
	s.log.Warn("health: "+text, "key", key)
	s.sendHealth(ctx, severity, text)
}

// resolve sends text if problem key was announced, and forgets it. The
// message keeps the problem's severity, so it reaches the same notifiers.
func (s *Scheduler) resolve(ctx context.Context, key, text string) {
	st := s.store.StateFor(healthState)
	severity, ok := st.Get(key)
	if !ok {
		return
	}
	if err := st.Delete(key); err != nil {
		s.log.Warn("health: clear state failed", "key", key, "err", err)
	}
	s.log.Info("health: "+text, "key", key)
	s.sendHealth(ctx, severity, text)
}

// sourceHealth updates a source's health after a run that was recorded.
func (s *Scheduler) sourceHealth(ctx context.Context, name string, ok, paused bool, errStr string) {
	key := "source:" + name
	if ok {
		s.resolve(ctx, key, fmt.Sprintf("Source %s is working again.", name))
		return
	}
	if paused {
		s.announce(ctx, key, "critical", fmt.Sprintf(
			"Source %s was paused after %d failed runs in a row and collects nothing until you switch it back on (Sources page). Last error: %s",
			name, quietAfterFailures, errStr))
		return
	}
	if setting := s.downProxyFor(name); setting != "" {
		// The proxy this source goes through is down and was announced
		// already: one cause, one message.
		s.log.Debug("health: source failing while its proxy is down", "source", name, "proxy", setting)
		return
	}
	fails, err := s.store.ConsecutiveFailures(name)
	if err != nil || fails < downAfterFailures {
		return
	}
	s.announce(ctx, key, "warn", fmt.Sprintf(
		"Source %s has failed %d runs in a row. Last error: %s", name, fails, errStr))
}

// watchedProxy is a proxy that collection depends on.
type watchedProxy struct {
	setting string // TOR_PROXY or TELEGRAM_PROXY
	addr    string // host:port
	socks   bool   // check with a SOCKS5 greeting, not just a connection
	affects string // what stops while it is down
}

// sources lists the collectors that go through the proxy.
func (p watchedProxy) sources(telegramViaTor bool) []string {
	if p.setting == "TOR_PROXY" {
		if telegramViaTor {
			return []string{"darkweb", "telegram"}
		}
		return []string{"darkweb"}
	}
	return []string{"telegram"}
}

// downProxyFor returns the setting of a proxy that source goes through and
// that is down right now, or "".
func (s *Scheduler) downProxyFor(source string) string {
	s.proxies.mu.Lock()
	defer s.proxies.mu.Unlock()
	tgViaTor := strings.EqualFold(strings.TrimSpace(s.cfg.TelegramProxy), "tor")
	for _, p := range s.watchedProxies() {
		if _, down := s.proxies.down[p.setting]; !down {
			continue
		}
		for _, src := range p.sources(tgViaTor) {
			if src == source {
				return p.setting
			}
		}
	}
	return ""
}

// watchedProxies lists the proxies in cfg worth watching.
func (s *Scheduler) watchedProxies() []watchedProxy {
	var out []watchedProxy
	tgViaTor := strings.EqualFold(strings.TrimSpace(s.cfg.TelegramProxy), "tor")
	if u, err := url.Parse(s.cfg.TorProxy); err == nil && u.Host != "" {
		affects := "dark-web crawling"
		if tgViaTor {
			affects = "Telegram and dark-web crawling"
		}
		out = append(out, watchedProxy{"TOR_PROXY", u.Host, true, affects})
	}
	if tp := strings.TrimSpace(s.cfg.TelegramProxy); tp != "" && !tgViaTor {
		if u, err := url.Parse(tp); err == nil && u.Host != "" {
			out = append(out, watchedProxy{"TELEGRAM_PROXY", u.Host, strings.HasPrefix(u.Scheme, "socks5"), "Telegram"})
		}
	}
	return out
}

// checkProxy reports why the proxy at addr does not answer, or nil.
func checkProxy(ctx context.Context, addr string, socks bool) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	if !socks {
		return nil
	}
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl)
	}
	// SOCKS5 greeting offering "no authentication" and "user/password" (Tor
	// accepts either); a SOCKS5 server answers 0x05 and a chosen method.
	if _, err := conn.Write([]byte{5, 2, 0, 2}); err != nil {
		return err
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return fmt.Errorf("no SOCKS5 answer: %w", err)
	}
	if reply[0] != 5 || reply[1] == 0xFF {
		return fmt.Errorf("not a usable SOCKS5 proxy (answered %x)", reply)
	}
	return nil
}

// proxyStatus is what the console shows while a proxy is down.
type proxyStatus struct {
	mu   sync.Mutex
	down map[string]string // setting -> banner text
}

// ProxyProblems returns one line per proxy that is down, for the console.
func (s *Scheduler) ProxyProblems() []string {
	s.proxies.mu.Lock()
	defer s.proxies.mu.Unlock()
	var out []string
	for _, msg := range s.proxies.down {
		out = append(out, msg)
	}
	sort.Strings(out)
	return out
}

// proxyLoop checks every watched proxy each minute and announces changes.
func (s *Scheduler) proxyLoop(ctx context.Context) {
	watched := s.watchedProxies()
	if len(watched) == 0 {
		return
	}
	for {
		for _, p := range watched {
			s.checkWatchedProxy(ctx, p)
		}
		if !sleep(ctx, proxyCheckEvery) {
			return
		}
	}
}

func (s *Scheduler) checkWatchedProxy(ctx context.Context, p watchedProxy) {
	err := checkProxy(ctx, p.addr, p.socks)
	if ctx.Err() != nil {
		return
	}
	key := "proxy:" + p.setting
	s.proxies.mu.Lock()
	if s.proxies.down == nil {
		s.proxies.down = map[string]string{}
	}
	if err != nil {
		s.proxies.down[p.setting] = fmt.Sprintf("The %s at %s is not answering, so %s is stopped.", proxyName(p.setting), p.addr, p.affects)
	} else {
		delete(s.proxies.down, p.setting)
	}
	s.proxies.mu.Unlock()
	if err != nil {
		s.announce(ctx, key, "critical", fmt.Sprintf(
			"The %s (%s=%s) is not answering, so %s is stopped: %v. Start it again; openTIcollect checks every minute.",
			proxyName(p.setting), p.setting, p.addr, p.affects, err))
		return
	}
	s.resolve(ctx, key, fmt.Sprintf("The %s (%s=%s) answers again; %s resumes.",
		proxyName(p.setting), p.setting, p.addr, p.affects))
}

func proxyName(setting string) string {
	if setting == "TOR_PROXY" {
		return "Tor proxy"
	}
	return "Telegram proxy"
}
