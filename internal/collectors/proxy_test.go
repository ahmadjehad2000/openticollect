package collectors

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"openticollect/internal/config"
)

func TestValidateProxySetting(t *testing.T) {
	for raw, ok := range map[string]bool{
		"":                                    true,
		"tor":                                 true,
		"TOR":                                 true,
		"socks5h://127.0.0.1:40000":           true,
		"socks5://user:pass@vps.example:1080": true,
		"http://10.0.0.2:3128":                true,
		"https://proxy.example:443":           true,
		"ftp://proxy.example":                 false,
		"127.0.0.1:40000":                     false, // no scheme
		"socks5h://":                          false, // no host
	} {
		if err := ValidateProxySetting(raw); (err == nil) != ok {
			t.Errorf("ValidateProxySetting(%q) = %v, want ok=%v", raw, err, ok)
		}
	}
}

// failTransport fails every request: a test passes it as Input.HTTP to prove
// the collector used its proxy client instead of the direct one.
type failTransport struct{}

func (failTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("direct connection used; expected the proxy")
}

// Through an HTTP proxy, every Telegram fetch reaches the proxy and the run
// produces findings, while the direct client is never touched.
func TestTelegramUsesHTTPProxy(t *testing.T) {
	var mu sync.Mutex
	var hosts []string
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hosts = append(hosts, r.URL.Host) // a forward proxy sees the absolute URL
		mu.Unlock()
		fmt.Fprint(w, `<html><body><div class="tgme_channel_info"></div>
<div class="tgme_widget_message" data-post="leaks/7">
<div class="tgme_widget_message_text">fresh dump acme.com 40k rows</div>
<a class="tgme_widget_message_date" href="https://t.me/leaks/7"><time datetime="2026-12-01T00:00:00+00:00"></time></a></div>
</body></html>`)
	}))
	defer proxy.Close()

	tg := NewTelegram(&config.Config{
		TelegramChannels: []string{"leaks"}, TelegramProxy: proxy.URL, TelegramBackfillPages: 1,
	})
	tg.baseURL, tg.pause, tg.discover = "http://t.me.test", 0, false

	in := testInput(&http.Client{Transport: failTransport{}}, kw("acme.com", "critical"))
	res, err := tg.Run(context.Background(), in)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if findingFor(res.Findings, "acme.com") == nil {
		t.Fatalf("no finding through the proxy; got %+v", res.Findings)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(hosts) == 0 || hosts[0] != "t.me.test" {
		t.Fatalf("proxy saw hosts %v, want t.me.test", hosts)
	}
}

// A bad TELEGRAM_PROXY fails every run with a clear reason instead of
// silently fetching direct on a network that blocks t.me.
func TestTelegramReportsBadProxy(t *testing.T) {
	for setting, want := range map[string]string{
		"tor":           "TOR_PROXY",
		"ftp://example": "must start with",
	} {
		tg := NewTelegram(&config.Config{TelegramChannels: []string{"leaks"}, TelegramProxy: setting})
		_, err := tg.Run(context.Background(), testInput(&http.Client{Transport: failTransport{}}))
		if err == nil || !strings.Contains(err.Error(), "TELEGRAM_PROXY") || !strings.Contains(err.Error(), want) {
			t.Errorf("TELEGRAM_PROXY=%q: Run error = %v, want it to mention TELEGRAM_PROXY and %q", setting, err, want)
		}
	}
}

// socksServer is a minimal SOCKS5 server (no auth, CONNECT only). It records
// the address type and host each client asked for, and connects every request
// to backend whatever it named.
func socksServer(t *testing.T, backend string) (addr string, requests func() []string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var mu sync.Mutex
	var seen []string
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 262)
				if _, err := io.ReadFull(c, buf[:2]); err != nil { // VER NMETHODS
					return
				}
				if _, err := io.ReadFull(c, buf[:buf[1]]); err != nil {
					return
				}
				c.Write([]byte{5, 0})                              // no auth
				if _, err := io.ReadFull(c, buf[:4]); err != nil { // VER CMD RSV ATYP
					return
				}
				var host string
				switch buf[3] {
				case 3: // domain name: the proxy resolves it
					io.ReadFull(c, buf[:1])
					n := int(buf[0])
					io.ReadFull(c, buf[:n])
					host = "domain:" + string(buf[:n])
				case 1:
					io.ReadFull(c, buf[:4])
					host = "ipv4:" + net.IP(buf[:4]).String()
				default:
					return
				}
				io.ReadFull(c, buf[:2])
				mu.Lock()
				seen = append(seen, fmt.Sprintf("%s:%d", host, binary.BigEndian.Uint16(buf[:2])))
				mu.Unlock()
				up, err := net.Dial("tcp", backend)
				if err != nil {
					return
				}
				defer up.Close()
				c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
				go io.Copy(up, c)
				io.Copy(c, up)
			}(c)
		}
	}()
	return ln.Addr().String(), func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), seen...)
	}
}

// With socks5 and socks5h the hostname goes to the proxy unresolved, so a
// local resolver that poisons t.me cannot interfere.
func TestProxyClientSOCKS5SendsHostname(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer backend.Close()

	for _, scheme := range []string{"socks5", "socks5h"} {
		addr, requests := socksServer(t, strings.TrimPrefix(backend.URL, "http://"))
		c, err := ProxyClient(scheme+"://"+addr, "")
		if err != nil {
			t.Fatalf("%s: ProxyClient: %v", scheme, err)
		}
		resp, err := c.Get("http://t.me.test/s/leaks")
		if err != nil {
			t.Fatalf("%s: Get: %v", scheme, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if string(body) != "ok" {
			t.Fatalf("%s: body %q", scheme, body)
		}
		if got := requests(); len(got) != 1 || got[0] != "domain:t.me.test:80" {
			t.Fatalf("%s: proxy saw %v, want [domain:t.me.test:80]", scheme, got)
		}
	}
}

func TestProxyClientEmptyMeansDirect(t *testing.T) {
	if c, err := ProxyClient("  ", ""); c != nil || err != nil {
		t.Fatalf("ProxyClient(blank) = %v, %v; want nil, nil", c, err)
	}
}
