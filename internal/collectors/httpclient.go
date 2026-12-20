package collectors

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/proxy"
)

// TorClient builds an HTTP client routed through a SOCKS5 proxy (e.g. Tor at
// socks5://127.0.0.1:9050). It carries the openTIcollect User-Agent and a
// generous timeout, since .onion sites are slow.
//
// Every destination host gets its own SOCKS username. Tor isolates circuits
// by SOCKS credentials (IsolateSOCKSAuth is on by default), so each onion
// service is fetched over its own circuit: concurrent fetches do not queue
// behind one slow circuit, and one site cannot correlate requests made to
// another. Dials honor context cancellation, so a run's time budget really
// stops in-flight connects.
func TorClient(proxyAddr string) (*http.Client, error) {
	u, err := url.Parse(proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("tor: parse proxy %q: %w", proxyAddr, err)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("tor: proxy %q has no host", proxyAddr)
	}
	forward := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}

	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			host = addr
		}
		d, err := proxy.SOCKS5("tcp", u.Host,
			&proxy.Auth{User: "otc-" + host, Password: "isolate"}, forward)
		if err != nil {
			return nil, fmt.Errorf("tor: socks5 dialer: %w", err)
		}
		if cd, ok := d.(proxy.ContextDialer); ok {
			return cd.DialContext(ctx, network, addr)
		}
		return d.Dial(network, addr)
	}

	// Validate the proxy address once up front, as before.
	if _, err := proxy.SOCKS5("tcp", u.Host, nil, forward); err != nil {
		return nil, fmt.Errorf("tor: socks5 dialer: %w", err)
	}

	tr := &http.Transport{
		DialContext:           dial,
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   30 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
	}
	return &http.Client{
		Timeout:   90 * time.Second,
		Transport: uaTransport{rt: tr},
	}, nil
}

// ParseProxyURL checks a proxy URL for ProxyClient: http, https, socks5 or
// socks5h, with a host. Credentials may be given as user:pass@host.
func ParseProxyURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, fmt.Errorf("proxy URL is not valid: %w", err)
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https", "socks5", "socks5h":
	default:
		return nil, fmt.Errorf("proxy URL must start with http://, https://, socks5:// or socks5h://")
	}
	if u.Hostname() == "" {
		return nil, fmt.Errorf("proxy URL has no host")
	}
	return u, nil
}

// ValidateProxySetting accepts what ProxyClient accepts: empty, "tor", or a
// proxy URL. It checks syntax only; TOR_PROXY is checked when the client is
// built, since both can change in the same settings save.
func ValidateProxySetting(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.EqualFold(raw, "tor") {
		return nil
	}
	_, err := ParseProxyURL(raw)
	return err
}

// ProxyClient builds an HTTP client that sends every request through a proxy,
// for networks that block a source (an ISP that blocks t.me, for example).
// setting is empty (no proxy: nil client), "tor" (reuse the Tor SOCKS proxy in
// torProxy), or an http, https, socks5 or socks5h URL. With socks5, Go passes
// the hostname to the proxy, so DNS is resolved on the far side and a
// poisoned local resolver cannot interfere.
func ProxyClient(setting, torProxy string) (*http.Client, error) {
	setting = strings.TrimSpace(setting)
	switch {
	case setting == "":
		return nil, nil
	case strings.EqualFold(setting, "tor"):
		if torProxy == "" {
			return nil, fmt.Errorf(`proxy "tor" needs TOR_PROXY to be set`)
		}
		return TorClient(torProxy)
	}
	u, err := ParseProxyURL(setting)
	if err != nil {
		return nil, err
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = http.ProxyURL(u)
	tr.TLSHandshakeTimeout = 20 * time.Second
	return &http.Client{
		Timeout:   60 * time.Second,
		Transport: uaTransport{rt: tr},
	}, nil
}
