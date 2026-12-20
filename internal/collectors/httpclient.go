package collectors

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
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
