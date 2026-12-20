package config

import (
	"strings"
	"testing"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestDefaults(t *testing.T) {
	c, err := loadFrom(env(nil))
	if err != nil {
		t.Fatal(err)
	}
	if c.ListenAddr != "127.0.0.1:8080" {
		t.Errorf("ListenAddr default = %q, want loopback 127.0.0.1:8080", c.ListenAddr)
	}
	if c.ExposedWithoutAuth() || c.TLS() || c.AuthEnabled() {
		t.Errorf("default exposed=%v tls=%v auth=%v; want all false", c.ExposedWithoutAuth(), c.TLS(), c.AuthEnabled())
	}
	if c.LogLevel != "info" || c.SMTPPort != 587 || c.FetchWindowDays != 30 {
		t.Errorf("defaults: log=%s smtp=%d window=%d", c.LogLevel, c.SMTPPort, c.FetchWindowDays)
	}
}

func TestExposedWithoutAuth(t *testing.T) {
	for addr, exposed := range map[string]bool{
		":8080": true, "0.0.0.0:8080": true, "[::]:8080": true, "192.168.1.5:8080": true,
		"127.0.0.1:8080": false, "localhost:8080": false, "[::1]:8080": false,
	} {
		c, err := loadFrom(env(map[string]string{"LISTEN_ADDR": addr}))
		if err != nil {
			t.Fatal(err)
		}
		if c.ExposedWithoutAuth() != exposed {
			t.Errorf("LISTEN_ADDR=%s exposed=%v, want %v", addr, c.ExposedWithoutAuth(), exposed)
		}
	}
	c, _ := loadFrom(env(map[string]string{"LISTEN_ADDR": ":8080", "BASIC_AUTH_USER": "a", "BASIC_AUTH_PASS": "b"}))
	if c.ExposedWithoutAuth() {
		t.Error("exposed with auth configured")
	}
}

func TestInvalidValuesRejected(t *testing.T) {
	for k, v := range map[string]string{
		"LOG_LEVEL": "loud", "SMTP_PORT": "abc", "FETCH_WINDOW_DAYS": "x",
		"WEBHOOK_MIN_SEVERITY": "panic", "DNS_RESOLVER": "magic", "TLS_CERT_FILE": "only-cert.pem",
	} {
		if _, err := loadFrom(env(map[string]string{k: v})); err == nil || !strings.Contains(err.Error(), k) {
			t.Errorf("%s=%q: err = %v, want an error naming %s", k, v, err, k)
		}
	}
}
