package notifier

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/smtp"
	"strings"
	"sync"
	"testing"
	"time"

	"openticollect/internal/models"
)

func finding(sev string) models.Finding {
	return models.Finding{ID: 7, Source: "telegram", SourceURL: "https://t.me/x/1",
		MatchedKeyword: "contoso.com", Severity: sev, Excerpt: "dump for contoso.com"}
}

func TestWebhookSignsBody(t *testing.T) {
	var gotSig string
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSig = r.Header.Get("X-Webhook-Signature")
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	w := newWebhookSink(srv.URL, "s3cret", "warn", srv.Client())
	if err := w.Send(context.Background(), finding("critical")); err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha256.New, []byte("s3cret"))
	mac.Write(gotBody)
	if want := hex.EncodeToString(mac.Sum(nil)); gotSig != want {
		t.Fatalf("signature %q, want HMAC-SHA256 of body %q", gotSig, want)
	}
	var p webhookPayload
	if err := json.Unmarshal(gotBody, &p); err != nil || p.MatchedKeyword != "contoso.com" || p.Severity != "critical" {
		t.Fatalf("payload %s (%v)", gotBody, err)
	}
}

func TestWebhookRetriesThenFails(t *testing.T) {
	var n int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n++
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srv.Close()
	w := newWebhookSink(srv.URL, "", "info", srv.Client())
	w.backoff = []time.Duration{0, 0}
	if err := w.Send(context.Background(), finding("warn")); err == nil || !strings.Contains(err.Error(), "502") {
		t.Fatalf("err = %v, want a status 502 failure", err)
	}
	if n != 3 {
		t.Fatalf("attempts = %d, want 3 (1 + 2 retries)", n)
	}
}

type recordSink struct {
	min string
	mu  sync.Mutex
	got []string
}

func (r *recordSink) Name() string        { return "rec" }
func (r *recordSink) MinSeverity() string { return r.min }
func (r *recordSink) Send(_ context.Context, f models.Finding) error {
	r.mu.Lock()
	r.got = append(r.got, f.Severity)
	r.mu.Unlock()
	return nil
}

func TestDispatchGatesBySeverity(t *testing.T) {
	warn, crit := &recordSink{min: "warn"}, &recordSink{min: "critical"}
	n := New(slog.New(slog.NewTextHandler(io.Discard, nil)), warn, crit)
	n.Dispatch(context.Background(), []models.Finding{finding("info"), finding("warn"), finding("critical")})
	if strings.Join(warn.got, ",") != "warn,critical" || strings.Join(crit.got, ",") != "critical" {
		t.Fatalf("warn sink got %v, critical sink got %v", warn.got, crit.got)
	}
}

func TestEmailMessageAndAuth(t *testing.T) {
	var gotAddr, gotMsg string
	var gotAuth smtp.Auth
	e := &emailSink{
		cfg: emailConfig{host: "mail.example", port: 2525, from: "otc@example", to: []string{"a@example", "b@example"}},
		min: "critical",
		sendMail: func(addr string, a smtp.Auth, from string, to []string, msg []byte) error {
			gotAddr, gotAuth, gotMsg = addr, a, string(msg)
			return nil
		},
	}
	if err := e.Send(context.Background(), finding("critical")); err != nil {
		t.Fatal(err)
	}
	if gotAddr != "mail.example:2525" || gotAuth != nil {
		t.Fatalf("addr %q auth %v; want mail.example:2525 and no auth without a user", gotAddr, gotAuth)
	}
	for _, want := range []string{"To: a@example, b@example", "Subject: [openTIcollect/critical] telegram: contoso.com", "dump for contoso.com"} {
		if !strings.Contains(gotMsg, want) {
			t.Errorf("message missing %q:\n%s", want, gotMsg)
		}
	}
	if NewEmailSink("", 25, "", "", "f@x", []string{"t@x"}, "info") != nil {
		t.Error("email sink built without a host")
	}
}
