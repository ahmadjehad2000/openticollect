package collectors

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// tgServer simulates a channel "leaks" with messages 1..total, 20 per page,
// newest first page, paging back with ?before=. Message 37 mentions acme.com
// in an attached file name; message 12 forwards from channel "dumpzone".
func tgServer(t *testing.T, total int, hits *atomic.Int64) *http.Client {
	return clientFor(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		ch := strings.TrimPrefix(r.URL.Path, "/s/")
		if ch == "deadchan" {
			fmt.Fprint(w, `<html><body><div class="tgme_page">no preview</div></body></html>`)
			return
		}
		if q := r.URL.Query().Get("q"); q != "" {
			fmt.Fprint(w, `<div class="tgme_channel_info"></div>`)
			return
		}
		hi := total
		if b := r.URL.Query().Get("before"); b != "" {
			n, _ := strconv.Atoi(b)
			hi = n - 1
		}
		lo := hi - 19
		if lo < 1 {
			lo = 1
		}
		var b strings.Builder
		b.WriteString(`<html><body><div class="tgme_channel_info"></div>`)
		if lo > 1 {
			fmt.Fprintf(&b, `<a class="tme_messages_more js-messages_more" data-before="%d"></a>`, lo)
		}
		for id := lo; id <= hi; id++ {
			fmt.Fprintf(&b, `<div class="tgme_widget_message" data-post="%s/%d">`, ch, id)
			switch id {
			case 37:
				b.WriteString(`<div class="tgme_widget_message_document_title">acme.com_users_2026.sql</div>`)
			case 12:
				b.WriteString(`<a class="tgme_widget_message_forwarded_from_name" href="https://t.me/dumpzone/5">Dump Zone</a>`)
			}
			fmt.Fprintf(&b, `<div class="tgme_widget_message_text">post %d see t.me/combolists</div>`, id)
			fmt.Fprintf(&b, `<a class="tgme_widget_message_date" href="https://t.me/%s/%d"><time datetime="2026-12-01T00:00:00+00:00"></time></a></div>`, ch, id)
		}
		b.WriteString(`</body></html>`)
		fmt.Fprint(w, b.String())
	}))
}

func TestTelegramCursorBackfillAndDiscovery(t *testing.T) {
	var hits atomic.Int64
	client := tgServer(t, 50, &hits)
	tg := &Telegram{channels: []string{"@leaks"}, baseURL: "https://t.me", backfillPages: 5,
		maxPages: 15, discover: true, discoverMax: 10, workers: 2, searchEvery: 1e18, maxQueries: 5}
	in := testInput(client, kw("acme.com", "warn"))

	res, err := tg.Run(t.Context(), in)
	if err != nil {
		t.Fatal(err)
	}
	if res.ItemsFetched != 50 {
		t.Fatalf("first run should backfill all 50 messages, got %d", res.ItemsFetched)
	}
	f := findingFor(res.Findings, "acme.com")
	if f == nil || f.SourceURL != "https://t.me/leaks/37" {
		t.Fatalf("expected file-name hit on message 37, got %+v", res.Findings)
	}
	if got, _ := in.State.Get("cursor:leaks"); got != "50" {
		t.Fatalf("cursor = %q, want 50", got)
	}
	disc := stateStrings(in.State, "discovered")
	if strings.Join(disc, ",") != "combolists,dumpzone" {
		t.Fatalf("discovered = %v", disc)
	}

	// Second run: nothing new on the seed; discovered channels are crawled.
	res2, err := tg.Run(t.Context(), in)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range res2.Findings {
		if strings.Contains(f.SourceURL, "/leaks/") {
			t.Fatalf("already-seen message re-reported: %s", f.SourceURL)
		}
	}
	if got, _ := in.State.Get("cursor:dumpzone"); got != "50" {
		t.Fatalf("discovered channel not crawled, cursor = %q", got)
	}
}

func TestTelegramCursorStopsAtLastSeen(t *testing.T) {
	var hits atomic.Int64
	client := tgServer(t, 100, &hits)
	tg := &Telegram{channels: []string{"leaks"}, baseURL: "https://t.me", backfillPages: 1,
		maxPages: 15, workers: 1, searchEvery: 1e18}
	in := testInput(client)
	_ = in.State.Set("cursor:leaks", "55")
	res, err := tg.Run(t.Context(), in)
	if err != nil {
		t.Fatal(err)
	}
	if res.ItemsFetched != 45 { // 56..100, paging back across 3 pages
		t.Fatalf("items = %d, want 45", res.ItemsFetched)
	}
}

func TestChannelName(t *testing.T) {
	cases := map[string]string{
		"@vxunderground": "vxunderground", "https://t.me/s/leaks_db": "leaks_db",
		"t.me/dumpzone/12": "dumpzone", "https://t.me/+AbCdEf": "", "x": "",
	}
	for in, want := range cases {
		if got := channelName(in); got != want {
			t.Errorf("channelName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMergeDiscoveredDropsDeadAndCaps(t *testing.T) {
	got := mergeDiscovered([]string{"old1", "dead"}, map[string]int{"a": 1, "b": 5, "seed": 9},
		map[string]bool{"dead": true}, map[string]bool{"seed": true}, 3)
	if strings.Join(got, ",") != "old1,b,a" {
		t.Fatalf("merge = %v", got)
	}
}

func TestTelegramNewKeywordSearchesHistoryImmediately(t *testing.T) {
	var searches atomic.Int64
	client := clientFor(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("q") != "" {
			searches.Add(1)
		}
		fmt.Fprint(w, `<div class="tgme_channel_info"></div>`)
	}))
	tg := &Telegram{channels: []string{"leaks"}, baseURL: "https://t.me", backfillPages: 1,
		maxPages: 1, workers: 1, searchEvery: time.Hour, maxQueries: 5}
	in := testInput(client, kw("acme", "warn"))
	tg.Run(t.Context(), in)
	tg.Run(t.Context(), in) // within searchEvery: no repeat search
	if searches.Load() != 1 {
		t.Fatalf("searches = %d, want 1", searches.Load())
	}
	in.Keywords = append(in.Keywords, kw("globex", "warn"))
	tg.Run(t.Context(), in) // new keyword: searched at once, old one not
	if searches.Load() != 2 {
		t.Fatalf("searches = %d, want 2", searches.Load())
	}
}
