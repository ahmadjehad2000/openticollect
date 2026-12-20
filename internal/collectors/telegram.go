package collectors

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/PuerkitoBio/goquery"
	"openticollect/internal/config"
	"openticollect/internal/matcher"
	"openticollect/internal/models"
)

// Telegram crawls public channels through their t.me/s/<channel> preview
// pages. It needs no account and no API key.
//
// It is a stateful crawler, not a page poller:
//   - Cursor: the newest message ID seen per channel is persisted. Each run
//     pages backwards (?before=<id>) until it reaches that cursor, so a busy
//     channel posting hundreds of messages between runs loses none of them.
//     A channel seen for the first time is backfilled a few pages deep.
//   - Full message corpus: text plus attached file names (where dumps such as
//     "acme_users.sql" show up), link previews and forward sources.
//   - Discovery: channels that the seed channels forward from or link to are
//     recorded and crawled too (up to TELEGRAM_DISCOVER_MAX). Leak channels
//     cross-post constantly, so the watchlist grows toward where the data is.
//     Discovery is one hop from the configured seeds, so it does not drift.
//   - Search: t.me's in-channel search is run per literal keyword every few
//     hours, reaching history older than the backfill.
type Telegram struct {
	channels      []string
	baseURL       string
	backfillPages int
	maxPages      int // per channel per run, once a cursor exists
	discover      bool
	discoverMax   int
	workers       int
	pause         time.Duration
	searchEvery   time.Duration
	maxQueries    int

	// proxy replaces Input.HTTP when TELEGRAM_PROXY is set; proxyErr holds a
	// bad setting so every run reports it instead of silently going direct.
	proxy    *http.Client
	proxyErr error
}

func NewTelegram(cfg *config.Config) *Telegram {
	proxy, proxyErr := ProxyClient(cfg.TelegramProxy, cfg.TorProxy)
	if proxyErr != nil {
		proxyErr = fmt.Errorf("telegram: TELEGRAM_PROXY: %w", proxyErr)
	}
	return &Telegram{
		proxy:         proxy,
		proxyErr:      proxyErr,
		channels:      cfg.TelegramChannels,
		baseURL:       "https://t.me",
		backfillPages: cfg.TelegramBackfillPages,
		maxPages:      15,
		discover:      cfg.TelegramDiscovery,
		discoverMax:   cfg.TelegramDiscoverMax,
		workers:       3,
		pause:         700 * time.Millisecond,
		searchEvery:   6 * time.Hour,
		maxQueries:    10,
	}
}

func (tg *Telegram) Name() string            { return "telegram" }
func (tg *Telegram) Interval() time.Duration { return 10 * time.Minute }
func (tg *Telegram) Timeout() time.Duration  { return 9 * time.Minute }

func (tg *Telegram) MissingEnv(cfg *config.Config) []string {
	if len(cfg.TelegramChannels) == 0 {
		return []string{"TELEGRAM_CHANNELS"}
	}
	return nil
}

func (tg *Telegram) Enabled(cfg *config.Config) bool { return len(tg.MissingEnv(cfg)) == 0 }

// channelNameRe is Telegram's public username syntax.
var channelNameRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{3,31}$`)

// channelName normalizes "@foo", "t.me/foo", "https://t.me/s/foo" or
// "https://t.me/foo/123" to "foo". It returns "" for anything else.
func channelName(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "@")
	if i := strings.Index(s, "t.me/"); i >= 0 {
		s = s[i+len("t.me/"):]
		s = strings.TrimPrefix(s, "s/")
		if j := strings.IndexAny(s, "/?#"); j >= 0 {
			s = s[:j]
		}
	} else if i := strings.LastIndex(s, "/"); i >= 0 {
		s = s[i+1:]
	}
	if !channelNameRe.MatchString(s) {
		return ""
	}
	return s
}

// tgMessage is one parsed channel post.
type tgMessage struct {
	Channel string `json:"channel"`
	ID      int64  `json:"id"`
	Date    string `json:"date,omitempty"`
	Text    string `json:"text"`
	Files   string `json:"files,omitempty"`
	Preview string `json:"preview,omitempty"`
	FwdFrom string `json:"forwarded_from,omitempty"`
	URL     string `json:"url"`
	links   []string
}

func (m tgMessage) corpus() string {
	return strings.TrimSpace(m.Text + "\n" + m.Files + "\n" + m.Preview + "\n" + m.FwdFrom)
}

// tgPage is one parsed t.me/s page.
type tgPage struct {
	messages []tgMessage
	before   int64 // ID to page back from; 0 = no older page
	exists   bool  // the channel has a public preview
}

func (tg *Telegram) Run(ctx context.Context, in Input) (Result, error) {
	if tg.proxyErr != nil {
		return Result{}, tg.proxyErr
	}
	if tg.proxy != nil {
		in.HTTP = tg.proxy
	}
	m := matcher.New(in.Keywords)
	st := stateOf(in)

	seeds := map[string]bool{}
	var targets []string
	for _, raw := range tg.channels {
		if ch := channelName(raw); ch != "" && !seeds[strings.ToLower(ch)] {
			seeds[strings.ToLower(ch)] = true
			targets = append(targets, ch)
		}
	}
	discovered := stateStrings(st, "discovered")
	if tg.discover {
		for _, ch := range discovered {
			if !seeds[strings.ToLower(ch)] {
				targets = append(targets, ch)
			}
		}
	}

	var literals []string
	for _, k := range in.Keywords {
		if k.Enabled && k.Kind == "literal" {
			literals = append(literals, k.Value)
		}
	}
	if len(literals) > tg.maxQueries {
		literals = literals[:tg.maxQueries]
	}

	var (
		mu      sync.Mutex
		res     Result
		fetched int
		found   = map[string]int{} // discovered channel -> times referenced
		dead    = map[string]bool{}
	)
	jobs := make(chan string)
	var wg sync.WaitGroup
	for w := 0; w < tg.workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ch := range jobs {
				isSeed := seeds[strings.ToLower(ch)]
				msgs, ok, exists := tg.crawlChannel(ctx, in, st, ch, literals)
				mu.Lock()
				if ok {
					fetched++
				}
				if ok && !exists && !isSeed {
					dead[ch] = true
				}
				for _, msg := range msgs {
					res.ItemsFetched++
					res.Findings = append(res.Findings, tg.findings(msg, m)...)
					if isSeed {
						for _, l := range msg.links {
							if !seeds[strings.ToLower(l)] {
								found[l]++
							}
						}
					}
				}
				mu.Unlock()
			}
		}()
	}
feed:
	for _, ch := range targets {
		select {
		case <-ctx.Done():
			break feed
		case jobs <- ch:
		}
	}
	close(jobs)
	wg.Wait()

	if tg.discover {
		next := mergeDiscovered(discovered, found, dead, seeds, tg.discoverMax)
		if len(next) != len(discovered) || len(dead) > 0 {
			in.Logger.Info("telegram: channel discovery", "tracked", len(next),
				"previously", len(discovered), "dropped_dead", len(dead))
		}
		setStateStrings(st, "discovered", next)
	}

	if fetched == 0 && len(targets) > 0 {
		if tg.proxy == nil {
			return res, fmt.Errorf("telegram: no channels could be fetched; " +
				"if this network blocks t.me, set TELEGRAM_PROXY")
		}
		return res, fmt.Errorf("telegram: no channels could be fetched through TELEGRAM_PROXY")
	}
	return res, nil
}

// mergeDiscovered keeps previously discovered live channels, then adds the
// most-referenced new ones, up to max.
func mergeDiscovered(prev []string, found map[string]int, dead, seeds map[string]bool,
	max int) []string {
	have := map[string]bool{}
	var out []string
	for _, ch := range prev {
		k := strings.ToLower(ch)
		if dead[ch] || have[k] || seeds[k] || len(out) >= max {
			continue
		}
		have[k] = true
		out = append(out, ch)
	}
	cands := make([]string, 0, len(found))
	for ch := range found {
		cands = append(cands, ch)
	}
	sort.Slice(cands, func(i, j int) bool {
		if found[cands[i]] != found[cands[j]] {
			return found[cands[i]] > found[cands[j]]
		}
		return cands[i] < cands[j]
	})
	for _, ch := range cands {
		k := strings.ToLower(ch)
		if len(out) >= max {
			break
		}
		if have[k] || seeds[k] {
			continue
		}
		have[k] = true
		out = append(out, ch)
	}
	return out
}

// crawlChannel reads every message newer than the channel's cursor (or the
// backfill on first sight), advances the cursor, and runs due keyword
// searches. ok is false when the channel could not be fetched at all; exists
// is false when it has no public preview (private, deleted or renamed).
func (tg *Telegram) crawlChannel(ctx context.Context, in Input, st State, ch string,
	literals []string) (msgs []tgMessage, ok, exists bool) {
	cursorKey := "cursor:" + strings.ToLower(ch)
	cursor := stateInt(st, cursorKey)
	pages := tg.maxPages
	if cursor == 0 {
		pages = tg.backfillPages
	}

	newest := cursor
	pageURL := tg.baseURL + "/s/" + ch
	for p := 0; p < pages; p++ {
		if p > 0 {
			pacePause(ctx, tg.pause)
		}
		page, err := tg.fetchPage(ctx, in, pageURL, ch)
		if err != nil {
			in.Logger.Warn("telegram: fetch failed", "url", pageURL, "err", err)
			break
		}
		ok = true
		if p == 0 {
			exists = page.exists
		}
		reachedCursor := false
		for _, msg := range page.messages {
			if msg.ID <= cursor {
				reachedCursor = true
				continue
			}
			msgs = append(msgs, msg)
			if msg.ID > newest {
				newest = msg.ID
			}
		}
		if reachedCursor || page.before == 0 {
			break
		}
		pageURL = fmt.Sprintf("%s/s/%s?before=%d", tg.baseURL, ch, page.before)
	}
	if newest > cursor {
		setStateInt(st, cursorKey, newest)
	}

	// Search history per keyword. The timer is per channel AND keyword, so a
	// keyword added today searches every channel's history on the next run,
	// covering messages the cursor already moved past before it existed.
	if ok && exists {
		now := time.Now()
		for _, kw := range literals {
			key := "searched:" + strings.ToLower(ch) + ":" + strings.ToLower(kw)
			if !stateDue(st, key, tg.searchEvery, now) {
				continue
			}
			pacePause(ctx, tg.pause)
			page, err := tg.fetchPage(ctx, in,
				tg.baseURL+"/s/"+ch+"?q="+url.QueryEscape(kw), ch)
			if err != nil {
				in.Logger.Warn("telegram: search failed", "channel", ch, "err", err)
				continue
			}
			msgs = append(msgs, page.messages...)
			setStateInt(st, key, now.Unix())
		}
	}
	return msgs, ok, exists
}

// fetchPage fetches and parses one t.me/s page.
func (tg *Telegram) fetchPage(ctx context.Context, in Input, pageURL, ch string) (tgPage, error) {
	doc, err := fetchDoc(ctx, in.HTTP, pageURL)
	if err != nil {
		return tgPage{}, err
	}
	return parseTelegramPage(doc, tg.baseURL, ch), nil
}

var tgLinkRe = regexp.MustCompile(`(?i)(?:https?://)?(?:t\.me|telegram\.me)/(?:s/)?([A-Za-z][A-Za-z0-9_]{3,31})`)

// parseTelegramPage extracts messages, the older-page cursor, and whether the
// channel has a public preview.
func parseTelegramPage(doc *goquery.Document, baseURL, ch string) tgPage {
	var page tgPage
	page.exists = doc.Find(".tgme_channel_info").Length() > 0 ||
		doc.Find(".tgme_widget_message").Length() > 0

	var minID int64
	doc.Find(".tgme_widget_message[data-post]").Each(func(_ int, s *goquery.Selection) {
		post, _ := s.Attr("data-post") // "channel/1234"
		i := strings.LastIndex(post, "/")
		if i < 0 {
			return
		}
		id, err := strconv.ParseInt(post[i+1:], 10, 64)
		if err != nil {
			return
		}
		if minID == 0 || id < minID {
			minID = id
		}
		msg := tgMessage{
			Channel: ch,
			ID:      id,
			Text:    strings.TrimSpace(s.Find(".tgme_widget_message_text").First().Text()),
			URL:     baseURL + "/" + post,
		}
		msg.Date, _ = s.Find(".tgme_widget_message_date time").Attr("datetime")

		var files []string
		s.Find(".tgme_widget_message_document_title, .tgme_widget_message_document_extra").
			Each(func(_ int, f *goquery.Selection) {
				if t := strings.TrimSpace(f.Text()); t != "" {
					files = append(files, t)
				}
			})
		msg.Files = strings.Join(files, " | ")

		pv := s.Find(".tgme_widget_message_link_preview")
		if pv.Length() > 0 {
			msg.Preview = strings.TrimSpace(strings.Join([]string{
				pv.Find(".link_preview_site_name").Text(),
				pv.Find(".link_preview_title").Text(),
				pv.Find(".link_preview_description").Text(),
				pv.AttrOr("href", ""),
			}, " "))
		}

		fwd := s.Find(".tgme_widget_message_forwarded_from_name")
		msg.FwdFrom = strings.TrimSpace(fwd.Text())
		linkSet := map[string]bool{}
		addLink := func(raw string) {
			if name := channelName(raw); name != "" && !strings.EqualFold(name, ch) &&
				!strings.HasSuffix(strings.ToLower(name), "bot") && !linkSet[name] {
				linkSet[name] = true
				msg.links = append(msg.links, name)
			}
		}
		if href, ok := fwd.Attr("href"); ok {
			addLink(href)
		}
		s.Find(".tgme_widget_message_text a[href]").Each(func(_ int, a *goquery.Selection) {
			href := a.AttrOr("href", "")
			if tgLinkRe.MatchString(href) {
				addLink(href)
			}
		})
		for _, mm := range tgLinkRe.FindAllStringSubmatch(msg.Text, -1) {
			addLink(mm[1])
		}
		// Hrefs in the text carry the real URLs behind anchor text (mega,
		// gofile, onion mirrors) — keep them matchable.
		s.Find(".tgme_widget_message_text a[href]").Each(func(_ int, a *goquery.Selection) {
			if h := a.AttrOr("href", ""); h != "" && !strings.Contains(msg.Text, h) {
				msg.Text += "\n" + h
			}
		})
		page.messages = append(page.messages, msg)
	})

	if more, ok := doc.Find(".tme_messages_more[data-before]").Attr("data-before"); ok {
		page.before, _ = strconv.ParseInt(more, 10, 64)
	} else if minID > 1 && len(page.messages) > 0 {
		page.before = minID
	}
	return page
}

// findings matches one message; the full message rides in Raw so IOC and
// credential extraction sees more than the excerpt.
func (tg *Telegram) findings(msg tgMessage, m *matcher.Matcher) []models.Finding {
	text := msg.corpus()
	if text == "" {
		return nil
	}
	raw, _ := json.Marshal(msg)
	return scanText("telegram", msg.URL, text, string(raw), m)
}
