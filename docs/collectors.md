# Collectors

openTIcollect runs 23 collectors, each on its own schedule with jitter,
exponential backoff, and a time budget. **17 of them need no key.** A
collector that is missing its configuration shows as *misconfigured* on the
**Sources** page and never blocks the others.

[Back to the README](../README.md)

## The list

### Leaks and underground

| Collector | Watches | Key |
|---|---|---|
| `telegram` | Public channels, read with a saved position per channel. Scans file names, link previews, and forwards, and discovers new channels | none |
| `darkweb` | Ahmia search, plus a budgeted Tor crawl of your onion list, search hits, live ransomware leak sites, and previously found onions | none (Tor for the crawl) |
| `ransomware` | Victim posts on ransomware leak sites (ransomware.live, RansomLook), plus a search of older posts | none |
| `pastes` | New public pastes on dpaste and ideone, and Pastebin through its scraping API. Each paste is read once | none (Pastebin needs `PASTEBIN_SCRAPE`) |
| `github` | Public code naming your domains next to passwords, secrets, or tokens: on the same or the next line. Domain lists and blocklists are ignored | `GITHUB_TOKEN` |
| `stealerexposure` | Infostealer logs. Daily, for each of your domains: how many infected machines hold logins for it, split into your staff, your customers and third parties (Hudson Rock's free OSINT API). Alerts on first sight and whenever a count rises, with the exposed login URLs and stealer families | none |
| `hibp` | HIBP breach catalog and Pwned Passwords | none |
| `intelx` | Intelligence X free-tier search | `INTELX_API_KEY` |

### Domains and impersonation

| Collector | Watches | Key |
|---|---|---|
| `certwatch` | Certificate Transparency. New TLS certificates naming your brand outside your domains (crt.sh), and new hostnames under your own domains (Cert Spotter) | none |
| `lookalike` | Typosquat and lookalike domains: checked in DNS, for mail servers, and on the web; dated through RDAP | none |
| `domainwatch` | Your own domains: DNS changes, dangling CNAMEs (subdomain takeover), expiry, SPF and DMARC | none |
| `phishfeeds` | Live phishing infrastructure: OpenPhish, Phishing.Database, Phishing Army, and every domain registered the day before (WhoisDS), matched against your brand words, your domains and typos of them | none |
| `urlscan` | urlscan.io scans of pages on domains under 30 days old whose title names your brand, or that load files from your site | none (optional `URLSCAN_API_KEY`) |

The first three are covered in depth in [Domain protection](domain-protection.md).

How `phishfeeds` and `urlscan` decide:

- **Matching.** An entry matches when one of these holds:
  - the host carries your brand as a word (`acme-login.top`, `acme-verify.vercel.app`)
  - the address contains your domain (`acme.com.secure-login.xyz`, `evil.example/acme.com/`)
  - it is a typo of your domain under any suffix (`acrne.top`)

  A brand word inside a longer word (`acmesecure`) counts only for words of
  five letters or more. Your own domains, defensive registrations and a
  brand's own site never match.
- **Severity.**
  - critical:
    - a phishing feed lists a host that carries your brand as a word, your domain, or a typo of it
    - a scanned page both names your brand in its title and imitates or hotlinks you
    - a new domain's page names your brand
  - warn:
    - a feed entry has your brand only inside a longer word
    - a page names your brand in its title, with nothing else against it
    - a new domain has mail servers or serves a web page
  - info: a new domain that matches but does not resolve
- **Safe links.** A finding never links to the phishing page. It links to
  urlscan.io's page for the host or scan, and addresses in excerpts are
  defanged (`hxxps://acme-login[.]top`).
- **Noise for very large brands.** For a brand the size of PayPal, urlscan
  also finds pages that are brand abuse rather than phishing: fee
  calculators, sandbox demos, account resellers. They come in as warn or
  critical and are quick to suppress by host.

### Your own watch targets

| Collector | Watches | Key |
|---|---|---|
| `secretscanner` | Exposed keys and credentials at the URLs you list in `SECRETSCAN_URLS` | none |
| `webscraper` | Your `WEBSCRAPER_URLS` watchlist, one link deep. Honors robots.txt. Pages of your own domains, and a keyword's own site (`acme` on acme.com), are checked for exposed secrets instead of keyword matches | none |
| `rssfeeds` | Breach, leak, and ransomware news feeds (curated defaults) | none |

### Threat-intel feeds

| Collector | Watches | Key |
|---|---|---|
| `otx` | AlienVault OTX subscribed pulses | `OTX_API_KEY` |
| `abusech` | URLhaus, ThreatFox, and MalwareBazaar | `ABUSECH_AUTH_KEY` |
| `feodo` | Feodo Tracker botnet C2 list | none |
| `abuseipdb` | AbuseIPDB blacklist | `ABUSEIPDB_API_KEY` |
| `pulsedive` | Pulsedive indicator lookups | `PULSEDIVE_API_KEY` |
| `nvd` | NVD CVE feed | optional `NVD_API_KEY` |
| `cisakev` | CISA Known Exploited Vulnerabilities catalog | none |

## Health: sources that stop working are flagged

A source that stops working is never shown as healthy. The **Sources** page
and the Dashboard's **Needs attention** list show a source as:

- **Failing.** Its last run failed. The error is shown.
- **Degraded.** A run worked only in part, or a source that used to return
  items has returned nothing for its last 3 runs. For example, one paste
  site was blocked, or crt.sh answered with stale data.
- **Auto-paused.** It failed 12 runs in a row. The last error is shown.
  Switching the source back on clears the pause.

Breakage also reaches you, through the webhook and email you set up for
findings:

- A source that fails 3 runs in a row sends one message. Being auto-paused
  sends one critical message.
- The next good run sends one "working again" message.
- The Tor proxy is checked every minute (`TELEGRAM_PROXY` too, if it is a
  separate proxy). While it does not answer, every page shows a
  *Collection stopped* banner, and one message goes out when it stops and
  one when it is back.

These messages have source `openticollect` and keyword `source-health` in
the webhook payload. They are not stored as findings. A restart does not
repeat them.

The **pastes** collector rests a paste site that fails 3 runs in a row: for
10 minutes, doubling up to 6 hours. Then it tries the site again. While a
site rests, it is not fetched and not logged every minute.

The **Test** button runs any source on demand. A test does not move its crawl
position.

## How the crawlers work

### Telegram

Each channel is read through its public `t.me/s/` preview. No account or API
key is needed.

- **Position per channel.** The newest message ID read in each channel is
  saved. Each run pages back until it reaches that ID. A channel that posts
  hundreds of messages between runs loses none of them. A new channel is read
  back `TELEGRAM_BACKFILL_PAGES` pages deep; the default is 3 pages, about 20
  posts each.
- **Full message content.** It scans:
  - message text
  - attached file names, where dumps like `acme_users.sql` appear
  - link previews and forwards
  - the real URLs behind links
- **Discovery.** It also crawls channels that your channels forward from or
  link to.
  - Discovery goes one hop from your seed channels, so it doesn't drift.
  - It is capped by `TELEGRAM_DISCOVER_MAX` (default 30).
  - Dead channels are dropped automatically.
- **History search.** Each keyword is searched in each channel's history. A
  keyword you add today searches every channel on the next run.
- **Blocked networks.** An ISP or firewall may block t.me; every fetch then
  ends in `TLS handshake timeout`. Set `TELEGRAM_PROXY` to send only the
  Telegram traffic through a proxy. Values:
  - `socks5h://127.0.0.1:40000` for
    [Cloudflare WARP](https://developers.cloudflare.com/warp-client/) in proxy
    mode
  - `tor`, to reuse `TOR_PROXY`
  - `socks5h://` or `http://` pointing at a server of your own

  With `socks5h`, the proxy resolves DNS, so a poisoned local resolver doesn't
  matter. A bad setting fails every run and shows the reason. Traffic never
  falls back to the blocked direct path.

### Dark web

Without Tor, the collector searches Ahmia's index. With `TOR_PROXY` set,
each run crawls from these seeds, in priority order:

1. your `ONION_URLS`
2. onion results from Ahmia and any `ONION_SEARCH_URLS` engines
3. the ransomware leak sites that ransomware.live currently lists as
   reachable (`DARKWEB_RANSOMWARE_SEEDS`)
4. a rotating batch of onion services found in earlier runs

How the crawl runs:

- **Limits.** It follows links within each site to `DARKWEB_DEPTH`, within a
  page budget (`DARKWEB_MAX_PAGES`), using `TOR_CONCURRENCY` parallel fetches.
- **Circuits.** Each onion site gets its own Tor circuit, so one slow site
  cannot stall the rest.
- **Discovery.** Links to other onion sites are saved for later runs. This
  grows coverage while keeping every run bounded.
- **Downloads.** Binary downloads are never fetched.
- **Search results.** A search result becomes a finding only if its title,
  snippet, or address contains your keyword. Every result is still crawled,
  and the page itself is matched.

## What leaves your machine

Most collectors download whole lists or public pages, which tells no one what
you watch. Three send your names to a third party:

| Collector | Sends | To |
|---|---|---|
| `stealerexposure` | each of your domains, once a day | Hudson Rock |
| `urlscan` | your brand words and domains, every 6 hours | urlscan.io (searches are not public) |
| `github` | each of your domains | GitHub code search |

The names are public, but the queries show someone monitors them. If that
matters, turn these collectors off on **Sources**.

## Known limits

- **Telegram** covers public channels only. Private groups would need a
  logged-in account, which this tool deliberately avoids.
- **Certificate Transparency brand search** uses crt.sh, the only free CT
  search that matches a substring such as `%acme%`.
  - Its index can trail the logs by months. In December 2026 its newest
    certificate was three months old.
  - When the index is behind, `certwatch` shows as *Degraded* with the date of
    the newest certificate.
  - Your own domains are checked through Cert Spotter, which is current but
    matches exact domains only.
- **Paste sites** are limited to the ones with a public list of recent pastes
  and free raw text: dpaste and ideone.
  - Pastebin's public archive has only listed 42-day-old pastes, whose raw
    links answer 404, since December 2026. So Pastebin is read only through
    its scraping API, which needs a PRO account and an allowlisted IP.
  - Turn it on with `PASTEBIN_SCRAPE=true`.
- **X (Twitter) is not covered.** Reading X needs an account or a Nitter
  instance, and the public Nitter instances have shut down, so the X
  collector was removed in 0.9.0.
- **Stealer logs** come as counts and URLs from Hudson Rock's free API, not
  the logs themselves. Very large domains (paypal.com) are refused by the
  free search; they show as a warning and are retried after a week.
- **Newly registered domains** come from WhoisDS's free daily sample, about
  70,000 domains a day. It is a large share of new .com and generic
  registrations but not all of them. Country-code domains are thinly
  covered.
- **urlscan** sees only pages someone submitted for scanning. The keyless
  search allows 30 queries a minute; after a 429 the collector waits an
  hour.
- **The dark web** changes constantly. Leak sites move and go down, and some
  pages need JavaScript or a CAPTCHA. The crawler reads what is reachable as
  plain HTML.
