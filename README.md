<p align="center">
  <img src="web/static/logo.svg" alt="openTIcollect" width="360">
</p>

<h3 align="center">Self-hosted brand, domain, and leak monitoring.</h3>
<p align="center">It watches the dark web, Telegram, ransomware leak sites, Certificate Transparency logs, DNS, public code, and paste sites, and reports when your name turns up.</p>

<p align="center">
  <img alt="Go 1.25+" src="https://img.shields.io/badge/Go-1.25%2B-00ADD8?logo=go&logoColor=white">
  <img alt="Single static binary" src="https://img.shields.io/badge/binary-static%2C%20CGO--free-2ea44f">
  <a href="https://github.com/ahmadjehad2000/openticollect/releases"><img alt="Latest release" src="https://img.shields.io/github/v/release/ahmadjehad2000/openticollect?sort=semver"></a>
  <img alt="Docker image on ghcr.io" src="https://img.shields.io/badge/docker-ghcr.io-2496ED?logo=docker&logoColor=white">
  <img alt="STIX 2.1" src="https://img.shields.io/badge/export-STIX%202.1-6f42c1">
  <img alt="Collectors" src="https://img.shields.io/badge/collectors-21-orange">
  <img alt="No API keys required" src="https://img.shields.io/badge/API%20keys-optional-lightgrey">
  <a href="LICENSE"><img alt="MIT License" src="https://img.shields.io/badge/license-MIT-green"></a>
</p>

<p align="center">
  <a href="#quickstart">Quickstart</a> ·
  <a href="#the-console">Console</a> ·
  <a href="#what-it-watches">What it watches</a> ·
  <a href="#how-the-crawlers-work">Crawlers</a> ·
  <a href="#domain-protection">Domain protection</a> ·
  <a href="#integrations">Integrations</a> ·
  <a href="#configuration">Configuration</a>
</p>

---

Give openTIcollect a watchlist: your domains, brand names, product names, and
executives. It crawls where leaks and impersonation actually happen, matches
everything against that list, scores each hit, and alerts you. It is one
static binary with the web console built in. It needs no database server, no
front-end build, and no API key to start.

<p align="center">
  <img src="docs/screenshots/hero.png" alt="The openTIcollect console: a stealer-log finding open in the triage drawer beside the risk-sorted findings list, and the same list on a phone" width="960">
</p>

## Why it's different

- **Stateful crawlers, not page polling.** Every crawler remembers where it
  stopped. Telegram resumes from the last message ID it read in each channel,
  so nothing posted between runs is missed. The dark-web crawler remembers
  every onion service it has seen and works through them over later runs.
- **Coverage grows by itself.** Telegram channels that your channels forward
  from are discovered and crawled. Onion links found on one site become seeds
  for the next run. Live ransomware leak sites are pulled in automatically.
- **It hunts impersonation, not just mentions.** New TLS certificates
  carrying your brand, registered typosquats with mail servers, and lookalike
  sites whose pages name you are flagged before a phishing campaign starts.
- **Evidence-driven severity.** A parked typosquat is `info`, one with mail
  servers is `warn`, and one whose page names your brand is `critical`. A
  leaked credential naming your domain is always `critical`. Every risk score
  from 0 to 100 can be traced to the signals behind it.
- **Small and auditable.** About 9k lines of plain Go and six direct
  dependencies (SQLite, HTML and feed parsers, robots.txt, dotenv, SOCKS): no
  ML, no LLM, no ORM, and no web framework.

## The console

The web console is built into the binary, and it is made for triage. You
open the console, work down the list in risk order, and close findings
without losing your place.

| | |
|---|---|
| **Sidebar shell** | Every page is one click away, with a live count of findings that still need triage. Pages change without full reloads. |
| **Triage drawer** | A finding opens beside the list. It shows the risk score, source link, excerpt, extracted indicators, and leaked credentials with passwords masked. One click marks it reviewed or suppressed, and the list updates in place. |
| **Fast filters** | Severity, risk floor, and sort order apply as you click. Choose several sources at once in one popover. |
| **Bulk triage** | Tick rows and a floating bar acts on all of them at once. |
| **Suppress similar** | From a noisy finding, make a rule in two clicks: same host, same registrable domain, or text that contains a phrase, optionally for one collector and keyword, forever or for 30 or 90 days. Matching active findings are suppressed at once; new ones arrive suppressed, are never alerted on, and are kept as evidence with a hit count. |
| **Notes and history** | Each finding keeps a timeline of notes and status changes, with who made them (the login user, or `local` without a login). |
| **Live updates** | Dashboard, Findings, Archive, and Sources refresh themselves every 30 seconds, and the sidebar shows which collectors are running right now. A refresh waits while you are working (drawer open, rows ticked, typing, a filter open) and pauses in background tabs. One switch pauses it, remembered per browser. Collectors keep their own schedules: the 30 seconds is the console, not the crawl rate. |
| **Keyboard** | On Findings, `j` and `k` move between rows, `Enter` opens one, and `Esc` closes it. |
| **Phones** | The sidebar folds into a menu, the list keeps time, source, excerpt, and risk on screen, and the drawer opens full-screen with its actions in thumb reach. |

<table>
  <tr>
    <td width="50%"><img src="docs/screenshots/findings.png" alt="Findings sorted by risk: a correlated alert, a ransomware leak-site listing, stealer logs on Telegram, secrets in public code, and a lookalike phishing domain"><br><sub><b>Findings.</b> Every active match, highest risk first, with severity on the row edge.</sub></td>
    <td width="50%"><img src="docs/screenshots/finding-detail.png" alt="Triage drawer for a Telegram stealer-log finding with indicators and masked leaked credentials"><br><sub><b>Triage drawer.</b> Risk, source, indicators, and masked credentials, without leaving the list.</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/screenshots/dashboard.png" alt="Dashboard: critical findings awaiting triage, new in 24 hours, source health, and the triage queue"><br><sub><b>Dashboard.</b> Critical findings awaiting triage, what arrived in the last 24 hours, and the health of each source.</sub></td>
    <td width="50%"><img src="docs/screenshots/correlation.png" alt="Correlation page with the built-in engine note and four custom rules"><br><sub><b>Correlation.</b> The built-in engine plus your own rules: keyword, minimum sources, window, and severity.</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/screenshots/filters.png" alt="Findings filtered to three sources, with the sources popover open"><br><sub><b>Filters.</b> Severity applies as you click; pick sources together in one popover.</sub></td>
    <td width="50%"><img src="docs/screenshots/bulk-triage.png" alt="Three findings selected with the floating bulk-action bar"><br><sub><b>Bulk triage.</b> Select rows and act on them together; the list updates in place.</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/screenshots/sources-crawlers.png" alt="Sources page showing the crawler collectors with last error, health and an on-demand test"><br><sub><b>Sources.</b> Each crawler's last run, last error, and health over recent runs, plus an on-demand test.</sub></td>
    <td width="50%"><img src="docs/screenshots/analytics.png" alt="Analytics: findings per day, findings per source, and indicator types"><br><sub><b>Analytics.</b> Findings per day, yield per source, and the indicator mix.</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/screenshots/keywords.png" alt="Keywords page with the add form and the watchlist, including regular expressions"><br><sub><b>Keywords.</b> Your watchlist: whole words or regular expressions, each with a severity.</sub></td>
    <td width="50%"><img src="docs/screenshots/settings.png" alt="Settings page with section links, effective values and a sticky save bar"><br><sub><b>Settings.</b> The configuration in effect, editable in place, with secrets masked.</sub></td>
  </tr>
</table>

<table>
  <tr>
    <td width="33%" align="center"><img src="docs/screenshots/mobile-findings.png" alt="Findings list on a phone" width="240"><br><sub><b>List.</b> When, source, excerpt, and risk stay on screen.</sub></td>
    <td width="33%" align="center"><img src="docs/screenshots/mobile-menu.png" alt="Navigation menu open on a phone" width="240"><br><sub><b>Menu.</b> The sidebar folds behind one button.</sub></td>
    <td width="33%" align="center"><img src="docs/screenshots/mobile-drawer.png" alt="Finding drawer on a phone" width="240"><br><sub><b>Drawer.</b> Full-screen, with review actions in thumb reach.</sub></td>
  </tr>
</table>

| Page | What it is for |
|---|---|
| Dashboard | critical findings awaiting triage, new in the last 24 hours, source health, and the triage queue |
| Findings | active matches with risk scores; filter by severity, risk, and source; open one in the drawer |
| Archive | reviewed and suppressed findings, which can be restored |
| Correlation | correlated alerts and custom correlation rules |
| Analytics | findings over time, yield per source, and the indicator mix |
| Sources | live status (running now and for how long), last error, health, and next run for each collector; test any source on demand; auto-paused and degraded sources say why |
| Keywords | your watchlist (literal or regex, a severity, optional exclusions and collector scope), bulk add, CSV import and export, your owned and defensive domains, and suppression rules |
| Settings | the configuration in effect, with secrets masked, editable in place |
| Logs | recent application logs |

The pages are rendered on the server and use htmx for in-place updates. They
run under a strict Content-Security-Policy: no inline scripts or styles and
no third-party requests. Set `BASIC_AUTH_USER` and `BASIC_AUTH_PASS` to put
the console behind a password.

<sub>Screenshots use a demo dataset for Contoso and ContosoPay, built on Microsoft's fictional
example company. All names, domains, channels, repositories, and addresses are illustrative; IPs
come from documentation ranges, and onion addresses are randomly generated.</sub>

## How it works

```mermaid
flowchart LR
    subgraph Sources
        direction TB
        TG[Telegram channels]
        DW[Dark web over Tor]
        RW[Ransomware leak sites]
        CT[Certificate Transparency]
        DNS[DNS typosquats]
        GH[GitHub code]
        PS[Pastes, feeds, threat intel]
    end
    Sources --> M[Match<br/>whole-word, homoglyph-folded,<br/>literal or regex]
    M --> E[Enrich<br/>IOCs, leaked credentials,<br/>0-100 risk score]
    E --> C[Correlate<br/>across sources and indicators]
    C --> DB[(SQLite)]
    DB --> UI[Web console]
    DB --> API[JSON and STIX 2.1 API]
    C --> N[Webhook and email alerts]
    DW -. newly found onions .-> DW
    TG -. forwarded-from channels .-> TG
```

1. **Collect.** 21 collectors run on independent schedules, with jitter,
   exponential backoff, and a time budget per source.
2. **Match.** Text is normalized first: case, accents, extra whitespace and
   Unicode look-alikes are folded, and defanged indicators like `acme[.]com`
   or `hxxps://` are read as written. Literal keywords then match whole words
   only, so a Cyrillic spoof of your brand still matches but `acme` never
   hits `acmecorp`. Regex keywords are case-insensitive and run on the same
   normalized text. A keyword can list exclusions (`acme` unless the text
   says `acme brick`) and be limited to some collectors. Suppression rules
   then mark known noise as suppressed instead of alerting.
3. **Enrich.** Each hit is parsed for indicators (IPs, domains, URLs, emails,
   hashes, CVEs, crypto addresses) and leaked credentials, which are masked,
   then scored. Only real domains count (a known public suffix, or a Tor
   onion address), and private, loopback and link-local IPs are ignored.
4. **Correlate.** The same keyword or indicator appearing across sources is
   promoted to a higher-confidence alert. Suppressed findings do not count.
5. **Notify.** New findings go to a signed webhook and/or email, filtered by
   minimum severity.

## Quickstart

There are four ways to run it. Each serves the console on
http://localhost:8080, reachable from this machine only until you read
[Security](#security).

**Release binary** (one file, no dependencies). Download the archive for
your system from [Releases](https://github.com/ahmadjehad2000/openticollect/releases),
check it against `SHA256SUMS`, and run it:

```bash
sha256sum -c SHA256SUMS --ignore-missing
```

```bash
tar xzf openticollect_*_linux_amd64.tar.gz && cd openticollect_*_linux_amd64 && ./openticollect
```

On Windows, unzip and run `openticollect.exe`. The database is created as
`openticollect.db` in the working directory; set `DATABASE_PATH` to move it.

**Docker image** (amd64 and arm64):

```bash
docker run -d --name openticollect -p 127.0.0.1:8080:8080 -v openticollect-data:/data ghcr.io/ahmadjehad2000/openticollect:latest
```

**Docker Compose** (adds the optional Tor proxy; the SQLite database persists
in `./data`):

```bash
cp .env.backup .env
```

The container runs as an unprivileged user (uid 10001), so give it the data
directory (Docker Desktop on macOS and Windows does not need this):

```bash
mkdir -p data && sudo chown 10001:10001 data
```

```bash
docker compose --profile tor up -d
```

That starts the app on http://localhost:8080 with a Tor proxy alongside it.
The port is published on this machine only; see [Security](#security) before
opening it to other machines.
Set `TOR_PROXY=socks5://tor:9050` in `.env` to switch on the dark-web crawl.
Use `docker compose up -d` to run without Tor.

**From source** (Go 1.25+):

```bash
make run
```

**Upgrading from an untagged build?** Version 0.9.0 changes a few defaults:
the console binds to `127.0.0.1`, the image runs as uid 10001, and regex
keywords are case-insensitive. Read the
[breaking changes](CHANGELOG.md#breaking-changes) before upgrading.

Then open the **Keywords** page and add:

- each **domain you own**, such as `acme.com`. This drives CT watch, typosquat
  hunting, and GitHub leak search.
- **brand and product names**, such as `Acme`, `AcmePay`, or `Acme Industries`.
- anything sensitive enough to warrant a regex, such as an internal hostname
  pattern or an API key prefix.

Findings appear on the **Findings** page as the collectors run, each scored
and ready to triage.

## What it watches

| Collector | Watches | Key |
|---|---|---|
| `telegram` | Public channels, read with a saved position per channel; scans file names, link previews, and forwards; discovers new channels | none |
| `darkweb` | Ahmia search, plus a budgeted Tor crawl of your onion list, search hits, live ransomware leak sites, and previously found onions | none (Tor for the crawl) |
| `ransomware` | Victim posts on ransomware leak sites (ransomware.live, RansomLook), plus a search of older posts | none |
| `certwatch` | Certificate Transparency: new TLS certificates naming your brand outside your domains (crt.sh), and new hostnames under your own domains (Cert Spotter) | none |
| `lookalike` | Typosquat and lookalike domains, checked in DNS, for mail servers, and on the web; dated through RDAP | none |
| `domainwatch` | Your own domains: DNS changes, dangling CNAMEs (subdomain takeover), expiry, SPF and DMARC | none |
| `github` | Public code naming your domains next to passwords, secrets, or tokens | `GITHUB_TOKEN` |
| `pastes` | New public pastes on Pastebin, dpaste, and ideone; each paste is read once | none (optional `PASTEBIN_SCRAPE`) |
| `x` | X (Twitter) search through a Nitter instance | none |
| `hibp` | HIBP breach catalog and Pwned Passwords | none |
| `intelx` | Intelligence X free-tier search | `INTELX_API_KEY` |
| `secretscanner` | Exposed keys and credentials at the URLs you list in `SECRETSCAN_URLS` | none |
| `webscraper` | Your `WEBSCRAPER_URLS` watchlist, honoring robots.txt | none |
| `rssfeeds` | Breach, leak, and ransomware news feeds (curated defaults) | none |
| `otx` | AlienVault OTX subscribed pulses | `OTX_API_KEY` |
| `abusech` | URLhaus, ThreatFox, and MalwareBazaar | `ABUSECH_AUTH_KEY` |
| `feodo` | Feodo Tracker botnet C2 list | none |
| `abuseipdb` | AbuseIPDB blacklist | `ABUSEIPDB_API_KEY` |
| `pulsedive` | Pulsedive indicator lookups | `PULSEDIVE_API_KEY` |
| `nvd` | NVD CVE feed | optional `NVD_API_KEY` |
| `cisakev` | CISA Known Exploited Vulnerabilities catalog | none |

**15 of the 21 work with no key.** A collector missing its configuration
shows as *misconfigured* on the **Sources** page and never blocks the rest.
That page also tracks each source's success rate and has a **Test** button
that runs any source on demand without moving its crawl position.

Sources that stop seeing are flagged, not hidden. The **Sources** page and the
Dashboard's **Needs attention** list show a source as:

- *Auto-paused*, with the last error, after 12 failed runs in a row. Switching
  it back on clears the pause.
- *Degraded* when a run worked only in part (one paste site blocked, or crt.sh
  answering with stale data), or when a source that used to return items has
  returned nothing for its last 3 runs.

## How the crawlers work

### Telegram

Each channel is read through its public `t.me/s/` preview, so no account or
API key is needed.

- **Position per channel.** The newest message ID read in each channel is
  saved. Each run pages back until it reaches that ID, so a channel posting
  hundreds of messages between runs loses none of them. A new channel is
  backfilled a few pages deep.
- **Full message content.** Text, attached file names (where dumps like
  `acme_users.sql` appear), link previews, forwards, and the real URLs behind
  links are all scanned.
- **Discovery.** Channels that your channels forward from or link to are
  crawled too. Discovery goes one hop from your seed channels, so it doesn't
  drift; it is capped by `TELEGRAM_DISCOVER_MAX`, and dead channels are
  dropped automatically.
- **History search.** Each keyword is searched in each channel's history. A
  keyword you add today searches every channel on the next run.
- **Blocked networks.** Where an ISP or firewall blocks t.me (every fetch
  ends in `TLS handshake timeout`), set `TELEGRAM_PROXY` to send only the
  Telegram traffic through a proxy: `socks5h://127.0.0.1:40000` for
  [Cloudflare WARP](https://developers.cloudflare.com/warp-client/) in proxy
  mode, `tor` to reuse `TOR_PROXY`, or `socks5h://` or `http://` to a server
  of your own. With `socks5h`, DNS is resolved by the proxy, so a poisoned
  local resolver doesn't matter. A bad setting fails every run with the
  reason; traffic never falls back to the blocked direct path.

### Dark web

Without Tor, Ahmia's index is searched. With `TOR_PROXY` set, each run crawls
from these seeds, in priority order:

1. your `ONION_URLS`
2. onion results from Ahmia and any `ONION_SEARCH_URLS` engines
3. the ransomware leak sites that ransomware.live currently lists as reachable
4. a rotating batch of onion services found in earlier runs

The crawl follows links within each site to `DARKWEB_DEPTH`, within a page
budget (`DARKWEB_MAX_PAGES`), using `TOR_CONCURRENCY` parallel fetches. **Each
onion site gets its own Tor circuit**, so one slow site cannot stall the rest.
Links to other onion sites are saved for later runs, which grows coverage
while keeping every run bounded. Binary downloads are never fetched.

## Domain protection

Domain keywords such as `acme.com` are protected automatically. On the
**Keywords** page, **Domains you own** adds more without matching their name
everywhere, and records *defensive registrations* (say `acme-login.com`,
bought to keep it from others) so they are recognised as yours and never
reported.

For every domain you protect:

| Signal | Collector | Severity |
|---|---|---|
| Your brand on a ransomware leak site | `ransomware` | `critical` when it's the victim's name or domain |
| New TLS certificate for `acme-login.com`, `acme.com.verify.net`, and so on | `certwatch` | the keyword's severity, one alert per foreign domain |
| New hostname under your own domain in a certificate (shadow IT, a forgotten staging site, or someone else's certificate for your name) | `certwatch` | `info`; the first run only records what already exists |
| Registered typosquat that is parked | `lookalike` | `info` |
| Typosquat with working mail servers, able to send phishing | `lookalike` | `warn` |
| Lookalike site whose page names your brand | `lookalike` | `critical` |
| Typosquat that redirects to a domain you own | `lookalike` | `info`, marked as your own defensive registration |
| Lookalike registered in the last 30 days | `lookalike` | raised one level, with registration date, registrar and hosting network |
| Name servers or mail servers of your domain changed | `domainwatch` | `critical` |
| SPF or DMARC record changed | `domainwatch` | `warn` |
| Subdomain pointing at a name that no longer exists, or at an unclaimed S3 bucket, GitHub Pages site, Heroku app or Azure site (takeover risk) | `domainwatch` | `critical` |
| Domain registration expiring within 30 days, or the domain gone from DNS | `domainwatch` | `warn` |
| Missing SPF or DMARC, or DMARC `p=none` | `domainwatch` | `info` (`warn` for SPF `+all`) |
| Your domain in public code next to a secret | `github` | escalated to `critical` when a credential names your brand |

The typosquat engine generates candidates by omission, repetition,
transposition, keyboard slips, homoglyphs (`rn`→`m`, `l`→`1`), bit flips,
hyphenation, phishing affixes (`acme-login`, `secure-acme`), and TLD swaps,
checking the most abused kinds (phishing words and look-alike letters) first.
A candidate that does not exist is skipped for a week, so after the first
run each hunt only re-resolves what changed. Registration data comes from
RDAP and the hosting network from Team Cymru's DNS service, both free and
cached for a week. If the local DNS resolver does not answer both address
and mail-server lookups, it switches to DNS-over-HTTPS by itself.

`domainwatch` checks your domains every 6 hours. Its first run records the
DNS baseline, so it reports changes from then on. Subdomains come from a
list of common names plus every hostname `certwatch` has seen in
Certificate Transparency.

## Integrations

### Read API and STIX 2.1

Set `API_KEY` to turn on `/api/*`, authenticated with
`Authorization: Bearer <key>`:

| Endpoint | Returns |
|---|---|
| `GET /api/findings` | findings as JSON; filter by source, severity, status, `min_risk` |
| `GET /api/findings.csv` | the same filters as `/api/findings`, as CSV (up to 50,000 rows) |
| `GET /api/findings/{id}` | one finding with its extracted indicators |
| `GET /api/indicators` | extracted indicators; filter by kind or value |
| `GET /api/stix` | a STIX 2.1 bundle of indicators, for SIEM or threat-intel platform ingestion |

Without `API_KEY` the API stays off and returns `503`.

### Webhook

New findings are sent as JSON POSTs. When `WEBHOOK_SECRET` is set, each
request carries `X-Webhook-Signature`, a hex HMAC-SHA256 of the body.

```json
{
  "id": 1234,
  "timestamp": "2026-05-22T10:15:00Z",
  "source": "pastes",
  "source_url": "https://pastebin.com/abcd1234",
  "matched_keyword": "acme.com",
  "severity": "critical",
  "excerpt": "...credentials for acme.com found in this dump...",
  "host": "openticollect.local"
}
```

### Correlation

This runs with no setup. It raises an alert when a keyword appears in 2 or
more sources within 24h, when one keyword has a burst of activity, or when
the same indicator (an IP, a hash, a domain) appears across sources. Custom
rules on the **Correlation** page set exact thresholds: keyword, minimum
sources, minimum count, time window, and resulting severity.

### Export, backup and retention

- **Export CSV** on Findings and Archive downloads the view you are looking
  at, with its filters. Cells that a spreadsheet would run as a formula are
  neutralised.
- **Settings → Backup and restore** downloads your keywords, domains,
  correlation and suppression rules, and non-secret settings as JSON, and
  merges such a file back in (nothing is deleted). Findings, passwords, keys
  and tokens are never in a backup.
- **Retention** runs once a day: reviewed and suppressed findings older than
  `RETENTION_DAYS` (180 by default) are deleted with their indicators and
  history, and the database is compacted after large deletions.

## Configuration

Everything is set by environment variables loaded from `.env`. The commented
reference is [`.env.backup`](.env.backup), and most settings can also be
changed live on the **Settings** page. The ones you are most likely to set:

| Variable | Purpose |
|---|---|
| `TOR_PROXY` | SOCKS5 proxy for the dark-web crawl, e.g. `socks5://tor:9050` |
| `TELEGRAM_CHANNELS` | seed channels (a curated default set is used when empty) |
| `TELEGRAM_PROXY` | proxy for Telegram only, where t.me is blocked: `socks5h://…`, `http://…`, or `tor` |
| `PASTEBIN_SCRAPE` | `true` reads Pastebin through its scraping API (PRO account, allowlisted IP) instead of the archive page; default `false` |
| `ONION_URLS`, `ONION_SEARCH_URLS` | your onion watchlist and extra onion search engines |
| `DARKWEB_MAX_PAGES`, `DARKWEB_DEPTH`, `TOR_CONCURRENCY` | crawl budget, link depth, parallel fetches (300 / 2 / 6) |
| `GITHUB_TOKEN` | enables GitHub leak search |
| `LOOKALIKE_MAX`, `LOOKALIKE_TLDS` | typosquat candidates per domain and the TLDs to try |
| `RETENTION_DAYS` | days to keep reviewed and suppressed findings (default 180; `0` keeps everything). Active findings are never removed; run history is kept 30 days |
| `LOOKALIKE_WORKERS` | parallel DNS lookups for the typosquat hunt (default 64, at most 256) |
| `ENABLE_DOMAINWATCH` | DNS change, subdomain takeover and expiry watch on your own domains (default `true`) |
| `WEBHOOK_URL`, `WEBHOOK_SECRET`, `SMTP_*` | alerts |
| `API_KEY` | read API and STIX export |
| `BASIC_AUTH_USER`, `BASIC_AUTH_PASS` | console password |
| `TLS_CERT_FILE`, `TLS_KEY_FILE` | serve HTTPS directly (adds HSTS) |
| `DATABASE_PATH`, `LISTEN_ADDR` | storage location and bind address (default `127.0.0.1:8080`) |

## Security

The console shows leaked credentials and controls where alerts go, so it is
locked down by default:

- **Local only by default.** It listens on `127.0.0.1:8080`, and Docker
  Compose publishes the port on the host's loopback. To reach it from other
  machines, set `BASIC_AUTH_USER` and `BASIC_AUTH_PASS` first, then set
  `LISTEN_ADDR=:8080` (or change the compose port to `8080:8080`). Listening
  beyond loopback with no password logs a warning and shows a red banner on
  every page.
- **HTTPS.** Basic auth sends the password with every request, so use HTTPS
  off your own machine. Either set `TLS_CERT_FILE` and `TLS_KEY_FILE`, or run
  a reverse proxy in front. With [Caddy](https://caddyserver.com), one line
  in a `Caddyfile` gets a certificate automatically:

  ```
  intel.example.com {
      reverse_proxy 127.0.0.1:8080
  }
  ```

- **Cross-site requests are refused.** Every change (keywords, triage,
  settings) must come from the console's own pages; a forged request from
  another site gets `403`. Scripts that send no browser headers still work,
  and the read API uses its own bearer token.
- **Password guessing is throttled.** After 10 failed logins from one
  address, that address is locked out for a minute, doubling up to 15
  minutes. Behind a reverse proxy every client shares the proxy's address,
  so the lockout applies to all of them.

## Known limits

- **Telegram** covers public channels only. Private groups would need a
  logged-in account, which this tool deliberately avoids.
- **Certificate Transparency brand search** uses crt.sh, the only free CT
  search that matches a substring such as `%acme%`. Its index can trail the
  logs by months (in December 2026 its newest certificate was three months
  old). When it does, `certwatch` shows as *Degraded* with the date of the
  newest certificate instead of looking healthy. Your own domains are checked
  through Cert Spotter, which is current but matches exact domains only.
- **Paste sites** are limited to the ones with a public list of recent
  pastes and free raw text: Pastebin, dpaste, and ideone. Pastebin's scraping
  API sees more but needs a PRO account and an allowlisted IP; turn it on with
  `PASTEBIN_SCRAPE=true`.
- **Public X (Nitter) instances** are unreliable; a self-hosted Nitter is the
  dependable option.
- **The dark web** changes constantly: leak sites move and go down, and some
  pages need JavaScript or a CAPTCHA. The crawler reads what is reachable as
  plain HTML.

## Development

```bash
make build
```

```bash
make lint
```

```bash
go test -race ./...
```

`make build` produces a CGO-free static binary at `./openticollect`. `make
lint` runs `go vet` and checks `gofmt`. Checks against the real upstream
services (crt.sh, Cert Spotter, paste sites, DNS) are kept out of the normal
run:

```bash
go test -tags live -run Live -v ./internal/collectors/
```

CI runs the tests on Linux (with the race detector) and Windows, a Windows
save-and-restart smoke test, and builds the Docker images. Pushing a tag
such as `v0.9.0` runs the release workflow: six binaries with `SHA256SUMS`,
release notes from [`CHANGELOG.md`](CHANGELOG.md), and the multi-arch image
on ghcr.io.

```
cmd/server/      entry point, wiring, graceful shutdown
internal/
  collectors/    the 21 collectors and their saved crawl state
  matcher/       whole-word, Unicode-folding keyword matching
  ioc/           indicator and leaked-credential extraction
  risk/          deterministic 0-100 risk scoring
  correlation/   built-in, custom, and indicator-based correlation
  scheduler/     a goroutine per collector, jitter, backoff, time budgets
  store/         SQLite (pure Go): schema, migrations, queries, retention
  notifier/      webhook and email delivery
  server/        HTTP handlers, middleware, read API, STIX, templates
web/             embedded templates and static assets
```

## Scope

openTIcollect is a defensive monitoring tool. It reads public sources and free
APIs only. It does not scan, exploit, attack, or log in to anything, does not
download leaked files, and does not redistribute the data it observes. It
checks whether your watchlist appears, and tells you.

## License

[MIT](LICENSE): free to use, modify, and redistribute, including
commercially, as long as the copyright notice is kept. Provided as-is, with
no warranty.
