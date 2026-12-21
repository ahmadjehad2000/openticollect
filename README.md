<p align="center">
  <img src="web/static/logo.svg" alt="openTIcollect" width="360">
</p>

<h3 align="center">Know when your company shows up where it shouldn't.</h3>

<p align="center">
  Self-hosted monitoring for leaked credentials, ransomware listings, phishing domains, and DNS takeovers.<br>
  One binary. No API key to start. Your data stays on your machine.
</p>

<p align="center">
  <a href="https://github.com/ahmadjehad2000/openticollect/releases"><img alt="Latest release" src="https://img.shields.io/github/v/release/ahmadjehad2000/openticollect?sort=semver"></a>
  <a href="https://github.com/ahmadjehad2000/openticollect/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/ahmadjehad2000/openticollect/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="Go 1.25+" src="https://img.shields.io/badge/Go-1.25%2B-00ADD8?logo=go&logoColor=white">
  <img alt="Docker image on ghcr.io, amd64 and arm64" src="https://img.shields.io/badge/docker-ghcr.io-2496ED?logo=docker&logoColor=white">
  <img alt="STIX 2.1 export" src="https://img.shields.io/badge/export-STIX%202.1-6f42c1">
  <a href="LICENSE"><img alt="MIT License" src="https://img.shields.io/badge/license-MIT-green"></a>
</p>

<p align="center">
  <a href="#start-in-one-minute">Start</a> ·
  <a href="#what-it-catches">What it catches</a> ·
  <a href="#triage-in-the-console">Console</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#install">Install</a> ·
  <a href="#documentation">Docs</a>
</p>

<p align="center">
  <img src="docs/screenshots/hero.png" alt="The openTIcollect console: a stealer-log finding open in the triage drawer beside the risk-sorted findings list, and the same list on a phone" width="960">
</p>

You give openTIcollect a watchlist: your domains, brands, products, and the
names of your executives. It reads the places where leaks and impersonation
happen, such as Telegram channels, onion sites, ransomware leak sites,
Certificate Transparency logs, DNS, public code, and paste sites. It matches
everything against your watchlist and scores each hit from 0 to 100. Hits
land in a console built for triage, and the ones that matter go out as
alerts.

## Start in one minute

```bash
docker run -d --name openticollect \
  -p 127.0.0.1:8080:8080 -v openticollect-data:/data \
  ghcr.io/ahmadjehad2000/openticollect:latest
```

1. Open http://localhost:8080.
2. Open **Keywords** and add your domain, such as `acme.com`. That one entry
   turns on certificate watch, the typosquat hunt, and DNS monitoring of
   your domain. With a `GITHUB_TOKEN`, it also turns on leak search in
   public code.
3. Add your brand and product names, such as `Acme` or `AcmePay`. Every
   source matches them as whole words.

Findings appear as the collectors run. 14 of the 20 sources work with no
key. For release binaries, Compose with Tor, or a build from source, see
[Install](#install).

## What it catches

| The threat | Where it is caught | Typical severity |
|---|---|---|
| **Stolen credentials for your staff or customers**: stealer logs, combo lists, dumps | Telegram, dark web, paste sites, HIBP, Intelligence X | `critical` when a credential names your domain |
| **Your company, or a supplier, listed by a ransomware gang** | Ransomware leak sites (ransomware.live, RansomLook) and a Tor crawl | `critical` when you are the named victim |
| **Phishing domains being prepared**: a new certificate for `acme-login.com`, a typosquat with mail servers, a page that names you | Certificate Transparency, DNS, RDAP | `info` if parked, `warn` with mail servers, `critical` if the page names you; raised for domains registered in the last 30 days |
| **Takeover or hijack of your own domains**: dangling CNAMEs, changed name or mail servers, weak SPF or DMARC, expiry | DNS checks every 6 hours | `critical` for NS or MX changes and takeover risk |
| **Secrets in public code** next to your domain | GitHub code search, pages you point it at | `critical` when a credential names your brand |
| **Access for sale and insider recruitment** | Dark-web forums and Telegram | the keyword's severity |
| **Context on what's being exploited** | OTX, abuse.ch, Feodo, AbuseIPDB, Pulsedive, NVD, CISA KEV, RSS | per feed |

When the same keyword or indicator turns up in several sources, the
correlation engine raises one higher-confidence alert. You need not connect
the dots yourself.

## Why it's different

- **Crawlers that remember.** Telegram resumes from the last message it read
  in each channel, so a busy channel loses nothing between runs. The
  dark-web crawl keeps every onion it has seen and works through them over
  later runs.
- **Coverage that grows.** The Telegram crawler follows channels your seed
  channels forward from. Onion links found on one site seed the next run.
  Live ransomware leak sites are added automatically.
- **Matching that withstands evasion.** Look-alike Unicode letters, accents,
  extra whitespace and defanged text like `acme[.]com` are normalized before
  matching. Literal keywords match whole words only, so `acme` never hits
  `acmecorp`.
- **No silent failures.** When a source breaks, it says so. A source that
  fails, returns stale data, or goes quiet is marked *Failing*, *Degraded*
  or *Auto-paused* on the Dashboard, with the reason. A source down for 3
  runs, or a Tor proxy that stops answering, also sends one message to your
  webhook or email, and one more when it recovers.
- **Explainable scores.** Severity follows the evidence. A parked typosquat
  is `info`, and one whose page names you is `critical`. Every 0–100 risk
  score traces back to the signals behind it.
- **Small enough to audit.** About 13,500 lines of plain Go and eight direct
  dependencies. No ML, no LLM, no ORM, no web framework, and no front-end
  build. It needs no database server: SQLite is compiled in.

## Triage in the console

The console is built into the binary and made for working a queue. You go
down the list in risk order and close findings without losing your place.

- **Triage drawer.** A finding opens beside the list. It shows the risk
  score, source link, excerpt, indicators, and leaked credentials with the
  passwords masked. `j`, `k`, `Enter` and `Esc` drive it from the keyboard.
- **Notes and history.** Each finding keeps a timeline of notes and status
  changes, with who made each one.
- **Suppress similar.** From a noisy finding, two clicks make a rule: same
  host, same domain, or text containing a phrase. It can be forever or for
  30 or 90 days. Matches are kept as evidence with a hit count and are never
  alerted on.
- **Bulk triage, filters, CSV export.** Tick rows to act on many at once,
  filter by severity, risk, and several sources, and export the current view.
- **Live.** Pages refresh every 30 seconds. A refresh waits while you are in
  the middle of something, such as an open drawer, ticked rows, or typing.
- **Phones.** The sidebar folds into a menu, and the drawer opens full screen.

<table>
  <tr>
    <td width="50%"><img src="docs/screenshots/dashboard.png" alt="Dashboard: critical findings awaiting triage, the triage queue, sources that need attention, and collection health"><br><sub><b>Dashboard.</b> What needs triage, and which sources need attention and why.</sub></td>
    <td width="50%"><img src="docs/screenshots/finding-history.png" alt="Finding drawer scrolled to notes and history, with two analyst notes and the suppress-similar option"><br><sub><b>Notes and history.</b> Who checked it and what was done, kept on the finding.</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/screenshots/keywords-domains.png" alt="Keywords page: domains you own, defensive registrations, and suppression rules with hit counts"><br><sub><b>Domains and rules.</b> Owned and defensive domains, and suppression rules with their hit counts.</sub></td>
    <td width="50%"><img src="docs/screenshots/sources-crawlers.png" alt="Sources page: crawler health, a degraded certwatch with the reason, and on-demand tests"><br><sub><b>Sources.</b> Last run, last error, and health per source, plus an on-demand test.</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/screenshots/correlation.png" alt="Correlation page with the built-in engine and custom rules"><br><sub><b>Correlation.</b> The built-in engine plus your own thresholds.</sub></td>
    <td width="50%"><img src="docs/screenshots/analytics.png" alt="Analytics: findings per day, findings per source, and indicator types"><br><sub><b>Analytics.</b> Findings over time, yield per source, and the indicator mix.</sub></td>
  </tr>
</table>

<details>
<summary><b>More screenshots</b>: findings, filters, bulk triage, keywords, settings, and phone</summary>
<br>
<table>
  <tr>
    <td width="50%"><img src="docs/screenshots/findings.png" alt="Findings sorted by risk"><br><sub><b>Findings.</b> Every active match, highest risk first.</sub></td>
    <td width="50%"><img src="docs/screenshots/finding-detail.png" alt="Triage drawer for a Telegram stealer-log finding"><br><sub><b>Triage drawer.</b> Risk, source, indicators, and masked credentials.</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/screenshots/filters.png" alt="Findings filtered to three sources, with the sources popover open"><br><sub><b>Filters.</b> Severity, risk, and several sources at once.</sub></td>
    <td width="50%"><img src="docs/screenshots/bulk-triage.png" alt="Three findings selected with the floating bulk-action bar"><br><sub><b>Bulk triage.</b> Select rows and act on them together.</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/screenshots/keywords.png" alt="Keywords page with the add form and the watchlist"><br><sub><b>Keywords.</b> Literal or regex, severity, exclusions, and scope.</sub></td>
    <td width="50%"><img src="docs/screenshots/settings.png" alt="Settings page with effective values and secrets masked"><br><sub><b>Settings.</b> The configuration in effect, editable in place.</sub></td>
  </tr>
</table>
<table>
  <tr>
    <td width="33%" align="center"><img src="docs/screenshots/mobile-findings.png" alt="Findings list on a phone" width="240"><br><sub><b>List</b></sub></td>
    <td width="33%" align="center"><img src="docs/screenshots/mobile-menu.png" alt="Navigation menu on a phone" width="240"><br><sub><b>Menu</b></sub></td>
    <td width="33%" align="center"><img src="docs/screenshots/mobile-drawer.png" alt="Finding drawer on a phone" width="240"><br><sub><b>Drawer</b></sub></td>
  </tr>
</table>
</details>

<sub>Screenshots use a demo dataset for Contoso and ContosoPay, Microsoft's fictional example
companies. All names, domains, channels, repositories, and addresses are illustrative. IPs come
from documentation ranges, and onion addresses are randomly generated.</sub>

## How it works

```mermaid
flowchart LR
    subgraph Sources
        direction TB
        TG[Telegram channels]
        DW[Dark web over Tor]
        RW[Ransomware leak sites]
        CT[Certificate Transparency]
        DNS[DNS and RDAP]
        GH[Public code]
        PS[Pastes, feeds, threat intel]
    end
    Sources --> M[Match<br/>normalized, whole-word,<br/>literal or regex]
    M --> E[Enrich<br/>indicators, masked credentials,<br/>0-100 risk]
    E --> C[Correlate<br/>across sources]
    C --> DB[(SQLite)]
    DB --> UI[Web console]
    DB --> API[JSON, CSV and STIX 2.1 API]
    C --> N[Webhook and email]
    DW -. newly found onions .-> DW
    TG -. forwarded-from channels .-> TG
```

1. **Collect.** 20 collectors run on their own schedules, with jitter,
   backoff, and a time budget each. See [Collectors](docs/collectors.md).
2. **Match.** Text is normalized, then matched against your keywords. A
   keyword can carry exclusions (`acme` unless the text says `acme brick`)
   and be limited to certain sources.
3. **Enrich.** Indicators (IPs, domains, URLs, emails, hashes, CVEs, crypto
   addresses) and leaked credentials are extracted, and passwords are
   masked. Only real domains and public IPs count.
4. **Correlate.** A keyword or indicator seen across sources becomes one
   higher-confidence alert.
5. **Notify.** New findings at or above your chosen severity go to a signed
   webhook and/or email. See [Integrations](docs/integrations.md).

## Install

Every method serves the console on http://localhost:8080. The console is
reachable from this machine only until you read
[Exposing the console](docs/configuration.md#exposing-the-console).

**Release binary.** One file with no dependencies, for Linux, macOS and
Windows, on amd64 and arm64. Download it from
[Releases](https://github.com/ahmadjehad2000/openticollect/releases), check
it, and run it:

```bash
sha256sum -c SHA256SUMS --ignore-missing
```

```bash
tar xzf openticollect_*_linux_amd64.tar.gz && cd openticollect_*_linux_amd64 && ./openticollect
```

On Windows, unzip the archive and run `openticollect.exe`. The database is
created at `data/openticollect.db`; set `DATABASE_PATH` to move it. To keep
it running across sign-outs and reboots, with Tor alongside, install both as
Windows services: [Running on Windows](docs/windows.md).

**Docker.** The image is published for amd64 and arm64, and the container
runs as uid 10001. The one-line command is in
[Start in one minute](#start-in-one-minute).

**Docker Compose with Tor.** This adds a Tor proxy for the dark-web crawl.
The database lives in `./data`, which the container's user needs to own
(Docker Desktop on macOS and Windows does not need this):

```bash
cp .env.backup .env
```

```bash
mkdir -p data && sudo chown 10001:10001 data
```

```bash
docker compose --profile tor up -d
```

Set `TOR_PROXY=socks5://tor:9050` in `.env` to switch the crawl on. To run
without Tor, use `docker compose up -d`.

**From source.** Needs Go 1.25 or later.

```bash
make run
```

> **Upgrading from an untagged build?** In 0.9.0 the console binds to
> `127.0.0.1`, the image runs as uid 10001, and regex keywords are
> case-insensitive. See the [breaking changes](CHANGELOG.md#breaking-changes).

## Configuration

Settings are environment variables, read from `.env`. Most can also be
changed live on the **Settings** page, which stores only what you change
there and shows, for each value, whether it comes from `.env`, the page,
or the default. The template is [`.env.backup`](.env.backup). The ones
you are most likely to set:

| Variable | Purpose |
|---|---|
| `BASIC_AUTH_USER`, `BASIC_AUTH_PASS` | console login; set these before exposing it |
| `TOR_PROXY` | turns on the dark-web crawl, such as `socks5://tor:9050` |
| `TELEGRAM_PROXY` | proxy for Telegram only, on networks that block t.me |
| `GITHUB_TOKEN` | turns on leak search in public code |
| `WEBHOOK_URL`, `WEBHOOK_SECRET` | signed alerts to your SIEM, chat, or automation |
| `SMTP_*` | email alerts |
| `API_KEY` | read API and STIX export |
| `RETENTION_DAYS` | days to keep closed findings (default 180) |
| `NETWORK_IPV4_ONLY` | connect over IPv4 only, for networks whose IPv6 is broken |

All variables, with their defaults: [Configuration](docs/configuration.md).

## Security

The console holds leaked credentials and decides where alerts go, so it
ships locked down:

- **Bound to `127.0.0.1` by default.** Exposing it with no password shows a
  red banner on every page.
- **Cross-site requests are refused.**
- **Logins are throttled.** After 10 failures from one address, that address
  is locked out for a growing period, up to 15 minutes.
- **HTTPS.** Serve it directly from certificate files, or put a reverse
  proxy in front.
- **Strict CSP and a non-root container.**
- **Plain-text passwords are never stored.** Only their length and shape are
  kept.

See [Security](docs/configuration.md#security) for HTTPS setup and exposing
the console safely.

## Documentation

| Page | Covers |
|---|---|
| [Collectors](docs/collectors.md) | all 20 sources and their keys, source health, how the Telegram and dark-web crawlers work, known limits |
| [Domain protection](docs/domain-protection.md) | every domain signal and its severity, the typosquat engine, DNS monitoring of your domains |
| [Integrations](docs/integrations.md) | the read API and STIX, webhook payload and signature, email, correlation rules, export, backup, retention |
| [Configuration](docs/configuration.md) | every environment variable with its default, and security |
| [Running on Windows](docs/windows.md) | Tor and openTIcollect as Windows services, IPv6 trouble |
| [Changelog](CHANGELOG.md) | what changed in each release |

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
lint` runs `go vet` and checks `gofmt`. Tests against the real upstream
services (crt.sh, Cert Spotter, paste sites, DNS) are kept out of the normal
run:

```bash
go test -tags live -run Live -v ./internal/collectors/
```

CI runs:

- the tests on Linux, with the race detector, and on Windows
- Windows smoke tests: a settings save restarts in place, and the Windows
  service installs, serves, restarts, stops and uninstalls
- a build and health check of the Docker images

Pushing a tag such as `v0.9.0` publishes a release: six binaries with
`SHA256SUMS`, plus the multi-arch image on ghcr.io.

```
cmd/server/      entry point, wiring, graceful shutdown
internal/
  collectors/    the 20 collectors and their saved crawl state
  matcher/       normalized, whole-word keyword matching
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

openTIcollect is a defensive monitoring tool. It reads public sources and
free APIs only. It does not scan, exploit, attack, or log in to anything. It
does not download leaked files, and it does not redistribute the data it
observes. It checks whether your watchlist appears, and tells you.

## License

[MIT](LICENSE). Free to use, modify, and redistribute, including
commercially, as long as the copyright notice is kept. Provided as-is, with
no warranty.
