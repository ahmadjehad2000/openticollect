# Changelog

All notable changes to openTIcollect. Versions follow
[Semantic Versioning](https://semver.org/); while the major version is 0,
minor versions may include breaking changes, and they are listed first.

## [0.10.0] - 2026-12-21

Visibility: openTIcollect now sees infostealer exposure and live phishing,
and shows where it is blind. Three new collectors need no key. Nothing
existing changes behaviour, so there are no breaking changes.

### Added

- **`stealerexposure`: infostealer logs.** Once a day, for each of your
  domains, Hudson Rock's free OSINT API says how many infected machines hold
  logins for it, split into your staff, customers and third parties.
  - **When it alerts:**
    - On first sight, if staff or customers are exposed: critical when a
      staff infection is under 90 days old.
    - After that, only when a count rises: critical for staff, warn for
      customers, info for a jump of 10% or more in third parties.
  - Each finding lists the most exposed login pages (VPN, SSO, SharePoint),
    the latest infection dates and the stealer families.
  - Domains too large for the free search show as a warning and are retried
    weekly.
- **`phishfeeds`: live phishing infrastructure.** It reads these lists
  whole, so no one learns what you watch:
  - OpenPhish, every 6 hours
  - Phishing.Database, every 2 hours
  - Phishing Army, every 12 hours
  - WhoisDS's daily list of about 70,000 newly registered domains

  Entries are matched against your brand words, your domains, and typos of
  them under any suffix. New domains that match are resolved and probed:
  - mail servers or a live site → warn
  - a page that names you → critical

  Each feed has its own schedule and backoff, so one dead feed never
  silences the rest.
- **`urlscan`: phishing pages already seen in the wild.** It searches
  urlscan.io for pages on domains under 30 days old whose title names your
  brand, or that load files from your site. It reports a page only when the
  title names you, and makes it critical when the host imitates you too or
  the page hotlinks your files. `URLSCAN_API_KEY` is optional.
- **Coverage page.** Every domain and brand against five threat types:
  credentials, breach claims, phishing, DNS & certs, code & secrets.
  - Each cell is covered, degraded or blind. It shows working sources out
    of applicable ones and the findings from the last 30 days.
  - Every gap becomes one sentence saying what broke or what to switch on.
  - The Dashboard shows the totals.
  - A test fails if a new collector is not on the map.
- **Safe links for phishing findings.** They link to urlscan.io, never to
  the phishing page, and addresses in excerpts are defanged
  (`hxxps://acme-login[.]top`).
- `docs/coverage.md`, and a "What leaves your machine" table in
  `docs/collectors.md`. Hudson Rock, urlscan.io and GitHub see the names
  you query.

## [0.9.0] - 2026-12-21

The first tagged release. It closes every gap in
[`docs/gaps-report.md`](https://github.com/ahmadjehad2000/openticollect/blob/master/docs/gaps-report.md) except alerting extras (flood
control, chat formats), which are planned separately. Webhook and email
alerts work as before.

This release was republished on 2026-12-21. The first build, from
2026-12-20, was replaced after a first real deployment showed false
positives, a dead paste source and settings that ignored `.env`. If you
downloaded that build, download it again; its checksums differ.

### Breaking changes

- **The console listens on `127.0.0.1:8080` by default**, not every
  interface. To reach it from other machines set `LISTEN_ADDR=:8080`, and set
  `BASIC_AUTH_USER` and `BASIC_AUTH_PASS` first. Without a login on a
  non-loopback address, the app logs a warning and shows a red banner.
- **`docker-compose.yml` publishes the port on the host's loopback only**
  (`127.0.0.1:8080:8080`).
- **The Docker image runs as uid 10001.** A bind-mounted data directory must
  be writable by it: `sudo chown -R 10001:10001 data`. Docker Desktop on
  macOS and Windows needs nothing.
- **Regex keywords are case-insensitive.** Text is also normalized before
  matching (defanged indicators, accents, whitespace), so some keywords match
  more than before.
- **Literal keywords need at least 2 characters**, and a regex must compile
  and must not match empty text. Existing invalid keywords are flagged on the
  Keywords page; they never matched anything.
- **The optional Tor service is built from `docker/tor`** instead of the
  `dperson/torproxy` image. `TOR_PROXY=socks5://tor:9050` is unchanged.
- **The X (Twitter) collector is removed.** It read X through public Nitter
  instances, which have shut down. `X_NITTER_INSTANCES` and `X_ACCOUNTS` are
  ignored, and the old X findings are kept.
- **Pastebin is read only through its scraping API** (`PASTEBIN_SCRAPE`,
  which needs PRO). The public archive lists only 42-day-old pastes whose raw
  links answer 404. dpaste and ideone are read as before.
- **The Settings page stores only what you change there.** Before, every
  save stored every field, which then overrode `.env` for good. On first
  start, stored values equal to `.env` or the default are removed, as are
  stored empty values where `.env` sets one. A value you really set on the
  page stays, marked *Set here, overrides .env*.

### Security

- Cross-site requests can no longer change anything (keywords, triage,
  settings): writes are checked with `Sec-Fetch-Site`, then `Origin`, then
  `Referer`. The bearer-token API is unaffected.
- Login guessing is throttled: after 10 failures from one address it is
  locked out for a minute, doubling up to 15 minutes.
- HTTPS without a proxy: set `TLS_CERT_FILE` and `TLS_KEY_FILE`. HSTS is sent
  over TLS.
- A partial settings save (a script, or a forged request) no longer resets
  the fields it did not send.

### Added

- **Owned domains** on the Keywords page, plus *defensive registrations*
  that are recognised as yours and never reported as lookalikes.
- **`domainwatch`** (new collector, every 6 hours) for your own domains:
  name-server and mail-server changes, SPF and DMARC changes, dangling CNAMEs
  that allow subdomain takeover (S3, GitHub Pages, Heroku, Azure), domains
  expiring within 30 days or gone from DNS, and weak SPF or DMARC.
- **Lookalike enrichment**: registration date and registrar from RDAP and the
  hosting network from Team Cymru. A lookalike registered in the last 30 days
  is raised one severity level.
- **New hostnames under your own domains** in Certificate Transparency
  (through Cert Spotter), reported after a silent first-run baseline.
- **Suppress similar**: make a rule from a noisy finding (same host, same
  registrable domain, or text containing a phrase; optionally one collector
  and keyword; forever, 30 or 90 days). New matching findings are stored as
  suppressed and never alerted on.
- **Notes and history** on every finding, with who did what.
- **Keyword workflow**: bulk add (`regex:` prefix, `|severity` suffix), CSV
  import and export, per-keyword exclusions, and per-keyword collector scope.
- **Live console**: pages refresh every 30 seconds without disturbing work in
  progress, and the sidebar shows which collectors are running.
- **Source health you can trust**: sources that are auto-paused, failing, or
  returning nothing are listed under *Needs attention*, with the reason.
- **Export CSV** on Findings and Archive, and `GET /api/findings.csv`.
- **Backup and restore** of keywords, domains, rules and non-secret settings
  (Settings page). Backups never contain findings or secrets.
- **Retention**: `RETENTION_DAYS` (default 180) prunes reviewed and
  suppressed findings daily; active findings are never removed.
- `TELEGRAM_PROXY` for networks that block `t.me` (SOCKS5, HTTP, or `tor`).
- `PASTEBIN_SCRAPE` for Pastebin's PRO scraping API.
- `LOOKALIKE_WORKERS` (default 64) and `ENABLE_DOMAINWATCH`.
- A **Clear** box for stored secrets on the Settings page.
- `openticollect -version`.
- **Windows service**: `openticollect service install [-depends tor]`,
  plus `uninstall`, `start`, `stop` and `status`. It starts with Windows,
  restarts if it stops, and logs to `data\openticollect.log`. See
  [docs/windows.md](docs/windows.md), which also covers running Tor as a
  service.
- **Messages when collection breaks**, through the webhook and email:
  - one when a source fails 3 runs in a row or is auto-paused, and one when
    it works again
  - the same when the Tor proxy stops answering; a *Collection stopped*
    banner shows on every page meanwhile
- `NETWORK_IPV4_ONLY` connects over IPv4 only, for networks whose IPv6 is
  broken. It replaces switching IPv6 off in the operating system.
- The Settings page shows where each value comes from (*.env*, *default*,
  *Set here*) and has **Reset to .env**.
- Release binaries for Linux, macOS and Windows (amd64 and arm64) with
  checksums, and a multi-arch image at `ghcr.io/ahmadjehad2000/openticollect`.

### Fixed

- **Dark-web search results are only reported when they contain the
  keyword.** Before, every Ahmia result became a finding whether or not it
  mentioned you.
- **Indicators are real**: domains need a public suffix (so `file.txt` and
  `http.sys` are not domains) and private, loopback and link-local IPs are
  ignored, which stops false correlation alerts.
- **Defanged text matches**: `acme[.]com`, `hxxps://`, accents, extra spaces
  and Unicode look-alikes no longer hide a keyword.
- **Pastes collector**: Pastebin changed its archive links, so every run
  "succeeded" with nothing. It now reads Pastebin, dpaste and ideone, each
  paste once, and a site that yields no links is reported.
- **Certificate Transparency**: crt.sh is asked for current certificates only
  (it returned 2016 data before), and a lagging index is shown as *Degraded*
  with the date of its newest certificate.
- **Lookalike hunts are faster**: names that do not exist are skipped for a
  week, the riskiest permutations go first, and web probes run in parallel.
  Measured: 10 domains, 8,000 candidates in about 6 minutes.
- Saving settings on Windows no longer stops the service; it restarts in
  place on every OS.
- Webhook URL and email addresses are validated before saving.
- The Archive table fits at 1280px and narrower.
- Regex errors quote the pattern as typed.
- **Your own website is not reported as a mention of you.**
  - `webscraper` no longer matches keywords on pages of your domains, nor a
    keyword on its own site (`acme` on acme.com).
  - Those pages are checked for exposed keys and tokens instead, including
    inline scripts.
  - Cloudflare `/cdn-cgi/` links are not followed.
- **Excerpts are readable**: layout whitespace is removed, so a match deep in
  a web page no longer shows as an empty excerpt.
- **An activity burst needs more than one website**: pages that the site
  crawlers read from one site count once.
- **GitHub results are real leaks.** A result is kept only when the line
  naming your domain, or the line next to it, has a credential word, a
  search term or a secret. Expired-domain lists and blocklists are dropped.
- **A dead paste site rests** after 3 failed runs: 10 minutes, doubling up
  to 6 hours. A repeated collector error is logged once, not every run.
- After a settings save, `.env` is read again, and removed settings stop
  applying, without restarting the process.

[0.10.0]: https://github.com/ahmadjehad2000/openticollect/releases/tag/v0.10.0
[0.9.0]: https://github.com/ahmadjehad2000/openticollect/releases/tag/v0.9.0
