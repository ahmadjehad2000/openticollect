# Changelog

All notable changes to openTIcollect. Versions follow
[Semantic Versioning](https://semver.org/); while the major version is 0,
minor versions may include breaking changes, and they are listed first.

## [0.9.0] - 2026-12-21

The first tagged release. It closes every gap in
[`docs/gaps-report.md`](https://github.com/ahmadjehad2000/openticollect/blob/master/docs/gaps-report.md) except alerting (flood control,
chat formats), which is planned separately.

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

[0.9.0]: https://github.com/ahmadjehad2000/openticollect/releases/tag/v0.9.0
