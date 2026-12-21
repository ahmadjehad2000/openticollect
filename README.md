<p align="center">
  <img src="web/static/logo.svg" alt="openTIcollect" width="360">
</p>

<h3 align="center">Know when your company shows up where it shouldn't.</h3>

<p align="center">
  Self-hosted monitoring for leaked credentials, ransomware listings, phishing domains and DNS takeovers.<br>
  One binary. No API key to start. Your data stays on your machine.
</p>

<p align="center">
  <a href="https://github.com/ahmadjehad2000/openticollect/releases"><img alt="Latest release" src="https://img.shields.io/github/v/release/ahmadjehad2000/openticollect?sort=semver"></a>
  <a href="https://github.com/ahmadjehad2000/openticollect/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/ahmadjehad2000/openticollect/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="Linux, macOS, Windows, Docker" src="https://img.shields.io/badge/runs%20on-Linux%20%C2%B7%20macOS%20%C2%B7%20Windows%20%C2%B7%20Docker-555">
  <a href="LICENSE"><img alt="MIT License" src="https://img.shields.io/badge/license-MIT-green"></a>
</p>

<p align="center">
  <img src="docs/screenshots/hero.png" alt="The openTIcollect console: a stealer-log finding open in the triage drawer beside the risk-sorted findings list, and the same list on a phone" width="960">
</p>

Give it your domains, brands and the names of key people. It watches:
- Telegram channels and the dark web
- ransomware leak sites
- Certificate Transparency and DNS
- public code and paste sites

It scores every hit from 0 to 100 and puts it in a console built for triage.
The hits that matter go to your webhook or inbox.

## What it catches

| Threat | What it looks like |
|---|---|
| **Infected employees and customers** | A rise in machines whose stealer logs hold logins for your domain, with the exposed login pages (VPN, SSO, SharePoint) and the malware family |
| **Stolen credentials** | Stealer logs, combo lists and dumps that name your domain, on Telegram, the dark web and paste sites |
| **Ransomware listings** | You, or a supplier that names you, posted on a leak site |
| **Phishing being prepared** | A new certificate for `acme-login.com`, a typosquat with mail servers, a page that names you |
| **Phishing that is live** | Your brand in a phishing feed or in yesterday's 70,000 new domains, or a days-old page titled "Acme sign in" that loads your logo |
| **Hijack of your own domains** | Dangling CNAMEs, changed name or mail servers, weak SPF or DMARC, expiry |
| **Secrets in public code** | Keys and passwords next to your domain on GitHub |
| **Access for sale** | Insider recruitment and access offers on forums and channels |

## Get started

**Windows:**
1. Download the zip from [Releases](https://github.com/ahmadjehad2000/openticollect/releases) and unzip it.
2. Copy `.env.example` to `.env`.
3. Run `openticollect.exe`.
4. To keep it running with Tor alongside, run both as services:
   [Running on Windows](docs/windows.md).

**Docker:**

```bash
docker run -d --name openticollect --restart unless-stopped \
  -p 127.0.0.1:8080:8080 -v openticollect-data:/data \
  ghcr.io/ahmadjehad2000/openticollect:latest
```

**Linux and macOS:** download the archive from
[Releases](https://github.com/ahmadjehad2000/openticollect/releases) and run
`./openticollect`. Compose with Tor and building from source are in
[Install](docs/install.md).

Then open http://localhost:8080:
1. Add your domain on **Keywords** (`acme.com`). That alone turns on
   certificate, typosquat and DNS monitoring.
2. Add brand and product names (`Acme`, `AcmePay`).
3. Set `WEBHOOK_URL` or `SMTP_*`, so findings and outage messages reach you.

17 of the 23 sources need no key. **Coverage** shows, for each domain and
brand, which threats are being watched and where you are blind.

## Why it's different

- **It remembers where it stopped.** Telegram resumes from the last message
  in each channel. The dark-web crawl keeps every onion it found, and its
  coverage grows run by run.
- **It is hard to dodge.** Look-alike letters, accents and defanged text
  such as `acme[.]com` still match. Plain `acme` never matches `acmecorp`.
- **It says when it is blind.** The Coverage map shows every domain and
  brand against five threat types. Each cell is covered, degraded or blind,
  and every gap says in one sentence what to switch on. A source down for 3
  runs, or a Tor proxy that stops, sends you one message, and one more when
  it is back.
- **Every score is explainable.** A parked typosquat is `info`, one whose
  page names you is `critical`, and each 0–100 score traces to its
  evidence.
- **It is small enough to audit.** About 15,000 lines of Go, SQLite built
  in, no front-end build and no ML.

<table>
  <tr>
    <td width="33%"><img src="docs/screenshots/dashboard.png" alt="Dashboard with findings awaiting triage and sources that need attention"><br><sub><b>Dashboard.</b> What needs triage, and what stopped working.</sub></td>
    <td width="33%"><img src="docs/screenshots/finding-history.png" alt="Finding drawer with analyst notes and history"><br><sub><b>Triage.</b> Notes, history and suppress-similar on each finding.</sub></td>
    <td width="33%"><img src="docs/screenshots/keywords-domains.png" alt="Domains you own, defensive registrations and suppression rules"><br><sub><b>Domains.</b> What is yours, and the noise you have silenced.</sub></td>
  </tr>
</table>

More screenshots and the full tour: [The console](docs/console.md).

## Documentation

| Page | Covers |
|---|---|
| [Install](docs/install.md) | Windows, Linux, macOS, Docker, Compose with Tor, from source, upgrading |
| [Running on Windows](docs/windows.md) | Tor and openTIcollect as Windows services; IPv6 trouble |
| [The console](docs/console.md) | triage features, every page, screenshots, how it works |
| [Collectors](docs/collectors.md) | all 23 sources and their keys, what each sends out, source health, crawler internals, known limits |
| [Coverage](docs/coverage.md) | the coverage map: which source watches what, how cells are judged, the blind spots no setting can fix |
| [Domain protection](docs/domain-protection.md) | every domain signal and its severity, the typosquat engine |
| [Integrations](docs/integrations.md) | read API and STIX 2.1, webhook payload and signature, email, correlation, backup |
| [Configuration and security](docs/configuration.md) | every setting with its default, `.env` and the Settings page, HTTPS, exposing the console |
| [Development](docs/development.md) | build, tests, CI, releases, code layout |
| [Changelog](CHANGELOG.md) | what changed in each release |

## Security and scope

The console holds leaked credentials, so it ships locked down:
- it is bound to `127.0.0.1`
- cross-site requests are refused
- logins are throttled
- the CSP is strict and the container runs as non-root
- passwords are never stored in plain text

Read [Exposing the console](docs/configuration.md#exposing-the-console)
before opening it to a network.

openTIcollect is defensive. It reads public sources and free APIs only. It
never scans, exploits or logs in to anything, never downloads leaked files,
and never redistributes what it sees.

## License

[MIT](LICENSE): free to use, modify and redistribute, including
commercially. Provided as-is, with no warranty.
