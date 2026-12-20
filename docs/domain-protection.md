# Domain protection

openTIcollect watches for impersonation of your domains and for changes to
the domains themselves. It flags a phishing domain when its certificate is
issued or its DNS appears, usually before the campaign starts. Three
collectors do the work: `certwatch`, `lookalike`, and `domainwatch`.

[Back to the README](../README.md)

## What gets protected

- **Domain keywords** such as `acme.com` are protected automatically.
- **Domains you own** (Keywords page) adds more domains without matching
  their names in every paste and post.
- **Defensive registrations** are domains you bought to keep from others,
  such as `acme-login.com`. Record them on the Keywords page too. They are
  recognized as yours and never reported as lookalikes.

## Signals

| Signal | Collector | Severity |
|---|---|---|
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
| Your brand on a ransomware leak site | `ransomware` | `critical` when it's the victim's name or domain |
| Your domain in public code next to a secret | `github` | escalated to `critical` when a credential names your brand |

## The typosquat engine

**Candidates.** It generates candidates by:

- omission and repetition
- transposition
- keyboard slips
- homoglyphs (`rn`→`m`, `l`→`1`)
- bit flips
- hyphenation
- phishing affixes (`acme-login`, `secure-acme`)
- TLD swaps (`LOOKALIKE_TLDS`)

The most abused kinds, phishing words and look-alike letters, are checked
first. `LOOKALIKE_MAX` caps the candidates per domain (default 800).

**Repeat runs are cheap.** A candidate that does not exist is skipped for a
week, so after the first run each hunt re-resolves only what changed. In a
live test, 10 domains (8,000 candidates) took 6 minutes on the first run.
`LOOKALIKE_WORKERS` sets the number of parallel lookups (default 64).

**Enrichment.** Registration data comes from RDAP, and the hosting network
from Team Cymru's DNS service. Both are free and cached for a week.

**DNS.** It uses the system resolver by default. If that resolver does not
answer both address and mail-server lookups, the engine switches to
DNS-over-HTTPS by itself. Set `DNS_RESOLVER=doh` to always use DNS-over-HTTPS.

## Watching your own domains

`domainwatch` checks your domains every 6 hours.

- **First run.** It records a DNS baseline for each domain: A, AAAA, MX, NS,
  SPF and DMARC. From then on it reports changes.
- **Subdomains.** They come from a list of common names plus every hostname
  `certwatch` has seen in Certificate Transparency.
- **Turning it off.** Set `ENABLE_DOMAINWATCH=false`.
