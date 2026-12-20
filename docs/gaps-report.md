# openTIcollect: gaps report

**Tested build:** `a7ee9bc`, branch `claude/affectionate-ptolemy-qsga32`
**Date:** 2026-12-20
**Purpose:** a ranked list of what doesn't work, or doesn't exist yet, as input to fix planning.

Every gap below comes from something that was run. Each one gives:
- **Evidence:** the command or check and what it returned.
- **Impact:** why it matters.
- **Fix direction:** a starting point, not a design.
- **Done when:** an acceptance test that would close it.

Anything that couldn't be tested is listed in [Not tested](#not-tested), not guessed at.

---

## Status in v0.9.0

32 of the 35 gaps are fixed on branch `claude/affectionate-ptolemy-qsga32`. The three alerting gaps were left for later by decision.

| Fixed in | Gaps |
|---|---|
| `ce61e63` tests and CI | QA-1, QA-2 |
| `3379d64` security | SEC-1, SEC-2, SEC-3, SEC-4 (cert files; no ACME), SET-1 |
| `7275009` detection and keywords | DET-1, DET-2, DET-3, KW-1, KW-2 (minimum 2 characters, for brands like HP), KW-3, KW-5 |
| `ca29113` source health | BLIND-1 (crt.sh `exclude=expired`, stale-index warning, Cert Spotter for owned domains), BLIND-2, BLIND-3 |
| `49953f1` domain monitoring | DOM-1, DOM-2, DOM-3 (no screenshots), DOM-4 |
| `709d736` triage and keywords | TRI-1, TRI-2 (notes, history and actor; no assignee), KW-4 |
| `eebf613` settings, ops, export, UI | SET-2, SET-3, OPS-1, OPS-2, OPS-3, OPS-4, EXP-1, UI-1 |
| Not fixed (deferred) | ALERT-1, ALERT-2, ALERT-3 |

What still limits coverage, measured during the fixes:

- crt.sh's index trailed the logs by about three months (newest certificate 2026-09-22 on 2026-12-20). `certwatch` now says so instead of looking healthy, but substring CT search stays only as fresh as crt.sh.
- dpaste's public list moves slowly (about one paste a day); Pastebin and ideone carry most paste volume.

The sections below are the report as written, before the fixes.

---

## Contents

1. [How it was tested](#how-it-was-tested)
2. [Priority scale](#priority-scale)
3. [All gaps at a glance](#all-gaps-at-a-glance)
4. [Security and access](#1-security-and-access)
5. [Detection quality](#2-detection-quality)
6. [Silent blindness and source health](#3-silent-blindness-and-source-health)
7. [Alerting and noise](#4-alerting-and-noise)
8. [Domain and brand monitoring](#5-domain-and-brand-monitoring)
9. [Triage workflow](#6-triage-workflow)
10. [Keywords and settings](#7-keywords-and-settings)
11. [Operations and data lifecycle](#8-operations-and-data-lifecycle)
12. [Tests and CI](#9-tests-and-ci)
13. [UI polish](#10-ui-polish)
14. [What was verified working](#what-was-verified-working)
15. [Not tested](#not-tested)

---

## How it was tested

| Area | Method | Scale |
|---|---|---|
| Live collection | Fresh database, scheduler on, real internet. Seven keywords: `paypal.com` and `hoy-voy.com` (domains), Rocky View County (a ransomware victim listed today), Fortinet and Microsoft (brands), the regex `CVE-2026-[0-9]{4,5}`, and a nonsense control. | 10 enabled collectors, one full cycle, 2,147 findings |
| HTTP use cases | Python harness against a seeded server with basic auth, API key, webhook and SMTP configured | 74 checks |
| Alert delivery | Local webhook receiver that verifies HMAC signatures, and a minimal SMTP server. Scheduled dispatch measured on a scheduler-on server. | 803 webhooks and 96 emails received |
| Matcher semantics | Throwaway Go test probing 21 match cases (not committed) | 21 cases |
| Browser flows | Playwright in Chromium: drawer, triage, bulk, filters, keyboard, navigation, settings, live updates, phone | 28 interaction, 19 live-update, 18 page-width and 3 phone checks |
| Local collectors | Web scraper and secret scanner against a local page with a keyword and fake secrets | 2 collectors |
| Restart and proxy | In-process restart under `-race`; Telegram proxy forced through a dead port | covered in commits `7f58cbc` and `1e1e922` |

## Priority scale

| Priority | Meaning |
|---|---|
| **P0** | Security exposure, or the tool reports false safety: wrong alerts, or silence while blind. Fix before relying on it. |
| **P1** | Materially reduces detection coverage or trust in results. |
| **P2** | Important workflow, operations or UX gap. |
| **P3** | Polish and consistency. |

Effort is a rough size: **S** is under a day, **M** is a few days, **L** is a week or more.

---

## All gaps at a glance

| ID | P | Area | Gap | Effort |
|---|---|---|---|---|
| [SEC-1](#sec-1) | P0 | Security | No CSRF protection: any website can change keywords and settings | S |
| [SEC-2](#sec-2) | P0 | Security | Listens on all interfaces with no auth by default | S |
| [DET-1](#det-1) | P0 | Detection | Dark-web (Ahmia) results become findings without containing the keyword | S |
| [BLIND-1](#blind-1) | P0 | Health | Certwatch is blind (crt.sh returns stale data) but reports 100% healthy | M |
| [ALERT-1](#alert-1) | P0 | Alerting | First run floods: 803 webhooks and 96 emails in about 2 minutes | M |
| [BLIND-2](#blind-2) | P1 | Health | Pastebin path finds 0 pastes (archive page changed) and reports OK | M |
| [BLIND-3](#blind-3) | P1 | Health | No "ran but saw nothing" or stale-data detection; auto-quiet is log-only | M |
| [DET-2](#det-2) | P1 | Detection | Indicator extractor makes fake domains, so correlation alerts on junk | S |
| [DET-3](#det-3) | P1 | Detection | Defanged domains (`contoso[.]com`) never match | S |
| [KW-1](#kw-1) | P1 | Keywords | Invalid regex is accepted and silently never matches | S |
| [TRI-1](#tri-1) | P1 | Triage | No suppression rules, so the same noise returns every run | M |
| [SEC-3](#sec-3) | P1 | Security | No throttling of failed logins | S |
| [SEC-4](#sec-4) | P1 | Security | No TLS; basic-auth credentials travel in clear | S to M |
| [QA-1](#qa-1) | P1 | Tests | 10 of 14 packages have no tests, and there is no CI | M |
| [SET-1](#set-1) | P2 | Settings | A settings save overwrites every field, including ones not sent | S |
| [DOM-1](#dom-1) | P2 | Domains | Lookalike scan takes about 5 minutes for 2 domains (linear growth) | M |
| [DOM-2](#dom-2) | P2 | Domains | No owned-domain inventory or allowlist for your own lookalikes | M |
| [DOM-3](#dom-3) | P2 | Domains | No registration-date (RDAP) or hosting enrichment for lookalikes | M |
| [DOM-4](#dom-4) | P2 | Domains | No DNS-change, subdomain-takeover or SPF/DMARC monitoring of owned domains | L |
| [ALERT-2](#alert-2) | P2 | Alerting | Generic JSON webhook only; no Slack, Teams or Discord format | S |
| [TRI-2](#tri-2) | P2 | Triage | No notes, assignee, reason or audit trail | M |
| [KW-2](#kw-2) | P2 | Keywords | 1-character keywords accepted | S |
| [KW-3](#kw-3) | P2 | Keywords | Phrases break on line breaks or double spaces; accents must match exactly | S |
| [KW-4](#kw-4) | P2 | Keywords | No bulk import or export, and no per-keyword exclusions | M |
| [SET-2](#set-2) | P2 | Settings | Secret settings can't be cleared from the UI | S |
| [OPS-1](#ops-1) | P2 | Ops | No data retention or purge | S |
| [OPS-2](#ops-2) | P2 | Ops | Docker image runs as root | S |
| [QA-2](#qa-2) | P2 | Tests | Windows behaviour is only cross-compiled, never run | S |
| [ALERT-3](#alert-3) | P3 | Alerting | "Alert re-dispatched" shown when nothing was sent | S |
| [KW-5](#kw-5) | P3 | Keywords | Regex keywords are case-sensitive, literal ones aren't (undocumented) | S |
| [SET-3](#set-3) | P3 | Settings | `WEBHOOK_URL` isn't validated on save | S |
| [OPS-3](#ops-3) | P3 | Ops | No config and watchlist backup or export | S |
| [OPS-4](#ops-4) | P3 | Ops | Optional Tor service uses an unpinned third-party image | S |
| [EXP-1](#exp-1) | P3 | Export | No CSV export | S |
| [UI-1](#ui-1) | P3 | UI | Archive table overflows by 8px at 1280px wide | S |

**Totals:** 5 P0, 9 P1, 14 P2, 7 P3.

**Suggested first sprint**, all small and all P0 or P1: SEC-1, SEC-2, DET-1, DET-2, DET-3, KW-1, SEC-3, and the first half of ALERT-1 (baseline mode).

---

## 1. Security and access

<a id="sec-1"></a>
### SEC-1 · P0 · No CSRF protection on state-changing requests

- **Evidence:**
  - `POST /keywords` with `Origin: https://evil.example` and valid basic auth returned **200 and added the keyword**.
  - The same against `POST /settings` returned **200 and restarted the service** with the forged values.
  - Because a save writes every field (see [SET-1](#set-1)), the forged partial POST also **blanked the SMTP configuration**.
- **Impact:** browsers resend cached basic-auth credentials automatically. Any page the analyst opens could do any of these silently:
  - point `WEBHOOK_URL` at an attacker and exfiltrate every future finding, leaked credentials included
  - disable sources or keywords
  - wipe the configuration
- **Fix direction:** middleware that rejects unsafe methods (POST, PUT, DELETE) unless `Sec-Fetch-Site` is `same-origin`/`none`, or `Origin`/`Referer` matches the host. All UI writes go through htmx from the same origin, so nothing legitimate breaks. Optionally add a per-session token as well.
- **Done when:** a cross-origin POST to every write route returns 403 and changes nothing, and same-origin UI flows still pass.

<a id="sec-2"></a>
### SEC-2 · P0 · Exposed by default: all interfaces, no authentication

- **Evidence:**
  - `LISTEN_ADDR` defaults to `:8080` (`internal/config/config.go:129`).
  - Basic auth is off unless both `BASIC_AUTH_USER` and `BASIC_AUTH_PASS` are set.
  - `docker-compose.yml` publishes `8080:8080` on every host interface.
- **Impact:** on an office or café network, or a cloud VM, anyone who can reach the port can read leaked credentials and change alert routing.
- **Fix direction:** default to `127.0.0.1:8080`, or refuse to bind a non-loopback address without auth unless `ALLOW_INSECURE=true`. Bind compose to `127.0.0.1:8080:8080`. Log a loud warning when running unauthenticated.
- **Done when:** a fresh install is unreachable from another host until auth is set, or until it's explicitly opted out.

<a id="sec-3"></a>
### SEC-3 · P1 · No throttling of failed logins

- **Evidence:** 30 wrong passwords in a row all returned `401` immediately, with no delay or lockout.
- **Impact:** an exposed console (see SEC-2) can be brute-forced at network speed.
- **Fix direction:** per-IP exponential delay after N failures, with a log line per lockout.
- **Done when:** the 11th consecutive failure from one IP is delayed or refused, and a correct password still works after the window.

<a id="sec-4"></a>
### SEC-4 · P1 · No TLS; credentials in clear

- **Evidence:** the server speaks plain HTTP only, with no HSTS. Basic auth is base64, not encryption.
- **Impact:** credentials and leaked data cross the network readable unless a reverse proxy adds TLS, and the README doesn't say this.
- **Fix direction:**
  - Short term: a README section on running behind Caddy or nginx.
  - Then: `TLS_CERT_FILE`/`TLS_KEY_FILE` settings, and optionally ACME.
- **Done when:** a documented, tested TLS setup exists, and the app can serve HTTPS directly.

---

## 2. Detection quality

<a id="det-1"></a>
### DET-1 · P0 · Ahmia results become findings without containing the keyword

- **Evidence:** live run without Tor, so the darkweb collector uses Ahmia search. Of the stored findings:

  | Keyword | Findings | Contain the keyword |
  |---|---|---|
  | `hoy-voy.com` | 20 | **0** (crypto spam, a ransomware group page) |
  | Rocky View County | 20 | **0** (search spam, a car listing) |
  | `paypal.com` | 13 | **1** |
  | Fortinet | 20 | 15 |

- **Impact:** domain keywords are critical severity, so this creates **critical alerts that are pure noise**, and every one is dispatched. It trains analysts to ignore the dark-web source.
- **Fix direction:** run the matcher over each result's title, snippet and URL before emitting, and keep only real matches. Ahmia's ranking is fuzzy; the matcher is the source of truth.
- **Done when:** re-running the same keywords yields zero darkweb findings whose title, snippet or URL lacks the keyword, and a fixture test covers it.

<a id="det-2"></a>
### DET-2 · P1 · Indicator extractor produces fake domains, so correlation alerts on junk

- **Evidence:** one live cycle produced **49 correlation alerts**. Many were keyed on extracted "indicators" that aren't real: `config.env`, `http.sys`, `500.official`, `ltd.official`, `zones.com` and `127.0.0.1`. The domain regex (`internal/ioc/ioc.go:39`) accepts any final label of 2 to 24 letters and filters only a short list of file extensions.
- **Impact:** correlation (meant to be the highest-signal alert) is diluted, and STIX exports carry garbage indicators.
- **Fix direction:**
  - Require the final label to be a real public suffix (`golang.org/x/net/publicsuffix` is already a dependency; check it's an ICANN suffix).
  - Drop loopback, private and link-local IPs.
  - Add a small denylist of tech tokens (`asp.net` in prose, `http.sys`).
- **Done when:** `ioc` has table tests covering these exact strings, and a re-run produces no correlation alerts keyed on them.

<a id="det-3"></a>
### DET-3 · P1 · Defanged indicators never match

- **Evidence (matcher probe):** keyword `contoso.com` does **not** match `contoso[.]com` or `contoso(.)com`. It does match `hxxps://contoso.com/login`, because the domain itself is intact there.
- **Impact:** threat-intel posts, leak forums and Telegram channels defang domains routinely, so those mentions of your domains are missed.
- **Fix direction:** refang text before matching: `[.]`, `(.)`, `[dot]`, `{.}`, `hxxp`, `[@]`, `[:]`. Keep the original text for display.
- **Done when:** matcher tests cover each defang form.

---

## 3. Silent blindness and source health

<a id="blind-1"></a>
### BLIND-1 · P0 · Certwatch is blind but reports healthy

- **Evidence:**
  - The live run read **9,355 certificates and created 0 findings**.
  - The run is recorded `ok`, and Sources shows **100% health**.
  - Direct checks against crt.sh today:

  | Query | Certificates returned | Newest `not_before` |
  |---|---|---|
  | `q=%paypal%` (what the collector sends) | 1,837 | **2016-02-24** |
  | `Identity=%paypal%` | 1,837 | **2016-02-24** |
  | `q=paypal.com` (exact domain) | 1,679 | **2019-09-09** |

  With a 30-day window (`FETCH_WINDOW_DAYS`), nothing survives.
- **Impact:** the "catch phishing infrastructure before launch" feature does nothing, and the UI says it's fine. This is false assurance.
- **Fix direction:**
  1. Freshness check: if the newest certificate is older than the window, mark the run **failed** with "crt.sh returned stale data".
  2. Add a second CT source. Which one is unresolved and needs evaluation:
     - Cert Spotter's API is per-domain, so it suits owned domains, not brand substrings.
     - A CertStream-style live feed handles substring matching but needs a long-running connection.
- **Done when:** a stale crt.sh response shows as failed on Sources, and at least one CT source yields current (under 30 days) certificates for a test brand.

<a id="blind-2"></a>
### BLIND-2 · P1 · Pastebin path finds nothing and reports OK

- **Evidence:**
  - Every pastes run fetched **1 item**, and that item came from dpaste.
  - `https://pastebin.com/archive` now returns a 26 KB page with **zero** paste links matching `/[A-Za-z0-9]{8}`; only category links like `/archive/cpp` remain.
  - The collector raises no error when it finds zero keys.
- **Impact:** paste-site leak monitoring is effectively off while looking on.
- **Fix direction:**
  - Treat "archive parsed, 0 keys" as a failed run.
  - Evaluate Pastebin's scraping API. It's believed to need a PRO account and IP allowlisting, which needs verifying.
  - Add other paste sources.
- **Done when:** a zero-key archive is reported as failed, and at least one paste source yields over 10 items per run.

<a id="blind-3"></a>
### BLIND-3 · P1 · No "ran but saw nothing" or stale-source detection

- **Evidence:**
  - BLIND-1 and BLIND-2 both show green.
  - Auto-quiet disables a source after 12 consecutive failures (`internal/scheduler/scheduler.go`), but only logs a warning. No alert or banner appears.
- **Impact:** coverage can silently disappear for weeks.
- **Fix direction:**
  - Per-source expectations: a minimum item count, a maximum age of the newest item, and a minimum findings-rate baseline.
  - Mark a source **degraded** when they're violated.
  - Show degraded or auto-quieted sources on the Dashboard, and optionally send an ops alert.
- **Done when:** a source returning 0 items for N runs, or only stale items, shows as degraded on the Dashboard within one run.

---

## 4. Alerting and noise

<a id="alert-1"></a>
### ALERT-1 · P0 · First run floods every channel

- **Evidence:**
  - Setup: fresh install, three keywords (Microsoft, warn; `CVE-2026-…` regex, info; Fortinet, critical).
  - Within about 2 minutes: 2,145 findings (NVD 1,131, CISA KEV 763, ransomware 105, …).
  - Delivered: **803 webhooks** (all warn or critical, all signed) and **96 emails** (critical only).
  - Gating by severity is correct; volume is the problem.
- **Impact:** a new user's first experience is an inbox flood, and later real alerts get muted with it.
- **Fix direction:**
  1. **Baseline mode:** the first run of each source per keyword stores findings but alerts only on items newer than about 24 hours.
  2. **Digest:** batch alerts per run (one message summarising N findings) above a threshold.
  3. **Rate limit** per channel.
- **Done when:** the same setup sends at most a handful of messages, with a digest linking to the console.

<a id="alert-2"></a>
### ALERT-2 · P2 · Generic JSON webhook only

- **Evidence:** the payload keys are `id, timestamp, source, source_url, matched_keyword, severity, excerpt, host`. There's no Slack Block Kit, Teams card or Discord embed format.
- **Impact:** a chat integration needs a relay service.
- **Fix direction:** `WEBHOOK_FORMAT=json|slack|teams|discord`.
- **Done when:** each format renders in its target app (fixture tests on the payload shape).

<a id="alert-3"></a>
### ALERT-3 · P3 · "Alert re-dispatched" shown when nothing was sent

- **Evidence:** resending an info finding (below both thresholds) showed "Alert re-dispatched", but the receivers got nothing.
- **Fix direction:** report what actually happened: "Sent to webhook, email", or "Below every alert threshold; nothing sent".

---

## 5. Domain and brand monitoring

These are the concrete candidates for "better domain monitoring".

<a id="dom-1"></a>
### DOM-1 · P2 · Lookalike scan time grows linearly with domains

- **Evidence:** 2 domains produced 1,600 candidates (`LOOKALIKE_MAX` 800 each), and the run took about **5 minutes**. `paypal.com` alone yielded 223 registered lookalikes.
- **Impact (projected, not measured):** about 2.5 minutes per domain. At 10 or more domains a cycle may outgrow its time budget.
- **Fix direction:**
  - Resolve with more concurrency.
  - Cache negative DNS results between runs and re-check only periodically.
  - Prioritise the highest-risk permutations first.
- **Done when:** 10 domains finish within the run budget, measured.

<a id="dom-2"></a>
### DOM-2 · P2 · No owned-domain inventory or lookalike allowlist

- **Evidence:** owned domains are inferred from domain keywords. A defensive registration is recognised only if it redirects to an owned domain. There's nowhere to say "`contoso.co` is ours".
- **Fix direction:** an Assets list (owned domains plus known defensive registrations), used by lookalike, certwatch and matching.

<a id="dom-3"></a>
### DOM-3 · P2 · No enrichment for lookalikes

- **Evidence:** findings show resolution, MX and page title only. There's no registration date, registrar, hosting ASN or screenshot.
- **Impact:** an analyst can't tell a 2-day-old phishing domain from a 10-year-old squatter without leaving the tool.
- **Fix direction:**
  - RDAP lookup for creation date and registrar, with a newly-registered flag that raises severity.
  - ASN and hosting via IP lookup.
  - Optional screenshot.

<a id="dom-4"></a>
### DOM-4 · P2 · Nothing watches your own domains' DNS

- **Evidence:** no collector monitors owned domains for:
  - MX, NS or A changes
  - dangling CNAMEs (subdomain takeover)
  - expiry
  - SPF, DKIM or DMARC posture
- **Fix direction:** a `domainwatch` collector that snapshots DNS for owned domains and alerts on change and on takeover-prone CNAME targets.

---

## 6. Triage workflow

<a id="tri-1"></a>
### TRI-1 · P1 · No suppression rules

- **Evidence:** suppressing a finding affects that row only. In the live run, broad keywords gave Microsoft 459 KEV and 101 ransomware matches, and `paypal.com` 223 lookalikes. Each future recurrence needs manual triage.
- **Fix direction:** "Suppress similar" creates a rule (source plus keyword plus URL host, registrable domain or text pattern) applied at insert time. List and expire rules on a page.
- **Done when:** after "suppress similar" on an Ahmia spam page, the next run stores no finding from that host.

<a id="tri-2"></a>
### TRI-2 · P2 · No notes, assignee or audit trail

- **Evidence:** triage state is only `new`, `reviewed` or `suppressed`. Nothing records who changed it, when, or why.
- **Fix direction:** a `finding_events` table for status changes and notes. The drawer shows the history. The basic-auth user (or the API) is the actor.

---

## 7. Keywords and settings

<a id="kw-1"></a>
### KW-1 · P1 · Invalid regex accepted, then silently never matches

- **Evidence:** `POST /keywords` with value `([a-z` and kind `regex` returned 200, and the keyword was stored enabled. The matcher skips regexes that fail to compile (`internal/matcher/matcher.go:49`), so the keyword looks active but is dead.
- **Fix direction:** compile on add and show the error inline. Flag any existing invalid rows on the Keywords page.

<a id="kw-2"></a>
### KW-2 · P2 · 1-character keywords accepted

- **Evidence:** keyword `a` is accepted and matches the word "a" everywhere.
- **Fix direction:** a minimum length of 3, or a confirmation warning.

<a id="kw-3"></a>
### KW-3 · P2 · Phrases and accents are brittle

- **Evidence (matcher probe):**
  - "Rocky View County" does not match "Rocky␣␣View⏎County".
  - "Zürich Bank" does not match "Zurich Bank".
- **Fix direction:** collapse whitespace before matching, and add optional accent folding.

<a id="kw-4"></a>
### KW-4 · P2 · No bulk import or export, and no exclusions

- **Evidence:** keywords are added one at a time. There's no way to say "Fortinet, but not in NVD" or "not when the text contains 'CVE-'".
- **Fix direction:** paste-many or CSV import and export; per-keyword source scope and exclusion terms.

<a id="kw-5"></a>
### KW-5 · P3 · Regex case-sensitivity is inconsistent

- **Evidence:** literal keywords are case-insensitive. Regex `CPAY-[0-9]{4}` does **not** match `cpay-1234`.
- **Fix direction:** default regex to case-insensitive (`(?i)`), or document the difference in the form hint.

<a id="set-1"></a>
### SET-1 · P2 · A settings save overwrites every field

- **Evidence:** a POST containing only `LOG_LEVEL` and `WEBHOOK_URL` blanked `SMTP_HOST`, `SMTP_TO` and the other unsent fields; test email then failed with "SMTP is not fully configured". The UI form always sends every field, so normal use is safe. Scripts, and forged requests (SEC-1), are not.
- **Fix direction:** update only fields present in the request. Treat bool fields explicitly, since unchecked boxes aren't sent.

<a id="set-2"></a>
### SET-2 · P2 · Secret settings can't be cleared

- **Evidence:** a blank secret field means "keep current", so a webhook secret, SMTP password or API key can't be removed from the UI.
- **Fix direction:** a "Clear" checkbox next to each set secret.

<a id="set-3"></a>
### SET-3 · P3 · `WEBHOOK_URL` not validated on save

- **Evidence:** `not a url` was saved and the service restarted. The failure only appears when an alert is sent.
- **Fix direction:** parse and require `http`/`https` with a host on save. "Test webhook" already exists for a live check.

---

## 8. Operations and data lifecycle

<a id="ops-1"></a>
### OPS-1 · P2 · No retention or purge

- **Evidence:** one cycle produced 2,147 findings and a 3.0 MB database. No retention setting or purge job exists anywhere in the code.
- **Fix direction:** `RETENTION_DAYS` for reviewed and suppressed findings plus `source_runs`, a daily prune, and an occasional `VACUUM`.

<a id="ops-2"></a>
### OPS-2 · P2 · Docker image runs as root

- **Evidence:** the final stage of `Dockerfile` has no `USER`.
- **Fix direction:** create an unprivileged user and give it ownership of `/data`.

<a id="ops-3"></a>
### OPS-3 · P3 · No backup or export of configuration and watchlist

- **Fix direction:** export and import of keywords, correlation rules and non-secret settings as one JSON file.

<a id="ops-4"></a>
### OPS-4 · P3 · Tor service image is third-party and unpinned

- **Evidence:** `docker-compose.yml` uses `dperson/torproxy` by tag. Its maintenance status wasn't verified.
- **Fix direction:** pin by digest, or build a minimal Tor image in-repo.

<a id="exp-1"></a>
### EXP-1 · P3 · No CSV export

- **Evidence:** JSON API and STIX 2.1 only. STIX validated: a well-formed bundle, 22 indicators, all patterns valid.
- **Fix direction:** `GET /api/findings.csv` with the same filters.

---

## 9. Tests and CI

<a id="qa-1"></a>
### QA-1 · P1 · Most packages have no tests, and there is no CI

- **Evidence:**
  - 25 tests in total, all in `collectors`, `scheduler` and `store`.
  - No tests in `matcher`, `ioc`, `correlation`, `notifier`, `server`, `risk`, `config`, `logbuf`, `models` or `version`.
  - No `.github/workflows`.
  - DET-2, DET-3, KW-1 and KW-5 are exactly the bugs table tests on `matcher` and `ioc` would have caught.
- **Fix direction:**
  - Table tests for `matcher` and `ioc` first.
  - `httptest` tests for server write routes, including the SEC-1 check.
  - A GitHub Actions workflow running `go vet`, `gofmt` and `go test -race` on Linux and Windows.

<a id="qa-2"></a>
### QA-2 · P2 · Windows is only cross-compiled

- **Evidence:** the restart fix (`7f58cbc`) was verified on Linux and cross-compiled for `windows/amd64`. It was never run on Windows.
- **Fix direction:** a Windows CI job that starts the binary, saves settings and checks `/healthz` answers again.

---

## 10. UI polish

<a id="ui-1"></a>
### UI-1 · P3 · Archive overflows by 8px at 1280px wide

- **Evidence:** the overflow check reported `/archive` with `table-wrap 974>966` at 1280px. Every other page fits at 1440px and 1280px, and phone layouts fit at 390px.
- **Fix direction:** tighten the Archive status column or let the excerpt column absorb it.

---

## What was verified working

- **Collection with real data:** every real keyword returned real matches, and the nonsense control returned none.

  | Keyword | Sources that matched |
  |---|---|
  | `CVE-2026-…` regex | NVD, CISA KEV, RSS, Telegram |
  | Fortinet | KEV, NVD, Telegram, ransomware, RSS (plus dark web; see DET-1) |
  | Microsoft | KEV, ransomware (including a leak-site post naming microsoft.com, escalated to critical), NVD, Telegram, RSS, HIBP |
  | Rocky View County | ransomware (2), RSS (1) |
  | `hoy-voy.com` | ransomware, lookalike |
  | `paypal.com` | lookalike (223) |
  | `zqxv-nonexistent-brand-7731` | none, as expected |

- **Local collectors:** the web scraper matched a keyword, and the secret scanner found 3 secrets (an AWS key pair, a GitHub token, a private key).
- **Auth and API:**
  - Basic auth enforced, with `/healthz` open.
  - API bearer token enforced, returning 401 JSON.
  - Filtered `/api/findings`, finding detail and indicators all work.
  - STIX 2.1 bundle valid.
- **Security headers:** strict CSP with no violations in a screenshot-free browser run, plus `X-Frame-Options DENY`.
- **Output escaping:** HTML is escaped in keywords and excerpts, and a `javascript:` source URL is neutralised to `#ZgotmplZ`.
- **Findings and triage:**
  - Filters: severity, multi-source, search, risk floor, past-the-end paging.
  - 400 and 404 handling.
  - Single and bulk triage, archive and restore.
- **Alerts:**
  - Test webhook and test email.
  - Signed webhooks.
  - Resend.
  - Severity gating (webhook warn+, email critical).
  - **No duplicate alerts after a restart** (0 new findings, 0 alerts).
- **Correlation rules:** empty, zero and negative thresholds rejected; toggle works.
- **Settings:** secrets masked; invalid log level and SMTP port rejected; Telegram proxy validated.
- **Browser:** drawer, Esc, keyboard (Enter, j, k), bulk with toasts, boosted navigation, back button, instant filters, sources popover, settings defaults, phone menu.
- **Live updates:** 19 checks, including the refresh being skipped while the drawer is open, rows are ticked, the user is typing or a popover is open.
- **Performance:** with 2,147 findings, every page renders in under 30 ms.
- **Restart and proxy:** in-process restart (two restarts, mid-run restart, SIGTERM, `-race` clean); Telegram proxy enforced with no fallback to direct.

## Not tested

| What | Why |
|---|---|
| OTX, AbuseIPDB, abuse.ch, Pulsedive, IntelX, GitHub code search | Need API keys or a token this environment doesn't have |
| X (Twitter) via Nitter | Needs `X_NITTER_INSTANCES`; public Nitter instances weren't evaluated |
| Dark-web crawl over Tor | Tor can't be tunnelled from this sandbox; only the Ahmia path was tested |
| Telegram through a real blocked network | This sandbox can reach t.me; proxy routing was proven with a dead-port test instead |
| Docker image build and run | Docker CLI present, but no daemon |
| Windows runtime | No Windows host; see QA-2 |
| Firefox and Safari | Browser checks ran in Chromium only |
| Long-running behaviour (days) | Retention, growth and auto-quiet over time were not observed |
