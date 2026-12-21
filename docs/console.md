# The console, and how it works

[Back to the README](../README.md)

## Triage

The console is built into the binary and made for working a queue: you go
down the list in risk order and close findings without losing your place.

- **Triage drawer.** A finding opens beside the list. It shows:
  - the risk score and the source link
  - the excerpt and the indicators found in it
  - leaked credentials, with the passwords masked

  `j`, `k`, `Enter` and `Esc` drive it from the keyboard.
- **Notes and history.** Each finding keeps a timeline of notes and status
  changes, with who made each one.
- **Suppress similar.** From a noisy finding, two clicks make a rule. It
  matches the same host, the same domain, or text containing a phrase, and
  lasts forever or for 30 or 90 days. Matches are kept as evidence with a
  hit count, and are never alerted on.
- **Bulk triage, filters, CSV export.**
  - Tick rows to act on many at once.
  - Filter by severity, risk and several sources.
  - Export the current view.
- **Live.** Pages refresh every 30 seconds. A refresh waits while you are in
  the middle of something: an open drawer, ticked rows, or typing.
- **Health.** The Dashboard lists sources that are failing, degraded or
  paused, with the reason. While the Tor proxy is down, every page says so.
- **Phones.** The sidebar folds into a menu, and the drawer opens full
  screen.

| Page | What it is for |
|---|---|
| Dashboard | critical findings awaiting triage, new in 24 hours, sources that need attention, coverage, collection health |
| Findings | active matches with risk scores; filter, sort, open in the drawer |
| Archive | reviewed and suppressed findings, which can be restored |
| Correlation | correlated alerts and your own correlation rules |
| Analytics | findings over time, yield per source, the indicator mix |
| Coverage | each domain and brand against five threat types: covered, degraded or blind, and what to switch on ([more](coverage.md)) |
| Sources | each collector's status, last error, health and next run; run any on demand |
| Keywords | the watchlist, domains you own, defensive registrations, suppression rules |
| Settings | the configuration in effect, where each value comes from, backup and restore |
| Logs | recent application logs |

## Screenshots

<table>
  <tr>
    <td width="50%"><img src="screenshots/dashboard.png" alt="Dashboard: critical findings awaiting triage, the triage queue, sources that need attention, and collection health"><br><sub><b>Dashboard.</b> What needs triage, and which sources need attention and why.</sub></td>
    <td width="50%"><img src="screenshots/findings.png" alt="Findings sorted by risk"><br><sub><b>Findings.</b> Every active match, highest risk first.</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="screenshots/finding-detail.png" alt="Triage drawer for a Telegram stealer-log finding"><br><sub><b>Triage drawer.</b> Risk, source, indicators, and masked credentials.</sub></td>
    <td width="50%"><img src="screenshots/finding-history.png" alt="Finding drawer scrolled to notes and history"><br><sub><b>Notes and history.</b> Who checked it and what was done.</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="screenshots/filters.png" alt="Findings filtered to three sources, with the sources popover open"><br><sub><b>Filters.</b> Severity, risk, and several sources at once.</sub></td>
    <td width="50%"><img src="screenshots/bulk-triage.png" alt="Three findings selected with the floating bulk-action bar"><br><sub><b>Bulk triage.</b> Select rows and act on them together.</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="screenshots/keywords.png" alt="Keywords page with the add form and the watchlist"><br><sub><b>Keywords.</b> Literal or regex, severity, exclusions, and scope.</sub></td>
    <td width="50%"><img src="screenshots/keywords-domains.png" alt="Domains you own, defensive registrations, and suppression rules"><br><sub><b>Domains and rules.</b> Owned and defensive domains, suppression rules with hit counts.</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="screenshots/sources-crawlers.png" alt="Sources page: crawler health and on-demand tests"><br><sub><b>Sources.</b> Last run, last error, and health per source.</sub></td>
    <td width="50%"><img src="screenshots/correlation.png" alt="Correlation page with custom rules"><br><sub><b>Correlation.</b> The built-in engine plus your own thresholds.</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="screenshots/analytics.png" alt="Analytics: findings per day, per source, indicator types"><br><sub><b>Analytics.</b> Findings over time and yield per source.</sub></td>
    <td width="50%"><img src="screenshots/settings.png" alt="Settings page"><br><sub><b>Settings.</b> The configuration in effect, editable in place.</sub></td>
  </tr>
</table>
<table>
  <tr>
    <td width="33%" align="center"><img src="screenshots/mobile-findings.png" alt="Findings list on a phone" width="240"><br><sub><b>List</b></sub></td>
    <td width="33%" align="center"><img src="screenshots/mobile-menu.png" alt="Navigation menu on a phone" width="240"><br><sub><b>Menu</b></sub></td>
    <td width="33%" align="center"><img src="screenshots/mobile-drawer.png" alt="Finding drawer on a phone" width="240"><br><sub><b>Drawer</b></sub></td>
  </tr>
</table>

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

1. **Collect.** 23 collectors run on their own schedules, each with jitter,
   backoff and a time budget. See [Collectors](collectors.md).
2. **Match.** Text is normalized first:
   - Unicode look-alikes, accents and extra whitespace are folded.
   - Defanged text such as `acme[.]com` is read as plain.

   Then it is matched against your keywords. Literal keywords match whole
   words only. A keyword can carry exclusions (`acme` unless the text says
   `acme brick`) and be limited to certain sources. Your own website is never
   counted as a mention of you.
3. **Enrich.** Indicators are extracted: IPs, domains, URLs, emails, hashes,
   CVEs and crypto addresses. So are leaked credentials, with the passwords
   masked. Only real domains and public IPs count. A 0–100 risk score is
   computed from the evidence.
4. **Correlate.** A keyword or indicator seen across sources becomes one
   higher-confidence alert.
5. **Notify.** New findings at or above your chosen severity go to a signed
   webhook and/or email. So do messages when a source or the Tor proxy stops
   working, and when it recovers. See [Integrations](integrations.md).
