# Coverage

The **Coverage** page answers the first question of collection management:
for each thing you protect and each kind of threat, is anything looking
right now? If not, why not?

[Back to the README](../README.md)

<img src="screenshots/coverage.png" alt="Coverage map: contoso.com and the brand paypal against five threat types, with two blind areas for breach claims and one for code, each explained below the map" width="960">

## How to read it

Each row is something you protect:
- a domain keyword (`acme.com`)
- a brand word (`acme`)
- any other keyword (a phrase, a regex, an address)
- a domain under **Domains you own**

Each column is a threat type:

| Column | What it means | Sources that can see it |
|---|---|---|
| Credentials | infected machines, leaked passwords, combo lists naming you | stealerexposure, hibp, intelx, pastes, telegram, darkweb, webscraper |
| Breach claims | ransomware leak sites, extortion, breach chatter | ransomware, darkweb, telegram, rssfeeds |
| Phishing | lookalike domains, phishing kits, pages posing as you | phishfeeds, urlscan, lookalike, certwatch |
| DNS & certs | changes to your own DNS and certificates | domainwatch, certwatch |
| Code & secrets | source code, keys and config in public | github, secretscanner, webscraper, pastes |

A source only counts for a row it can use:
- **Domains in phishing names.** Only domains and brand words can be hunted
  inside other people's domain names, so a phrase shows *n/a* under
  Phishing.
- **Owned domains.** A domain listed only under **Domains you own** is used
  by the domain collectors, not by the text matchers.
- **Scoped keywords.** A keyword limited to some collectors counts only
  those.

## Cell states

- **Covered.** At least one source that can see it is working, or is
  waiting for its first run. The cell shows working sources out of
  applicable ones, e.g. `2/7`. Hover it for each source's state.
- **Degraded.** Sources exist but every one is failing, auto-paused, or
  overdue (no run in over twice its interval).
- **Blind.** No source that could see it is turned on, or each one needs a
  setting.
- **n/a.** No collector can look for this kind of entry here.

The number beside a cell counts findings from those sources in the last 30
days. A blind cell can still show findings collected before its sources
stopped.

Below the map, each degraded or blind cell becomes one sentence: what broke
and when, or what to turn on or configure. Blind spots come first. The
Dashboard shows the same totals and links here.

The **Threat context feeds** list (OTX, abuse.ch, Feodo, AbuseIPDB,
Pulsedive, NVD, CISA KEV) shows feeds that bring general vulnerability and
malware context rather than watching your names. They are optional, so one
that is not configured is grey, not red.

## Not covered by design

No free, lawful source reaches these, so no setting lights them up:

- **Private or invite-only Telegram groups and closed forums.** They need an
  account, which this tool deliberately avoids.
- **X (Twitter).** It needs a paid API; the public Nitter mirrors are gone.
- **Real-time certificate streams.** The public CertStream feed was
  unreliable when tested in December 2026, so certificate logs are polled
  (crt.sh, Cert Spotter).
- **Stealer-log marketplaces.** Stealer exposure comes from Hudson Rock's
  free counts and URLs, not from the logs.

The coverage map tells you that a category is watched. It cannot tell you
that the sources see every corner of it. Read the
[known limits](collectors.md#known-limits) for each source.
