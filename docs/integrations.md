# Integrations

[Back to the README](../README.md)

## Read API and STIX 2.1

Set `API_KEY` to turn on `/api/*`. Requests authenticate with
`Authorization: Bearer <key>`.

| Endpoint | Returns |
|---|---|
| `GET /api/findings` | findings as JSON; filter by source, severity, status, `min_risk` |
| `GET /api/findings.csv` | the same filters as `/api/findings`, as CSV (up to 50,000 rows) |
| `GET /api/findings/{id}` | one finding with its extracted indicators |
| `GET /api/indicators` | extracted indicators; filter by kind or value |
| `GET /api/stix` | a STIX 2.1 bundle of indicators, for SIEM or threat-intel platform ingestion |

Without `API_KEY`, the API stays off and returns `503`.

```bash
curl -H "Authorization: Bearer $API_KEY" "http://localhost:8080/api/findings?severity=critical&min_risk=70"
```

## Webhook

Each new finding is sent as a JSON POST to `WEBHOOK_URL`, if its severity is
at least `WEBHOOK_MIN_SEVERITY` (default `warn`).

When `WEBHOOK_SECRET` is set, each request carries `X-Webhook-Signature`: a
hex HMAC-SHA256 of the request body, keyed with the secret.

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

Health messages use the same payload, with `source` set to `openticollect`
and `matched_keyword` set to `source-health`. A source down for 3 runs, an
auto-paused source and a Tor proxy that stopped answering each send one, and
each sends one more when it recovers. See
[Collectors → Health](collectors.md#health-sources-that-stop-working-are-flagged).

To verify a delivery, compute the HMAC of the raw body and compare it in
constant time:

```python
import hmac, hashlib
ok = hmac.compare_digest(hmac.new(secret, body, hashlib.sha256).hexdigest(), signature)
```

## Email

Set `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`, `SMTP_FROM` and
`SMTP_TO` (a comma-separated list). Findings at or above
`EMAIL_MIN_SEVERITY` (default `critical`) are emailed.

## Correlation

Correlation runs with no setup. It raises an alert when:

- a keyword appears in 2 or more sources within 24 hours
- one keyword has a burst of activity: 5 or more findings within 24 hours.
  Pages that the site crawlers read from one website count as one, so a
  crawl of a site that names you on every page is not a burst
- the same indicator (an IP, a hash, a domain) appears across sources

Custom rules on the **Correlation** page set exact thresholds:

- keyword
- minimum number of sources
- minimum count
- time window
- resulting severity

Suppressed findings do not count toward correlation.

## Export, backup and retention

- **Export CSV.** The button on Findings and Archive downloads the view you
  are looking at, with its filters. Cells that a spreadsheet would run as a
  formula are neutralized.
- **Backup and restore** (under Settings):
  - Download a JSON file of your keywords, domains, correlation and
    suppression rules, and non-secret settings.
  - Restoring merges such a file back in. Nothing is deleted.
  - A backup never contains findings, passwords, keys or tokens.
- **Retention** runs once a day:
  - Reviewed and suppressed findings older than `RETENTION_DAYS` (default
    180) are deleted, with their indicators and history.
  - Active findings are never removed.
  - Run history is kept for 30 days.
  - The database is compacted after large deletions.
