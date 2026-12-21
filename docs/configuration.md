# Configuration and security

Everything is set by environment variables, read from `.env` in the working
directory. A variable already set in the process environment wins over the
same one in `.env`. The commented template is [`.env.example`](../.env.example), which is also in every release download.

[Back to the README](../README.md)

## The Settings page and `.env`

Most settings can also be changed while the app runs, on the **Settings**
page. Saving there restarts the service in-process, so the new values take
effect at once.

- **`.env` is the base.** The Settings page stores only the values you change
  there, so a later edit to `.env` takes effect for everything you did not
  change on the page.
- **Each row shows where its value comes from:**
  - *.env*: from `.env` or the environment
  - *default*: not set anywhere
  - *Set here*: stored by the Settings page, which applies instead of `.env`
- **Reset to .env.** On a *Set here* row, tick **Reset to .env** and save to
  drop the stored value. Saving a value equal to `.env` drops it as well.
- **Secrets** are masked. Leave a secret blank to keep it. Tick **Clear** to
  remove it, which also hides a value that `.env` sets.
- **Startup warnings.** At startup, every stored value that hides a different
  `.env` value is logged.

Before 0.9.0, every save stored every field, which froze the `.env` values
of that moment, such as an empty `TOR_PROXY`. Starting 0.9.0 the first time
cleans that up once. It removes stored values equal to `.env` or the
default, and stored empty values where `.env` has one.


## Reference

### Server

| Variable | Default | Purpose |
|---|---|---|
| `LISTEN_ADDR` | `127.0.0.1:8080` | Bind address. Local only by default; see [Exposing the console](#exposing-the-console) |
| `DATABASE_PATH` | `./data/openticollect.db` | SQLite file. The directory is created if missing |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error` |
| `BASIC_AUTH_USER`, `BASIC_AUTH_PASS` | empty | Console login. Required before you expose the console |
| `TLS_CERT_FILE`, `TLS_KEY_FILE` | empty | Serve HTTPS directly. Also sends HSTS |
| `API_KEY` | empty | Bearer token for `/api/*`. The API is off without it |
| `RETENTION_DAYS` | `180` | Days to keep reviewed and suppressed findings. `0` keeps everything |
| `HTTP_USER_AGENT` | built in | User-Agent sent by every collector |
| `NETWORK_IPV4_ONLY` | `false` | Connect over IPv4 only. Turn on where IPv6 is broken: sources fail with timeouts or `unexpected EOF` |

### Alerts

| Variable | Default | Purpose |
|---|---|---|
| `WEBHOOK_URL` | empty | Receives a JSON POST for each new finding. Must be `http` or `https` |
| `WEBHOOK_SECRET` | empty | Signs each POST: `X-Webhook-Signature` is the hex HMAC-SHA256 of the body |
| `WEBHOOK_MIN_SEVERITY` | `warn` | `info`, `warn` or `critical` |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`, `SMTP_FROM` | port `587` | Email delivery |
| `SMTP_TO` | empty | Recipients, comma-separated. Each must be a valid address |
| `EMAIL_MIN_SEVERITY` | `critical` | `info`, `warn` or `critical` |

### Telegram, dark web and pastes

| Variable | Default | Purpose |
|---|---|---|
| `TELEGRAM_CHANNELS` | curated set | Seed channels |
| `TELEGRAM_DISCOVERY` | `true` | Crawl channels that your seeds forward from or link to |
| `TELEGRAM_DISCOVER_MAX` | `30` | Cap on discovered channels |
| `TELEGRAM_BACKFILL_PAGES` | `3` | Pages read back the first time a channel is seen (about 20 posts each) |
| `TELEGRAM_PROXY` | empty | Proxy for Telegram only, for networks that block t.me: `socks5h://…`, `http://…`, or `tor` |
| `TOR_PROXY` | empty | SOCKS5 proxy that turns on the Tor crawl, such as `socks5://tor:9050` |
| `ONION_URLS` | empty | Your onion watchlist |
| `ONION_SEARCH_URLS` | empty | Extra onion search engines |
| `ENABLE_AHMIA` | `true` | Search Ahmia's onion index |
| `DARKWEB_RANSOMWARE_SEEDS` | `true` | Seed the crawl with leak sites that ransomware.live lists as reachable |
| `DARKWEB_MAX_PAGES` | `300` | Pages fetched per run |
| `DARKWEB_DEPTH` | `2` | Link depth followed within each site |
| `TOR_CONCURRENCY` | `6` | Parallel Tor circuits |
| `ENABLE_RANSOMWARE` | `true` | Ransomware leak-site victim posts |
| `PASTEBIN_SCRAPE` | `false` | Read Pastebin through its scraping API. Needs a PRO account and an allowlisted IP. Pastebin is skipped without it |

### Domains

| Variable | Default | Purpose |
|---|---|---|
| `ENABLE_CERTWATCH` | `true` | Certificate Transparency watch |
| `ENABLE_LOOKALIKE` | `true` | Typosquat hunt |
| `LOOKALIKE_MAX` | `800` | Candidates per domain |
| `LOOKALIKE_WORKERS` | `64` | Parallel DNS lookups (at most 256) |
| `LOOKALIKE_TLDS` | `com,net,org,co,io,info,biz,xyz,online,site,app,shop,top,live,support` | TLDs to try |
| `ENABLE_DOMAINWATCH` | `true` | DNS changes, subdomain takeover and expiry on your own domains |
| `DNS_RESOLVER` | `system` | `system` (falls back to DNS-over-HTTPS by itself) or `doh` |

### Other sources

| Variable | Default | Purpose |
|---|---|---|
| `GITHUB_TOKEN` | empty | Turns on GitHub code search. A fine-grained token with no extra permissions is enough |
| `GITHUB_QUERY_TERMS` | `password,secret,api_key,token` | Words searched next to each of your domains |
| `WEBSCRAPER_URLS` | empty | Pages to watch, comma-separated |
| `SECRETSCAN_URLS` | empty | URLs to scan for exposed keys |
| `RSS_FEEDS` | curated set | News feeds |
| `FETCH_WINDOW_DAYS` | `30` | How far back time-windowed feeds look (OTX, abuse.ch, NVD, certwatch) |
| `OTX_API_KEY`, `ABUSECH_AUTH_KEY`, `ABUSEIPDB_API_KEY`, `PULSEDIVE_API_KEY`, `INTELX_API_KEY` | empty | Keys for the feeds that need one |
| `NVD_API_KEY` | empty | Optional; only raises the NVD rate limit |
| `URLSCAN_API_KEY` | empty | Optional; a free urlscan.io account raises the search rate limit for the `urlscan` collector |

## Security

The console shows leaked credentials and controls where alerts go, so it is
locked down by default.

### Exposing the console

It listens on `127.0.0.1:8080`, and Docker Compose publishes the port on the
host's loopback only. To reach it from other machines:

1. Set `BASIC_AUTH_USER` and `BASIC_AUTH_PASS`.
2. Put HTTPS in front (next section).
3. Set `LISTEN_ADDR=:8080`, or change the compose port to `8080:8080`.

If the console listens beyond loopback with no password, it logs a warning
and shows a red banner on every page.

### HTTPS

Basic auth sends the password with every request, so use HTTPS whenever the
console is reached from another machine. There are two ways:

- Set `TLS_CERT_FILE` and `TLS_KEY_FILE` to serve HTTPS directly.
- Run a reverse proxy in front. With [Caddy](https://caddyserver.com), these
  three lines in a `Caddyfile` get a certificate automatically:

  ```
  intel.example.com {
      reverse_proxy 127.0.0.1:8080
  }
  ```

### Built-in protections

- **Cross-site requests are refused.** Every change (keywords, triage,
  settings) must come from the console's own pages. A forged request from
  another site gets `403`. Scripts that send no browser headers still work.
  The read API uses its own bearer token.
- **Password guessing is throttled.** After 10 failed logins from one
  address, that address is locked out for a minute. The lockout doubles on
  each repeat, up to 15 minutes. Behind a reverse proxy, every client shares
  the proxy's address, so a lockout applies to all of them.
- **Strict Content-Security-Policy.** Pages allow no inline scripts or styles
  and no third-party requests.
- **Unprivileged container.** The Docker image runs as uid 10001 and keeps
  its data in `/data`.
- **Leaked passwords are never stored.** Only their length and shape are
  kept, such as `H••••8 (8)`.
