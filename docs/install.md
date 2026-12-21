# Install

Every method serves the console on http://localhost:8080. It is reachable
from this machine only until you follow
[Exposing the console](configuration.md#exposing-the-console).

[Back to the README](../README.md)

## Windows

1. Download `openticollect_<version>_windows_amd64.zip` from
   [Releases](https://github.com/ahmadjehad2000/openticollect/releases) and
   unzip it, for example to `C:\openticollect`.
2. Copy `.env.example` to `.env` in that folder, and set what you need.
   The template explains every setting.
3. Run `openticollect.exe` and open http://localhost:8080.

To keep it running when you sign out or reboot, run it as a Windows service.
Do the same for Tor if you use the dark web, or Telegram where `t.me` is
blocked. The steps are in [Running on Windows](windows.md). In short, from an
administrator terminal in that folder:

```powershell
.\openticollect.exe service install -depends tor
.\openticollect.exe service start
```

## Linux and macOS

Download the archive for your system from
[Releases](https://github.com/ahmadjehad2000/openticollect/releases), check it
against `SHA256SUMS`, and run it:

```bash
sha256sum -c SHA256SUMS --ignore-missing
```

```bash
tar xzf openticollect_*_linux_amd64.tar.gz && cd openticollect_*_linux_amd64 && ./openticollect
```

The archive holds the binary, `.env.example`, the README and the changelog.
The database is created at `data/openticollect.db`; set `DATABASE_PATH` to
move it. To keep it running, use a systemd unit or the Docker image.

## Docker

The image is published for amd64 and arm64 and runs as uid 10001:

```bash
docker run -d --name openticollect --restart unless-stopped \
  -p 127.0.0.1:8080:8080 -v openticollect-data:/data \
  ghcr.io/ahmadjehad2000/openticollect:latest
```

Pass settings with `-e NAME=value` or `--env-file .env`.

## Docker Compose, with Tor

From a clone of this repository. Compose adds a Tor proxy for the dark-web
crawl. The database lives in `./data`, which the container's user must own.
Docker Desktop on macOS and Windows does not need the `chown`.

```bash
cp .env.example .env
```

```bash
mkdir -p data && sudo chown 10001:10001 data
```

```bash
docker compose --profile tor up -d
```

Set `TOR_PROXY=socks5://tor:9050` in `.env` to switch the crawl on. To run
without Tor, use `docker compose up -d`.

## From source

Needs Go 1.25 or later:

```bash
make run
```

## After installing

1. Open **Keywords** and add your domain, such as `acme.com`. That one entry
   turns on certificate watch, the typosquat hunt and DNS monitoring of the
   domain. With a `GITHUB_TOKEN` it also turns on leak search in public code.
2. Add brand and product names (`Acme`, `AcmePay`) and the names of key
   people. List domains you own but do not want matched in text under
   **Domains you own**.
3. Set `WEBHOOK_URL` or the `SMTP_*` settings. Without them nothing reaches
   you: neither findings nor the messages sent when a source or Tor stops.
4. Add free API keys for more feeds: OTX, AbuseIPDB, Pulsedive and IntelX.
   14 of the 20 sources need no key.

## Upgrading

Replace the binary or pull the new image; the database is migrated on start.

If you are upgrading from an untagged build, read the
[breaking changes in 0.9.0](../CHANGELOG.md#breaking-changes). The console
now binds to `127.0.0.1`, the image runs as uid 10001, regex keywords are
case-insensitive, and the X collector is gone.
