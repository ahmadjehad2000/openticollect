# Development

[Back to the README](../README.md)

openTIcollect is about 15,000 lines of plain Go with eight direct
dependencies: no ML, no LLM, no ORM, no web framework, and no front-end
build. SQLite is compiled in (pure Go, CGO-free).

## Build and test

```bash
make build
```

```bash
make lint
```

```bash
go test -race ./...
```

- `make build` produces a static binary at `./openticollect`.
- `make lint` runs `go vet` and checks `gofmt`.

Tests against the real upstream services (crt.sh, Cert Spotter, paste sites,
the ransomware trackers, DNS) are kept out of the normal run:

```bash
go test -tags live -run Live -v ./internal/collectors/
```

## CI and releases

CI runs on every push and pull request:

- the tests on Linux with the race detector, and on Windows
- Windows smoke tests: a settings save restarts in place, and the Windows
  service installs, serves, restarts, stops and uninstalls
- a build and health check of both Docker images

Pushing a tag such as `v0.9.0` publishes a release:
- six binaries (Linux, macOS and Windows, on amd64 and arm64) with
  `SHA256SUMS`
- notes taken from [`CHANGELOG.md`](../CHANGELOG.md)
- the multi-arch image on ghcr.io

## Layout

```
cmd/server/      entry point, wiring, graceful shutdown, Windows service
internal/
  collectors/    the 23 collectors and their saved crawl state
  coverage/      which collector watches which threat; the coverage map
  matcher/       normalized, whole-word keyword matching
  ioc/           indicator and leaked-credential extraction
  risk/          deterministic 0-100 risk scoring
  correlation/   built-in, custom, and indicator-based correlation
  scheduler/     a goroutine per collector, backoff, health messages
  store/         SQLite: schema, migrations, queries, retention
  notifier/      webhook and email delivery
  server/        HTTP handlers, middleware, read API, STIX, templates
web/             embedded templates and static assets
```
