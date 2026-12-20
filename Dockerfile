# --- build stage ---
# Runs on the build machine's own platform and cross-compiles for the target,
# so multi-arch images build without emulation.
FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=docker
ARG TARGETOS=linux
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
    -ldflags "-s -w -X openticollect/internal/version.Version=${VERSION}" \
    -o /openticollect ./cmd/server

# --- final stage ---
# Minimal Alpine base: ~8 MB, provides CA roots and a writable rootfs that
# modernc.org/sqlite needs. (A scratch image hangs SQLite on open.)
FROM alpine:3.21
RUN apk add --no-cache ca-certificates \
 && addgroup -S -g 10001 otc \
 && adduser -S -D -H -u 10001 -G otc otc \
 && mkdir /data && chown otc:otc /data
COPY --from=build /openticollect /openticollect

LABEL org.opencontainers.image.title="openTIcollect" \
      org.opencontainers.image.description="Self-hosted brand, domain and leak monitoring: dark web, Telegram, CT logs, typosquats, paste sites." \
      org.opencontainers.image.source="https://github.com/ahmadjehad2000/openticollect" \
      org.opencontainers.image.licenses="MIT"

# Inside the container the app must listen on every interface to be reachable
# through the published port. docker-compose.yml publishes it on the host's
# loopback only; set BASIC_AUTH_USER/BASIC_AUTH_PASS before exposing it wider.
ENV LISTEN_ADDR=:8080 \
    DATABASE_PATH=/data/openticollect.db
VOLUME /data
EXPOSE 8080

# Runs unprivileged. A bind-mounted data directory must be writable by uid
# 10001: mkdir -p data && sudo chown 10001:10001 data
USER 10001:10001

# Report container health from the app's own /healthz endpoint (busybox wget
# ships with Alpine). Orchestrators use this to know the app is actually
# serving, not just that the process started.
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD wget -qO- http://localhost:8080/healthz || exit 1

ENTRYPOINT ["/openticollect"]
