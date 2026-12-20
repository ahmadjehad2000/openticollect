# A minimal Tor SOCKS proxy for openTIcollect's dark-web crawl, built from
# Alpine's tor package rather than a third-party image.
FROM alpine:3.21
RUN apk add --no-cache tor \
 && printf '%s\n' \
    'SocksPort 0.0.0.0:9050' \
    'SocksPolicy accept 10.0.0.0/8' \
    'SocksPolicy accept 172.16.0.0/12' \
    'SocksPolicy accept 192.168.0.0/16' \
    'SocksPolicy accept 127.0.0.0/8' \
    'SocksPolicy reject *' \
    'DataDirectory /var/lib/tor' \
    'Log notice stdout' > /etc/tor/torrc \
 && mkdir -p /var/lib/tor && chown -R tor /var/lib/tor && chmod 700 /var/lib/tor
LABEL org.opencontainers.image.title="openTIcollect Tor proxy" \
      org.opencontainers.image.source="https://github.com/ahmadjehad2000/openticollect" \
      org.opencontainers.image.licenses="MIT"
USER tor
EXPOSE 9050
HEALTHCHECK --interval=60s --timeout=5s --start-period=60s --retries=3 \
  CMD netstat -ltn | grep -q ":9050 " || exit 1
ENTRYPOINT ["tor", "-f", "/etc/tor/torrc"]
