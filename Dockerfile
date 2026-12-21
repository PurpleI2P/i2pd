# Multi-stage hardened Debian 13 (trixie) image for benerages/i2pd
# Supports both linux/amd64 and linux/arm64 via `docker buildx build --platform linux/amd64,linux/arm64`.

FROM debian:trixie-slim AS builder

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
        ca-certificates \
        libboost-program-options-dev \
        libboost-json-dev \
        libboost-url-dev \
        libssl-dev \
        zlib1g-dev \
        libminiupnpc-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY . .

# Build with Debian-grade hardening flags (_FORTIFY_SOURCE=3, stack protector, PIE, full RELRO)
RUN make -j"$(nproc)" \
        USE_UPNP=yes \
        CPPFLAGS="-D_FORTIFY_SOURCE=3" \
        CXXFLAGS="-O2 -g0 -fstack-protector-strong -fPIE -Wall" \
        LDFLAGS="-pie -Wl,-z,relro,-z,now" \
    && strip i2pd

FROM debian:trixie-slim AS runtime

LABEL org.opencontainers.image.source="https://github.com/benerages/i2pd"
LABEL org.opencontainers.image.title="i2pd (Hardened + Web Console & Offline Torrents UI)"
LABEL org.opencontainers.image.licenses="BSD-3-Clause"

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        libboost-program-options1.83.0 \
        libboost-json1.83.0 \
        libboost-url1.83.0 \
        libminiupnpc18 \
        libssl3t64 \
        zlib1g \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 1000 i2pd \
    && useradd --uid 1000 --gid 1000 --home-dir /var/lib/i2pd --shell /usr/sbin/nologin --create-home i2pd \
    && mkdir -p /etc/i2pd /etc/i2pd/tunnels.conf.d /var/lib/i2pd/torrents /usr/share/i2pd \
    && chown -R i2pd:i2pd /etc/i2pd /var/lib/i2pd

COPY --from=builder /src/i2pd /usr/bin/i2pd
COPY --from=builder /src/contrib/certificates /usr/share/i2pd/certificates
COPY --from=builder /src/contrib/torrents/web /usr/share/i2pd/torrents/web
# BSD-3-Clause: binary redistributions must carry the copyright notice and license text
COPY --from=builder /src/LICENSE /usr/share/doc/i2pd/LICENSE
COPY --from=builder /src/debian/copyright /usr/share/doc/i2pd/copyright
# outside of the /etc/i2pd volume, a bind mount would hide them
COPY docker/i2pd.conf docker/tunnels.conf /usr/share/i2pd/defaults/
COPY docker/entrypoint.sh /usr/local/bin/entrypoint.sh

RUN chmod 0755 /usr/bin/i2pd /usr/local/bin/entrypoint.sh \
    && ln -s /usr/share/i2pd/certificates /var/lib/i2pd/certificates

VOLUME ["/var/lib/i2pd", "/etc/i2pd"]

# Web Console (7070), Torrents Web/RPC (7657), HTTP Proxy (4444), SOCKS Proxy (4447), I2P Router (26584)
EXPOSE 7070/tcp 7657/tcp 4444/tcp 4447/tcp 26584/tcp 26584/udp

USER i2pd

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:7070/ | grep -qE '^(200|401|403)$'

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
