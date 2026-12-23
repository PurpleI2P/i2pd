# i2pd (benerages/i2pd)

[![GitHub release](https://img.shields.io/github/v/release/benerages/i2pd?label=latest%20release)](https://github.com/benerages/i2pd/releases/latest)
[![License](https://img.shields.io/github/license/benerages/i2pd)](https://github.com/benerages/i2pd/blob/openssl/LICENSE)
[![Docker pulls](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/benerages/i2pd/badges/docker-pulls.json&cacheSeconds=3600)](https://github.com/benerages/i2pd/pkgs/container/i2pd)
[![.deb downloads](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/benerages/i2pd/badges/deb-downloads.json&cacheSeconds=3600)](https://github.com/benerages/i2pd/releases)
[![All downloads](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/benerages/i2pd/badges/all-downloads.json&cacheSeconds=3600)](https://github.com/benerages/i2pd/releases)

A security-hardened fork of **[PurpleI2P/i2pd](https://github.com/PurpleI2P/i2pd)** (the C++ I2P router daemon) with an upgraded Web Console (health dashboard, live sparklines, persistent runtime settings, log viewer, address book), a modernized offline BitTorrent Web UI, salted SHA-256 RPC authentication, Docker / Docker Compose support, and prebuilt **Debian 13 (`trixie`)** packages for **`amd64`** and **`arm64`**.

I2P (Invisible Internet Protocol) is a universal anonymous network layer. All communications over I2P are anonymous and end-to-end encrypted without exposing real IP addresses.

---

## What's Different in This Fork

Synced with upstream `PurpleI2P/i2pd` (`openssl` branch) plus:

* **Security & Concurrency Hardening**
  * Cryptographic & NetDb fixes: `LeaseSet2::Update` signature validation before mutation, NetDb store-key binding (`AddLeaseSet`/`AddLeaseSet2`), fresh ephemeral keys per ECIES-X25519 NSR (no ChaCha20-Poly1305 key/nonce reuse), checked X25519/ML-KEM/Ed25519ph OpenSSL return values, P-521 DER buffer sizing, and removal of `buf[-1]` heap underflow.
  * Protocol & memory safety: bounds checks across SSU2 ACK range caching, `CreateDatabaseStoreMsg`, Garlic/Streaming/I2CP/SAM parsers, async lifetime fixes (`NTCP2`, `Streaming`, `HTTPServer`, `HTTPProxy`, `SOCKS`), Gzip decompression cap, UPnP safety fixes, and non-blocking async I2PControl reads with timeout.
  * Thread safety: synchronized `NetDb::m_RouterInfos`, `StreamingDestination::m_Streams`, `Stream::m_RemoteIdentity`, `SSU2Server::m_ConnectedRecently`, `ClientContext` tunnel maps, `TorrentsTunnel::m_Torrents`, and atomic daemon shutdown flags.
  * Build hardening: passes `$(CPPFLAGS)` to the compiler so Debian's `-D_FORTIFY_SOURCE=3` and full hardening flags apply cleanly.
* **Browser Security for the Web Console & Torrents Web UI**
  * Strict **Content Security Policy** (`script-src 'self'`, no inline scripts, styles or event handlers) plus **Trusted Types** (`require-trusted-types-for 'script'`), so injected markup can't run code; `frame-ancestors 'none'`, COOP/CORP, `Referrer-Policy: no-referrer`, a deny-all `Permissions-Policy`, and `Cache-Control: no-store` for console pages and RPC responses.
  * **Fetch Metadata** resource isolation (`Sec-Fetch-Site`): cross-site requests are rejected except plain top-level navigations, on top of single-use CSRF tokens, POST-only commands, Origin checks, and Host / DNS-rebinding checks.
  * Console Basic auth: constant-time compare, credentials only from the `Authorization` header (no `user:pass@` URLs), and a per-client lockout (10 failures → 5 minutes, HTTP 429). With `auth = true` and an empty `pass`, the generated password is written to `<datadir>/webconsole.pass` (mode `0600`) instead of the log.
  * Torrents Web UI sign-in uses an **HttpOnly, `SameSite=Strict` session cookie** (optionally kept for 30 days, `Secure` behind HTTPS proxies sending `X-Forwarded-Proto`); credentials are never stored in browser storage, and the same per-client lockout applies.
* **Upgraded Web Console (`http://<host>:7070/`)**
  * **"All Good" Health Banner:** evaluates IPv4/IPv6 reachability, tunnel creation success rate (TCSR), NetDB/peer count, transit congestion/queues, and active client tunnels at a glance.
  * **Live Statistics & Inline SVG Sparklines:** 60-minute in-memory history for Inbound, Outbound, Transit KiB/s, and TCSR %, bandwidth/share utilization bars, process RSS memory & open FDs, and a live Torrents summary card. Polls `/?page=api_stats` smoothly via JS (with `<noscript>` fallback).
  * **Live & Persistent Settings Panel (`/?page=commands`):** change bandwidth limit (KiB/s), transit share %, transit tunnel acceptance & max limit, floodfill mode, log level, theme (`system`/`dark`/`light`), language, total TCSR visibility, and auto-refresh interval right in the browser. Optional **Save across restarts** writes `<datadir>/webconsole.conf` so `/etc/i2pd/i2pd.conf` stays read-only under systemd `ProtectSystem=strict`.
  * **Address Book (`/?page=addressbook`):** all hosts in alphabetical order with an A–Z index, search by name or b32 address, a *Newest* view of hosts added by subscription updates, jump links or lookups, and subscription management like the Java console: add or remove `http://….i2p` hosts.txt URLs (stored in `<datadir>/addressbook/console-subscriptions.txt`) and fetch one now.
  * **Live Log Viewer (`/?page=logs`)** with severity and text filtering, **POST + single-use CSRF token** router commands (including NetDB reseed & confirmation dialogs), and reverse-proxy-safe `Connection: close` / `Content-Length` headers and Torrents Web UI links.
* **Modern Offline Torrents Web UI & Password Utility**
  * Zero-dependency dark/light Web UI (system theme without a flash, native `<dialog>` modals, phone-friendly selection bar) bundled directly into `/usr/share/i2pd/torrents/web/` (overridable via `<datadir>/torrents/web`, which is ignored when it overlaps a torrents download directory), with no external CDNs or network leaks.
  * Drag-and-drop `.torrent` uploads, multi-line Magnet/InfoHash modal, search & status filters, bulk actions (*Start / Pause / Verify / Reannounce / Copy Magnet / Delete*), tabbed details drawer (interactive Bar/Grid piece map, Files, Peers, Trackers + Add Tracker), and real disk free-space reporting.
  * **Password-manager & BitTorrent-client compatible auth:** standards-compliant `<form>` Sign-In modal (`autocomplete="username"` / `autocomplete="current-password"` for Bitwarden, KeePassXC, 1Password, and browser managers) that exchanges the password once for an HttpOnly session cookie, constant-time HTTP Basic Auth (`CRYPTO_memcmp`), optional salted `sha256:<salt>:<hash>` passwords in `tunnels.conf`, built-in offline **RPC / Pass** generator modal, and cross-origin CSRF protection.
* **Torrents Memory Usage Fix**
  * Releases buffers of abandoned incomplete torrent pieces and prioritizes partially downloaded pieces to prevent unbounded memory growth.

---

## Installing on Debian 13 (`trixie`)

[![.deb amd64](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/benerages/i2pd/badges/deb-amd64.json&cacheSeconds=3600)](https://github.com/benerages/i2pd/releases/latest)
[![.deb arm64](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/benerages/i2pd/badges/deb-arm64.json&cacheSeconds=3600)](https://github.com/benerages/i2pd/releases/latest)

Download the latest `.deb` for your architecture (plus `SHA256SUMS`) from the [Releases](https://github.com/benerages/i2pd/releases/latest) page, or with the GitHub CLI:

```bash
gh release download -R benerages/i2pd -p "i2pd_*_$(dpkg --print-architecture).deb" -p SHA256SUMS
sha256sum --ignore-missing -c SHA256SUMS
```

Then install it:

```bash
# x86_64 (amd64)
sudo apt install ./i2pd_*_amd64.deb

# ARM64 / aarch64 (Raspberry Pi, ARM servers)
sudo apt install ./i2pd_*_arm64.deb
```

Both packages include UPnP support, OpenSSL 3.5 post-quantum (`ML-KEM`) support, Debian hardening flags (`hardening=+all` with `_FORTIFY_SOURCE=3`), the upgraded Web Console, and the bundled Torrents Web UI at `/usr/share/i2pd/torrents/web/`.

---

## Running with Docker & Docker Compose

[![Docker pulls](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/benerages/i2pd/badges/docker-pulls.json&cacheSeconds=3600)](https://github.com/benerages/i2pd/pkgs/container/i2pd)

Nothing has to be compiled, the prebuilt image runs on PCs, servers and NAS (`amd64`) as well as on Raspberry Pi and other 64-bit ARM devices (`arm64`).

1. Install [Docker](https://docs.docker.com/get-started/get-docker/) (Docker Desktop on Windows and macOS).
2. Create a folder named `i2pd` and save [`docker-compose.yml`](https://raw.githubusercontent.com/benerages/i2pd/openssl/docker-compose.yml) in it.
3. Open a terminal in this folder and run:

   ```bash
   docker compose up -d
   ```

That's all. i2pd now also starts together with Docker. It needs a few minutes to connect to the network.

| | |
|---|---|
| **Web Console** | `http://localhost:7070/` |
| **Torrents** | `http://localhost:7657/torrents/web/`, files are saved in the folder `downloads` next to `docker-compose.yml` |
| **`.i2p` sites** | set `localhost` port `4444` as HTTP proxy in your browser (SOCKS: port `4447`) |

**Update:** `docker compose pull && docker compose up -d` &nbsp; **Stop:** `docker compose down` (settings and downloads are kept) &nbsp; **Log:** `docker compose logs i2pd`

### Settings (optional)

Save [`.env.example`](https://raw.githubusercontent.com/benerages/i2pd/openssl/.env.example) as `.env` next to `docker-compose.yml`, edit it and run `docker compose up -d` again.

| Setting | Meaning |
|---|---|
| `I2PD_DOWNLOADS` | another folder for torrent downloads |
| `I2PD_BIND` + `I2PD_PASSWORD` | use i2pd from other devices at home: `I2PD_BIND=0.0.0.0` and a password, then sign in as user `i2pd`. The proxies stay without password, don't do this on a server with a public address |
| `I2PD_PORT` | port for the I2P network (default `26584`). Forward it (TCP and UDP) in your internet router for `OK` reachability |

### Details

* Image tags at `ghcr.io/benerages/i2pd`: `latest` (every push to `openssl` and every release), release tags (e.g. `v3.0.0-deb13u10`) and `sha-<commit>`.
* Runs as non-root `i2pd` (`1000:1000`) with `cap_drop: [ALL]`, `no-new-privileges:true` and a built-in `HEALTHCHECK`. The helper container `prepare-downloads` only makes a new download folder writable and exits.
* `/var/lib/i2pd` (keys, state) and `/etc/i2pd` are persistent volumes. `i2pd.conf` and `tunnels.conf` are created there on first start and never overwritten. With `I2PD_PASSWORD` the container uses private copies with the password added, so restart it after editing `tunnels.conf`.
* **Upgrading from an older `docker-compose.yml`:** keep it in the same folder, then your volumes are found again. Existing installations continue to save torrents where `torrentsdir` in `tunnels.conf` points to (`/var/lib/i2pd/torrents`). If you had mounted a folder of your own there, keep that line in the new file.
* Build the image yourself:

  ```bash
  git clone https://github.com/benerages/i2pd.git
  cd i2pd
  docker compose -f docker-compose.yml -f docker-compose.build.yml up -d --build
  ```

---

## Configuring the Torrents Web UI & RPC Auth

Add a `torrents` tunnel section to `/etc/i2pd/tunnels.conf` (or `/etc/i2pd/tunnels.conf.d/torrents.conf`):

```ini
[torrents]
type = torrents
torrentsdir = /var/lib/i2pd/torrents
keys = torrents-keys.dat
dht = true
web = true
rpcaddress = 127.0.0.1
rpcport = 9091
rpcauth = true
rpcuser = i2p
rpcpass = sha256:<salt>:<64-hex-sha256>
```

* Open `http://127.0.0.1:9091/web/` in your browser (visiting `/web` redirects automatically to `/web/`).
* `rpcpass` accepts either a plaintext password or a salted SHA-256 hash (`sha256:<salt>:<hex>` where `hash = SHA256(salt + password)`). You can generate a ready-to-paste `tunnels.conf` snippet offline using the **RPC / Pass** button inside the Web UI, or from the shell:
  ```bash
  SALT=$(openssl rand -hex 8)
  PASS="your-strong-password"
  echo "rpcpass = sha256:${SALT}:$(printf '%s' "${SALT}${PASS}" | sha256sum | awk '{print $1}')"
  ```
* External Transmission-compatible clients (`transmission-remote`, `transgui`, `tremc`, Sonarr/Radarr) connect to `http://127.0.0.1:9091/rpc` using standard HTTP Basic Auth with your username and plaintext password.
* Behind a reverse proxy set `trustedproxies` in the `[http]` section of `i2pd.conf` to the proxy's address or network (e.g. `trustedproxies = 127.0.0.1`) and let the proxy send `X-Forwarded-For`. Otherwise all users share one login lockout, in the Web Console as well as in the torrents RPC: 10 wrong passwords from anyone lock everybody out for 5 minutes.
* The Web UI signs in through `<rpc path>/session` and then uses an HttpOnly session cookie; sign-in sessions are kept in memory, so restarting i2pd signs browsers out.
* A custom UI placed in `<datadir>/torrents/web` must work under the same strict CSP: no inline `<script>`, `style="..."` attributes or `on*=` handlers, and no `innerHTML` with strings.

---

## Building from Source

### Dependencies (Debian 13 / Ubuntu)

```bash
sudo apt install build-essential debhelper dpkg-dev quilt \
  libboost-program-options-dev libboost-json-dev libboost-url-dev \
  libminiupnpc-dev libssl-dev zlib1g-dev
```

### Build Binary & Run Tests

```bash
make -j"$(nproc)" USE_UPNP=yes
make -C tests -j"$(nproc)" run
```

### Build Debian 13 `.deb` Packages (`amd64` & `arm64`)

```bash
# Apply Debian UPnP patch and build native amd64 .deb
QUILT_PATCHES=debian/patches quilt push -a
dpkg-buildpackage -b -us -uc -j"$(nproc)"

# Cross-build arm64 .deb on amd64 Debian 13
sudo dpkg --add-architecture arm64 && sudo apt update
sudo apt install crossbuild-essential-arm64 \
  libboost-program-options-dev:arm64 libboost-json-dev:arm64 libboost-url-dev:arm64 \
  libminiupnpc-dev:arm64 libssl-dev:arm64 zlib1g-dev:arm64
CXX=aarch64-linux-gnu-g++ CC=aarch64-linux-gnu-gcc AR=aarch64-linux-gnu-ar \
  dpkg-buildpackage -a arm64 -b -us -uc -j"$(nproc)"
```

---

## Links & Documentation

* **Releases & Packages:** [github.com/benerages/i2pd/releases](https://github.com/benerages/i2pd/releases)
* **Issues:** [github.com/benerages/i2pd/issues](https://github.com/benerages/i2pd/issues)
* **Example Config:** [contrib/i2pd.conf](https://github.com/benerages/i2pd/blob/openssl/contrib/i2pd.conf) & [contrib/tunnels.conf](https://github.com/benerages/i2pd/blob/openssl/contrib/tunnels.conf)
* **Upstream Project & Docs:** [PurpleI2P/i2pd](https://github.com/PurpleI2P/i2pd) · [i2pd.readthedocs.io](https://i2pd.readthedocs.io/en/latest/) · [I2P Specifications](https://geti2p.net/spec)

## License

This project is licensed under the BSD 3-clause license — see [LICENSE](https://github.com/benerages/i2pd/blob/openssl/LICENSE).

Changes in this fork: Copyright (c) 2026 benerages, licensed under the same BSD-3-Clause terms. The Debian packaging in `debian/` is licensed under GPL-2+ (see `debian/copyright`).

This fork is not affiliated with or endorsed by the PurpleI2P project; please report problems with these packages and images to the fork ([benerages/i2pd](https://github.com/benerages/i2pd)), not upstream.
