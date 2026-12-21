<!--
Release notes for v3.0.0-deb13uN. Copy everything below the line into
`gh release create v3.0.0-deb13uN --notes-file ...` and fill it in.
Keep it short: one line per change, say what the user notices.
Mark changes taken from upstream with "(upstream)".
-->
---

Short summary in one or two sentences. Details are in #<pr>.

### Security
- 

### Fixes
- 

### New
- 

### Upgrade notes
<!-- remove if there is nothing to do -->
- 

Upstream state: PurpleI2P/i2pd `<sha>`.

### Docker
```bash
docker pull ghcr.io/benerages/i2pd:v3.0.0-deb13uN
```

### Debian 13 (trixie)
Packages for amd64 and arm64, upgrade cleanly from deb13u<N-1>.
Built with `hardening=+all`, `_FORTIFY_SOURCE=3`, UPnP and OpenSSL 3.5 ML-KEM.

```bash
sudo apt install ./i2pd_3.0.0+git<date>-1+deb13uN_amd64.deb
```

### SHA-256
```
<sha256>  i2pd_3.0.0+git<date>-1+deb13uN_amd64.deb
<sha256>  i2pd_3.0.0+git<date>-1+deb13uN_arm64.deb
```
