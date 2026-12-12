# hout-vless

A lightweight, **zero-dependency** single-binary **VLESS** server written from scratch in Go, supporting **VLESS over HTTP (`:80`)** and **VLESS over HTTP+TLS (`:443`)** with **WebSocket**, **HTTPUpgrade**, and **XHTTP (SplitHTTP)** transports — built for bare-metal Linux VPS + `systemd`.

No Xray-core, no Docker, no SQLite, no heavy web panel — just one small static binary (~7–8 MB) and a single JSON config file.

## Features

- **VLESS v0 Protocol**: TCP & framed UDP relay with per-user UUID auth, optional GB traffic caps, and live upload/download stats.
- **HTTP (`:80`) & HTTP+TLS (`:443`) Listeners**:
  - **WebSocket (`ws`)**: RFC 6455 with `?ed=2048` early-data (`Sec-WebSocket-Protocol`) support; works directly or behind Cloudflare/CDN.
  - **HTTPUpgrade (`httpupgrade`)**: Raw TCP upgrade (`101 Switching Protocols`) with zero WebSocket framing/masking overhead.
  - **XHTTP / SplitHTTP (`xhttp`)**: Supports `stream-one` (HTTP/1.1 & HTTP/2 full-duplex POST), `stream-up`, and `packet-up` (ordered sequenced POST + GET downlink).
- **Decoy Camouflage**: Non-matching paths or wrong `Host` headers receive a normal static site or reverse-proxied upstream site.
- **Zero-Downtime TLS & Config Reload**:
  - Automatic TLS certificate hot-reloading when Certbot / `acme.sh` renews certs on disk.
  - Built-in `/.well-known/acme-challenge/` webroot handler on port 80 so Let's Encrypt renewals work without stopping the server.
  - Hot-reload users and config via `systemctl reload hout-vless` (`SIGHUP`) or `hout-vless reload`.
- **Hardened `systemd` Setup**: Runs as an unprivileged `hout-vless` system user using `CAP_NET_BIND_SERVICE` to bind ports 80 and 443 without root privileges.

## Build (Cross-Compile for Linux VPS)

From Windows (PowerShell) or macOS/Linux:

```powershell
# Linux x86_64 (most VPS providers)
$env:CGO_ENABLED="0"; $env:GOOS="linux"; $env:GOARCH="amd64"
go build -trimpath -ldflags="-s -w" -o dist/hout-vless-linux-amd64 ./cmd/hout-vless

# Linux ARM64 (Oracle Cloud / AWS Graviton / Hetzner CAX)
$env:CGO_ENABLED="0"; $env:GOOS="linux"; $env:GOARCH="arm64"
go build -trimpath -ldflags="-s -w" -o dist/hout-vless-linux-arm64 ./cmd/hout-vless
```

Or on Linux/macOS with `make`:

```bash
make build-linux-amd64
make build-linux-arm64
```

## Quick Install on Linux VPS (systemd)

1. Copy the repository (or prebuilt binary + `deploy/` + `scripts/`) to your VPS, then run:

```bash
sudo ./scripts/install.sh --domain vpn.example.com --binary ./dist/hout-vless-linux-amd64
```

*(If Go is installed on the VPS, omit `--binary` to build from source on the server.)*

2. Issue a real Let's Encrypt TLS certificate **without stopping `hout-vless`** (uses the built-in port-80 ACME webroot):

```bash
sudo certbot certonly --webroot -w /var/www/acme -d vpn.example.com
```

3. Point `/etc/hout-vless/config.json` at the Let's Encrypt certificate (or symlink/copy them into `/etc/hout-vless/certs/` with a Certbot deploy hook so the `hout-vless` user can read them):

```bash
sudo install -o hout-vless -g hout-vless -m 0644 /etc/letsencrypt/live/vpn.example.com/fullchain.pem /etc/hout-vless/certs/fullchain.pem
sudo install -o hout-vless -g hout-vless -m 0600 /etc/letsencrypt/live/vpn.example.com/privkey.pem /etc/hout-vless/certs/privkey.pem
sudo systemctl reload hout-vless
```

Add a one-line Certbot deploy hook at `/etc/letsencrypt/renewal-hooks/deploy/hout-vless.sh` to automate renewals:

```bash
#!/usr/bin/env bash
install -o hout-vless -g hout-vless -m 0644 /etc/letsencrypt/live/vpn.example.com/fullchain.pem /etc/hout-vless/certs/fullchain.pem
install -o hout-vless -g hout-vless -m 0600 /etc/letsencrypt/live/vpn.example.com/privkey.pem /etc/hout-vless/certs/privkey.pem
systemctl reload hout-vless
```

## CLI Management

```bash
# List users
hout-vless user list -c /etc/hout-vless/config.json

# Add a user (auto-generates UUID) with optional 100 GB limit
sudo hout-vless user add -c /etc/hout-vless/config.json -name alice -limit-gb 100
sudo systemctl reload hout-vless

# Disable / enable / remove a user
sudo hout-vless user disable -c /etc/hout-vless/config.json -name alice
sudo hout-vless user enable -c /etc/hout-vless/config.json -name alice
sudo hout-vless user remove -c /etc/hout-vless/config.json -name alice

# Print ready-to-import vless:// links (v2rayN, v2rayNG, Hiddify, Shadowrocket, Sing-box)
hout-vless links -c /etc/hout-vless/config.json -host vpn.example.com

# View live uptime, active connections, and per-user upload/download stats
hout-vless stats

# View service logs
journalctl -u hout-vless -f
```

## Client Compatibility

The generated `vless://` links work directly in **v2rayN**, **v2rayNG**, **Hiddify**, **Nekoray / Nekobox**, **Shadowrocket**, **Sing-box**, and **Xray-core**:

| Listener | Transport | Path (default) | Security | Best For |
|---|---|---|---|---|
| `:443` | `ws` | `/ws` | `tls` | Universal compatibility & Cloudflare/CDN |
| `:443` | `httpupgrade` | `/upgrade` | `tls` | Lower CPU/framing overhead than WS, CDN-friendly |
| `:443` | `xhttp` | `/xhttp` | `tls` (HTTP/2) | Modern Xray-core `xhttp` (`stream-one` & `packet-up`) |
| `:80` | `ws` / `httpupgrade` / `xhttp` | same | `none` | Plain HTTP / CDN Flexible / testing |

## Uninstall

```bash
sudo ./scripts/uninstall.sh          # keeps /etc/hout-vless config
sudo ./scripts/uninstall.sh --purge  # removes everything including config & user
```
