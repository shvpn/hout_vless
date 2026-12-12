# hout-vless

A lightweight, single-binary **VLESS** server written from scratch in Go, supporting **VLESS over HTTP (`:80`)** and **VLESS over HTTP+TLS (`:443`)** with **WebSocket**, **HTTPUpgrade**, **XHTTP (SplitHTTP)**, and **built-in automatic Let's Encrypt SSL (Auto-TLS)** — built for bare-metal Linux VPS + `systemd`.

No Xray-core, no Docker, no Certbot, no SQLite, no heavy web panel — just one small static binary and a single JSON config file.

## Features

- **VLESS v0 Protocol**: TCP & framed UDP relay with per-user UUID auth, optional GB traffic caps, and live upload/download stats.
- **Built-in Automatic SSL (Let's Encrypt Auto-TLS)**:
  - Automatically obtains and renews trusted Let's Encrypt certificates via ACME **HTTP-01** (`:80`) and **TLS-ALPN-01** (`:443`), cached in `/var/lib/hout-vless/certs`.
  - Also supports manual/custom certificates (Cloudflare Origin, Certbot, or self-signed) with automatic file hot-reloading.
- **HTTP (`:80`) & HTTP+TLS (`:443`) Listeners**:
  - **WebSocket (`ws`)**: RFC 6455 with `?ed=2048` early-data (`Sec-WebSocket-Protocol`) support; works directly or behind Cloudflare/CDN.
  - **HTTPUpgrade (`httpupgrade`)**: Raw TCP upgrade (`101 Switching Protocols`) with zero WebSocket framing/masking overhead.
  - **XHTTP / SplitHTTP (`xhttp`)**: Supports `stream-one` (HTTP/1.1 & HTTP/2 full-duplex POST), `stream-up`, and `packet-up` (ordered sequenced POST + GET downlink).
- **Low-Latency & High-Throughput Tuning**:
  - Pooled 32 KiB / 64 KiB relay buffers (`sync.Pool`) to minimize GC pauses across concurrent clients.
  - Coalesced single-record WebSocket framing + automatic `?ed=2048` early-data links (saves 1 RTT on connect).
  - `TCP_NODELAY`, 0-RTT VLESS response header coalescing, and automatic Linux **TCP BBR + Fast Open + `tcp_slow_start_after_idle=0`** tuning in `install.sh` (pass `--no-tune` to opt out).
- **Decoy Camouflage**: Non-matching paths or wrong `Host` headers receive a normal static site or reverse-proxied upstream site.
- **Zero-Downtime Reload**: Hot-reload users and config via `systemctl reload hout-vless` (`SIGHUP`) or `hout-vless reload`.
- **Hardened `systemd` Setup**: Runs as an unprivileged `hout-vless` system user using `CAP_NET_BIND_SERVICE` to bind ports 80 and 443 without root privileges.

## One-Command Install on Linux VPS (Ubuntu / Debian / CentOS / Rocky / Fedora)

Make sure your domain's DNS `A`/`AAAA` record points to your VPS IP and ports `80`/`443` are open, then run:

```bash
curl -Ls https://raw.githubusercontent.com/shvpn/hout_vless/main/install.sh | sudo bash
```

Or non-interactively with flags:

```bash
curl -Ls https://raw.githubusercontent.com/shvpn/hout_vless/main/install.sh | \
  sudo bash -s -- --domain vpn.example.com --email you@example.com
```

The installer automatically:
1. Detects your distro & CPU architecture (`amd64` / `arm64`), installs missing base tools & Go if needed, and compiles/installs `/usr/local/bin/hout-vless`.
2. Prompts interactively for your domain & TLS mode (or uses your flags), enabling **Auto-TLS (Let's Encrypt)** out of the box when a domain is provided.
3. Opens UFW/firewalld ports `80`/`443`, applies Linux **TCP BBR + Fast Open** network tuning, installs the hardened `systemd` service, and prints your ready-to-import `vless://` links.

> **Upgrading?** Re-run the exact same `curl` command — it keeps your existing `/etc/hout-vless/config.json` and users untouched while upgrading the binary and service.

## Cross-Compile Static Linux Binaries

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
sudo ./scripts/uninstall.sh --purge  # removes everything including config, certs & user
```
