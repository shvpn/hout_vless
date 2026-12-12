#!/usr/bin/env bash
set -euo pipefail

# Bare-metal Linux VPS installer for hout-vless (systemd, unprivileged user + CAP_NET_BIND_SERVICE)
# Usage:
#   sudo ./scripts/install.sh --domain vpn.example.com [--email you@example.com] [--binary ./dist/hout-vless-linux-amd64] [--self-signed]

BIN_DEST="/usr/local/bin/hout-vless"
CFG_DIR="/etc/hout-vless"
CFG_FILE="${CFG_DIR}/config.json"
STATE_DIR="/var/lib/hout-vless"
ACME_DIR="/var/www/acme"
SERVICE_DEST="/etc/systemd/system/hout-vless.service"
SERVICE_USER="hout-vless"

DOMAIN=""
EMAIL=""
PREBUILT_BIN=""
SELF_SIGNED=false
HTTP_ONLY=false
TUNE_KERNEL=true

while [[ $# -gt 0 ]]; do
  case "$1" in
    --domain)
      DOMAIN="$2"; shift 2 ;;
    --email)
      EMAIL="$2"; shift 2 ;;
    --binary)
      PREBUILT_BIN="$2"; shift 2 ;;
    --self-signed)
      SELF_SIGNED=true; shift ;;
    --http-only)
      HTTP_ONLY=true; shift ;;
    --no-tune)
      TUNE_KERNEL=false; shift ;;
    -h|--help)
      echo "Usage: sudo $0 [--domain vpn.example.com] [--email you@example.com] [--binary /path/to/hout-vless] [--self-signed] [--http-only] [--no-tune]"
      exit 0 ;;
    *)
      echo "Unknown option: $1" >&2; exit 1 ;;
  esac
done

if [[ $EUID -ne 0 ]]; then
  echo "Please run as root (e.g. sudo $0 ...)" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

echo "==> Installing hout-vless binary..."
if [[ -n "$PREBUILT_BIN" ]]; then
  install -m 0755 "$PREBUILT_BIN" "$BIN_DEST"
else
  if ! command -v go >/dev/null 2>&1; then
    echo "Go is not installed and --binary was not provided." >&2
    echo "Either build on your workstation (make build-linux-amd64) and pass --binary, or install Go 1.22+." >&2
    exit 1
  fi
  (cd "$REPO_ROOT" && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "$BIN_DEST" ./cmd/hout-vless)
  chmod 0755 "$BIN_DEST"
fi

echo "==> Creating system user and directories..."
if ! id -u "$SERVICE_USER" >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin "$SERVICE_USER"
fi
mkdir -p "$CFG_DIR/certs" "$STATE_DIR/certs" "$ACME_DIR"

if [[ ! -f "$CFG_FILE" ]]; then
  echo "==> Generating initial config at $CFG_FILE..."
  INIT_ARGS=(-o "$CFG_FILE")
  [[ -n "$DOMAIN" ]] && INIT_ARGS+=(-domain "$DOMAIN")
  if [[ "$SELF_SIGNED" == true ]]; then
    INIT_ARGS+=(-self-signed)
  elif [[ "$HTTP_ONLY" == true ]]; then
    INIT_ARGS+=(-http-only)
  elif [[ -n "$DOMAIN" ]]; then
    echo "    Enabling built-in Let's Encrypt Auto-TLS for $DOMAIN (ports 80/443)."
    INIT_ARGS+=(-auto-tls -cache-dir "$STATE_DIR/certs")
    [[ -n "$EMAIL" ]] && INIT_ARGS+=(-email "$EMAIL")
  else
    echo "    No --domain provided; generating self-signed cert (pass --domain for automatic Let's Encrypt SSL)."
    INIT_ARGS+=(-self-signed)
  fi
  "$BIN_DEST" init "${INIT_ARGS[@]}"
else
  echo "==> Keeping existing config at $CFG_FILE"
fi

chown -R "${SERVICE_USER}:${SERVICE_USER}" "$CFG_DIR" "$STATE_DIR"
chmod 0750 "$CFG_DIR"
chmod 0700 "$STATE_DIR" "$STATE_DIR/certs"
chmod 0640 "$CFG_FILE"
chmod 0600 "$CFG_DIR/certs/privkey.pem" 2>/dev/null || true

if [[ "$TUNE_KERNEL" == true ]]; then
  echo "==> Applying low-latency Linux TCP tuning (BBR, Fast Open, socket buffers)..."
  modprobe tcp_bbr 2>/dev/null || true
  cat >/etc/sysctl.d/99-hout-vless-network.conf <<'EOF'
# Managed by hout-vless: lower latency and higher throughput for all clients
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.ipv4.tcp_fastopen = 3
net.ipv4.tcp_slow_start_after_idle = 0
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.ipv4.tcp_rmem = 4096 87380 16777216
net.ipv4.tcp_wmem = 4096 65536 16777216
net.ipv4.tcp_mtu_probing = 1
EOF
  sysctl -p /etc/sysctl.d/99-hout-vless-network.conf >/dev/null 2>&1 || \
    echo "    (Some sysctl settings were skipped by container/kernel limits; continuing.)"
fi

echo "==> Installing hardened systemd unit..."
install -m 0644 "${REPO_ROOT}/deploy/hout-vless.service" "$SERVICE_DEST"
systemctl daemon-reload
systemctl enable --now hout-vless.service

echo ""
echo "==> hout-vless is running!"
systemctl --no-pager --full status hout-vless.service || true

echo ""
echo "==> Client VLESS links:"
if [[ -n "$DOMAIN" ]]; then
  "$BIN_DEST" links -c "$CFG_FILE" -host "$DOMAIN"
else
  "$BIN_DEST" links -c "$CFG_FILE"
fi
