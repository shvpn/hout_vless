#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# hout-vless One-Command Adaptable Installer (Ubuntu / Debian / CentOS / Rocky / Fedora)
# Usage:
#   curl -Ls https://raw.githubusercontent.com/shvpn/hout_vless/main/install.sh | sudo bash
# Non-interactive example:
#   curl -Ls https://raw.githubusercontent.com/shvpn/hout_vless/main/install.sh | \
#     sudo bash -s -- --domain vpn.example.com --email you@example.com
# ==============================================================================

REPO_OWNER="shvpn"
REPO_NAME="hout_vless"
REPO_URL="https://github.com/${REPO_OWNER}/${REPO_NAME}.git"
REPO_BRANCH="main"

BIN_DEST="/usr/local/bin/hout-vless"
CFG_DIR="/etc/hout-vless"
CFG_FILE="${CFG_DIR}/config.json"
STATE_DIR="/var/lib/hout-vless"
ACME_DIR="/var/www/acme"
SERVICE_DEST="/etc/systemd/system/hout-vless.service"
SERVICE_USER="hout-vless"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

info()  { echo -e "${CYAN}==>${NC} $*"; }
ok()    { echo -e "${GREEN}[OK]${NC} $*"; }
warn()  { echo -e "${YELLOW}[WARN]${NC} $*"; }
err()   { echo -e "${RED}[ERR]${NC} $*" >&2; }

DOMAIN=""
EMAIL=""
PREBUILT_BIN=""
SELF_SIGNED=false
HTTP_ONLY=false
TUNE_KERNEL=true
NON_INTERACTIVE=false
ACTION="install"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --domain)        DOMAIN="${2:-}"; NON_INTERACTIVE=true; shift 2 ;;
    --email)         EMAIL="${2:-}"; shift 2 ;;
    --binary)        PREBUILT_BIN="${2:-}"; shift 2 ;;
    --self-signed)   SELF_SIGNED=true; NON_INTERACTIVE=true; shift ;;
    --http-only)     HTTP_ONLY=true; NON_INTERACTIVE=true; shift ;;
    --no-tune)       TUNE_KERNEL=false; shift ;;
    --yes|-y)        NON_INTERACTIVE=true; shift ;;
    --uninstall)     ACTION="uninstall"; shift ;;
    --purge)         ACTION="purge"; shift ;;
    -h|--help)
      cat <<'EOF'
hout-vless One-Command Installer

Usage:
  bash <(curl -Ls https://raw.githubusercontent.com/shvpn/hout_vless/main/install.sh) [options]

Options:
  --domain <host>   Domain name for Auto-TLS (Let's Encrypt) & Host header check
  --email <addr>    Optional email for Let's Encrypt renewal notices
  --binary <path>   Install from a local prebuilt hout-vless binary
  --self-signed     Use a self-signed TLS certificate instead of Let's Encrypt
  --http-only       Enable HTTP (:80) only (disable HTTPS :443)
  --no-tune         Skip Linux TCP BBR / sysctl network tuning
  -y, --yes         Non-interactive mode (accept defaults)
  --uninstall       Remove binary & systemd service (keeps /etc/hout-vless)
  --purge           Remove everything including config, certs, and user
EOF
      exit 0 ;;
    *)
      err "Unknown option: $1"; exit 1 ;;
  esac
done

if [[ $EUID -ne 0 ]]; then
  err "Please run as root or with sudo: curl -Ls https://raw.githubusercontent.com/${REPO_OWNER}/${REPO_NAME}/${REPO_BRANCH}/install.sh | sudo bash"
  exit 1
fi

if [[ "$ACTION" == "uninstall" || "$ACTION" == "purge" ]]; then
  info "Stopping and disabling hout-vless.service..."
  systemctl disable --now hout-vless.service 2>/dev/null || true
  rm -f "$SERVICE_DEST" "$BIN_DEST"
  systemctl daemon-reload 2>/dev/null || true
  if [[ "$ACTION" == "purge" ]]; then
    info "Purging config, certificates, sysctl tuning, and user..."
    rm -rf "$CFG_DIR" "$STATE_DIR" /etc/sysctl.d/99-hout-vless-network.conf
    sysctl --system >/dev/null 2>&1 || true
    userdel "$SERVICE_USER" 2>/dev/null || true
  else
    ok "Config preserved at $CFG_DIR (re-run with --purge to remove everything)."
  fi
  ok "hout-vless uninstalled."
  exit 0
fi

# Detect architecture
detect_arch() {
  local m
  m="$(uname -m)"
  case "$m" in
    x86_64|amd64)   echo "amd64" ;;
    aarch64|arm64)  echo "arm64" ;;
    *) err "Unsupported CPU architecture: $m"; exit 1 ;;
  esac
}

# Install basic system tools across distros
ensure_base_deps() {
  local missing=()
  for cmd in curl tar git; do
    command -v "$cmd" >/dev/null 2>&1 || missing+=("$cmd")
  done
  [[ ${#missing[@]} -eq 0 ]] && return 0

  info "Installing missing base tools: ${missing[*]}..."
  if command -v apt-get >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq curl tar git ca-certificates
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q curl tar git ca-certificates
  elif command -v yum >/dev/null 2>&1; then
    yum install -y -q curl tar git ca-certificates
  elif command -v pacman >/dev/null 2>&1; then
    pacman -Sy --noconfirm curl tar git ca-certificates
  else
    err "Could not install required tools (${missing[*]}): unsupported package manager."
    exit 1
  fi
}

# Ensure Go >= 1.26 is available when building from source
ensure_go() {
  local arch="$1"
  export PATH="/usr/local/go/bin:$PATH"

  if command -v go >/dev/null 2>&1; then
    local cur major minor
    cur="$(go env GOVERSION 2>/dev/null | sed 's/^go//')"
    major="$(echo "$cur" | cut -d. -f1)"
    minor="$(echo "$cur" | cut -d. -f2)"
    if [[ "${major:-0}" -gt 1 ]] || { [[ "${major:-0}" -eq 1 ]] && [[ "${minor:-0}" -ge 26 ]]; }; then
      ok "Using installed Go ${cur}"
      return 0
    fi
    info "Installed Go (${cur:-unknown}) is older than 1.26; installing latest Go..."
  else
    info "Installing latest official Go toolchain (${arch})..."
  fi

  local gover
  gover="$(curl -fsSL "https://go.dev/VERSION?m=text" | head -n1 | tr -d '\r\n')"
  if [[ -z "$gover" ]]; then
    err "Failed to detect latest Go version from go.dev"
    exit 1
  fi
  rm -rf /usr/local/go
  curl -fsSL "https://go.dev/dl/${gover}.linux-${arch}.tar.gz" | tar -C /usr/local -xzf -
  export PATH="/usr/local/go/bin:$PATH"
  ok "Installed $(go version)"
}

install_binary() {
  local arch="$1"

  # 1. Explicit local binary
  if [[ -n "$PREBUILT_BIN" ]]; then
    if [[ ! -f "$PREBUILT_BIN" ]]; then
      err "Binary not found at: $PREBUILT_BIN"
      exit 1
    fi
    info "Installing local binary from $PREBUILT_BIN..."
    install -m 0755 "$PREBUILT_BIN" "$BIN_DEST"
    return 0
  fi

  # 2. Try downloading prebuilt GitHub Release binary if one exists (fast path)
  local rel_url="https://github.com/${REPO_OWNER}/${REPO_NAME}/releases/latest/download/hout-vless-linux-${arch}"
  local tmp_bin
  tmp_bin="$(mktemp)"
  if curl -fsSL --connect-timeout 5 -o "$tmp_bin" "$rel_url" 2>/dev/null && [[ -s "$tmp_bin" ]]; then
    info "Downloaded prebuilt release binary (linux-${arch})."
    install -m 0755 "$tmp_bin" "$BIN_DEST"
    rm -f "$tmp_bin"
    return 0
  fi
  rm -f "$tmp_bin"

  # 3. Build cleanly from source (uses current checkout if valid, else shallow clones GitHub)
  ensure_go "$arch"

  local build_dir=""
  local cleanup_dir=""
  if [[ -f "./go.mod" && -f "./cmd/hout-vless/main.go" ]]; then
    build_dir="$(pwd)"
  else
    cleanup_dir="$(mktemp -d)"
    info "Cloning ${REPO_URL} (${REPO_BRANCH})..."
    git clone --depth 1 --branch "$REPO_BRANCH" "$REPO_URL" "$cleanup_dir/src"
    build_dir="$cleanup_dir/src"
  fi

  info "Compiling hout-vless (linux/${arch})..."
  (
    cd "$build_dir"
    CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -ldflags="-s -w" -o "${BIN_DEST}.new" ./cmd/hout-vless
  )
  mv -f "${BIN_DEST}.new" "$BIN_DEST"
  chmod 0755 "$BIN_DEST"
  [[ -n "$cleanup_dir" ]] && rm -rf "$cleanup_dir"
  ok "Built and installed $BIN_DEST"
}

detect_public_ip() {
  local ip=""
  ip="$(curl -4 -fsS --max-time 4 https://api.ipify.org 2>/dev/null || curl -4 -fsS --max-time 4 https://ifconfig.me 2>/dev/null || true)"
  echo "$ip"
}

prompt_interactive() {
  [[ "$NON_INTERACTIVE" == true ]] && return 0
  [[ -f "$CFG_FILE" ]] && return 0
  if [[ ! -r /dev/tty || ! -w /dev/tty ]]; then
    return 0
  fi

  echo ""
  echo -e "${BOLD}${CYAN}===========================================${NC}"
  echo -e "${BOLD}${CYAN}      hout-vless Interactive Setup         ${NC}"
  echo -e "${BOLD}${CYAN}===========================================${NC}"
  echo ""

  read -r -p "Domain for Auto-TLS SSL (e.g. vpn.example.com, leave blank for IP-only): " DOMAIN </dev/tty || true
  DOMAIN="$(echo "$DOMAIN" | xargs)"

  if [[ -n "$DOMAIN" ]]; then
    read -r -p "Email for Let's Encrypt notices (optional, press Enter to skip): " EMAIL </dev/tty || true
    EMAIL="$(echo "$EMAIL" | xargs)"
    echo "TLS mode for ${DOMAIN}:"
    echo "  1) Automatic Let's Encrypt SSL (Recommended - ports 80 & 443)"
    echo "  2) Self-signed TLS certificate"
    echo "  3) HTTP only (port 80, no TLS)"
    read -r -p "Choose [1-3] (default 1): " tls_choice </dev/tty || true
    case "${tls_choice:-1}" in
      2) SELF_SIGNED=true ;;
      3) HTTP_ONLY=true ;;
      *) ;;
    esac
  else
    echo "No domain entered:"
    echo "  1) HTTP (:80) + Self-signed HTTPS (:443) (Recommended for bare IP)"
    echo "  2) HTTP only (:80)"
    read -r -p "Choose [1-2] (default 1): " ip_choice </dev/tty || true
    case "${ip_choice:-1}" in
      2) HTTP_ONLY=true ;;
      *) SELF_SIGNED=true ;;
    esac
  fi
  echo ""
}

check_port_conflicts() {
  if command -v ss >/dev/null 2>&1; then
    local busy
    busy="$(ss -tulpn 2>/dev/null | grep -E ':(80|443)\b' | grep -v 'hout-vless' || true)"
    if [[ -n "$busy" ]]; then
      warn "Ports 80 or 443 appear to be in use by another process:"
      echo "$busy"
      warn "Stop that service (e.g. nginx/apache2/caddy) if hout-vless fails to bind."
    fi
  fi
}

open_firewall() {
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "Status: active"; then
    info "Opening ports 80/tcp and 443/tcp in UFW..."
    ufw allow 80/tcp >/dev/null 2>&1 || true
    ufw allow 443/tcp >/dev/null 2>&1 || true
  elif command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld 2>/dev/null; then
    info "Opening http & https in firewalld..."
    firewall-cmd --permanent --add-service=http >/dev/null 2>&1 || true
    firewall-cmd --permanent --add-service=https >/dev/null 2>&1 || true
    firewall-cmd --reload >/dev/null 2>&1 || true
  fi
}

tune_kernel() {
  [[ "$TUNE_KERNEL" != true ]] && return 0
  info "Applying low-latency Linux TCP tuning (BBR, Fast Open, socket buffers)..."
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
    warn "Some sysctl settings were skipped by container/kernel limits; continuing."
}

write_systemd_unit() {
  info "Installing hardened systemd service..."
  cat >"$SERVICE_DEST" <<'EOF'
[Unit]
Description=hout-vless Lightweight VLESS (HTTP & HTTP+TLS) Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=hout-vless
Group=hout-vless
ExecStart=/usr/local/bin/hout-vless serve -c /etc/hout-vless/config.json
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=3s

# Allow binding privileged ports 80 & 443 without running as root
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true

# High connection limits
LimitNOFILE=1048576

# Persistent writable state directory for Let's Encrypt Auto-TLS certs (/var/lib/hout-vless)
StateDirectory=hout-vless
StateDirectoryMode=0700

# Filesystem & kernel hardening
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
ReadOnlyPaths=/etc/hout-vless
ReadOnlyPaths=-/etc/letsencrypt
ReadOnlyPaths=-/var/www/acme

[Install]
WantedBy=multi-user.target
EOF
}

# ==============================================================================
# Main flow
# ==============================================================================
ARCH="$(detect_arch)"
ensure_base_deps
prompt_interactive
check_port_conflicts
install_binary "$ARCH"

info "Configuring system user and directories..."
if ! id -u "$SERVICE_USER" >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin "$SERVICE_USER"
fi
mkdir -p "$CFG_DIR/certs" "$STATE_DIR/certs" "$ACME_DIR"

if [[ ! -f "$CFG_FILE" ]]; then
  info "Creating initial config at $CFG_FILE..."
  INIT_ARGS=(-o "$CFG_FILE")
  [[ -n "$DOMAIN" ]] && INIT_ARGS+=(-domain "$DOMAIN")
  if [[ "$SELF_SIGNED" == true ]]; then
    INIT_ARGS+=(-self-signed)
  elif [[ "$HTTP_ONLY" == true ]]; then
    INIT_ARGS+=(-http-only)
  elif [[ -n "$DOMAIN" ]]; then
    ok "Enabling built-in Let's Encrypt Auto-TLS for $DOMAIN"
    INIT_ARGS+=(-auto-tls -cache-dir "$STATE_DIR/certs")
    [[ -n "$EMAIL" ]] && INIT_ARGS+=(-email "$EMAIL")
  else
    INIT_ARGS+=(-self-signed)
  fi
  "$BIN_DEST" init "${INIT_ARGS[@]}"
else
  ok "Preserving existing config at $CFG_FILE (upgrading binary & service only)."
fi

chown -R "${SERVICE_USER}:${SERVICE_USER}" "$CFG_DIR" "$STATE_DIR"
chmod 0750 "$CFG_DIR"
chmod 0700 "$STATE_DIR" "$STATE_DIR/certs"
chmod 0640 "$CFG_FILE"
chmod 0600 "$CFG_DIR/certs/privkey.pem" 2>/dev/null || true

open_firewall
tune_kernel
write_systemd_unit

systemctl daemon-reload
systemctl enable hout-vless.service >/dev/null 2>&1
systemctl restart hout-vless.service

sleep 1
echo ""
if systemctl is-active --quiet hout-vless.service; then
  ok "hout-vless is installed and running!"
else
  err "hout-vless failed to start. Check logs with: journalctl -u hout-vless -n 50 --no-pager"
  exit 1
fi

LINK_HOST="$DOMAIN"
if [[ -z "$LINK_HOST" ]]; then
  LINK_HOST="$(detect_public_ip)"
fi

echo ""
echo -e "${BOLD}${GREEN}================ Client VLESS Links ================${NC}"
if [[ -n "$LINK_HOST" ]]; then
  "$BIN_DEST" links -c "$CFG_FILE" -host "$LINK_HOST"
else
  "$BIN_DEST" links -c "$CFG_FILE"
fi
echo -e "${BOLD}${CYAN}================ Quick Commands ====================${NC}"
echo "  View links : sudo hout-vless links -c $CFG_FILE${LINK_HOST:+ -host $LINK_HOST}"
echo "  Add user   : sudo hout-vless user add -c $CFG_FILE -name phone && sudo systemctl reload hout-vless"
echo "  Live stats : hout-vless stats"
echo "  Logs       : sudo journalctl -u hout-vless -f"
echo "  Uninstall  : curl -Ls https://raw.githubusercontent.com/${REPO_OWNER}/${REPO_NAME}/${REPO_BRANCH}/install.sh | sudo bash -s -- --uninstall"
echo -e "${BOLD}${CYAN}====================================================${NC}"
