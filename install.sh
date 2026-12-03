#!/usr/bin/env bash
# VPS-Man installer
#   bash <(curl -fsSL https://raw.githubusercontent.com/sahand363/vps-man/main/install.sh)
set -euo pipefail

REPO="${VPSMAN_REPO:-sahand363/vps-man}"
BIN=/usr/local/bin/vps-man
UNIT=/etc/systemd/system/vps-man.service
P='\033[38;5;141m'; C='\033[38;5;87m'; G='\033[38;5;84m'; R='\033[38;5;204m'; N='\033[0m'

die(){ echo -e "${R}✗ $*${N}" >&2; exit 1; }
[ "$(id -u)" -eq 0 ] || die "Run as root (sudo)."
command -v systemctl >/dev/null || die "systemd is required."

case "$(uname -m)" in
  x86_64|amd64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) die "Unsupported CPU: $(uname -m)" ;;
esac

echo -e "${P}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${N}"
echo -e "  ${P}VPS-Man installer${N}"
echo -e "${P}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${N}"

if [ -n "${VPSMAN_BIN:-}" ]; then
  install -m 755 "$VPSMAN_BIN" "$BIN"
else
  URL="https://github.com/${REPO}/releases/latest/download/vps-man-linux-${ARCH}"
  echo -e "${C}›${N} Downloading ${URL}"
  curl -fL --progress-bar -o "$BIN.tmp" "$URL" || die "Download failed."
  chmod 755 "$BIN.tmp" && mv "$BIN.tmp" "$BIN"
fi
"$BIN" version >/dev/null || die "Binary does not run on this server."

if [ -f /etc/vps-man/config.json ]; then
  echo -e "${G}✓${N} Existing config kept (/etc/vps-man)."
else
  exec 3</dev/tty
  read -r -u 3 -p "$(echo -e "${C}›${N} Panel username [admin]: ")" U; U=${U:-admin}
  while true; do
    read -r -s -u 3 -p "$(echo -e "${C}›${N} Panel password (min 8): ")" PW; echo
    read -r -s -u 3 -p "$(echo -e "${C}›${N} Repeat password: ")" PW2; echo
    [ "$PW" = "$PW2" ] || { echo -e "${R}Passwords do not match${N}"; continue; }
    [ ${#PW} -ge 8 ] || { echo -e "${R}Too short${N}"; continue; }
    break
  done
  read -r -u 3 -p "$(echo -e "${C}›${N} Panel port [random]: ")" PORT; PORT=${PORT:-0}
  read -r -u 3 -p "$(echo -e "${C}›${N} Domain for the panel (empty = use IP): ")" DOM
  exec 3<&-
  VPSMAN_PASS="$PW" "$BIN" init --user "$U" --port "$PORT" --domain "$DOM"
  unset PW PW2
fi

cat > "$UNIT" <<UNITEOF
[Unit]
Description=VPS-Man panel
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=$BIN serve
Restart=on-failure
RestartSec=3
User=root

[Install]
WantedBy=multi-user.target
UNITEOF

systemctl daemon-reload
systemctl enable --now vps-man.service >/dev/null 2>&1
systemctl restart vps-man.service

PORT=$(grep -o '"port": *[0-9]*' /etc/vps-man/config.json | grep -o '[0-9]*$')
if command -v ufw >/dev/null && ufw status | grep -q "Status: active"; then
  ufw allow "$PORT"/tcp >/dev/null && echo -e "${G}✓${N} Opened port $PORT in ufw"
elif command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
  firewall-cmd --permanent --add-port="$PORT"/tcp >/dev/null && firewall-cmd --reload >/dev/null && echo -e "${G}✓${N} Opened port $PORT in firewalld"
fi

echo -e "${G}✓ Installed.${N} Opening the menu… (later, just run: ${C}vps-man${N})"
sleep 1
exec "$BIN" </dev/tty
