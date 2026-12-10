#!/usr/bin/env bash
# Tripwire installer for Fedora servers running fail2ban.
# Run from inside the cloned repo:  sudo bash install.sh
set -euo pipefail

PORT="${TRIPWIRE_PORT:-8765}"
APP=/opt/tripwire
DATA=/var/lib/tripwire
CONF=/etc/tripwire.conf
SRC="$(cd "$(dirname "$0")" && pwd)"

[ "$(id -u)" -eq 0 ] || { echo "Please run with sudo: sudo bash install.sh"; exit 1; }
[ -f /var/log/fail2ban.log ] || echo "Note: /var/log/fail2ban.log not found yet; Tripwire will wait for it."

# 1. Work out where to listen: the Tailscale address only, so the map stays private.
if [ -f "$CONF" ]; then
  echo "Keeping existing settings in $CONF"
else
  TSIP="$(tailscale ip -4 2>/dev/null | head -n1 || true)"
  if [ -z "$TSIP" ]; then
    echo "Could not find a Tailscale IPv4 address. Is Tailscale up? (tailscale status)"
    exit 1
  fi
  cat > "$CONF" <<EOF
# Tripwire settings. After editing: sudo systemctl restart tripwire
TRIPWIRE_BIND=$TSIP
TRIPWIRE_PORT=$PORT
TRIPWIRE_NAME=$(hostname -s)
TRIPWIRE_LOG=/var/log/fail2ban.log
TRIPWIRE_MMDB=$DATA/dbip-city-lite.mmdb
# Pin the server's spot on the map by hand if the GeoIP guess is off:
#TRIPWIRE_HOME_LAT=40.73
#TRIPWIRE_HOME_LON=-74.17
EOF
  chmod 644 "$CONF"
fi

# 2. Copy the app.
install -d -m 755 "$APP" "$APP/static" "$DATA"
install -m 644 "$SRC/tripwire.py" "$SRC/index.html" "$APP/"
install -m 644 "$SRC"/static/* "$APP/static/"
install -m 755 "$SRC/update-geoip.sh" "$APP/"

# 3. Fetch the free DB-IP city database (refreshed monthly by a timer).
"$APP/update-geoip.sh" --no-restart

# 4. systemd units.
install -m 644 "$SRC"/systemd/tripwire.service "$SRC"/systemd/tripwire-geoip.service \
               "$SRC"/systemd/tripwire-geoip.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now tripwire-geoip.timer
systemctl enable tripwire.service
systemctl restart tripwire.service

sleep 2
. "$CONF"
echo
if systemctl is-active --quiet tripwire; then
  echo "Tripwire is running."
  echo "Open from any of your Tailscale devices:  http://$TRIPWIRE_BIND:$TRIPWIRE_PORT/"
  DNS="$(tailscale status --self --json 2>/dev/null | python3 -c 'import sys,json;print(json.load(sys.stdin)["Self"]["DNSName"].rstrip("."))' 2>/dev/null || true)"
  [ -n "$DNS" ] && echo "                                    or:  http://$DNS:$TRIPWIRE_PORT/"
else
  echo "Tripwire did not start. See: sudo journalctl -u tripwire -n 30"
  exit 1
fi
