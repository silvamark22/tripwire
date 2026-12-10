#!/usr/bin/env bash
# Download the latest free DB-IP "IP to City Lite" database (CC BY 4.0).
set -euo pipefail
DEST=/var/lib/tripwire/dbip-city-lite.mmdb
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

for month in "$(date +%Y-%m)" "$(date -d "$(date +%Y-%m-15) -1 month" +%Y-%m)"; do
  url="https://download.db-ip.com/free/dbip-city-lite-$month.mmdb.gz"
  if curl -fsSL --retry 2 -o "$TMP/db.gz" "$url"; then
    gunzip -c "$TMP/db.gz" > "$TMP/db.mmdb"
    install -D -m 644 "$TMP/db.mmdb" "$DEST"
    echo "GeoIP database updated ($month)"
    [ "${1:-}" = "--no-restart" ] || systemctl try-restart tripwire.service
    exit 0
  fi
done
echo "Could not download the DB-IP database; keeping the old one if present." >&2
exit 1
