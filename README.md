# Tripwire

A live attack map for servers running **fail2ban**. Every time fail2ban bans
someone, Tripwire looks up where the IP lives and draws a line from the
attacker to your server on a world map.

- Reads `/var/log/fail2ban.log`, including rotated copies, so you see your history straight away
- GeoIP lookups happen on the server with the free [DB-IP Lite](https://db-ip.com) database, refreshed monthly. No lookups are sent anywhere
- Panels for top countries, jails hit, top attacker IPs and a live feed, with 24h / 7d / 30d / all-time views
- Python standard library only. The map libraries ship in `static/`, so the page needs no CDN
- Listens on your **Tailscale** address only, and runs as a locked-down systemd service

## Install (Red Hat / Fedora based distros)

Works on Fedora, RHEL, Rocky Linux, AlmaLinux and CentOS Stream 9 or newer.
It needs systemd, Python 3.7+, fail2ban and Tailscale.

```bash
git clone https://github.com/silvamark22/tripwire.git
cd tripwire
sudo bash install.sh
```

The installer prints the address to open from any of your Tailscale devices,
for example `http://100.x.y.z:8765/`.

## Update

```bash
cd tripwire && git pull && sudo bash install.sh
```

## Handy commands

```bash
sudo systemctl status tripwire          # is it running?
sudo journalctl -u tripwire -n 30       # its log
sudo nano /etc/tripwire.conf            # settings (port, name, pin the server's location)
sudo systemctl restart tripwire         # after changing settings
```

## Uninstall

```bash
sudo systemctl disable --now tripwire tripwire-geoip.timer
sudo rm -rf /opt/tripwire /var/lib/tripwire /etc/tripwire.conf /etc/systemd/system/tripwire*
sudo systemctl daemon-reload
```

IP geolocation by [DB-IP](https://db-ip.com) (CC BY 4.0).
