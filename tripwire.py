#!/usr/bin/env python3
"""Tripwire - a live GeoIP attack map for fail2ban.

Reads fail2ban's log (including rotated copies), looks up where each banned
IP lives in a local DB-IP / MaxMind .mmdb file, and serves a world map page
that draws a line from every attacker to this server.

Standard library only. Settings come from environment variables:
  TRIPWIRE_BIND      address to listen on (default 127.0.0.1)
  TRIPWIRE_PORT      port (default 8765)
  TRIPWIRE_LOG       fail2ban log path (default /var/log/fail2ban.log)
  TRIPWIRE_MMDB      GeoIP city database (default /var/lib/tripwire/dbip-city-lite.mmdb)
  TRIPWIRE_STATIC    folder with d3 / topojson / world map files
  TRIPWIRE_NAME      server label shown on the page (default: hostname)
  TRIPWIRE_HOME_LAT / TRIPWIRE_HOME_LON   pin the server's location by hand
"""
import glob
import gzip
import ipaddress
import json
import mmap
import os
import re
import socket
import struct
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

HERE = os.path.dirname(os.path.abspath(__file__))
BIND = os.environ.get("TRIPWIRE_BIND", "127.0.0.1")
PORT = int(os.environ.get("TRIPWIRE_PORT", "8765"))
LOG = os.environ.get("TRIPWIRE_LOG", "/var/log/fail2ban.log")
MMDB = os.environ.get("TRIPWIRE_MMDB", "/var/lib/tripwire/dbip-city-lite.mmdb")
STATIC = os.environ.get("TRIPWIRE_STATIC", os.path.join(HERE, "static"))
NAME = os.environ.get("TRIPWIRE_NAME", socket.gethostname().split(".")[0])
MAX_EVENTS = 200_000
BOOT = int(time.time())

# ---------------------------------------------------------------- GeoIP ----

class MMDBReader:
    """Minimal reader for MaxMind DB format files (DB-IP Lite, GeoLite2)."""

    MARKER = b"\xab\xcd\xefMaxMind.com"

    def __init__(self, path):
        with open(path, "rb") as f:
            self.buf = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        start = self.buf.rfind(self.MARKER, max(0, len(self.buf) - 128 * 1024))
        if start < 0:
            raise ValueError("not a MaxMind DB file")
        self.data_base = start + len(self.MARKER)
        self.meta, _ = self._decode(self.data_base)
        self.node_count = self.meta["node_count"]
        self.record_size = self.meta["record_size"]
        self.ip_version = self.meta["ip_version"]
        self.node_bytes = self.record_size * 2 // 8
        self.tree_size = self.node_bytes * self.node_count
        self.data_base = self.tree_size + 16
        self._v4_start = None

    def _read_node(self, node, bit):
        off = node * self.node_bytes
        b = self.buf
        if self.record_size == 24:
            o = off + bit * 3
            return (b[o] << 16) | (b[o + 1] << 8) | b[o + 2]
        if self.record_size == 28:
            mid = b[off + 3]
            if bit == 0:
                return ((mid & 0xF0) << 20) | (b[off] << 16) | (b[off + 1] << 8) | b[off + 2]
            return ((mid & 0x0F) << 24) | (b[off + 4] << 16) | (b[off + 5] << 8) | b[off + 6]
        if self.record_size == 32:
            return struct.unpack_from(">I", b, off + bit * 4)[0]
        raise ValueError("unsupported record size")

    def _v4_root(self):
        if self._v4_start is None:
            node = 0
            if self.ip_version == 6:
                for _ in range(96):
                    if node >= self.node_count:
                        break
                    node = self._read_node(node, 0)
            self._v4_start = node
        return self._v4_start

    def get(self, ip):
        addr = ipaddress.ip_address(ip)
        packed = addr.packed
        if addr.version == 4:
            node = self._v4_root()
        else:
            if self.ip_version == 4:
                return None
            node = 0
        bits = len(packed) * 8
        for i in range(bits):
            if node >= self.node_count:
                break
            bit = (packed[i >> 3] >> (7 - (i & 7))) & 1
            node = self._read_node(node, bit)
        if node == self.node_count:
            return None
        if node > self.node_count:
            off = self.tree_size + (node - self.node_count)
            return self._decode(off)[0]
        return None

    def _decode(self, off):
        b = self.buf
        ctrl = b[off]
        off += 1
        typ = ctrl >> 5
        if typ == 1:  # pointer
            ss = (ctrl >> 3) & 3
            v = ctrl & 7
            if ss == 0:
                p = (v << 8) | b[off]; off += 1
            elif ss == 1:
                p = ((v << 16) | (b[off] << 8) | b[off + 1]) + 2048; off += 2
            elif ss == 2:
                p = ((v << 24) | (b[off] << 16) | (b[off + 1] << 8) | b[off + 2]) + 526336; off += 3
            else:
                p = struct.unpack_from(">I", b, off)[0]; off += 4
            val, _ = self._decode(self.data_base + p)
            return val, off
        if typ == 0:
            typ = 7 + b[off]
            off += 1
        size = ctrl & 0x1F
        if size >= 29:
            if size == 29:
                size = 29 + b[off]; off += 1
            elif size == 30:
                size = 285 + ((b[off] << 8) | b[off + 1]); off += 2
            else:
                size = 65821 + ((b[off] << 16) | (b[off + 1] << 8) | b[off + 2]); off += 3
        if typ == 2:
            return b[off:off + size].decode("utf-8", "replace"), off + size
        if typ == 3:
            return struct.unpack_from(">d", b, off)[0], off + 8
        if typ == 4:
            return bytes(b[off:off + size]), off + size
        if typ in (5, 6, 9, 10):
            return int.from_bytes(b[off:off + size], "big"), off + size
        if typ == 7:
            out = {}
            for _ in range(size):
                k, off = self._decode(off)
                v, off = self._decode(off)
                out[k] = v
            return out, off
        if typ == 8:
            return int.from_bytes(b[off:off + size].rjust(4, b"\0"), "big", signed=True), off + size
        if typ == 11:
            out = []
            for _ in range(size):
                v, off = self._decode(off)
                out.append(v)
            return out, off
        if typ == 14:
            return bool(size), off
        if typ == 15:
            return struct.unpack_from(">f", b, off)[0], off + 4
        return None, off


class Geo:
    def __init__(self, path):
        self.reader = None
        self.cache = {}
        try:
            self.reader = MMDBReader(path)
            print(f"tripwire: GeoIP database loaded ({path})", flush=True)
        except Exception as e:  # keep running; map just shows no lines
            print(f"tripwire: WARNING could not open GeoIP database {path}: {e}", flush=True)

    def lookup(self, ip):
        if ip in self.cache:
            return self.cache[ip]
        res = None
        try:
            addr = ipaddress.ip_address(ip)
            if self.reader and addr.is_global:
                rec = self.reader.get(ip) or {}
                loc = rec.get("location") or {}
                if "latitude" in loc:
                    country = rec.get("country") or {}
                    city = (rec.get("city") or {}).get("names", {}).get("en", "")
                    subs = rec.get("subdivisions") or [{}]
                    region = subs[0].get("names", {}).get("en", "") if subs else ""
                    res = {
                        "lat": round(loc["latitude"], 3),
                        "lon": round(loc["longitude"], 3),
                        "cc": country.get("iso_code", ""),
                        "country": country.get("names", {}).get("en", ""),
                        "city": city,
                        "region": region,
                    }
        except ValueError:
            pass
        if len(self.cache) > 500_000:
            self.cache.clear()
        self.cache[ip] = res
        return res


# ------------------------------------------------------------ fail2ban log --

# 2026-12-09 18:58:12,345 fail2ban.actions        [811]: NOTICE  [sshd] Ban 1.2.3.4
BAN_RE = re.compile(
    r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)[,.]\d+\s+fail2ban\.actions\s*\[\d+\]:\s+\w+\s+\[([^\]]+)\]\s+Ban\s+(\S+)\s*$"
)


class Store:
    def __init__(self, geo):
        self.geo = geo
        self.lock = threading.Lock()
        self.events = []          # compact rows, see row()
        self.next_id = 1
        self.loaded = False

    def add(self, ts, jail, ip):
        g = self.geo.lookup(ip)
        with self.lock:
            ev = {"id": self.next_id, "t": ts, "jail": jail, "ip": ip}
            if g:
                ev.update(g)
            self.events.append(ev)
            self.next_id += 1
            if len(self.events) > MAX_EVENTS:
                del self.events[: len(self.events) - MAX_EVENTS]

    def since(self, after, limit):
        with self.lock:
            if after <= 0:
                return self.events[-limit:]
            # ids are increasing; binary search
            lo, hi = 0, len(self.events)
            while lo < hi:
                mid = (lo + hi) // 2
                if self.events[mid]["id"] <= after:
                    lo = mid + 1
                else:
                    hi = mid
            return self.events[lo:lo + limit]


def parse_line(line):
    m = BAN_RE.match(line)
    if not m:
        return None
    try:
        ts = int(time.mktime(time.strptime(m.group(1), "%Y-%m-%d %H:%M:%S")))
    except ValueError:
        return None
    return ts, m.group(2), m.group(3)


def open_text(path):
    if path.endswith(".gz"):
        return gzip.open(path, "rt", errors="replace")
    return open(path, "r", errors="replace")


def rotated_logs():
    files = [p for p in glob.glob(LOG + "?*") if p != LOG]
    def key(p):
        try:
            return os.path.getmtime(p)
        except OSError:
            return 0
    return sorted(files, key=key)


def backfill(store):
    count = 0
    for path in rotated_logs():
        try:
            with open_text(path) as f:
                for line in f:
                    r = parse_line(line)
                    if r:
                        store.add(*r); count += 1
        except OSError as e:
            print(f"tripwire: skipping {path}: {e}", flush=True)
    return count


def follow(store):
    """Read the live log from the top, then keep tailing it across rotations."""
    pos, inode, first = 0, None, True
    partial = ""
    while True:
        try:
            st = os.stat(LOG)
            if inode != st.st_ino or st.st_size < pos:
                if inode is not None:
                    print("tripwire: log rotated, reopening", flush=True)
                inode, pos, partial = st.st_ino, 0, ""
            if st.st_size > pos:
                with open(LOG, "r", errors="replace") as f:
                    f.seek(pos)
                    chunk = f.read()
                    pos = f.tell()
                lines = (partial + chunk).split("\n")
                partial = lines.pop()
                for line in lines:
                    r = parse_line(line)
                    if r:
                        store.add(*r)
        except FileNotFoundError:
            pass
        except OSError as e:
            print(f"tripwire: cannot read {LOG}: {e}", flush=True)
            time.sleep(10)
        if first:
            first = False
            store.loaded = True
            print(f"tripwire: {len(store.events)} bans loaded, watching {LOG}", flush=True)
        time.sleep(2)


# ------------------------------------------------------------ home spot ----

def home_location(geo):
    lat, lon = os.environ.get("TRIPWIRE_HOME_LAT"), os.environ.get("TRIPWIRE_HOME_LON")
    if lat and lon:
        return {"lat": float(lat), "lon": float(lon), "label": NAME}
    ip = None
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("1.1.1.1", 53))
        ip = s.getsockname()[0]
        s.close()
    except OSError:
        pass
    g = geo.lookup(ip) if ip else None
    if g:
        where = ", ".join(x for x in (g["city"], g["region"] or g["country"]) if x)
        return {"lat": g["lat"], "lon": g["lon"], "label": NAME, "where": where}
    # fall back to the middle of the US
    return {"lat": 39.8, "lon": -98.6, "label": NAME, "where": ""}


# ---------------------------------------------------------------- web ------

STATIC_TYPES = {".js": "text/javascript", ".json": "application/json", ".css": "text/css",
                ".html": "text/html; charset=utf-8", ".svg": "image/svg+xml"}


def make_handler(store, home, page):
    class Handler(BaseHTTPRequestHandler):
        server_version = "Tripwire"
        sys_version = ""

        def log_message(self, *a):
            pass

        def send(self, code, body, ctype, cache=False):
            if isinstance(body, str):
                body = body.encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "public, max-age=86400" if cache else "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            u = urlparse(self.path)
            if u.path in ("/", "/index.html"):
                return self.send(200, page, "text/html; charset=utf-8")
            if u.path == "/api/config":
                return self.send(200, json.dumps({"home": home, "name": NAME, "loaded": store.loaded}),
                                 "application/json")
            if u.path == "/api/events":
                q = parse_qs(u.query)
                try:
                    after = int(q.get("after", ["0"])[0])
                    limit = min(int(q.get("limit", ["50000"])[0]), 50000)
                except ValueError:
                    return self.send(400, "bad request", "text/plain")
                evs = store.since(after, limit)
                return self.send(200, json.dumps({"events": evs, "now": int(time.time()),
                                                  "loaded": store.loaded, "boot": BOOT}, separators=(",", ":")),
                                 "application/json")
            if u.path.startswith("/static/"):
                name = os.path.basename(u.path)
                path = os.path.join(STATIC, name)
                ext = os.path.splitext(name)[1]
                if ext in STATIC_TYPES and os.path.isfile(path):
                    with open(path, "rb") as f:
                        return self.send(200, f.read(), STATIC_TYPES[ext], cache=True)
            return self.send(404, "not found", "text/plain")

    return Handler


def main():
    geo = Geo(MMDB)
    store = Store(geo)
    n = backfill(store)
    print(f"tripwire: {n} bans read from rotated logs", flush=True)
    threading.Thread(target=follow, args=(store,), daemon=True).start()
    home = home_location(geo)
    print(f"tripwire: server pinned at {home}", flush=True)
    with open(os.path.join(HERE, "index.html"), "r", encoding="utf-8") as f:
        page = f.read()
    httpd = ThreadingHTTPServer((BIND, PORT), make_handler(store, home, page))
    print(f"tripwire: listening on http://{BIND}:{PORT}/", flush=True)
    httpd.serve_forever()


if __name__ == "__main__":
    main()
