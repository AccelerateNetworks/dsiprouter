#!/usr/bin/env python3
"""
Ban addresses that probe the dSIPRouter GUI vhost for pages that do not exist.

Follows the nginx access log; an address with THRESHOLD 404s within
WINDOW_SECS that never loaded a real (logged-in) page is added to the ipset
SET_NAME for BAN_SECS. 404s for what a browser asks for on its own (favicon,
touch icons, robots.txt, /static/ and /.well-known/) do not count, so a
person opening the login page is not banned. resources/systemd/nginx-404-ban.service
creates the set and the DROP rule for the GUI port (NGINX_404_BAN_PORT);
scripts/sip_scanner_block.py restarts the service after a firewall reload.
NGINX_404_BAN_THRESHOLD and NGINX_404_BAN_LOG override the defaults below. Installed as /usr/local/bin/nginx-404-ban.py by
resources/host/apply.sh -service nginx-404-ban.
"""
import ipaddress
import os
import re
import subprocess
import time
from collections import defaultdict, deque

def _env_int(name, default, lo=1):
    try:
        return max(lo, int(os.environ.get(name, default)))
    except ValueError:
        return default


LOG_PATH = os.environ.get("NGINX_404_BAN_LOG") or "/var/log/nginx/access.log"
SET_NAME = "nginx404scan"
THRESHOLD = _env_int("NGINX_404_BAN_THRESHOLD", 5)
WINDOW_SECS = 300
BAN_SECS = 3600

# An authenticated dsiprouter session renders real page content (seen as large
# as 666779 bytes for a dashboard page). Every unauthenticated response is
# either a redirect or the fixed 2649-byte login page. 4096 sits well above
# the login page and well below any real authenticated page, with margin on
# both sides.
AUTH_MIN_BYTES = 4096

AUTH_STATE_PATH = "/var/lib/nginx-404-ban/authenticated_ips"

# what browsers and crawlers request without being told to
# (whole file names, so a probe like /robots.txt.bak or /favicon.ico.php counts)
BENIGN_404 = re.compile(
    r'^/(?:(?:favicon\.ico|apple-touch-icon[^/?]*\.png|robots\.txt|site\.webmanifest|manifest\.json'
    r'|browserconfig\.xml)(?:\?|$)|static/|\.well-known/)'
)

LINE_RE = re.compile(
    r'^(\S+) \S+ \S+ \[[^\]]+\] "\S+ (\S+) HTTP/\d\.\d" (\d{3}) (\d+)'
)


def is_exempt(ip):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return True
    return addr.is_private or addr.is_loopback


def load_authenticated():
    try:
        with open(AUTH_STATE_PATH) as f:
            return set(line.strip() for line in f if line.strip())
    except FileNotFoundError:
        return set()


def mark_authenticated(ip, authenticated):
    if ip in authenticated:
        return
    authenticated.add(ip)
    os.makedirs(os.path.dirname(AUTH_STATE_PATH), exist_ok=True)
    with open(AUTH_STATE_PATH, "a") as f:
        f.write(ip + "\n")


def ban(ip):
    subprocess.run(
        ["ipset", "add", "-exist", SET_NAME, ip, "timeout", str(BAN_SECS)],
        check=False,
    )
    print(f"banned {ip} for {BAN_SECS}s (>={THRESHOLD} 404s in {WINDOW_SECS}s, never authenticated)", flush=True)


def main():
    hits = defaultdict(deque)
    authenticated = load_authenticated()
    proc = subprocess.Popen(
        ["tail", "-F", "-n0", LOG_PATH], stdout=subprocess.PIPE, text=True,
        errors="replace",  # scanners send raw bytes nginx logs as is
    )
    for line in proc.stdout:
        m = LINE_RE.match(line)
        if not m:
            continue
        ip, path, status, nbytes = m.group(1), m.group(2), m.group(3), m.group(4)
        if is_exempt(ip):
            continue

        if status == "200" and not path.startswith("/static/") and int(nbytes) >= AUTH_MIN_BYTES:
            mark_authenticated(ip, authenticated)
            continue

        if status != "404" or ip in authenticated or BENIGN_404.match(path):
            continue

        now = time.time()
        window = hits[ip]
        window.append(now)
        while window and now - window[0] > WINDOW_SECS:
            window.popleft()
        if len(window) >= THRESHOLD:
            ban(ip)
            window.clear()


if __name__ == "__main__":
    main()
