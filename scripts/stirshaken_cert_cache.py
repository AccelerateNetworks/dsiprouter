#!/usr/bin/env python3
"""
Keep Kamailio's STIR/SHAKEN certificate cache warm.

With modparam("stirshaken", "vs_cache_certificates", 1) the stirshaken
module looks for a PASSporT's certificate in vs_cache_dir before it
downloads it, and only downloads (synchronously, inside the SIP worker
handling the INVITE) on a miss or when the cached file is older than
vs_cache_expire_s. This script downloads the certificates of the x5u URLs
seen recently (dsip_shaken_log) ahead of time and refreshes them before
they expire, so a worker rarely blocks on a download.

Files use the module's own naming: "<djb2 hash of the x5u URL>.pem" (see
hash_to_long() in kamailio's stirshaken_mod.c), holding the certificate
followed by its chain, exactly as served at the URL.

x5u comes from caller-supplied Identity headers, so a URL is only fetched
over https, on port 443 or 8443, to a host that resolves only to public
addresses, without following redirects, and up to MAX_BYTES. A download is
written only if every certificate in it parses and the first one (the
signing certificate) has not expired.

Intended to run from root's crontab:
  */10 * * * *  /usr/bin/python3 /opt/dsiprouter/scripts/stirshaken_cert_cache.py
"""
import fcntl
import ipaddress
import os
import pwd
import re
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

CACHE_DIR = os.environ.get('STIRSHAKEN_CACHE_DIR', '/var/cache/kamailio/stirshaken')
# keep in step with modparam("stirshaken", "vs_cache_expire_s", ...)
EXPIRE_S = int(os.environ.get('STIRSHAKEN_CACHE_EXPIRE_S', '86400'))
REFRESH_AGE_S = EXPIRE_S // 2       # refresh well before the module considers a file expired
PRUNE_AGE_S = EXPIRE_S * 3          # files nobody refreshed (URL no longer seen) are removed
LOOKBACK_DAYS = 30
MAX_URLS = 2000
MAX_BYTES = 64 * 1024
TIMEOUT_S = 5
ALLOWED_PORTS = (443, 8443)
OWNER = 'kamailio'
PEM_RE = re.compile(rb'-----BEGIN CERTIFICATE-----\r?\n.+?-----END CERTIFICATE-----', re.S)


def _warn(msg):
    print(f'{time.strftime("%Y-%m-%d %H:%M:%S")} stirshaken_cert_cache: {msg}', file=sys.stderr)


def cache_name(url):
    """The module's file name for url: djb2 over the URL's bytes, as C computes
    it with a signed char and a 64-bit unsigned long ("%lu.pem")."""
    h = 5381
    for b in url.encode():
        c = b - 256 if b > 127 else b
        h = (h * 33 + c) & 0xFFFFFFFFFFFFFFFF
    return f'{h}.pem'


def url_allowed(url, resolve=socket.getaddrinfo):
    """None if url may be fetched, else the reason it may not."""
    try:
        u = urllib.parse.urlsplit(url)
        port = u.port or 443
    except ValueError:
        return 'unparseable'
    if u.scheme != 'https' or not u.hostname:
        return 'not https'
    if u.username or u.password:
        return 'credentials in url'
    if port not in ALLOWED_PORTS:
        return f'port {port}'
    try:
        addrs = {ai[4][0] for ai in resolve(u.hostname, port, proto=socket.IPPROTO_TCP)}
    except (socket.gaierror, UnicodeError):
        return 'does not resolve'
    if not addrs:
        return 'does not resolve'
    for a in addrs:
        if not ipaddress.ip_address(a.split('%')[0]).is_global:
            return f'non-public address {a}'
    return None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, f'redirect to {newurl} not followed', headers, fp)


_opener = urllib.request.build_opener(_NoRedirect)


def download(url):
    req = urllib.request.Request(url, headers={'User-Agent': 'dsiprouter-stirshaken-cache'})
    with _opener.open(req, timeout=TIMEOUT_S) as resp:
        data = resp.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError(f'larger than {MAX_BYTES} bytes')
    return data


def validate_pem(data):
    """The certificates in data (signing certificate first) as one PEM blob,
    or raise ValueError."""
    certs = PEM_RE.findall(data)
    if not certs:
        raise ValueError('no PEM certificate')
    for i, c in enumerate(certs):
        args = ['openssl', 'x509', '-noout'] + (['-checkend', '0'] if i == 0 else [])
        p = subprocess.run(args, input=c, capture_output=True, timeout=10)
        if p.returncode != 0:
            raise ValueError('signing certificate expired' if i == 0 and b'will expire' in p.stdout
                             else f'certificate {i} does not parse')
    return b'\n'.join(certs) + b'\n'


def write_atomic(path, data, uid, gid):
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix='.tmp-', suffix='.pem')
    try:
        with os.fdopen(fd, 'wb') as fh:
            fh.write(data)
        os.chmod(tmp, 0o640)
        if os.geteuid() == 0:
            os.chown(tmp, uid, gid)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise


def recent_urls():
    sql = ("SELECT x5u FROM dsip_shaken_log "
           f"WHERE created > NOW() - INTERVAL {LOOKBACK_DAYS} DAY AND x5u LIKE 'https://%' "
           f"GROUP BY x5u ORDER BY MAX(created) DESC LIMIT {MAX_URLS};")
    p = subprocess.run(['mysql', '-N', '-B', 'kamailio'], input=sql, capture_output=True, text=True,
                       timeout=60)
    if p.returncode != 0:
        raise RuntimeError(f'mysql exited {p.returncode}: {p.stderr.strip()}')
    return [l for l in p.stdout.splitlines() if l]


def refresh(urls, now=None):
    now = time.time() if now is None else now
    try:
        pw = pwd.getpwnam(OWNER)
        uid, gid = pw.pw_uid, pw.pw_gid
    except KeyError:
        uid = gid = -1
    stats = {'fresh': 0, 'written': 0, 'skipped': 0, 'failed': 0}
    for url in urls:
        path = os.path.join(CACHE_DIR, cache_name(url))
        try:
            if now - os.stat(path).st_mtime < REFRESH_AGE_S:
                stats['fresh'] += 1
                continue
        except FileNotFoundError:
            pass
        why = url_allowed(url)
        if why:
            stats['skipped'] += 1
            _warn(f'skip {url}: {why}')
            continue
        try:
            write_atomic(path, validate_pem(download(url)), uid, gid)
            stats['written'] += 1
        except (OSError, ValueError, urllib.error.URLError, subprocess.TimeoutExpired) as ex:
            stats['failed'] += 1
            _warn(f'fetch {url}: {ex}')
    return stats


def prune(now=None):
    now = time.time() if now is None else now
    removed = 0
    for name in os.listdir(CACHE_DIR):
        path = os.path.join(CACHE_DIR, name)
        try:
            st = os.lstat(path)
            if name.endswith('.pem') and now - st.st_mtime > PRUNE_AGE_S:
                os.unlink(path)
                removed += 1
            elif name.startswith('.tmp-') and now - st.st_mtime > 3600:
                os.unlink(path)
        except FileNotFoundError:
            pass
    return removed


def main():
    if not os.path.isdir(CACHE_DIR):
        _warn(f'{CACHE_DIR} does not exist')
        return 1
    with open(os.path.join(CACHE_DIR, '.lock'), 'w') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return 0
        try:
            urls = recent_urls()
        except (RuntimeError, subprocess.TimeoutExpired, OSError) as ex:
            _warn(str(ex))
            return 1
        stats = refresh(urls)
        stats['pruned'] = prune()
    if stats['written'] or stats['failed'] or stats['pruned']:
        _warn(' '.join(f'{k}={v}' for k, v in stats.items()))
    return 0


if __name__ == '__main__':
    sys.exit(main())
