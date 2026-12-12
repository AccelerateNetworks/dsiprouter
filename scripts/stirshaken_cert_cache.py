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

Run from root's crontab: the URL list is read from the database as root
(root's MySQL login), then the script drops to the kamailio user before it
touches the network or the cache directory, which kamailio owns.

x5u comes from caller-supplied Identity headers, so a URL is only fetched
over https, on port 443 or 8443, from an address checked to be a public
unicast one; the connection goes to that same checked address (no second
DNS lookup), with no proxy, no redirects, at most MAX_BYTES and DEADLINE_S
per URL. A download is written only if every certificate in it parses and
the first one (the signing certificate) has not expired.

  */10 * * * *  /usr/bin/python3 /opt/dsiprouter/scripts/stirshaken_cert_cache.py
"""
import fcntl
import http.client
import ipaddress
import os
import pwd
import re
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import urllib.parse

CACHE_DIR = os.environ.get('STIRSHAKEN_CACHE_DIR', '/var/cache/kamailio/stirshaken')
# keep in step with modparam("stirshaken", "vs_cache_expire_s", ...)
EXPIRE_S = int(os.environ.get('STIRSHAKEN_CACHE_EXPIRE_S', '86400'))
REFRESH_AGE_S = EXPIRE_S // 2       # refresh well before the module considers a file expired
PRUNE_AGE_S = EXPIRE_S * 3          # files nobody refreshed (URL no longer seen) are removed
LOOKBACK_DAYS = 30
MAX_URLS = 2000
MAX_BYTES = 64 * 1024
TIMEOUT_S = 5                       # connect / per-read
DEADLINE_S = 10                     # whole download
ALLOWED_PORTS = (443, 8443)
OWNER = 'kamailio'
LOCK_PATH = os.environ.get('STIRSHAKEN_CACHE_LOCK', '/run/stirshaken_cert_cache.lock')
PEM_RE = re.compile(rb'-----BEGIN CERTIFICATE-----\r?\n.+?-----END CERTIFICATE-----', re.S)
BAD_CHARS = re.compile(r'[\x00-\x20\x7f]')


def _warn(msg):
    print(f'{time.strftime("%Y-%m-%d %H:%M:%S")} stirshaken_cert_cache: {msg}', file=sys.stderr)


def cache_name(url):
    """The module's file name for url: djb2 over the URL's bytes, as C computes
    it on x86_64 (signed char, 64-bit unsigned long, "%lu.pem")."""
    h = 5381
    for b in url.encode():
        c = b - 256 if b > 127 else b
        h = (h * 33 + c) & 0xFFFFFFFFFFFFFFFF
    return f'{h}.pem'


def _public(addr):
    ip = ipaddress.ip_address(addr.split('%')[0])
    if ip.version == 6:
        if ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        elif ip in ipaddress.ip_network('64:ff9b::/96'):     # NAT64 to an embedded IPv4
            ip = ipaddress.ip_address(int(ip) & 0xFFFFFFFF)
    return ip.is_global and not (ip.is_multicast or ip.is_private or ip.is_loopback or ip.is_link_local
                                 or ip.is_reserved or ip.is_unspecified)


class Refused(ValueError):
    """The URL may not be fetched."""


def check_url(url, resolve=socket.getaddrinfo):
    """(host, port, path, addrs) to fetch url from, or raise Refused saying
    why it may not be fetched. addrs are the checked addresses to connect to."""
    if BAD_CHARS.search(url):
        raise Refused('control or space character')
    try:
        u = urllib.parse.urlsplit(url)
        port = 443 if u.port is None else u.port
    except ValueError:
        raise Refused('unparseable')
    if u.scheme != 'https' or not u.hostname:
        raise Refused('not https')
    if u.username is not None or u.password is not None:
        raise Refused('credentials in url')
    if port not in ALLOWED_PORTS:
        raise Refused(f'port {port}')
    try:
        infos = resolve(u.hostname, port, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError, OSError):
        raise Refused('does not resolve')
    addrs = [ai[4][0] for ai in infos if ai[0] in (socket.AF_INET, socket.AF_INET6)]
    if not addrs:
        raise Refused('does not resolve')
    for a in addrs:
        if not _public(a):
            raise Refused(f'non-public address {a}')
    path = u.path or '/'
    if u.query:
        path += '?' + u.query
    return u.hostname, port, path, addrs


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS to already-checked addresses (tried in order): TLS SNI and
    certificate checks use the URL's host name, but no second DNS lookup is
    made."""

    def __init__(self, host, port, addrs, **kw):
        super().__init__(host, port, **kw)
        self._addrs = addrs

    def connect(self):
        err = OSError('no address')
        for addr in self._addrs:
            try:
                sock = socket.create_connection((addr, self.port), self.timeout)
            except OSError as ex:
                err = ex
                continue
            try:
                # kept here too: http.client drops self.sock on "Connection: close"
                self.sock = self.tls_sock = self._context.wrap_socket(sock, server_hostname=self.host)
            except BaseException:
                sock.close()
                raise
            return
        raise err


def download(url, resolve=socket.getaddrinfo, now=time.monotonic):
    host, port, path, addrs = check_url(url, resolve)
    deadline = now() + DEADLINE_S
    conn = _PinnedHTTPSConnection(host, port, addrs, timeout=TIMEOUT_S, context=ssl.create_default_context())
    try:
        conn.request('GET', path, headers={'User-Agent': 'dsiprouter-stirshaken-cache', 'Accept': '*/*'})
        resp = conn.getresponse()
        if resp.status != 200:
            raise ValueError(f'HTTP {resp.status}')
        data = b''
        # once the body is read http.client may close the socket ("Connection: close")
        while len(data) <= MAX_BYTES and not resp.isclosed():
            left = deadline - now()
            if left <= 0:
                raise ValueError(f'took longer than {DEADLINE_S}s')
            conn.tls_sock.settimeout(min(TIMEOUT_S, left))
            chunk = resp.read1(4096)
            if not chunk:
                break
            data += chunk
        if len(data) > MAX_BYTES:
            raise ValueError(f'larger than {MAX_BYTES} bytes')
        return data
    finally:
        conn.close()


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


def write_atomic(path, data):
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix='.tmp-', suffix='.pem')
    try:
        with os.fdopen(fd, 'wb') as fh:
            os.fchmod(fh.fileno(), 0o640)
            fh.write(data)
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
    stats = {'fresh': 0, 'written': 0, 'skipped': 0, 'failed': 0}
    for url in urls:
        path = os.path.join(CACHE_DIR, cache_name(url))
        try:
            if now - os.stat(path).st_mtime < REFRESH_AGE_S:
                stats['fresh'] += 1
                continue
        except FileNotFoundError:
            pass
        try:
            data = download(url)
        except Refused as ex:
            stats['skipped'] += 1
            _warn(f'skip {url}: {ex}')
            continue
        except (ValueError, OSError, http.client.HTTPException) as ex:
            stats['failed'] += 1
            _warn(f'{url}: {ex!r}')
            continue
        try:
            write_atomic(path, validate_pem(data))
            stats['written'] += 1
        except (OSError, ValueError, subprocess.TimeoutExpired) as ex:
            stats['failed'] += 1
            _warn(f'{url}: {ex}')
    return stats


def prune(now=None):
    now = time.time() if now is None else now
    removed = 0
    for name in os.listdir(CACHE_DIR):
        path = os.path.join(CACHE_DIR, name)
        try:
            st = os.lstat(path)
            if not stat.S_ISREG(st.st_mode):
                continue
            if name.startswith('.tmp-'):
                if now - st.st_mtime > 3600:
                    os.unlink(path)
            elif name.endswith('.pem') and now - st.st_mtime > PRUNE_AGE_S:
                os.unlink(path)
                removed += 1
        except FileNotFoundError:
            pass
    return removed


def drop_privileges():
    """As root, become OWNER (who owns CACHE_DIR) for everything after the
    database query."""
    if os.geteuid() != 0:
        return
    pw = pwd.getpwnam(OWNER)          # KeyError: refuse to work as root
    os.setgroups([])
    os.setgid(pw.pw_gid)
    os.setuid(pw.pw_uid)
    os.environ['HOME'] = pw.pw_dir


def main():
    # taken before the database scan and held (open fd) after dropping
    # privileges; /run is root's, not kamailio's
    fd = os.open(LOCK_PATH, os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return 0
        try:
            urls = recent_urls()
        except (RuntimeError, subprocess.TimeoutExpired, OSError) as ex:
            _warn(str(ex))
            return 1
        try:
            drop_privileges()
        except (KeyError, OSError) as ex:
            _warn(f'cannot switch to user {OWNER}: {ex!r}')
            return 1
        if not os.path.isdir(CACHE_DIR):
            _warn(f'{CACHE_DIR} does not exist')
            return 1
        stats = refresh(urls)
        stats['pruned'] = prune()
    if stats['written'] or stats['failed'] or stats['pruned']:
        _warn(' '.join(f'{k}={v}' for k, v in stats.items()))
    return 0


if __name__ == '__main__':
    sys.exit(main())
