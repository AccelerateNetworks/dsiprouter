"""STIR/SHAKEN verification on Kamailio: libjwt 1.x for libstirshaken, the
module's certificate cache and trust anchors, tls_threads_mode, and
scripts/stirshaken_cert_cache.py."""
import glob
import http.client
import importlib.util
import os
import shutil
import socket
import subprocess
import tempfile
import time
import unittest

from _helpers import REPO, KAMCFG

SCRIPT = os.path.join(REPO, 'scripts', 'stirshaken_cert_cache.py')

# self-signed, valid 2020-01-01 to 2020-01-02 only (openssl 3.0 cannot make one)
EXPIRED_PEM = b"""-----BEGIN CERTIFICATE-----
MIIBgzCCASmgAwIBAgIUR3S3w1HoFBT7leTEf0nnz3YDm20wCgYIKoZIzj0EAwIw
FzEVMBMGA1UEAwwMZXhwaXJlZC10ZXN0MB4XDTIwMDEwMTAwMDAwMFoXDTIwMDEw
MjAwMDAwMFowFzEVMBMGA1UEAwwMZXhwaXJlZC10ZXN0MFkwEwYHKoZIzj0CAQYI
KoZIzj0DAQcDQgAEacmRDzz0BTiwTUMHHJ6Duw/9WUdEoXRT1kC2ed0OaLI/r67X
uhDsKyUceaVuMP2iS3SWEJn4t1w7W3RITQ+TL6NTMFEwHQYDVR0OBBYEFHmR0hlN
P4/SGR6Fa7cN3x4nBy12MB8GA1UdIwQYMBaAFHmR0hlNP4/SGR6Fa7cN3x4nBy12
MA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDSAAwRQIhAPo6brrMGy6qbEpQ
izVy/IPhH3G6q58Ch/J8wT/4a+9TAiAQqWkDGbepE9i5ehmvRH7Se3M5QnxV9PpQ
0of0VI7VlQ==
-----END CERTIFICATE-----
"""


def load_script():
    spec = importlib.util.spec_from_file_location('stirshaken_cert_cache', SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def read(path):
    with open(path) as fh:
        return fh.read()


def active_lines(cfg, define):
    """Uncommented lines inside every #!ifdef <define> block, nested blocks included."""
    out, depth, inside = [], 0, False
    for line in cfg.splitlines():
        s = line.strip()
        if not inside:
            if s == f'#!ifdef {define}':
                inside, depth = True, 1
            continue
        if s.startswith(('#!ifdef', '#!ifndef')):
            depth += 1
        elif s == '#!endif':
            depth -= 1
            if depth == 0:
                inside = False
                continue
        if s and not s.startswith('#'):
            out.append(s)
    return out


class Config(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.cfg = read(KAMCFG)

    def test_tls_threads_mode_before_tls_module(self):
        self.assertIn('tls_threads_mode = 2', active_lines(self.cfg, 'WITH_TLS'))
        self.assertLess(self.cfg.index('\ntls_threads_mode = 2'), self.cfg.index('loadmodule "tls.so"'))
        # Kamailio <= 5.7 has no such core parameter
        self.assertIn("s~^(tls_threads_mode *=)~#\\1~", read(os.path.join(REPO, 'dsiprouter.sh')))

    def test_stirshaken_cache_and_trust_anchors(self):
        params = [l for l in active_lines(self.cfg, 'WITH_STIRSHAKEN') if l.startswith('modparam("stirshaken"')]
        for p in ('"vs_cache_certificates", 1)', '"vs_cache_dir", "/var/cache/kamailio/stirshaken")',
                  '"vs_ca_dir", "/etc/dsiprouter/certs/sti-ca")', '"vs_cache_expire_s", 86400)',
                  '"vs_connect_timeout_s", 3)'):
            self.assertIn(f'modparam("stirshaken", {p}', params)
        # the cron script refreshes at half the module's expiry
        self.assertEqual(load_script().EXPIRE_S, 86400)

    def test_dirs_made_on_every_permissions_pass(self):
        sh = read(os.path.join(REPO, 'dsiprouter.sh'))
        perms = sh[sh.index('setKamailioPerms() {'):]
        perms = perms[:perms.index('\n    }\n')]
        self.assertIn('mkdir -p /var/cache/kamailio/stirshaken ${DSIP_CERTS_DIR}/sti-ca', perms)
        self.assertIn('chown kamailio:kamailio /var/cache/kamailio/stirshaken', perms)
        self.assertIn('chmod 0750 ${DSIP_CERTS_DIR}/sti-ca', perms)


class Installers(unittest.TestCase):

    def test_libjwt_1x_everywhere(self):
        scripts = glob.glob(os.path.join(REPO, 'kamailio', '*', '*.sh'))
        # scripts that build libjwt from source (the RHEL/Amazon ones use the distro's 1.x)
        pinned = [s for s in scripts
                  if any('libjwt.git' in l and not l.lstrip().startswith('#') for l in read(s).splitlines())]
        self.assertGreaterEqual(len(pinned), 7)
        for s in pinned:
            body = read(s)
            name = os.path.relpath(s, REPO)
            self.assertNotIn('devopsec/libjwt', body, name)
            self.assertIn("local LIBJWT_VER='v1.18.4'", body, name)
            self.assertIn('https://github.com/benmcollins/libjwt.git', body, name)
            self.assertIn('make uninstall; ) &>/dev/null || true', body, name)
            # stale 2.x files are removed before the install, and ldconfig runs right after it
            blk = body[body.index('benmcollins/libjwt.git'):]
            blk = blk[:blk.index("Failed to compile and install libjwt")]
            self.assertLess(blk.index('rm -f /usr/lib/libjwt.so /usr/lib/libjwt.so.2*'),
                            blk.index('make -j $NPROC install &&'), name)
            self.assertRegex(blk, r'make -j \$NPROC install &&\n\s*ldconfig\n', name)
            subprocess.run(['bash', '-n', s], check=True)


class CacheName(unittest.TestCase):
    # values from hash_to_long() in kamailio's stirshaken_mod.c, compiled with gcc on x86_64
    def test_matches_module(self):
        m = load_script()
        self.assertEqual(m.cache_name('https://cr-partner.ccid.neustar.biz/ccid/authn/v2/certs/305.1097.pem'),
                         '17263795537315674144.pem')
        # non-ASCII bytes go through C's signed char
        self.assertEqual(m.cache_name('https://cert2.sticr.att.net:8443/x/é.pem'),
                         '11411483804702292782.pem')


def fake_resolver(*addrs):
    def resolve(host, port, proto=0):
        return [(socket.AF_INET6 if ':' in a else socket.AF_INET, socket.SOCK_STREAM, proto, '', (a, port))
                for a in addrs]
    return resolve


class CheckUrl(unittest.TestCase):

    def setUp(self):
        self.m = load_script()
        self.pub = fake_resolver('8.8.8.8')

    def refused(self, url, resolve=None):
        with self.assertRaises(self.m.Refused) as cm:
            self.m.check_url(url, resolve or self.pub)
        return str(cm.exception)

    def test_public_https_pins_checked_address(self):
        self.assertEqual(self.m.check_url('https://cr.example.com/a/c.pem?v=1', self.pub),
                         ('cr.example.com', 443, '/a/c.pem?v=1', ['8.8.8.8']))
        self.assertEqual(self.m.check_url('https://cr.example.com:8443/c.pem', self.pub)[1], 8443)

    def test_scheme_port_credentials_characters(self):
        self.assertEqual(self.refused('http://cr.example.com/c.pem'), 'not https')
        self.assertEqual(self.refused('https://cr.example.com:5000/c.pem'), 'port 5000')
        self.assertEqual(self.refused('https://cr.example.com:0/c.pem'), 'port 0')
        self.assertEqual(self.refused('https://u:p@cr.example.com/c.pem'), 'credentials in url')
        self.assertEqual(self.refused('https://cr.example.com/c .pem'), 'control or space character')
        self.assertEqual(self.refused('https://cr.example.com/c\r\nX: y'), 'control or space character')

    def test_non_public_addresses(self):
        for a in ('127.0.0.1', '10.1.2.3', '192.168.0.1', '169.254.169.254', '100.64.0.1', '224.0.0.1',
                  '0.0.0.0', '::1', 'fe80::1', 'ff02::1', '::ffff:127.0.0.1', '64:ff9b::7f00:1', 'fd00::1'):
            self.assertIn('non-public', self.refused('https://cr.example.com/c.pem', fake_resolver(a)), a)
        # one bad address among good ones is enough to refuse
        self.assertIn('non-public', self.refused('https://cr.example.com/c.pem', fake_resolver('8.8.8.8', '10.0.0.1')))

    def test_unresolvable(self):
        def fail(*a, **k):
            raise socket.gaierror('nope')
        self.assertEqual(self.refused('https://cr.example.com/c.pem', fail), 'does not resolve')


class FakeConn:
    """Stands in for _PinnedHTTPSConnection and its response: records where it
    was told to connect, and like http.client closes the socket once the last
    body byte of a "Connection: close" response is read."""
    status, chunks, made = 200, [], []

    def __init__(self, host, port, addrs, timeout=None, context=None):
        FakeConn.made.append((host, port, addrs))
        self.tls_sock = self
        self.closed = False

    def settimeout(self, t):
        if self.closed:
            raise OSError(9, 'Bad file descriptor')

    def request(self, method, path, headers=None):
        self.path = path

    def getresponse(self):
        return self

    def isclosed(self):
        return self.closed

    def read1(self, n):
        chunk = FakeConn.chunks.pop(0) if FakeConn.chunks else b''
        if not FakeConn.chunks:
            self.closed = True
        return chunk

    def close(self):
        pass


class PinnedConnection(unittest.TestCase):

    def test_tries_each_checked_address_and_closes_on_tls_failure(self):
        m = load_script()
        tried, closed = [], []

        class Sock:
            def close(self):
                closed.append(1)

        def create_connection(addr, timeout):
            tried.append(addr[0])
            if addr[0] == '2001:db8::1':
                raise OSError('unreachable')
            return Sock()

        class Ctx:
            def wrap_socket(self, sock, server_hostname):
                raise OSError('handshake failed')

        orig = m.socket.create_connection
        m.socket.create_connection = create_connection
        try:
            conn = m._PinnedHTTPSConnection('cr.example.com', 443, ['2001:db8::1', '8.8.8.8'], context=Ctx())
            with self.assertRaisesRegex(OSError, 'handshake'):
                conn.connect()
        finally:
            m.socket.create_connection = orig
        self.assertEqual((tried, closed), (['2001:db8::1', '8.8.8.8'], [1]))


class Download(unittest.TestCase):

    def setUp(self):
        self.m = load_script()
        self.m._PinnedHTTPSConnection = FakeConn
        FakeConn.status, FakeConn.made = 200, []

    def test_connects_to_checked_address(self):
        FakeConn.chunks = [b'abc', b'def']
        self.assertEqual(self.m.download('https://cr.example.com/c.pem', fake_resolver('8.8.4.4')), b'abcdef')
        # socket closed after the last chunk: no settimeout on it afterwards
        self.assertEqual(FakeConn.made, [('cr.example.com', 443, ['8.8.4.4'])])

    def test_status_size_and_deadline(self):
        FakeConn.status = 302
        with self.assertRaisesRegex(ValueError, 'HTTP 302'):
            self.m.download('https://cr.example.com/c.pem', fake_resolver('8.8.4.4'))
        FakeConn.status, FakeConn.chunks = 200, [b'x' * 4096] * 20
        with self.assertRaisesRegex(ValueError, 'larger than'):
            self.m.download('https://cr.example.com/c.pem', fake_resolver('8.8.4.4'))
        clock = iter(range(0, 1000, 4))
        FakeConn.chunks = [b'x'] * 10
        with self.assertRaisesRegex(ValueError, 'longer than'):
            self.m.download('https://cr.example.com/c.pem', fake_resolver('8.8.4.4'), now=lambda: next(clock))

    def test_one_bad_server_does_not_stop_the_run(self):
        tmp = tempfile.mkdtemp()
        try:
            self.m.CACHE_DIR = tmp
            calls = []

            def dl(url):
                calls.append(url)
                raise http.client.BadStatusLine('garbage')
            self.m.download = dl
            st = self.m.refresh(['https://a.example.com/1.pem', 'https://b.example.com/2.pem'])
            self.assertEqual((st['failed'], len(calls)), (2, 2))
        finally:
            shutil.rmtree(tmp)


@unittest.skipUnless(shutil.which('openssl'), 'openssl not installed')
class PemAndFiles(unittest.TestCase):

    def setUp(self):
        self.m = load_script()
        self.tmp = tempfile.mkdtemp()
        self.m.CACHE_DIR = self.tmp

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def cert(self):
        key, crt = os.path.join(self.tmp, 'k.pem'), os.path.join(self.tmp, 'c.pem')
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
                        '-nodes', '-keyout', key, '-out', crt, '-subj', '/CN=test', '-days', '30'],
                       check=True, capture_output=True)
        with open(crt, 'rb') as fh:
            data = fh.read()
        os.unlink(key)
        os.unlink(crt)
        return data

    def test_valid_chain_kept_in_order(self):
        leaf, inter = self.cert(), self.cert()
        out = self.m.validate_pem(b'junk\n' + leaf + inter)
        self.assertEqual(out, leaf.strip() + b'\n' + inter.strip() + b'\n')

    def test_rejects_expired_or_garbage(self):
        with self.assertRaisesRegex(ValueError, 'no PEM'):
            self.m.validate_pem(b'<html>not a cert</html>')
        with self.assertRaisesRegex(ValueError, 'expired'):
            self.m.validate_pem(EXPIRED_PEM)
        # an expired chain certificate is for the path check to judge, not a reason to drop the leaf
        self.assertTrue(self.m.validate_pem(self.cert() + EXPIRED_PEM))

    def test_fresh_file_not_refetched(self):
        url = 'https://cr.example.com/c.pem'
        with open(os.path.join(self.tmp, self.m.cache_name(url)), 'wb') as fh:
            fh.write(b'x')
        self.m.download = lambda u: self.fail('fresh file was re-downloaded')
        self.assertEqual(self.m.refresh([url])['fresh'], 1)

    def test_prune(self):
        old = time.time() - self.m.PRUNE_AGE_S - 60
        for name in ('1.pem', '.tmp-abc.pem', 'keep.pem'):
            with open(os.path.join(self.tmp, name), 'wb') as fh:
                fh.write(b'x')
        os.mkdir(os.path.join(self.tmp, 'dir.pem'))
        for name in ('1.pem', '.tmp-abc.pem', 'dir.pem'):
            os.utime(os.path.join(self.tmp, name), (old, old))
        self.assertEqual(self.m.prune(), 1)          # temp files are not counted as certificates
        self.assertEqual(sorted(os.listdir(self.tmp)), ['dir.pem', 'keep.pem'])

    def test_write_is_atomic_and_private(self):
        path = os.path.join(self.tmp, 'a.pem')
        self.m.write_atomic(path, b'data')
        with open(path, 'rb') as fh:
            self.assertEqual(fh.read(), b'data')
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o640)
        self.assertEqual([n for n in os.listdir(self.tmp) if n.startswith('.tmp-')], [])

    def test_lock_does_not_follow_symlinks(self):
        target = os.path.join(self.tmp, 'victim')
        with open(target, 'w') as fh:
            fh.write('keep')
        self.m.LOCK_PATH = os.path.join(self.tmp, 'lock')
        os.symlink(target, self.m.LOCK_PATH)
        self.m.recent_urls = lambda: []
        self.m.drop_privileges = lambda: None
        with self.assertRaises(OSError):
            self.m.main()
        with open(target) as fh:
            self.assertEqual(fh.read(), 'keep')


if __name__ == '__main__':
    unittest.main()
