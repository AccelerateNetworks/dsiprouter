"""STIR/SHAKEN verification on Kamailio: libjwt 1.x for libstirshaken, the
module's certificate cache and trust anchors, tls_threads_mode, and
scripts/stirshaken_cert_cache.py."""
import glob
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


def load_script():
    spec = importlib.util.spec_from_file_location('stirshaken_cert_cache', SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def read(path):
    with open(path) as fh:
        return fh.read()


def block(cfg, define):
    """Text of every #!ifdef <define> ... #!endif block (no nesting needed here)."""
    out, lines, i = [], cfg.splitlines(), 0
    while i < len(lines):
        if lines[i].strip() == f'#!ifdef {define}':
            j = i + 1
            while lines[j].strip() != '#!endif':
                j += 1
            out.append('\n'.join(lines[i + 1:j]))
            i = j
        i += 1
    return out


class Config(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.cfg = read(KAMCFG)

    def test_tls_threads_mode(self):
        self.assertTrue(any('tls_threads_mode = 2' in b for b in block(self.cfg, 'WITH_TLS')))

    def test_stirshaken_cache_and_trust_anchors(self):
        params = '\n'.join(b for b in block(self.cfg, 'WITH_STIRSHAKEN') if 'modparam("stirshaken"' in b)
        for p in ('"vs_cache_certificates", 1', '"vs_cache_dir", "/var/cache/kamailio/stirshaken"',
                  '"vs_ca_dir", "/etc/dsiprouter/certs/sti-ca"', '"vs_cache_expire_s", 86400'):
            self.assertIn(p, params)
        # the cron script refreshes at half the module's expiry
        self.assertEqual(load_script().EXPIRE_S, 86400)

    def test_installer_creates_module_dirs(self):
        sh = read(os.path.join(REPO, 'dsiprouter.sh'))
        self.assertIn('mkdir -p /var/cache/kamailio/stirshaken ${DSIP_CERTS_DIR}/sti-ca', sh)
        self.assertIn('chown kamailio:kamailio /var/cache/kamailio/stirshaken', sh)


class Installers(unittest.TestCase):

    def test_libjwt_1x_everywhere(self):
        scripts = glob.glob(os.path.join(REPO, 'kamailio', '*', '*.sh'))
        # scripts that build libjwt from source (the RHEL ones use the distro's 1.x)
        pinned = [s for s in scripts
                  if any('libjwt.git' in l and not l.lstrip().startswith('#') for l in read(s).splitlines())]
        self.assertGreaterEqual(len(pinned), 7)
        for s in pinned:
            body = read(s)
            name = os.path.relpath(s, REPO)
            self.assertNotIn('devopsec/libjwt', body, name)
            self.assertIn("local LIBJWT_VER='v1.18.4'", body, name)
            self.assertIn('https://github.com/benmcollins/libjwt.git', body, name)
            # an old build is uninstalled before the new one goes in
            self.assertLess(body.index('make uninstall; ) &>/dev/null'),
                            body.index('benmcollins/libjwt.git'), name)
            subprocess.run(['bash', '-n', s], check=True)


class CacheName(unittest.TestCase):
    # values from hash_to_long() in kamailio's stirshaken_mod.c, compiled with gcc
    def test_matches_module(self):
        m = load_script()
        self.assertEqual(m.cache_name('https://cr-partner.ccid.neustar.biz/ccid/authn/v2/certs/305.1097.pem'),
                         '17263795537315674144.pem')
        # non-ASCII bytes go through C's signed char
        self.assertEqual(m.cache_name('https://cert2.sticr.att.net:8443/x/é.pem'),
                         '11411483804702292782.pem')


def fake_resolver(addr):
    def resolve(host, port, proto=0):
        return [(socket.AF_INET, socket.SOCK_STREAM, proto, '', (addr, port))]
    return resolve


class UrlAllowed(unittest.TestCase):

    def setUp(self):
        self.m = load_script()

    def test_public_https(self):
        pub = fake_resolver('8.8.8.8')
        self.assertIsNone(self.m.url_allowed('https://cr.example.com/c.pem', pub))
        self.assertIsNone(self.m.url_allowed('https://cr.example.com:8443/c.pem', pub))

    def test_rejected(self):
        pub = fake_resolver('8.8.8.8')
        self.assertEqual(self.m.url_allowed('http://cr.example.com/c.pem', pub), 'not https')
        self.assertEqual(self.m.url_allowed('https://cr.example.com:5000/c.pem', pub), 'port 5000')
        self.assertEqual(self.m.url_allowed('https://u:p@cr.example.com/c.pem', pub), 'credentials in url')
        for a in ('127.0.0.1', '10.1.2.3', '192.168.0.1', '169.254.169.254', '100.64.0.1'):
            self.assertIn('non-public', self.m.url_allowed('https://cr.example.com/c.pem', fake_resolver(a)))

    def test_unresolvable(self):
        def fail(*a, **k):
            raise socket.gaierror('nope')
        self.assertEqual(self.m.url_allowed('https://cr.example.com/c.pem', fail), 'does not resolve')


@unittest.skipUnless(shutil.which('openssl'), 'openssl not installed')
class PemAndFiles(unittest.TestCase):

    def setUp(self):
        self.m = load_script()
        self.tmp = tempfile.mkdtemp()
        self.m.CACHE_DIR = self.tmp

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def cert(self, days):
        key, crt = os.path.join(self.tmp, 'k.pem'), os.path.join(self.tmp, 'c.pem')
        args = ['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
                '-nodes', '-keyout', key, '-out', crt, '-subj', '/CN=test']
        if days < 0:
            # an already-expired certificate: not-after in the past
            args += ['-not_before', '20200101000000Z', '-not_after', '20200102000000Z']
        else:
            args += ['-days', str(days)]
        p = subprocess.run(args, capture_output=True)
        if p.returncode != 0:
            self.skipTest('openssl too old for -not_after')
        data = open(crt, 'rb').read()
        os.unlink(key)
        os.unlink(crt)
        return data

    def test_valid_chain_kept_in_order(self):
        leaf, inter = self.cert(30), self.cert(30)
        out = self.m.validate_pem(b'junk\n' + leaf + inter)
        self.assertEqual(out, leaf.strip() + b'\n' + inter.strip() + b'\n')

    def test_rejects_expired_or_garbage(self):
        with self.assertRaises(ValueError):
            self.m.validate_pem(b'<html>not a cert</html>')
        with self.assertRaises(ValueError):
            self.m.validate_pem(self.cert(-1))

    def test_fresh_file_not_refetched_and_old_pruned(self):
        url = 'https://cr.example.com/c.pem'
        path = os.path.join(self.tmp, self.m.cache_name(url))
        open(path, 'wb').write(b'x')
        self.m.download = lambda u: self.fail('fresh file was re-downloaded')
        self.assertEqual(self.m.refresh([url])['fresh'], 1)
        old = time.time() - self.m.PRUNE_AGE_S - 60
        os.utime(path, (old, old))
        self.assertEqual(self.m.prune(), 1)
        self.assertFalse(os.path.exists(path))

    def test_write_is_atomic_and_private(self):
        path = os.path.join(self.tmp, 'a.pem')
        self.m.write_atomic(path, b'data', -1, -1)
        self.assertEqual(open(path, 'rb').read(), b'data')
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o640)
        self.assertEqual([n for n in os.listdir(self.tmp) if n.startswith('.tmp-')], [])


if __name__ == '__main__':
    unittest.main()
