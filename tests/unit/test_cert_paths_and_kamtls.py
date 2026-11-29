"""Certificate directory guard (util/letsencrypt.py) and kamtls profile
handling (util/kamtls.py). Stdlib only: settings, networking and the ACME
stack are stubbed or skipped.

Before this branch an authenticated DELETE /api/v1/certificates/stirshaken
(or ca, fusionpbx) ran shutil.rmtree() on that directory under the certs
dir, even when no certificate row matched; on lcr that is the STIR/SHAKEN
signing key."""
import importlib.util
import os
import re
import tempfile
import threading
import types
import unittest

from _helpers import GUI, load_functions, stub_module

NETWORKING = os.path.join(GUI, 'util', 'networking.py')
LETSENCRYPT = os.path.join(GUI, 'util', 'letsencrypt.py')
KAMTLS = os.path.join(GUI, 'util', 'kamtls.py')
API_ROUTES = os.path.join(GUI, 'modules', 'api', 'api_routes.py')

_net = load_functions(NETWORKING, ['RFC1123_LABEL_REGEX', 'isValidHostname'], {'re': re})
isValidHostname = _net.isValidHostname


class CertDomainDir(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.certs = os.path.join(self.tmp.name, 'certs')
        for d in ('ca', 'fusionpbx', 'stirshaken', 'example.net'):
            os.makedirs(os.path.join(self.certs, d))
        os.makedirs(os.path.join(self.tmp.name, 'outside'))
        os.symlink(os.path.join(self.tmp.name, 'outside'), os.path.join(self.certs, 'link.example.net'))
        settings = types.SimpleNamespace(DSIP_CERTS_DIR=self.certs)
        self.le = load_functions(LETSENCRYPT, ['RESERVED_CERT_DIRS', 'domainCertDir'],
                                 {'os': os, 'settings': settings, 'isValidHostname': isValidHostname})

    def tearDown(self):
        self.tmp.cleanup()

    def test_normal_domain(self):
        self.assertEqual(self.le.domainCertDir('example.net'),
                         os.path.realpath(os.path.join(self.certs, 'example.net')))

    def test_reserved_dirs_refused(self):
        for name in ('ca', 'fusionpbx', 'stirshaken', 'default', 'StirShaken'):
            with self.assertRaises(ValueError, msg=name):
                self.le.domainCertDir(name)

    def test_traversal_and_junk_refused(self):
        for name in ('../outside', '..', '.', '', 'a/b', '*.example.net', 'x\ny', None):
            with self.assertRaises(ValueError, msg=repr(name)):
                self.le.domainCertDir(name)

    def test_symlink_out_of_certs_dir_refused(self):
        with self.assertRaises(ValueError):
            self.le.domainCertDir('link.example.net')


def _load_kamtls(tlscfg_path, certs_dir):
    stub_module('settings', KAM_TLSCFG_PATH=tlscfg_path, DSIP_CERTS_DIR=certs_dir)
    util = stub_module('util')
    util.__path__ = []
    def hostToIP(host):
        # the real helper raises a bare Exception when a name doesn't resolve
        if host.endswith('example.net'):
            return '192.0.2.10'
        raise Exception('could not resolve ' + host)
    stub_module('util.networking', isValidHostname=isValidHostname, hostToIP=hostToIP)
    spec = importlib.util.spec_from_file_location('kamtls_under_test', KAMTLS)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class CertRoutes(unittest.TestCase):
    """The create and upload routes around the guard above."""

    @classmethod
    def setUpClass(cls):
        with open(API_ROUTES) as f:
            cls.src = f.read()

    def body(self, name):
        start = self.src.index('def ' + name + '(')
        end = self.src.find('\n@api.route', start)
        return self.src[start:end if end >= 0 else len(self.src)]

    def test_create_checks_reserved_names_even_for_the_default_cert(self):
        body = self.body('createCertificate')
        self.assertIn('letsencrypt.domainCertDir(domain)', body)
        self.assertNotIn('if replace_default_cert != True:\n                letsencrypt.domainCertDir', body)

    def test_upload_reads_the_form_flag_as_a_string(self):
        """The form sends "true"/"false": "false" is truthy, so a domain cert
        upload used to skip its TLS profile."""
        body = self.body('uploadCertificates')
        self.assertNotIn('if not replace_default_cert:', body)
        self.assertIn('if replace_default_cert != "true":', body)


class KamTls(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = os.path.join(self.tmp.name, 'tls.cfg')
        with open(self.cfg, 'w') as f:
            f.write('[server:default]\nmethod = TLSv1.2+\n\n[client:default]\nmethod = TLSv1.2+\n')
        self.k = _load_kamtls(self.cfg, os.path.join(self.tmp.name, 'certs'))

    def tearDown(self):
        self.tmp.cleanup()

    def test_normalize_refuses_booleans(self):
        with self.assertRaises(ValueError):
            self.k.normalizeDomainProfile('example.net', '192.0.2.1', True, 1)
        with self.assertRaises(ValueError):
            self.k.normalizeDomainProfile('example.net', '192.0.2.1', 5061, False)

    def test_normalize_refuses_unresolvable_and_injected_values(self):
        bad = [
            ('unresolvable.invalid', '', 5061, 1),
            ('example.net', '192.0.2.1\nmethod = SSLv3', 5061, 1),
            ('example.net', 'fe80::1%eth0', 5061, 1),
            ('example.net', '192.0.2.1', '5061\n[server:x]', 1),
            ('example.net', '192.0.2.1', 70000, 1),
            ('example.net', '192.0.2.1', 5061, 9),
            ('example.net', '192.0.2.1', None, 1),
            ('bad domain', '192.0.2.1', 5061, 1),
            ('example.net', 12345, 5061, 1),
            ('example.net', True, 5061, 1),
        ]
        for args in bad:
            with self.assertRaises(ValueError, msg=repr(args)):
                self.k.normalizeDomainProfile(*args)

    def test_normalize_accepts_good_values(self):
        self.assertEqual(self.k.normalizeDomainProfile('example.net', '', '5061', '1'),
                         ('192.0.2.10', 5061, 1))
        self.assertEqual(self.k.normalizeDomainProfile('example.net', '2001:db8::1', 5061, 0),
                         ('[2001:db8::1]', 5061, 0))

    def test_add_update_delete_round_trip(self):
        self.assertTrue(self.k.addCustomTLSConfig('a.example.net', '192.0.2.1', 5061, 1))
        self.assertTrue(self.k.updateCustomTLSConfig('a.example.net', port=5062))
        conf = self.k.getCustomTLSConfigs('a.example.net')['a.example.net']
        self.assertEqual((conf['ip'], conf['port'], conf['server']['server_name_mode']),
                         ('192.0.2.1', 5062, '1'))
        self.assertTrue(self.k.deleteCustomTLSConfig('a.example.net'))
        self.assertEqual(self.k.getCustomTLSConfigs('a.example.net'), {})
        with open(self.cfg) as f:
            self.assertIn('[server:default]', f.read())

    def test_update_of_missing_domain_does_not_create_it(self):
        self.assertFalse(self.k.updateCustomTLSConfig('gone.example.net', port=5062))
        self.assertEqual(self.k.getCustomTLSConfigs('gone.example.net'), {})

    def test_concurrent_partial_updates_both_land(self):
        """Each update holds one exclusive lock across read-merge-write, so
        an ip change and a port change racing each other both survive."""
        self.assertTrue(self.k.addCustomTLSConfig('b.example.net', '192.0.2.1', 5061, 1))
        for _ in range(20):
            self.k.updateCustomTLSConfig('b.example.net', ip='192.0.2.1', port=5061)
            t1 = threading.Thread(target=self.k.updateCustomTLSConfig, args=('b.example.net',), kwargs={'ip': '192.0.2.2'})
            t2 = threading.Thread(target=self.k.updateCustomTLSConfig, args=('b.example.net',), kwargs={'port': 5063})
            t1.start(); t2.start(); t1.join(); t2.join()
            conf = self.k.getCustomTLSConfigs('b.example.net')['b.example.net']
            self.assertEqual((conf['ip'], conf['port']), ('192.0.2.2', 5063))


if __name__ == '__main__':
    unittest.main()
