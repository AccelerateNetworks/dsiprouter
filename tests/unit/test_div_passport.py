"""STIR "div" PASSporT for forwarded calls (RFC 8946): the helper that builds
and signs it, and the lcr-only routes in stir-shaken.cfg that decide when to
use it and fall back to the plain re-sign."""
import base64
import importlib.util
import json
import os
import subprocess
import tempfile
import unittest

from _helpers import REPO, STIRCFG, KAMCFG, preprocess_roles, extract_route

HELPER = os.path.join(REPO, 'scripts', 'stir-div-passport.py')


def load_helper():
    spec = importlib.util.spec_from_file_location('stir_div_passport', HELPER)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def b64u_dec(part):
    return base64.urlsafe_b64decode(part + '=' * (-len(part) % 4))


try:
    import cryptography  # noqa: F401
    HAVE_CRYPTO = True
except ImportError:
    HAVE_CRYPTO = False


@unittest.skipUnless(HAVE_CRYPTO, 'python3-cryptography not installed')
class Helper(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        cls.mod = load_helper()
        cls.key = ec.generate_private_key(ec.SECP256R1())
        cls.pem = cls.key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption()).decode()

    def ident(self, **kw):
        a = dict(x5u=' https://certs.example.net/c/abc', orig='12125550100',
                 dest='12125550177', div='12125550122', iat=1700000000)
        a.update(kw)
        return self.mod.make_identity(self.pem, a['x5u'], a['orig'], a['dest'], a['div'], a['iat'])

    def test_claims_and_header(self):
        value = self.ident()
        token, params = value.split(';', 1)
        h, c, sig = token.split('.')
        self.assertEqual(json.loads(b64u_dec(h)), {
            'alg': 'ES256', 'ppt': 'div', 'typ': 'passport',
            'x5u': 'https://certs.example.net/c/abc'})
        self.assertEqual(json.loads(b64u_dec(c)), {
            'dest': {'tn': ['12125550177']}, 'div': {'tn': '12125550122'},
            'iat': 1700000000, 'orig': {'tn': '12125550100'}})
        self.assertEqual(params, 'info=<https://certs.example.net/c/abc>;alg=ES256;ppt="div"')
        self.assertNotIn('opt', json.loads(b64u_dec(c)))

    def test_signature_verifies(self):
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
        h, c, sig = self.ident().split(';')[0].split('.')
        raw = b64u_dec(sig)
        self.assertEqual(len(raw), 64)
        der = encode_dss_signature(int.from_bytes(raw[:32], 'big'), int.from_bytes(raw[32:], 'big'))
        self.key.public_key().verify(der, (h + '.' + c).encode(), ec.ECDSA(hashes.SHA256()))

    def test_rejects_bad_input(self):
        for bad in (dict(orig='+12125550100'), dict(dest="1212'; id"), dict(div=''),
                    dict(x5u='http://certs.example.net/c'), dict(x5u='https://a b'),
                    dict(dest='12125550122')):  # dest unchanged: no div
            with self.assertRaises(ValueError, msg=bad):
                self.ident(**bad)

    def test_cli_failure_prints_nothing(self):
        with tempfile.TemporaryDirectory() as d:
            key = os.path.join(d, 'k.pem')
            with open(key, 'w') as fh:
                fh.write('not a key')
            r = subprocess.run(['python3', '-I', HELPER, key, 'https://certs.example.net/c',
                                '12125550100', '12125550177', '12125550122'],
                               capture_output=True, text=True)
        self.assertEqual(r.returncode, 1)
        self.assertEqual(r.stdout, '')

    def test_cli_ok_with_ec_parameters_block(self):
        with tempfile.TemporaryDirectory() as d:
            key = os.path.join(d, 'k.pem')
            with open(key, 'w') as fh:
                fh.write('-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n-----END EC PARAMETERS-----\n')
                fh.write(self.pem)
            r = subprocess.run(['python3', '-I', HELPER, key, 'https://certs.example.net/c',
                                '12125550100', '12125550177', '12125550122'],
                               capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(r.stdout.strip().endswith('ppt="div"'))


class Cfg(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        with open(STIRCFG) as fh:
            cls.stir = fh.read()
        with open(KAMCFG) as fh:
            cls.kam = fh.read()
        cls.lcr = preprocess_roles(cls.stir, 'LCR')
        cls.sbc = preprocess_roles(cls.stir, 'SBC')

    def test_default_off_and_params(self):
        self.assertIn('stir_shaken.stir_shaken_div_mode = 0 ', self.kam)
        self.assertIn('stir_shaken.stir_shaken_div_require_hdr = 1 ', self.kam)
        self.assertIn('stir_shaken.stir_shaken_div_max_age = 3600 ', self.kam)

    def test_exec_loaded_on_both_roles(self):
        for role in ('LCR', 'SBC'):
            self.assertIn('loadmodule "exec.so"', preprocess_roles(self.kam, role))

    def test_sbc_untouched(self):
        self.assertNotIn('DIV', self.sbc)
        self.assertNotIn('div_', self.sbc)

    def test_outbound_strips_identity_unless_div_candidate(self):
        body = extract_route(self.lcr, 'STIRSHAKEN_OUTBOUND')
        self.assertEqual(body.count('remove_hf("Identity");'), 2)
        self.assertIn('route(STIRSHAKEN_DIV_PREP);', body)
        # first strip is guarded by div_ok, second only after a failed sign
        first = body.index('remove_hf("Identity");')
        self.assertIn('$var(div_ok) != 1', body[first - 80:first])
        second = body.rindex('remove_hf("Identity");')
        self.assertIn('$var(div_done) != 1', body[second - 120:second])
        # mode 1 returns before the fresh shaken signature
        self.assertLess(body.index('route(STIRSHAKEN_DIV_SIGN);'),
                        body.index('stirshaken_add_identity_with_key'))
        self.assertRegex(body, r'div_mode\) == 1\) \{\s*return;')

    def test_prep_fallback_conditions(self):
        body = extract_route(self.lcr, 'STIRSHAKEN_DIV_PREP')
        for needle in ('$hdrc(Identity) != 1', 'stir_shaken_div_require_hdr',
                       '$var(d_orig) != $var(fU)', '$var(d_dest) == $var(dest_tn)',
                       'stir_shaken_div_max_age', '"^[0-9]{7,15}$"'):
            self.assertIn(needle, body)
        # read-only: no header changes in PREP
        for forbidden in ('remove_hf', 'append_hf', 'exec_avp', 'stirshaken_add'):
            self.assertNotIn(forbidden, body)
        self.assertEqual(body.count('$var(div_ok) = 1;'), 1)

    def test_sign_route(self):
        body = extract_route(self.lcr, 'STIRSHAKEN_DIV_SIGN')
        self.assertIn('timeout 2 /usr/local/bin/stir-div-passport', body)
        self.assertIn('stir_shaken_key_path', body)
        self.assertIn('append_hf("Identity: $avp(div_identity)\\r\\n");', body)
        self.assertLess(body.index('strempty($avp(div_identity))'), body.index('append_hf'))


if __name__ == '__main__':
    unittest.main()
