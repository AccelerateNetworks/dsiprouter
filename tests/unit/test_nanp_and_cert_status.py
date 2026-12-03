"""Caller-ID existence data (scripts/nanp_refresh.py) and signing-certificate
states (scripts/stirshaken_cert_status.py), plus their Kamailio wiring."""
import datetime
import importlib.util
import io
import os
import unittest
import zipfile

from _helpers import KAMCFG, STIRCFG, REPO, extract_route


def load(name):
    spec = importlib.util.spec_from_file_location(name, os.path.join(REPO, 'scripts', name + '.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


N = load('nanp_refresh')
try:
    C = load('stirshaken_cert_status')
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
except ImportError:          # no cryptography on this machine
    C = None

with open(KAMCFG) as f:
    CFG = f.read()
with open(STIRCFG) as f:
    STIR = f.read()

NPA_CSV = ("File Date,12/03/2026\n"
           "NPA_ID,type_of_code,ASSIGNABLE,EXPLANATION,RESERVED,ASSIGNED,ASSIGNMENT_DT,USE,LOCATION,COUNTRY,IN_SERVICE\n"
           "200,Easily Recognizable Code,Yes,,No,No,,N,,,N\n"
           "206,General Purpose Code,Yes,,No,Yes,,G,WA,US,Y\n"
           "416,General Purpose Code,Yes,,No,Yes,,G,ON,CANADA,Y\n"
           "800,Easily Recognizable Code,Yes,,No,Yes,,N,,,Y\n").encode()


def nxx_zip(lines):
    head = "State\tNPA-NXX\tOCN \tCompany\tRateCenter\tEffectiveDate\tUse\tAssignDate\n"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w') as z:
        z.writestr('CoCodeAssignment_Utilized_AllStates_Public.txt', head + ''.join(lines))
    return buf.getvalue()


class Nanp(unittest.TestCase):
    def rows(self):
        z = nxx_zip(["WA   \t206-200\t1234\t\"X\"\tSEATTLE\t\tAS \t01/01/2000\n",
                     "WA   \t206-555\t    \t\"\"\tNA\t\tUA \t\n",
                     "WA   \t206-999\t1234\t\"X\"\tSEATTLE\t\tAS \t01/01/2000\n"])
        return N.build_rows(N.parse_npas(NPA_CSV), N.parse_nxx(z))

    def test_in_service_area_codes_and_exchange_maps(self):
        rows = self.rows()
        self.assertEqual(sorted(rows), ['206', '416', '800'])        # 200 is not in service
        m = rows['206']
        self.assertEqual(len(m), 800)
        self.assertEqual((m[0], m[555 - 200], m[999 - 200], m[201 - 200]), ('1', '0', '1', '0'))  # UA is not assigned
        self.assertEqual(rows['416'], '-')                            # no exchange data: area code only
        self.assertEqual(rows['800'], '-')

    def test_bad_data_is_refused(self):
        rows = self.rows()
        self.assertTrue(N.problems(rows, {}))                         # far too few area codes
        big = {str(n): '1' * 800 for n in range(200, 700)}
        self.assertEqual(N.problems(big, {}), [])
        shrunk = dict(list(big.items())[:470])
        self.assertTrue(any('fell' in p for p in N.problems(shrunk, big)))
        lost = dict(big, **{str(n): '-' for n in range(200, 210)})
        self.assertTrue(any('lost their exchange data' in p for p in N.problems(lost, big)))


@unittest.skipIf(C is None, 'cryptography not installed')
class CertStatus(unittest.TestCase):
    NOW = datetime.datetime(2026, 12, 3, 12, 0, tzinfo=datetime.timezone.utc)

    def cert(self, org='Example Carrier LLC', days_left=30, serial=0x1A2B):
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, org),
                          x509.NameAttribute(NameOID.COMMON_NAME, 'SHAKEN 123A')])
        end = self.NOW + datetime.timedelta(days=days_left)
        return (x509.CertificateBuilder().subject_name(name)
                .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Test STI-CA')]))
                .public_key(key.public_key()).serial_number(serial)
                .not_valid_before(end - datetime.timedelta(days=90)).not_valid_after(end)
                .sign(key, hashes.SHA256()))

    def judge(self, cert, trusted=True, revoked=(), names=(), spcs=()):
        return C.judge(cert, trusted, set(revoked), set(names), set(spcs), self.NOW)

    def test_states(self):
        c = self.cert()
        self.assertEqual(self.judge(c), 'ok')
        self.assertEqual(self.judge(c, revoked=[('1a2b', '')]), 'bad:revoked')
        self.assertEqual(self.judge(c, revoked=[('1a2b', c.issuer.rfc4514_string())]), 'bad:revoked')
        self.assertEqual(self.judge(c, revoked=[('1a2b', 'CN=Some Other CA')]), 'ok')
        self.assertEqual(self.judge(c, names=[C.norm_name('EXAMPLE CARRIER LLC')]), 'bad:fcc_banned')

    def test_untrusted_is_not_bad(self):
        # Canadian carriers chain to roots that are not on the US list
        self.assertEqual(self.judge(self.cert(), trusted=False), 'untrusted')

    def test_expiry_has_a_day_of_grace(self):
        self.assertEqual(self.judge(self.cert(days_left=-0.5)), 'expiring')
        self.assertEqual(self.judge(self.cert(days_left=-2)), 'bad:expired')

    def test_revoked_ca_is_reported_not_refused(self):
        leaf, ca = self.cert(), self.cert(org='Some CA', serial=0xCA01)
        state = C.judge(leaf, True, {('ca01', ca.issuer.rfc4514_string())}, set(), set(), self.NOW, [ca])
        self.assertEqual(state, 'ca_revoked')
        self.assertFalse(state.startswith('bad:'))

    def test_name_normalisation(self):
        self.assertEqual(C.norm_name('VoIP Innovations, LLC'), C.norm_name('voip innovations'))
        self.assertNotEqual(C.norm_name('Acme Telecom'), C.norm_name('Acme Telecom West'))


class Wiring(unittest.TestCase):
    def test_only_bad_states_block_and_untrusted_never_does(self):
        r = extract_route(STIR, 'STIRSHAKEN_INBOUND')
        i = r.index('$var(cert_state) =~ "^bad:"')
        self.assertIn('sl_reply("437", "Unsupported Credential")', r[i:i + 600])
        self.assertLess(i, r.index('stirshaken_check_identity() == 1'))
        j = r.index('$var(cert_state) == "ok"')
        self.assertIn('sl_reply("438", "Invalid Identity Header")', r[j:j + 600])
        self.assertNotIn('untrusted', r.replace('"untrusted" / "expiring" (not judged)', ''))

    def test_nanp_route(self):
        r = extract_route(STIR, 'DID_REP_NANP')
        self.assertIn('$sht(nanp=>000) != $null', r)               # no data: format checks only
        self.assertIn('$var(ev_spam_exempt) == 0', r)              # verified A skips the exchange check
        self.assertIn('{s.substr,$var(np_idx),1}', r)
        self.assertIn('route(DID_REP_NANP);', extract_route(STIR, 'DID_REP_EVAL'))

    def test_actions_default_to_log_and_are_host_defines(self):
        for d in ('DID_REP_INVALID_ACTION', 'DID_REP_UNALLOC_ACTION', 'STIR_BAD_CERT_ACTION', 'STIR_BAD_SIGNATURE_ACTION'):
            self.assertIn('#!trydef %s 1' % d, CFG)
        for t in ('nanp=>', 'stircert=>'):
            i = CFG.index(t)
            self.assertNotIn('dmqreplicate', CFG[i:CFG.index('\n', i)])


if __name__ == '__main__':
    unittest.main()
