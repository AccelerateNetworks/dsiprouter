"""Outbound caller-ID sanitization: scripts/outbound_cid.py verdicts and the
route[OUTBOUND_CID_CHECK] wiring in kamailio.cfg. Numbers are placeholders."""
import importlib.util
import os
import re
import tempfile
import unittest

from _helpers import KAMCFG, REPO, extract_route


def load(name):
    spec = importlib.util.spec_from_file_location(name, os.path.join(REPO, 'scripts', name + '.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


O = load('outbound_cid')
with open(KAMCFG) as f:
    CFG = f.read()

# NANPA-style map: 206 has exchange 555 and 200 assigned, 253 not; 604 is a
# Canadian area code (no exchange data)
M206 = ['0'] * 800
M206[555 - 200] = '1'
M206[200 - 200] = '1'
NANP = {'000': '-', '206': ''.join(M206), '604': '-', '800': '-'}
CNAC = {('604', '200'): 'in service', ('604', '201'): 'available', '_npas': {'604'}}


def tn(npa, nxx, line='0100'):
    # synthetic numbers built from parts: area code, exchange, line
    return npa + nxx + line


class Normalize(unittest.TestCase):
    def test_forms(self):
        self.assertEqual(O.normalize('+12065550100'), ('12065550100', 'nanp'))
        self.assertEqual(O.normalize('2065550100'), ('12065550100', 'nanp'))
        self.assertEqual(O.normalize('12065550100'), ('12065550100', 'nanp'))
        self.assertEqual(O.normalize('0000000000'), ('10000000000', 'nanp'))
        self.assertEqual(O.normalize('3365232'), ('3365232', 'short'))
        self.assertEqual(O.normalize('101'), ('101', 'short'))
        self.assertEqual(O.normalize('+120655'), ('120655', 'short'))
        self.assertEqual(O.normalize('+442071234567'), ('442071234567', 'intl'))
        self.assertEqual(O.normalize('442071234567'), ('442071234567', 'intl'))
        self.assertEqual(O.normalize('anonymous'), ('', 'none'))
        # + and a country code other than 1 is international whatever its length
        self.assertEqual(O.normalize('+' + tn('656', '200')), (tn('656', '200'), 'intl'))


class Verdicts(unittest.TestCase):
    def j(self, raw, lookup=None):
        key, kind = O.normalize(raw)
        return O.judge(key, kind, NANP, CNAC, lookup)

    def test_format(self):
        self.assertEqual(self.j('3365232')[:2], ('invalid', 'length'))
        self.assertEqual(self.j('0000000000')[0], 'invalid')
        self.assertEqual(self.j(tn('206', '911'))[:2], ('invalid', 'N11'))
        self.assertEqual(self.j(tn('900', '200'))[:2], ('invalid', 'premium'))
        self.assertEqual(self.j(tn('206', '976'))[:2], ('invalid', 'premium'))
        # a 976 exchange in a toll-free area code is an ordinary toll-free number
        for npa in ('800', '822', '833', '844', '855', '866', '877', '880', '888', '889'):
            self.assertEqual(O.format_reason('1' + tn(npa, '976'), 'nanp', {}), '', npa)
        self.assertEqual(self.j('2065550123')[:2], ('invalid', '555 fictional or directory'))
        self.assertEqual(self.j(tn('206', '555', '1212'))[:2], ('invalid', '555 fictional or directory'))
        self.assertEqual(self.j(tn('253', '200'))[:2], ('invalid', 'area code not in service'))
        self.assertEqual(self.j(tn('206', '253'))[:2], ('invalid', 'exchange not assigned'))

    def test_international_not_judged(self):
        self.assertEqual(self.j('+442071234567')[0], 'intl')

    def test_no_lookup_is_unknown(self):
        self.assertEqual(self.j(tn('206', '200'))[0], 'unknown')
        self.assertEqual(self.j(tn('604', '200'))[0], 'unknown')

    def test_canadian_unassigned_exchange(self):
        self.assertEqual(self.j(tn('604', '201'))[:2], ('invalid', 'exchange not assigned'))

    def test_lookup_active_pooled_working(self):
        for st in ('Active', 'Pooled', 'Working'):
            self.assertEqual(self.j(tn('206', '200'), {'status': st, 'ocn': '1234'})[0], 'valid')

    def test_canadian_not_active_is_unverifiable(self):
        # every Canadian number looks like this in a US portability lookup
        v = self.j(tn('604', '200'), {'status': 'Not active', 'ocn': '1234', 'lata': '888'})
        self.assertEqual(v[0], 'unverifiable')

    def test_not_active_without_record(self):
        # no OCN/LATA and the exchange is not known to be assigned: cannot exist
        self.assertEqual(self.j(tn('604', '200'), {'status': 'Not active'})[0], 'unverifiable')  # CNAC: assigned
        self.assertEqual(self.j('8005550000', {'status': 'Not active'})[:2],
                         ('invalid', 'no routing record for the exchange'))
        self.assertEqual(self.j(tn('206', '200'), {'status': 'Not active'})[0], 'unverifiable')  # NANPA: assigned

    def test_directory_assistance(self):
        v = self.j(tn('206', '200'), {'status': 'Not active', 'ocn': 'MULT', 'rate_center': 'Directory Assistance'})
        self.assertEqual(v[:2], ('invalid', '555 directory'))


class LookupFile(unittest.TestCase):
    def test_csv_export(self):
        text = ('TELEPHONE NUMBER,SPID / RESPORG,STATUS,SERVICE PROVIDER,OCN,REGION,LATA,LATA NAME,STATE,'
                'RATE CENTER,LRN,LAST MODIFIED DATE\n'
                + tn('206', '200') + ',1234,Active,Example/1,123A,WE,674,SEATTLE,WA,Seattle,'
                + tn('206', '555', '0101') + ',1/1/2020 12:00 AM\n')
        with tempfile.NamedTemporaryFile('w', suffix='.csv', delete=False) as f:
            f.write(text)
        try:
            rows = O.read_lookup_file(f.name)
        finally:
            os.unlink(f.name)
        self.assertEqual(rows[0]['tn'], tn('206', '200'))
        self.assertEqual(rows[0]['status'], 'Active')
        self.assertEqual(rows[0]['lata'], '674')
        self.assertEqual(rows[0]['rate_center'], 'Seattle')


class Wiring(unittest.TestCase):
    def test_route_called_before_lnp(self):
        i = CFG.index('route(OUTBOUND_CID_CHECK);')
        self.assertLess(i, CFG.index('route(LCR_LNP_QUERY);'))

    def test_route_rules_match_script(self):
        r = extract_route(CFG, 'OUTBOUND_CID_CHECK')
        for needle in ('"length"', '"N11"', '"premium"', '"555 fictional or directory"',
                       '"area code not in service"', '"exchange not assigned"', 'ocidblk=>', 'ocidallow=>',
                       '$si == "127.0.0.1"', '(911|933)', 'OUTBOUNDCID', 'Reason: SIP;cause=603'):
            self.assertIn(needle, r)

    def test_toll_free_976_is_not_premium_in_either(self):
        r = extract_route(CFG, 'OUTBOUND_CID_CHECK')
        pat = re.search(r'\$var\(oc_nxx\) == "976" && !\(\$var\(oc_npa\) =~ "([^"]+)"\)', r)
        self.assertIsNotNone(pat)
        npas = ['%03d' % n for n in range(200, 1000)]
        self.assertEqual(sorted(n for n in npas if re.search(pat.group(1), n)), sorted(O.TOLLFREE_NPAS))

    def test_opt_in_and_log_only_default(self):
        self.assertIn('#!trydef OUTBOUND_CID_ACTION 1', CFG)
        self.assertIn('#!ifdef WITH_OUTBOUND_CID\n#!trydef WITH_NANP_HTABLE', CFG)


class Ingest(unittest.TestCase):
    def test_outboundcid_line(self):
        I = load('call_decision_ingest')
        line = ('Dec  5 10:00:00 lcr kamailio[1]: WARNING: <script>: OUTBOUNDCID {"callid":"abc@x","tn":"3365232",'
                '"fu":"3365232","reason":"length","action":"603","si":"192.0.2.10","gw":"13","ru":"+12065550100"}')
        row = I.parse_line(line, 2026)
        self.assertEqual((row['kind'], row['orig_tn'], row['action'], row['reply_code'], row['reply_text'],
                          row['dest_kind']), ('ocid', '3365232', '603', 603, 'length', '13'))


if __name__ == '__main__':
    unittest.main()
