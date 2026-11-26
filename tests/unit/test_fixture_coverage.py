"""The synthetic fixtures must cover every shape seen in live traffic, and
stay fictional."""
import base64
import glob
import json
import os
import re
import unittest

from fixtures import synth

with open(sorted(glob.glob(os.path.join(
        os.path.dirname(__file__), 'fixtures', 'live_profile_*.json')))[-1]) as _f:
    PROFILE = json.load(_f)


class Coverage(unittest.TestCase):

    def test_caller_formats(self):
        seen = set(PROFILE['lcr']['src_user']) | set(PROFILE['sbc']['shaken_log']['orig_tn'])
        seen |= {k for k in PROFILE['sbc']['src_user'] if k != 'other'}
        self.assertEqual(seen - set(synth.CALLER_FORMATS), set())

    def test_callid_kinds(self):
        seen = set(PROFILE['lcr']['callid']) | set(PROFILE['sbc']['callid'])
        self.assertEqual(seen - set(synth.CALLID_KINDS), set())

    def test_identity_shape_matches_live(self):
        shape = PROFILE['sbc']['identity_header']
        for attest in PROFILE['sbc']['shaken_log']['attest']:
            for mod in map(int, shape['payload_len_mod_4']):
                h = synth.identity_header(attest=attest, payload_len_mod_4=mod)
                jwt, *params = h.split(';')
                segs = jwt.split('.')
                with self.subTest(attest=attest, mod=mod):
                    self.assertEqual(len(segs), 3)
                    self.assertNotIn('=', jwt)
                    self.assertEqual(len(segs[1]) % 4, mod)
                    self.assertEqual(','.join(sorted(p.split('=')[0] for p in params)), 'alg,info,ppt')
                    pad = '=' * (-len(segs[1]) % 4)
                    self.assertEqual(json.loads(base64.urlsafe_b64decode(segs[1] + pad))['attest'], attest)


class Fictional(unittest.TestCase):

    def test_numbers_are_fictional(self):
        for fmt, make in synth.CALLER_FORMATS.items():
            n = make(3)
            with self.subTest(fmt=fmt):
                if fmt.startswith('intl'):
                    self.assertTrue(n.startswith('44207946'))
                elif fmt != 'anonymous':
                    self.assertIn('55501', n)

    def test_hosts_are_examples(self):
        with open(synth.__file__) as f:
            text = f.read()
        hosts = set(re.findall(r'(?:@|://)([A-Za-z0-9.-]+\.[A-Za-z]{2,})', text))
        self.assertTrue(hosts)
        self.assertEqual({h for h in hosts if not h.endswith(('example.net', '.example'))}, set())


if __name__ == '__main__':
    unittest.main()
