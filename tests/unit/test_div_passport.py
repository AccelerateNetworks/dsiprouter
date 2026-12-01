"""STIR "div" PASSporT for forwarded calls (RFC 8946): lcr-only routes in
stir-shaken.cfg, signed in-process by the secsipid module and gated behind
WITH_STIRSHAKEN_DIV (off by default) and a per-carrier gateway list."""
import os
import re
import unittest

from _helpers import STIRCFG, KAMCFG, REPO, preprocess_roles, extract_route


def read(path):
    with open(path) as fh:
        return fh.read()


class DivPassport(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.stir = read(STIRCFG)
        cls.kam = read(KAMCFG)
        cls.lcr = preprocess_roles(cls.stir, 'LCR')
        cls.lcr_kam = preprocess_roles(cls.kam, 'LCR')

    def test_define_off_by_default_and_module_gated(self):
        self.assertIn('\n##!define WITH_STIRSHAKEN_DIV\n', self.kam)
        self.assertNotRegex(self.kam, r'(?m)^#!define WITH_STIRSHAKEN_DIV')
        m = re.search(r'#!ifdef WITH_STIRSHAKEN_DIV\n#!ifdef WITH_ROLE_LCR\nloadmodule "secsipid.so"', self.kam)
        self.assertTrue(m, 'secsipid.so must load only under the define, lcr only')
        self.assertEqual(self.kam.count('loadmodule "secsipid.so"'), 1)

    def test_every_secsipid_use_is_inside_the_define(self):
        depth_ok = True
        stack = []
        for line in self.stir.split('\n'):
            m = re.match(r'#!(ifdef|ifndef|endif)\b\s*(\S*)', line)
            if m:
                if m.group(1) == 'endif':
                    stack.pop()
                else:
                    stack.append(m.group(2))
            if re.search(r'secsipid_|\$secsipid\(', line) and not line.lstrip().startswith('#'):
                depth_ok &= 'WITH_STIRSHAKEN_DIV' in stack
        self.assertTrue(depth_ok)

    def test_no_exec_or_python_helper(self):
        self.assertNotIn('exec_avp("timeout', self.stir)
        self.assertNotIn('stir-div-passport', self.stir)
        self.assertFalse(os.path.exists(os.path.join(REPO, 'scripts', 'stir-div-passport.py')))
        # exec.so stays sbc-only as before
        self.assertNotIn('loadmodule "exec.so"', self.lcr_kam)

    def test_params(self):
        self.assertIn('stir_shaken.stir_shaken_div_gateways = "" ', self.kam)
        self.assertIn('stir_shaken.stir_shaken_div_require_hdr = 1 ', self.kam)
        self.assertIn('stir_shaken.stir_shaken_div_max_age = 60 ', self.kam)
        self.assertNotIn('stir_shaken_div_mode', self.kam + self.stir)

    def test_divorig_htable_lcr_only_under_define(self):
        self.assertIn('divorig=>', self.lcr_kam)
        self.assertNotIn('divorig=>', preprocess_roles(self.kam, 'SBC'))

    def test_orig_dst_ru_saved_for_dest(self):
        self.assertIn('$dlg_var(orig_dst_ru) = $rU;', self.kam)
        self.assertIn('$dlg_var(orig_dst_ru)', extract_route(self.lcr, 'STIRSHAKEN_DIV_PREP'))

    def test_sbc_untouched(self):
        sbc = preprocess_roles(self.stir, 'SBC')
        self.assertNotIn('route[STIRSHAKEN_DIV', sbc)
        self.assertNotIn('STIRSHAKEN_DIV_RECORD', sbc.replace('#!ifdef WITH_ROLE_LCR', ''))

    def test_outbound_strips_identity_unless_div_candidate(self):
        body = extract_route(self.lcr, 'STIRSHAKEN_OUTBOUND')
        self.assertEqual(body.count('remove_hf("Identity");'), 2)
        first = body.index('remove_hf("Identity");')
        self.assertIn('$var(div_ok) != 1', body[first - 80:first])
        self.assertLess(body.index('route(STIRSHAKEN_DIV_PREP);'), first)
        # second strip only after a failed div signature, before fresh shaken
        second = body.rindex('remove_hf("Identity");')
        self.assertGreater(second, body.index('route(STIRSHAKEN_DIV_SIGN);'))
        self.assertLess(second, body.index('stirshaken_add_identity_with_key'))
        # a successful div returns before the fresh shaken signature (no mode 2)
        self.assertRegex(body, r'div_done\) == 1\) \{[^}]*return;')
        self.assertIn('ppt=div', body)
        line = next(l for l in body.split('\n') if '[STIRSHAKEN_SIGN]' in l and 'ppt=div' in l)
        for field in ('token=', 'gw=$rd', 'x5u=', 'ts=$TS', 'dest=', 'div='):
            self.assertIn(field, line)

    def test_prep_gates_and_parsing(self):
        body = extract_route(self.lcr, 'STIRSHAKEN_DIV_PREP')
        # per-gateway gate comes first
        self.assertLess(body.index('stir_shaken_div_gateways'), body.index('$hdrc(Identity)'))
        self.assertIn('$var(d_e) == $rd', body)
        # single Identity, no comma list, 3-part JWT, info param
        self.assertIn('$hdrc(Identity) != 1 || $hdr(Identity) =~ ","', body)
        self.assertIn(r'^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$', body)
        self.assertIn('info=<', body)
        # no dead $null checks on $var, explicit JOSE validation
        self.assertNotRegex(body, r'\$var\([a-z_]+\) == \$null')
        for claim in ('"passport"', '"ES256"', '"shaken"'):
            self.assertIn(claim, body)
        # iat is 10 digits (fits a script int); freshness uses max_age and a future bound
        self.assertIn('^[0-9]{10}$', body)
        self.assertIn('stir_shaken_div_max_age', body)
        # canonical dest comparison and orig == From
        self.assertIn('$var(d_dest_c) == $var(d_new_c)', body)
        self.assertIn('$var(d_orig_c) != $var(d_from_c)', body)
        # provenance and Diversion/History-Info number match
        self.assertIn('$sht(divorig=>', body)
        self.assertIn('{uri.user}', body)
        self.assertEqual(body.count('$var(div_ok) = 1;'), 1)
        for forbidden in ('remove_hf', 'append_hf', 'secsipid_'):
            self.assertNotIn(forbidden, body)

    def test_normalizer_is_nanp_only(self):
        body = extract_route(self.lcr, 'STIRSHAKEN_DIV_NORM')
        self.assertIn('^[2-9][0-9]{9}$', body)
        self.assertIn('"1" + $var(n_c)', body)
        self.assertIn('^1[2-9][0-9]{9}$', body)

    def test_record_runs_only_after_verified_identity(self):
        i = self.lcr.index('stirshaken_check_identity() == 1')
        j = self.lcr.index('route(STIRSHAKEN_DIV_RECORD);')
        self.assertLess(i, j)
        self.assertLess(j - i, 200)
        body = extract_route(self.lcr, 'STIRSHAKEN_DIV_RECORD')
        self.assertIn('$sht(divorig=>', body)
        self.assertIn('{s.md5}', body)

    def test_sign_route(self):
        body = extract_route(self.lcr, 'STIRSHAKEN_DIV_SIGN')
        self.assertIn('secsipid_sign("$var(div_hdr)", "$var(div_pay)", "$ccp(stir_shaken.stir_shaken_key_path)")', body)
        # x5u checked before it goes into JSON, sorted compact claims, iat = now
        self.assertLess(body.index('^https://'), body.index('secsipid_sign'))
        self.assertIn('\\"ppt\\":\\"div\\"', body)
        self.assertRegex(body, r'\\"dest\\".*\\"div\\".*\\"iat\\":" \+ \$TS .*\\"orig\\"')
        self.assertNotIn('opt', body.split('secsipid_sign')[0].split('div_pay')[1])
        # Date header added when missing, Identity appended after a good token
        self.assertIn('$hdrc(Date) == 0', body)
        self.assertLess(body.index('secsipid(val)'), body.index('append_hf("Identity:'))
        self.assertIn('ppt=\\"div\\"', body)
        # failure paths leave div_done at 0 (caller falls back to re-sign)
        self.assertEqual(body.count('$var(div_done) = 1;'), 1)


if __name__ == '__main__':
    unittest.main()
