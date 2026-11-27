"""Static checks on the combined Kamailio config. No Kamailio needed."""
import os
import re
import unittest

from _helpers import KAMCFG, STIRCFG, preprocess_roles, sql_statements, RAW_PV, extract_route

with open(KAMCFG) as _f:
    CFG = _f.read()
with open(STIRCFG) as _f:
    STIR = _f.read()
ROLES = ('LCR', 'SBC')


class SqlEscaping(unittest.TestCase):
    """Live Call-IDs are UUIDs or token@host and callers +1/1/10-digit, but
    every one of those reaches SQL from the wire, so all must be escaped."""

    def test_every_pv_in_sql_is_escaped(self):
        for role in ROLES:
            text = preprocess_roles(CFG, role)
            raw = []
            for line, sql in sql_statements(text):
                if sql.strip() == '"$var(query)"':
                    continue  # built (and escaped) where it is assigned
                raw += [(line, pv.group(0)) for pv in RAW_PV.finditer(sql)]
            self.assertEqual(raw, [], f'{role}: unescaped PVs in SQL')

    def test_var_query_assignments_are_escaped(self):
        for m in re.finditer(r'\$var\(query\)\s*=\s*"([^"]*)"', CFG):
            self.assertEqual(RAW_PV.findall(m.group(1)), [], m.group(0))


class RoleStructure(unittest.TestCase):

    def test_role_blocks_balanced(self):
        for role in ROLES:
            preprocess_roles(CFG, role)
            preprocess_roles(STIR, role)

    def test_role_selected_before_first_use(self):
        first_use = CFG.index('WITH_ROLE_SBC\n')
        self.assertLess(CFG.index('#!import_file "/etc/dsiprouter/kamailio/kamailio_local.cfg"'),
                        first_use)

    def test_each_role_defines_routes_once(self):
        for role in ROLES:
            names = re.findall(r'^route\[([A-Z0-9_]+)\]', preprocess_roles(CFG, role), re.M)
            dup = sorted({n for n in names if names.count(n) > 1})
            self.assertEqual(dup, [], f'{role}: duplicate routes')

    @unittest.expectedFailure
    def test_roles_mutually_exclusive(self):
        """Known gap (Gemini review): nothing stops both roles being defined."""
        self.assertRegex(CFG, r'#!ifdef WITH_ROLE_SBC\s*\n#!undef WITH_ROLE_LCR')


class DeclinePath(unittest.TestCase):
    """Live until this fix: every carrier 603 reached the caller as 500
    (1-20/day since 2026-11-19). MANAGE_REPLY stores the code with
    pv_printf (a string) and Kamailio 5.8's t_reply() only takes an integer
    PV ("Could not convert PV to int")."""

    def block(self):
        b = extract_route(preprocess_roles(CFG, 'LCR'), 'MANAGE_FAILURE')
        return b[b.index('if (t_check_status("603"))'):]

    def test_603_reply_code_is_integer(self):
        b = self.block()
        self.assertIn('$(dlg_var(decline_rs){s.int})', b)
        self.assertIn('t_reply("$var(decline_code)", "$var(decline_reason)")', b)

    def test_reason_header_goes_on_the_reply(self):
        self.assertIn('append_to_reply("Reason: $dlg_var(decline_reason_hdr)', self.block())

    def test_no_reply_takes_its_code_from_a_raw_pv(self):
        raw = re.findall(r'(?:t_reply|sl_send_reply|send_reply|sl_reply)\("\$(?!var\()[^"]*"', CFG)
        self.assertEqual(raw, [])


class NoRealNumbers(unittest.TestCase):
    """Configs ship to a public fork: only 555-01xx fictional numbers (plus
    upstream's MS Teams example) may appear."""
    NUM = re.compile(r'(?<![\w.$/-])(\+?1)?([2-9]\d{2})([2-9]\d{6})(?!\w)(?!\.\d)')

    def test_configs(self):
        for name, text in (('kamailio.cfg', CFG), ('stir-shaken.cfg', STIR)):
            bad = sorted({m.group(0) for m in self.NUM.finditer(text)
                          if m.group(3)[:4] != '5550' and m.group(2) + m.group(3) not in
                          ('6467687570', '6467687572')})
            self.assertEqual(bad, [], name)


if __name__ == '__main__':
    unittest.main()
