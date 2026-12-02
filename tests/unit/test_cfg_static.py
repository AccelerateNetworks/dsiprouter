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


class UnifiedStructure(unittest.TestCase):
    """One config runs every node in both directions (no host roles)."""

    def test_no_role_switches_left(self):
        self.assertNotIn('WITH_ROLE_', CFG)
        self.assertNotIn('WITH_ROLE_', STIR)

    def test_routes_defined_once(self):
        names = re.findall(r'^route\[([A-Z0-9_]+)\]', CFG, re.M)
        self.assertEqual(sorted({n for n in names if names.count(n) > 1}), [])

    def test_host_values_have_safe_defaults(self):
        i = CFG.index('#!import_file "/etc/dsiprouter/kamailio/kamailio_local.cfg"')
        for name in ('GWG_CARRIERX', 'GWG_AMRWB_GW'):
            # -1 matches no gateway group: a node that does not name it skips the rule
            self.assertIn(f'#!ifndef {name}\n#!substdef "!{name}!-1!g"\n#!endif', CFG)
            self.assertLess(i, CFG.index(f'#!ifndef {name}'))
        for name, default in (('KAM_CHILDREN', '5'), ('KAM_MHOMED', '0'), ('SIPTRACE_ON', '0')):
            self.assertLess(i, CFG.index(f'#!trydef {name} {default}'))
        self.assertIn('#!ifdef WITH_WG_TUNNEL\n#!define WG_TUNNEL_ON 1', CFG)

    def test_direction_reaches_the_dialog(self):
        body = extract_route(CFG, 'SETUP_DIALOG')
        self.assertLess(body.index('dlg_manage();'), body.index('$dlg_var(calltype) = $avp(calltype);'))


class DirectionSplit(unittest.TestCase):
    """Where the former roles differed: inbound (from a carrier) behaves as the
    sbc role did, outbound as the lcr role did."""

    def test_failover_codes_by_direction(self):
        fail = extract_route(CFG, 'MANAGE_FAILURE')
        self.assertIn('($avp(calltype) == "inbound" && (t_check_status("408|5[0-9][0-9]") || !t_any_replied()))', fail)
        self.assertIn('($avp(calltype) != "inbound" && (t_check_status("[0-6][0-9][0-9]") || !t_any_replied()))', fail)
        # lcr's next-carrier re-validation only outbound; sbc's trunk-full skip otherwise
        self.assertLess(fail.index('if ($avp(calltype) != "inbound") {'), fail.index('route(LCR_CHECK_CARRIER_VALID);'))
        self.assertIn('route(TRUNK_SKIP_FULL);', fail)
        disp = re.search(r'failure_route\[DISPATCHER_NEXT\]\s*\{(.*?)\n\}', CFG, re.S).group(1)
        self.assertIn('$avp(calltype) == "inbound" && (t_check_status("408|5[0-9][0-9]")', disp)

    def test_accounting_flags_by_direction(self):
        relay = extract_route(CFG, 'RELAY')
        i = relay.index('setflag(FLT_ACCMISSED);')
        self.assertIn('if ($avp(calltype) == "inbound") {', relay[i - 900:i])
        self.assertIn('setflag(FLT_ACCFAILED);', relay[i:i + 120])
        # the NOT NULL INT acc columns are defaulted on every path
        self.assertLess(relay.index('if ($dlg_var(invite_ts) == $null) {'), i)
        self.assertIn('dst_user=$avp(acc_dst_user)', CFG)

    def test_codec_rules_by_direction(self):
        for route in ('RTPENGINEOFFER', 'RTPENGINEANSWER'):
            body = extract_route(CFG, route)
            carrierx = body.index('$dlg_var(dst_gwgroupid) == "GWG_CARRIERX" && !isbflagset(FLB_SRC_CARRIER)')
            inbound = body.index('else if (($avp(calltype) == "inbound" || $dlg_var(calltype) == "inbound")) {')
            self.assertLess(carrierx, inbound, route)
            self.assertNotIn('== "12"', body)
            self.assertNotIn('== "30"', body)
        self.assertIn('route(AMRWB_BELOW_OPUS);', extract_route(CFG, 'RTPENGINEOFFER'))
        self.assertIn('if (WG_TUNNEL_ON == 1 && is_in_subnet($var(rtpe_dst_host)', extract_route(CFG, 'RTPENGINEOFFER'))

    def test_inbound_only_enrichment(self):
        lnp = extract_route(CFG, 'ENRICH_DNID_LNP')
        self.assertIn('if (!isbflagset(FLB_SRC_CARRIER)) {', lnp)
        # the WireGuard socket route is only called on a node that has the tunnel
        self.assertEqual(CFG.count('route(FORCE_SOCKET_SELECT);'), 1)
        self.assertRegex(CFG, r'#!ifdef WITH_WG_TUNNEL\n(?:\t#[^\n]*\n|\n)*\troute\(FORCE_SOCKET_SELECT\);\n#!endif')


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
