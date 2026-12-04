"""Switching a trunk's outbound calling off: route[TRUNK_OUTBOUND_GATE] and
scripts/trunk_outbound.py."""
import importlib.util
import os
import unittest

from _helpers import KAMCFG, REPO, extract_route

spec = importlib.util.spec_from_file_location('tro', os.path.join(REPO, 'scripts', 'trunk_outbound.py'))
tro = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tro)
CFG = open(KAMCFG).read()


class Gate(unittest.TestCase):
    def test_refuses_before_anything_is_routed_or_counted(self):
        lcr = extract_route(CFG, 'LCR_DO_ROUTING')
        self.assertLess(lcr.index('route(TRUNK_OUTBOUND_GATE);'), lcr.index('route(TRUNK_WATCH);'))
        self.assertLess(lcr.index('route(TRUNK_OUTBOUND_GATE);'), lcr.index('do_routing($avp(carrier_groupid))'))

    def test_403_with_a_call_record_and_only_for_listed_trunks(self):
        g = extract_route(CFG, 'TRUNK_OUTBOUND_GATE')
        self.assertIn('if ($sht(trkoff=>$avp(pending_src_gwgroupid)) == $null) {\n\t\treturn;', g)
        # 403, not 503: a 503 makes the PBX try its next gateway
        self.assertIn('send_reply("403", "Outbound Calling Disabled");\n\texit;', g)
        self.assertNotIn('"503"', g)
        self.assertIn("'403','Outbound Calling Disabled'", g)
        self.assertLess(g.index('INSERT INTO acc'), g.index('send_reply('))
        # the B2BUA's legs are not gated a second time
        self.assertIn('if ($si == "127.0.0.1" || $avp(pending_src_gwgroupid) == $null) {\n\t\treturn;', g)

    def test_table_and_htable_agree(self):
        self.assertIn("\"trkoff=>size=4;autoexpire=0;dbtable=dsip_trunk_outbound_off;cols='gwgroupid,reason';\"", CFG)
        sql = open(os.path.join(REPO, 'kamailio', 'defaults', 'dsip_trunk_outbound_off.sql')).read()
        self.assertIn('CREATE TABLE IF NOT EXISTS `dsip_trunk_outbound_off`', sql)
        for col in ('`gwgroupid`', '`reason`'):
            self.assertIn(col, sql)


class Script(unittest.TestCase):
    def test_trunk_by_id_or_exact_name(self):
        t = {'13': 'pbx-a.example.net', '28': 'partner', '173': 'pbx-b.example.net', '9': ''}
        self.assertEqual(tro.resolve('13', t), '13')
        self.assertEqual(tro.resolve('PBX-B.example.net', t), '173')
        self.assertIsNone(tro.resolve('pbx', t))
        self.assertIsNone(tro.resolve('', t))
        self.assertEqual(tro.trunk_name('name:pbx-a.example.net,type:9,lb:13'), 'pbx-a.example.net')
        self.assertEqual(tro.trunk_name(''), '')

    def test_reason_is_plain_text(self):
        self.assertEqual(tro.clean_reason(['toll', 'fraud', "alert';", 'DROP--']), 'toll fraud alert DROP--')
        self.assertEqual(tro.clean_reason([]), 'off')
        self.assertEqual(len(tro.clean_reason(['x' * 500])), 128)
        self.assertEqual(tro.esc("a'b\\"), "a\\'b\\\\")

    def test_usage_without_arguments(self):
        import io, contextlib
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(tro.main(['x']), 2)
        self.assertIn('trunk_outbound.py off TRUNK', buf.getvalue())


if __name__ == '__main__':
    unittest.main()
