"""Per-call media quality: Kamailio stores rtpengine's RTCP-based MOS, jitter,
loss and round-trip time at media teardown (WITH_CALL_QUALITY), and Enhanced
CDRs shows it."""
import ast
import os
import re
import unittest

from _helpers import KAMCFG, extract_route

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ROUTES = os.path.join(REPO, 'gui', 'modules', 'enhanced_cdr', 'routes.py')
JS = os.path.join(REPO, 'gui', 'static', 'js', 'enhanced_cdrs.js')
CFG = open(KAMCFG).read()


def _load():
    ns = {}
    for node in ast.parse(open(ROUTES).read()).body:
        if isinstance(node, ast.FunctionDef) and node.name == '_call_quality':
            exec(compile(ast.Module([node], []), ROUTES, 'exec'), ns)
        if isinstance(node, ast.Assign) and any(getattr(t, 'id', '') == 'LOW_MOS_X10' for t in node.targets):
            exec(compile(ast.Module([node], []), ROUTES, 'exec'), ns)
    return ns


NS = _load()


class Config(unittest.TestCase):
    def test_rtpengine_fills_the_quality_avps(self):
        for param, avp in (('mos_average_pv', 'rtp_mos'), ('mos_average_jitter_pv', 'rtp_jitter'),
                           ('mos_average_packetloss_pv', 'rtp_loss'), ('mos_average_roundtrip_pv', 'rtp_rtt'),
                           ('mos_average_samples_pv', 'rtp_samples'), ('mos_min_pv', 'rtp_mos_min')):
            self.assertEqual(CFG.count('modparam("rtpengine", "%s", "$avp(%s)")' % (param, avp)), 1)
        self.assertEqual(CFG.count('#!define WITH_CALL_QUALITY'), 1)

    def test_stored_only_after_the_normal_teardown_and_only_when_measured(self):
        r = extract_route(CFG, 'RTPENGINEDELETE')
        normal = r[r.index('\t\trtpengine_delete();'):]
        # the module's MOS is text with one decimal ("4.2"): stored as 42, and only if above 0
        self.assertIn('$var(cq_mos) = $(avp(rtp_mos){s.select,0,.}{s.int}) * 10 + $(avp(rtp_mos){s.select,1,.}{s.int});', normal)
        self.assertIn('if ($var(cq_mos) > 0) {', normal)
        self.assertLess(normal.index('if ($var(cq_mos) > 0) {'), normal.index('INSERT INTO carrier_call_media'))
        self.assertNotRegex(normal, r'\$avp\(rtp_[a-z_]+\) [<>]')      # never compared as numbers while still text
        self.assertIn("INSERT INTO carrier_call_media (call_uuid, mos, mos_min, jitter_ms, loss_pct, rtt_us, mos_samples) "
                      "VALUES ('$(ci{s.escape.common})', ", normal)
        self.assertIn('ON DUPLICATE KEY UPDATE mos=VALUES(mos)', normal)
        # a value left by an earlier delete in the same transaction is not this call's
        self.assertIn('$avp(rtp_mos) = $null;\n#!endif\n\t\trtpengine_delete();', r)
        # the failover delete (a leg that never carried the call) stores nothing
        failover = r[r.index('rtpengine_delete("delete-delay=0");'):r.index('\t\trtpengine_delete();')]
        self.assertNotIn('carrier_call_media', failover)
        # only numbers reach the statement, apart from the escaped Call-ID
        stmt = normal[normal.index('INSERT INTO carrier_call_media'):normal.index('ON DUPLICATE')]
        self.assertEqual(len(re.findall(r'\$\(var\(cq_[a-z]+\)\{s\.int\}\)', stmt)), 6)
        self.assertNotIn('$avp(', stmt)
        self.assertNotIn('$var(', stmt)


class Gui(unittest.TestCase):
    def test_values_as_shown(self):
        q = NS['_call_quality']
        self.assertEqual(q(43, 41, 3, 0, 45400), {'mos': 4.3, 'mos_min': 4.1, 'jitter_ms': 3, 'loss_pct': 0,
                                                  'rtt_ms': 45, 'low': False})
        self.assertTrue(q(35, 20, 40, 9, None)['low'])
        self.assertFalse(q(36, None, None, None, None)['low'])
        self.assertIsNone(q(36, None, None, None, None)['rtt_ms'])
        self.assertEqual(q(None, None, None, None, None), {})
        self.assertEqual(q(0, 0, 0, 0, 0), {})

    def test_columns_flag_and_badge(self):
        src = open(ROUTES).read()
        for col in ('mos ', 'mos_min ', 'jitter_ms ', 'loss_pct ', 'rtt_us ', 'mos_samples '):
            self.assertIn('ADD COLUMN IF NOT EXISTS ' + col, src)
        self.assertIn("quality_flags.add('low_mos')", src)
        js = open(JS).read()
        self.assertEqual(js.count("'low_mos'"), 1)
        self.assertIn("low_mos:           'danger'", js)
        self.assertIn("'>MOS ' + Number(row.mos).toFixed(1)", js.replace('">MOS', "'>MOS"))


if __name__ == '__main__':
    unittest.main()
