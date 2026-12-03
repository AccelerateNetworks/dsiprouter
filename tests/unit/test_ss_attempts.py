"""Per-attempt grouping of a call's STIR/SHAKEN lookups (_ss_attempts in
gui/modules/enhanced_cdr/routes.py). The function is pure, so it is pulled out
of the module source and run on its own (importing the blueprint needs Flask
and a database)."""
import ast
import os
import re
import unittest
from datetime import datetime

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ROUTES = os.path.join(REPO, 'gui', 'modules', 'enhanced_cdr', 'routes.py')


def _load():
    src = open(ROUTES).read()
    tree = ast.parse(src)
    ns = {'re': re}
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == '_ss_attempts':
            exec(compile(ast.Module([node], []), ROUTES, 'exec'), ns)
        if isinstance(node, ast.Assign) and any(getattr(t, 'id', '') == '_FAS_LEG_RE' for t in node.targets):
            exec(compile(ast.Module([node], []), ROUTES, 'exec'), ns)
    return ns


NS = _load()
T = lambda s: datetime.strptime(s, '%H:%M:%S.%f' if '.' in s else '%H:%M:%S').replace(year=2026, month=12, day=3)


class SSAttempts(unittest.TestCase):
    def test_three_carriers_one_leg(self):
        cid = 'call-1'
        branches = [
            ('tokA', '192.0.2.1', '12065550100', T('05:48:12'), cid, 'CarrierA'),
            ('tokB', '192.0.2.2', '12065550100', T('05:48:37'), cid, 'CarrierB'),
            ('tokC', '192.0.2.3', '12065550100', T('05:49:08'), cid, 'CarrierC'),
        ]
        fetches = [
            ('tokA', T('05:48:13.0'), '198.51.100.1', 'ua'),
            ('tokA', T('05:48:13.2'), '198.51.100.1', 'ua'),
            ('tokA', T('05:48:37.5'), '198.51.100.9', ''),
            ('tokC', T('05:49:09.3'), '203.0.113.5', ''),
        ]
        outcomes = [(cid, T('05:49:10'), '200', 'OK', 'CarrierC')]
        a = NS['_ss_attempts'](branches, fetches, outcomes)
        self.assertEqual([x['carrier'] for x in a], ['CarrierA', 'CarrierB', 'CarrierC'])
        self.assertEqual([x['outcome'] for x in a], ['failed', 'failed', 'answered'])
        self.assertEqual(len(a[0]['lookups']), 3)
        # Delay counts from the attempt's own signing, not the first one.
        self.assertAlmostEqual(a[2]['lookups'][0]['delay_sec'], 1.3)
        self.assertEqual(a[1]['lookups'], [])
        self.assertEqual(a[2]['reason'], '200 OK')

    def test_b2bua_redial_legs(self):
        branches = [
            ('tok1', 'gw1', 'tn', T('05:44:01'), 'x-fas1', 'CarrierA'),
            ('tok2', 'gw2', 'tn', T('05:44:09'), 'x-fas2', 'CarrierB'),
        ]
        outcomes = [
            ('x-fas1', T('05:44:05'), '200', 'OK', 'CarrierA'),
            ('x-fas2', T('05:44:11'), '200', 'OK', 'CarrierB'),
        ]
        a = NS['_ss_attempts'](branches, [], outcomes)
        self.assertEqual([x['outcome'] for x in a], ['redialed', 'answered'])
        self.assertEqual([x['call_id'] for x in a], ['x-fas1', 'x-fas2'])

    def test_last_attempt_without_outcome(self):
        a = NS['_ss_attempts']([('t', 'gw', 'tn', T('01:00:00'), 'c', '')], [], [])
        self.assertEqual(a[0]['outcome'], 'unknown')

    def test_failure_reason_from_missed_calls(self):
        branches = [('t1', 'g', 'tn', T('01:00:00'), 'c', 'A'), ('t2', 'g', 'tn', T('01:00:20'), 'c', 'B')]
        outcomes = [('c', T('01:00:19'), '503', 'Service Unavailable', 'A'),
                    ('c', T('01:00:40'), '486', 'Busy Here', 'B')]
        a = NS['_ss_attempts'](branches, [], outcomes)
        self.assertEqual([(x['outcome'], x['reason']) for x in a],
                         [('failed', '503 Service Unavailable'), ('failed', '486 Busy Here')])

    def test_leg_suffix_stripped(self):
        self.assertEqual(NS['_FAS_LEG_RE'].sub('', 'abc-def-fas12'), 'abc-def')
        self.assertEqual(NS['_FAS_LEG_RE'].sub('', 'abc-fast'), 'abc-fast')


if __name__ == '__main__':
    unittest.main()
