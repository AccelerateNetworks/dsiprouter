"""scripts/health_watch.py: per-check state, mail after N failing runs and on
recovery, transitions recorded, values escaped."""
import importlib.util
import os
import tempfile
import unittest

from _helpers import REPO

spec = importlib.util.spec_from_file_location('health_watch', os.path.join(REPO, 'scripts', 'health_watch.py'))
H = importlib.util.module_from_spec(spec)
spec.loader.exec_module(H)


class Step(unittest.TestCase):
    def run_seq(self, seq, threshold=3):
        state, mails, rows = {}, [], []
        for i, ok in enumerate(seq):
            alerts, trans = H.step(state, {'replication': (ok, f'run {i}')}, 1000 + i, threshold)
            mails.append([(n, o) for n, o, _ in alerts])
            rows.append([(n, o, a) for n, o, _, a in trans])
        return state, mails, rows

    def test_first_run_never_mails(self):
        _, mails, rows = self.run_seq([False])
        self.assertEqual(mails, [[]])
        self.assertEqual(rows, [[('replication', False, False)]])

    def test_mail_after_threshold_then_recovery(self):
        state, mails, rows = self.run_seq([True, False, False, False, False, True, True])
        self.assertEqual(mails, [[], [], [], [('replication', False)], [], [('replication', True)], []])
        self.assertEqual(rows[1], [('replication', False, False)])
        self.assertEqual(rows[3], [('replication', False, True)])
        self.assertEqual(rows[5], [('replication', True, True)])
        self.assertTrue(state['replication']['ok'])

    def test_flap_below_threshold_is_quiet(self):
        _, mails, rows = self.run_seq([True, False, False, True, False, True])
        self.assertEqual(sum(len(m) for m in mails), 0)
        # still recorded: down at 1, up at 3, down at 4, up at 5
        self.assertEqual([r for r in rows if r], [[('replication', True, False)], [('replication', False, False)],
                                                   [('replication', True, False)], [('replication', False, False)],
                                                   [('replication', True, False)]])

    def test_threshold_one_single_row(self):
        _, mails, rows = self.run_seq([True, False], threshold=1)
        self.assertEqual(mails[1], [('replication', False)])
        self.assertEqual(rows[1], [('replication', False, True)])


class Misc(unittest.TestCase):
    def test_state_roundtrip_and_bad_file(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, 'sub', 'state.json')
            self.assertEqual(H.load_state(p), {})
            H.save_state(p, {'a': {'ok': True}})
            self.assertEqual(H.load_state(p), {'a': {'ok': True}})
            with open(p, 'w') as f:
                f.write('[1,')
            self.assertEqual(H.load_state(p), {})

    def test_sql_escapes_detail(self):
        state = {"x": {'ok': False, 'since': 0, 'detail': "it's \\ bad"}}
        sql = H.db_sql('h', state, [('x', False, "it's \\ bad", True)], 0)
        self.assertIn("'it\\'s \\\\ bad'", sql)
        self.assertIn('CREATE TABLE IF NOT EXISTS dsip_host_health_event', sql)

    def test_parses_checker_lines(self):
        self.assertEqual(H.LINE_RE.match('FAIL replication: lcr: SQL thread stopped').group(2), 'replication')
        self.assertEqual(H.LINE_RE.match('OK   gui: HTTP 200 in 9ms').group(1), 'OK  ')


if __name__ == '__main__':
    unittest.main()
