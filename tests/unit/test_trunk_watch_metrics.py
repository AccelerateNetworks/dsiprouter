"""scripts/trunk_watch_metrics.py: TRUNKWATCH log lines as Prometheus counters."""
import importlib.util
import os
import tempfile
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
spec = importlib.util.spec_from_file_location('twm', os.path.join(REPO, 'scripts', 'trunk_watch_metrics.py'))
twm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(twm)
L = '[TRUNK_WATCH] <id> TRUNKWATCH {"kind":"%s","trunk":"%s","src_ip":"192.0.2.1","action":"log"}'


class Metrics(unittest.TestCase):
    def test_counts_accumulate_across_runs(self):
        totals = {}
        self.assertEqual(twm.count([L % ('international', '13'), L % ('international', '13'), 'noise'], totals), 2)
        self.assertEqual(twm.count([L % ('calls_per_minute', '28')], totals), 1)
        self.assertEqual(totals, {('international', '13'): 2, ('calls_per_minute', '28'): 1})
        text = twm.render(totals, 1700000000)
        self.assertIn('trunk_watch_breaches_total{kind="international",trunk="13"} 2', text)
        self.assertIn('trunk_watch_breaches_total{kind="calls_per_minute",trunk="28"} 1', text)
        self.assertIn('trunk_watch_last_run_timestamp_seconds 1700000000', text)

    def test_only_known_kinds_and_safe_trunk_labels(self):
        totals = {}
        bad = [L % ('made_up', '13'), L % ('premium', 'a"b'), L % ('premium', 'x' * 60), 'TRUNKWATCH {not json}']
        self.assertEqual(twm.count(bad, totals), 0)
        self.assertEqual(totals, {})

    def test_state_round_trip_and_file_modes(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, 'totals.json')
            twm.write_atomic(p, twm.json.dumps({'premium|13': 4}), 0o600)
            self.assertEqual(twm.load(p), {('premium', '13'): 4})
            self.assertEqual(os.stat(p).st_mode & 0o777, 0o600)
            self.assertEqual(twm.load(os.path.join(d, 'missing')), {})


if __name__ == '__main__':
    unittest.main()
