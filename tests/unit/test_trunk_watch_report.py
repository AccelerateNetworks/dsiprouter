"""scripts/trunk_watch_report.py: the weekly summary of TRUNKWATCH log lines."""
import importlib.util
import os
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
spec = importlib.util.spec_from_file_location('twr', os.path.join(REPO, 'scripts', 'trunk_watch_report.py'))
twr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(twr)
LIM = {'mode': '1', 'calls_per_minute': '60', 'calls_per_day': '5000'}


class Report(unittest.TestCase):
    def test_empty_week_says_so(self):
        body = twr.summarize([], 7, LIM)
        self.assertIn('No breaches were logged', body)
        self.assertIn('60 calls a minute, 5000 calls a day', body)

    def test_counts_per_trunk_and_kind_and_hides_full_numbers(self):
        hits = [{'kind': 'international', 'trunk': '13', 'dst': '011442079460000'}] * 3 + \
               [{'kind': 'calls_per_minute', 'trunk': '28', 'limit': 60}]
        body = twr.summarize(hits, 7, LIM)
        self.assertRegex(body, r'13\s+international\s+3')
        self.assertRegex(body, r'28\s+calls_per_minute\s+1')
        self.assertIn('0114420...', body)
        self.assertNotIn('011442079460000', body)

    def test_line_pattern(self):
        m = twr.LINE.search('[TRUNK_WATCH] <abc> TRUNKWATCH {"kind":"premium","trunk":"13","action":"log"}')
        self.assertEqual(twr.json.loads(m.group(1))['kind'], 'premium')


if __name__ == '__main__':
    unittest.main()
