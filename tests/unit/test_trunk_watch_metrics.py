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


RL = ('[TRUNK_WATCH] <id> TRUNKWATCH {"kind":"%s","trunk":"%s","src_ip":"192.0.2.1","dst":"18765550100",'
      '"carrier":"%s","gw":"192.0.2.9","rate":%s,"rate_micro":0,"limit":60000,"stage":"route",'
      '"class":"caribbean","action":"log"}')


class Metrics(unittest.TestCase):
    def test_counts_accumulate_across_runs(self):
        totals = {}
        self.assertEqual(twm.count([L % ('calls_per_day', '13'), L % ('calls_per_day', '13'), 'noise'], totals), 2)
        self.assertEqual(twm.count([L % ('calls_per_minute', '28')], totals), 1)
        self.assertEqual(totals, {('calls_per_day', '13', ''): 2, ('calls_per_minute', '28', ''): 1})
        text = twm.render(totals, 1700000000)
        self.assertIn('trunk_watch_breaches_total{kind="calls_per_day",trunk="13"} 2', text)
        self.assertIn('trunk_watch_breaches_total{kind="calls_per_minute",trunk="28"} 1', text)
        self.assertIn('trunk_watch_last_run_timestamp_seconds 1700000000', text)

    def test_rate_kinds_carry_carrier_and_rate(self):
        totals, rates = {}, {}
        lines = [RL % ('high_rate', '28', 'Carrier A', '0.250000'), RL % ('high_rate', '28', 'Carrier A', '0.300000'),
                 RL % ('unrated', '28', '', 'null'), RL % ('unrated_failover', '13', 'Carrier B', 'null')]
        self.assertEqual(twm.count(lines, totals, rates), 4)
        self.assertEqual(totals, {('high_rate', '28', 'Carrier_A'): 2, ('unrated', '28', 'gw:192.0.2.9'): 1,
                                  ('unrated_failover', '13', 'Carrier_B'): 1})
        self.assertEqual(rates, {('high_rate', '28', 'Carrier_A'): 0.3, ('unrated', '28', 'gw:192.0.2.9'): -1.0,
                                 ('unrated_failover', '13', 'Carrier_B'): -1.0})
        text = twm.render(totals, 1700000000, rates)
        self.assertIn('trunk_watch_breaches_total{carrier="Carrier_A",kind="high_rate",trunk="28"} 2', text)
        self.assertIn('trunk_watch_breaches_total{carrier="gw:192.0.2.9",kind="unrated",trunk="28"} 1', text)
        self.assertIn('trunk_watch_last_rate_usd_per_minute{carrier="Carrier_A",kind="high_rate",trunk="28"} 0.3',
                      text)

    def test_last_call_info_names_the_pbx_caller(self):
        totals, rates, infos = {}, {}, {}
        line = (RL % ('rate_suspect', '28', 'Carrier A', '0.002000')).replace(
            '"action":"log"', '"from":"12065550101","pbx_domain":"customer.pbx.example.net",'
            '"pbx_caller":"101","pbx_caller_name":"Front \\"Desk\\"","action":"log"')
        old = RL % ('rate_suspect', '13', 'Carrier B', 'null')    # a line from before the fields
        self.assertEqual(twm.count([line, old, L % ('calls_per_day', '13')], totals, rates, infos), 3)
        self.assertEqual(infos[('rate_suspect', '28', 'Carrier_A|caribbean')],
                         {'dst': '18765550100', 'from': '12065550101', 'pbx_domain': 'customer.pbx.example.net',
                          'pbx_caller': '101', 'pbx_caller_name': 'Front "Desk"'})
        self.assertEqual(infos[('rate_suspect', '13', 'Carrier_B|caribbean')]['pbx_domain'], '')
        self.assertNotIn(('calls_per_day', '13', ''), infos)
        text = twm.render(totals, 1, rates, infos)
        self.assertIn('trunk_watch_last_call_info{carrier="Carrier_A",class="caribbean",kind="rate_suspect",'
                      'trunk="28",dst="18765550100",from="12065550101",pbx_domain="customer.pbx.example.net",'
                      'pbx_caller="101",pbx_caller_name="Front \\"Desk\\""} 1', text)
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, 'infos.json')
            twm.write_atomic(p, twm.dump(infos), 0o600)
            self.assertEqual(twm.load(p, dict), infos)

    def test_rate_suspect_carries_class(self):
        totals, rates = {}, {}
        lines = [RL % ('rate_suspect', '28', 'Carrier A', '0.002000'),
                 (RL % ('rate_suspect', '28', 'Carrier A', 'null')).replace('caribbean', 'madeup')]
        self.assertEqual(twm.count(lines, totals, rates), 2)
        self.assertEqual(totals, {('rate_suspect', '28', 'Carrier_A|caribbean'): 1,
                                  ('rate_suspect', '28', 'Carrier_A|other'): 1})
        text = twm.render(totals, 1, rates)
        self.assertIn('trunk_watch_breaches_total{carrier="Carrier_A",class="caribbean",kind="rate_suspect",'
                      'trunk="28"} 1', text)
        self.assertIn('trunk_watch_last_rate_usd_per_minute{carrier="Carrier_A",class="caribbean",'
                      'kind="rate_suspect",trunk="28"} 0.002', text)
        self.assertIn('class="other"', text)
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, 's.json')
            twm.write_atomic(p, twm.dump(totals), 0o600)
            self.assertEqual(twm.load(p), totals)

    def test_carrier_label_is_safe(self):
        self.assertEqual(twm.carrier_label({'carrier': 'a"b\\c\nd' + 'x' * 60}), ('a_b_c_d' + 'x' * 60)[:40])
        self.assertEqual(twm.carrier_label({'carrier': '', 'gw': ''}), '')

    def test_only_known_kinds_and_safe_trunk_labels(self):
        totals = {}
        bad = [L % ('made_up', '13'), L % ('high_rate', 'a"b'), L % ('premium', 'x' * 60), 'TRUNKWATCH {not json}']
        self.assertEqual(twm.count(bad, totals), 0)
        self.assertEqual(totals, {})

    def test_state_round_trip_and_file_modes(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, 'totals.json')
            # a state file written before the carrier label (two-part keys) still loads
            twm.write_atomic(p, twm.json.dumps({'premium|13': 4}), 0o600)
            self.assertEqual(twm.load(p), {('premium', '13', ''): 4})
            self.assertEqual(os.stat(p).st_mode & 0o777, 0o600)
            st = {('premium', '13', ''): 4, ('high_rate', '28', 'Carrier_A'): 1}
            self.assertEqual(twm.json.loads(twm.dump(st)), {'premium|13': 4, 'high_rate|28|Carrier_A': 1})
            twm.write_atomic(p, twm.dump(st), 0o600)
            self.assertEqual(twm.load(p), st)
            self.assertEqual(twm.load(os.path.join(d, 'missing')), {})


if __name__ == '__main__':
    unittest.main()
