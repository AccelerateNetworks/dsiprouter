"""scripts/reputation_sources.py: FTC records validated and minimised, IPQS rows
mapped, SQL escaped, comparison rates computed per group."""
import importlib.util
import os
import tempfile
import unittest
from datetime import datetime

from _helpers import REPO

spec = importlib.util.spec_from_file_location('reputation_sources', os.path.join(REPO, 'scripts', 'reputation_sources.py'))
R = importlib.util.module_from_spec(spec)
spec.loader.exec_module(R)

GOOD = {'id': 'a' * 32, 'attributes': {'company-phone-number': '2065550100', 'created-date': '2026-12-03 14:47:35',
                                       'violation-date': '2026-12-03 14:40:00', 'consumer-city': 'Somewhere',
                                       'consumer-state': 'Washington', 'consumer-area-code': '206',
                                       'subject': 'Other', 'recorded-message-or-robocall': 'Y'}}
# the shifted record the live API returns first
SHIFTED = {'id': 'b' * 32, 'attributes': {'company-phone-number': '06/10/2026', 'created-date': '20261235',
                                          'violation-date': 'G', 'consumer-state': 'Example Co.'}}


class Ftc(unittest.TestCase):
    def test_good_record_minimised(self):
        r = R.ftc_row(GOOD)
        self.assertEqual(r['tn'], '12065550100')
        self.assertEqual(r['robocall'], 1)
        self.assertEqual(r['created_at'], datetime(2026, 12, 3, 14, 47, 35))
        self.assertNotIn('consumer_city', r)
        self.assertNotIn('consumer_area_code', r)

    def test_shifted_or_bad_records_dropped(self):
        self.assertIsNone(R.ftc_row(SHIFTED))
        self.assertIsNone(R.ftc_row({'id': 'x', 'attributes': GOOD['attributes']}))
        self.assertIsNone(R.ftc_row({'id': 'c' * 32, 'attributes': dict(GOOD['attributes'], **{
            'company-phone-number': '0123456789'})}))

    def test_insert_escapes(self):
        r = R.ftc_row({'id': 'd' * 32, 'attributes': dict(GOOD['attributes'], subject="it's")})
        sql = R.ftc_insert_sql([r])
        self.assertTrue(sql.startswith('INSERT IGNORE INTO dsip_ftc_complaint'))
        self.assertIn("'it\\'s'", sql)
        self.assertEqual(R.ftc_insert_sql([]), '')


class Ipqs(unittest.TestCase):
    def test_row_mapping(self):
        r = R.ipqs_row('12065550100', {'success': True, 'fraud_score': 90, 'recent_abuse': True, 'spammer': False,
                                       'VOIP': True, 'line_type': 'VOIP', 'carrier': 'Example'})
        self.assertEqual((r['fraud_score'], r['recent_abuse'], r['spammer'], r['voip'], r['error']), (90, 1, 0, 1, ''))
        e = R.ipqs_row('12065550100', {'success': False, 'message': 'Insufficient credits'})
        self.assertEqual(e['error'], 'Insufficient credits')
        self.assertIn('ON DUPLICATE KEY UPDATE', R.ipqs_upsert_sql(e))

    def test_keys_file(self):
        with tempfile.NamedTemporaryFile('w', delete=False) as f:
            f.write('# keys\nFTC_API_KEY="abc"\nIPQS_API_KEY=def\n')
        try:
            self.assertEqual(R.load_keys(f.name), {'FTC_API_KEY': 'abc', 'IPQS_API_KEY': 'def'})
        finally:
            os.unlink(f.name)
        self.assertEqual(R.load_keys('/nonexistent/x'), {})


class Compare(unittest.TestCase):
    def test_rates_and_lift(self):
        rows = [{'grp': 'hiya_spam', 'callers': 200, 'ftc_any': 40, 'ftc_min': 20, 'ftc_robocall': 30,
                 'ipqs_looked_up': 100, 'ipqs_fraud_high': 50, 'ipqs_spammer': 10, 'ipqs_recent_abuse': 60,
                 'ipqs_voip': 70},
                {'grp': 'not_spam', 'callers': 1000, 'ftc_any': 50, 'ftc_min': 10, 'ftc_robocall': 20,
                 'ipqs_looked_up': 100, 'ipqs_fraud_high': 5, 'ipqs_spammer': 0, 'ipqs_recent_abuse': 6,
                 'ipqs_voip': 40}]
        out = R.compare_report(rows)
        self.assertIn('40/200 (20%)', out)
        self.assertIn('4.0x', out)          # FTC any: 20% vs 5%
        self.assertIn('10.0x', out)         # IPQS fraud: 50% vs 5%
        self.assertIn('inf', out)           # spammer: 10% vs 0%

    def test_norm(self):
        self.assertEqual(R.norm_tn('(206) 555-0100'), '12065550100')
        self.assertEqual(R.norm_tn('+1 206 555 0100'), '12065550100')
        self.assertEqual(R.norm_tn('1555'), '')


if __name__ == '__main__':
    unittest.main()
