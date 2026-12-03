"""scripts/acc_log_backfill.py: finds acc records whose DB insert failed and
re-inserts them idempotently, with SIP-supplied values escaped."""
import importlib.util
import os
import unittest

from _helpers import REPO

spec = importlib.util.spec_from_file_location('acc_log_backfill', os.path.join(REPO, 'scripts', 'acc_log_backfill.py'))
B = importlib.util.module_from_spec(spec)
spec.loader.exec_module(B)

BODY = ("timestamp=1796223699;method=BYE;from_tag=gK0c;to_tag=Nyec;call_id=abc@h;code=200;reason=OK; with semi;"
        "src_user=+12065550150;src_domain=d;src_ip=192.0.2.1;dst_ouser=+12065550199;dst_user=x;dst_domain=e;calltype=;"
        "src_gwgroupid=28;dst_gwgroupid=15;media_ip=;lrn=;lata=;lcr_carrier=Endstream;lcr_ocn=997E;"
        "invite_ts=;ring_ts=0;x_ai_call_id=")


def acc_line(pid, body=BODY):
    return f"Dec  2 07:01:39 lcr /usr/sbin/kamailio[{pid}]: NOTICE: acc [acc.c:286]: acc_log_request(): ACC: transaction answered: {body}"


def fail_line(pid):
    return f"Dec  2 07:01:39 lcr /usr/sbin/kamailio[{pid}]: ERROR: acc [acc.c:497]: acc_db_request(): failed to insert into database"


class Backfill(unittest.TestCase):
    def test_parse_keeps_semicolons_in_values(self):
        rec = B.parse_body(BODY)
        self.assertEqual(rec['reason'], 'OK; with semi')
        self.assertEqual(rec['invite_ts'], '')
        self.assertEqual(rec['x_ai_call_id'], '')

    def test_older_lines_without_the_trailing_field(self):
        rec = B.parse_body(BODY[:BODY.index(';x_ai_call_id=')])
        self.assertEqual(rec['ring_ts'], '0')
        self.assertEqual(rec['x_ai_call_id'], '')

    def test_only_records_followed_by_a_failed_insert_of_the_same_process(self):
        lines = [acc_line(1), acc_line(2, BODY.replace('abc@h', 'ok@h')), fail_line(1), fail_line(3)]
        recs = list(B.lost_records(lines))
        self.assertEqual([r['call_id'] for r in recs], ['abc@h'])

    def test_insert_is_idempotent_escaped_and_zeroes_empty_ints(self):
        rec = B.parse_body(BODY.replace('gK0c', "x'); DROP TABLE acc; --\\"))
        sql = B.insert_sql(B.row_values(rec))
        self.assertIn("WHERE NOT EXISTS (SELECT 1 FROM acc WHERE callid = 'abc@h'", sql)
        self.assertIn("\\'); DROP TABLE acc; --\\\\'", sql)
        self.assertIn('FROM_UNIXTIME(1796223699)', sql)
        vals = B.row_values(rec)
        self.assertEqual(vals['invite_ts'], '0')
        self.assertEqual(vals['media_ip'], 'NULL')


if __name__ == '__main__':
    unittest.main()
