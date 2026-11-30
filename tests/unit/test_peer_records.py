"""scripts/peer_records.py: the export side only answers validated requests
with JSON, and the pull side only writes columns the local table has."""
import datetime
import decimal
import importlib.util
import io
import json
import os
import unittest
from unittest import mock

from _helpers import REPO

spec = importlib.util.spec_from_file_location('peer_records', os.path.join(REPO, 'scripts', 'peer_records.py'))
pr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pr)


class Requests(unittest.TestCase):

    def test_valid(self):
        self.assertEqual(pr.parse_request('start cdrs'), {'verb': 'start', 'table': 'cdrs'})
        r = pr.parse_request('rows cdrs id 10 500')
        self.assertEqual((r['after'], r['limit']), (10, 500))
        r = pr.parse_request("rows dsip_decline_log ts '2026-01-02 03:04:05.250000' 3 100")
        self.assertEqual(r['since'], datetime.datetime(2026, 1, 2, 3, 4, 5, 250000))
        self.assertEqual(r['offset'], 3)

    def test_refused(self):
        bad = [
            '', 'rows', 'rows acc id 1 10',                  # table not offered
            'rows mysql.user id 1 10', 'start cdrs extra',
            'rows cdrs ts 2026-01-01 0 10',                  # wrong mode for an id table
            'rows dsip_decline_log id 1 10',                 # wrong mode for a ts table
            'rows cdrs id -1 10', 'rows cdrs id 1 0', 'rows cdrs id 1 5001',
            'rows cdrs id 1; 10', "rows cdrs id 1 '10'x", 'rows cdrs id 0x10 10',
            'rows dsip_decline_log ts nottime 0 10', 'rows dsip_decline_log ts 2026-01-01 -1 10',
            'drop cdrs', 'rows cdrs id 1 10 && id', "rows 'cdrs`' id 1 10",
        ]
        for line in bad:
            with self.assertRaises(pr.Refused, msg=line):
                pr.parse_request(line)

    def test_export_refuses_without_db(self):
        with mock.patch.dict(os.environ, {'SSH_ORIGINAL_COMMAND': 'rows acc id 0 10'}), \
             mock.patch.object(pr, 'connect') as conn, mock.patch('sys.stderr', new=io.StringIO()):
            self.assertEqual(pr.main(['export']), 2)
            conn.assert_not_called()

    def test_identifiers_quoted_only_when_plain(self):
        self.assertEqual(pr.q('cdr_id'), '`cdr_id`')
        for name in ('a`b', 'a b', '', 'x' * 65, 'a;b'):
            with self.assertRaises(pr.Refused):
                pr.q(name)


class Values(unittest.TestCase):

    def test_round_trip(self):
        row = [None, 5, 1.5, 'x\ty\n', datetime.datetime(2026, 1, 2, 3, 4, 5),
               datetime.date(2026, 1, 2), decimal.Decimal('1.230'), b'\x00\xffkey', datetime.timedelta(seconds=61)]
        wire = json.loads(json.dumps([pr.encode(v) for v in row]))
        back = [pr.decode(v) for v in wire]
        self.assertEqual(back[:4], row[:4])
        self.assertEqual(back[4], '2026-01-02 03:04:05')
        self.assertEqual(back[6], '1.230')
        self.assertEqual(back[7], b'\x00\xffkey')
        self.assertEqual(back[8], '0:01:01')

    def test_decode_rejects_other_objects(self):
        for v in ({'sql': 'x'}, {'b64': 'AA==', 'x': 1}, [1], True):
            with self.assertRaises(ValueError):
                pr.decode(v)


class Writes(unittest.TestCase):

    def test_only_common_columns(self):
        sql, keep = pr.build_write('cdrs', ['cdr_id', 'extra_new', 'dsip_node'], {'cdr_id', 'dsip_node'}, replace=False)
        self.assertEqual(sql, 'INSERT IGNORE INTO `cdrs` (`cdr_id`, `dsip_node`) VALUES (%s, %s)')
        self.assertEqual(keep, [0, 2])
        sql, _ = pr.build_write('dsip_decline_log', ['id'], {'id'}, replace=True)
        self.assertTrue(sql.startswith('REPLACE INTO `dsip_decline_log`'))

    def test_peer_column_names_must_be_plain(self):
        with self.assertRaises(pr.Refused):
            pr.build_write('cdrs', ['cdr_id`) VALUES (1); DROP TABLE x; --'], {'cdr_id`) VALUES (1); DROP TABLE x; --'}, False)

    def test_no_common_columns(self):
        with self.assertRaises(RuntimeError):
            pr.build_write('cdrs', ['a'], {'b'}, False)

    def test_ts_paging(self):
        rows = [[1, '2026-01-01 00:00:01'], [2, '2026-01-01 00:00:02'], [3, '2026-01-01 00:00:02']]
        self.assertEqual(pr.next_ts_position(rows, 1, '2026-01-01 00:00:00', 0), ('2026-01-01 00:00:02', 2))
        # a full page all at the start timestamp moves on by offset
        same = [[i, '2026-01-01 00:00:00'] for i in range(4)]
        self.assertEqual(pr.next_ts_position(same, 1, '2026-01-01 00:00:00', 4), ('2026-01-01 00:00:00', 8))

    def test_every_table_has_a_time_column_and_backfill(self):
        for t, (idcol, tcol, days) in pr.TABLES.items():
            self.assertTrue(pr.IDENT.fullmatch(t) and pr.IDENT.fullmatch(tcol), t)
            self.assertTrue(idcol is None or pr.IDENT.fullmatch(idcol), t)
            self.assertGreater(days, 0, t)


if __name__ == '__main__':
    unittest.main()
