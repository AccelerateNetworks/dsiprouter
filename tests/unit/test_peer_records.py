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
        sql, keep = pr.build_write('cdrs', ['cdr_id', 'extra_new', 'dsip_node'], {'cdr_id', 'dsip_node'}, 'cdr_id')
        self.assertEqual(sql, 'INSERT INTO `cdrs` (`cdr_id`, `dsip_node`) VALUES (%s, %s) '
                              'ON DUPLICATE KEY UPDATE `cdr_id` = `cdr_id`')
        self.assertEqual(keep, [0, 2])
        sql, _ = pr.build_write('dsip_decline_log', ['id'], {'id'})
        self.assertTrue(sql.startswith('REPLACE INTO `dsip_decline_log`'))

    def test_peer_column_names_must_be_plain(self):
        with self.assertRaises(pr.Refused):
            pr.build_write('cdrs', ['cdr_id`) VALUES (1); DROP TABLE x; --'], {'cdr_id`) VALUES (1); DROP TABLE x; --'})

    def test_no_common_columns(self):
        with self.assertRaises(RuntimeError):
            pr.build_write('cdrs', ['a'], {'b'})

    def test_ts_paging(self):
        rows = [[1, '2026-01-01 00:00:01'], [2, '2026-01-01 00:00:02'], [3, '2026-01-01 00:00:02']]
        self.assertEqual(pr.next_ts_position(rows, 1, '2026-01-01 00:00:00', 0), ('2026-01-01 00:00:02', 2))
        # same instant written differently still counts as the same timestamp
        self.assertEqual(pr.next_ts_position([[1, '2026-01-01T00:00:00.000000']], 1, '2026-01-01 00:00:00', 2),
                         ('2026-01-01 00:00:00', 3))
        # a full page all at the start timestamp moves on by offset
        same = [[i, '2026-01-01 00:00:00'] for i in range(4)]
        self.assertEqual(pr.next_ts_position(same, 1, '2026-01-01 00:00:00', 4), ('2026-01-01 00:00:00', 8))

    def test_every_table_has_a_time_column_and_backfill(self):
        for t, (idcol, tcol, days) in pr.TABLES.items():
            self.assertTrue(pr.IDENT.fullmatch(t) and pr.IDENT.fullmatch(tcol), t)
            self.assertTrue(idcol is None or pr.IDENT.fullmatch(idcol), t)
            self.assertGreater(days, 0, t)


NOW = datetime.datetime(2026, 1, 10, 12, 0, 0)


class FakeCursor:
    def __init__(self, db):
        self.db, self.result = db, []

    def execute(self, sql, args=None):
        self.db.sql.append(sql)
        if sql.startswith('SELECT column_name FROM information_schema.columns'):
            self.result = [(c,) for c in self.db.local_cols]
        elif 'information_schema.statistics' in sql:
            self.result = [(1,)] if self.db.has_key else []
        elif sql == 'SELECT NOW()':
            self.result = [(NOW,)]
        elif sql.startswith('SELECT MAX('):
            self.result = [(self.db.local_max,)]
        else:
            self.result = []

    def fetchone(self):
        return self.result[0] if self.result else None

    def fetchall(self):
        return self.result

    def executemany(self, sql, rows):
        self.db.written.append((sql, rows))


class FakeDB:
    def __init__(self, local_cols, local_max=None, has_key=True):
        self.local_cols, self.local_max, self.has_key = local_cols, local_max, has_key
        self.sql, self.written = [], []

    def cursor(self):
        return FakeCursor(self)

    def commit(self):
        pass


class Pull(unittest.TestCase):

    def run_pull(self, table, db, replies):
        asked = []

        def fake_ask(target, request, key=None):
            asked.append(request)
            return replies.pop(0)
        with mock.patch.object(pr, 'ask', side_effect=fake_ask):
            pr.pull_table('dsippeer@peer.example.com', None, db, table, lambda m: None, now=NOW)
        return asked

    def test_id_table_rereads_overlap_and_writes_idempotently(self):
        db = FakeDB({'cdr_id', 'created'}, local_max=5000)
        asked = self.run_pull('cdrs', db, [[{'tz': pr.local_tz(), 'cols': ['cdr_id', 'created']}, [4001, 'x'], [5001, 'y']]])
        self.assertEqual(asked, ['rows cdrs id %d %d' % (5000 - pr.OVERLAP_IDS, pr.PAGE)])
        self.assertIn('ON DUPLICATE KEY UPDATE', db.written[0][0])

    def test_first_copy_asks_peer_for_start(self):
        db = FakeDB({'cdr_id'}, local_max=None)
        asked = self.run_pull('cdrs', db, [[{'after': 41}], [{'tz': pr.local_tz(), 'cols': ['cdr_id']}]])
        self.assertEqual(asked, ['start cdrs', 'rows cdrs id 41 %d' % pr.PAGE])

    def test_ids_must_increase_past_position(self):
        for page in ([[3]], [[50], [49]], [['7']]):
            db = FakeDB({'cdr_id'}, local_max=None)
            with self.assertRaises(RuntimeError):
                self.run_pull('cdrs', db, [[{'after': 10}], [{'tz': pr.local_tz(), 'cols': ['cdr_id']}] + page])
            self.assertEqual(db.written, [])

    def test_ts_table_overlap_and_future_refused(self):
        last = datetime.datetime(2026, 1, 10, 11, 0, 0)
        db = FakeDB({'id', 'updated_at'}, local_max=last)
        asked = self.run_pull('dsip_decline_log', db, [[{'tz': pr.local_tz(), 'cols': ['id', 'updated_at']}, [1, '2026-01-10 10:55:00']]])
        self.assertIn("'2026-01-10 10:50:00'", asked[0])
        self.assertTrue(db.written[0][0].startswith('REPLACE INTO'))
        db = FakeDB({'id', 'updated_at'}, local_max=last)
        with self.assertRaises(RuntimeError):
            self.run_pull('dsip_decline_log', db, [[{'tz': pr.local_tz(), 'cols': ['id', 'updated_at']}, [1, '2027-01-01 00:00:00']]])
        self.assertEqual(db.written, [])

    def test_ts_table_without_key_refused(self):
        db = FakeDB({'id', 'updated_at'}, has_key=False)
        with self.assertRaises(RuntimeError):
            self.run_pull('dsip_decline_log', db, [])

    def test_oversized_page_refused(self):
        db = FakeDB({'cdr_id'}, local_max=None)
        rows = [[i] for i in range(11, 11 + pr.PAGE + 1)]
        with self.assertRaises(RuntimeError):
            self.run_pull('cdrs', db, [[{'after': 10}], [{'tz': pr.local_tz(), 'cols': ['cdr_id']}] + rows])

    def test_target_must_be_dsippeer_host(self):
        for t in ('-oProxyCommand=x', 'root@peer', 'dsippeer@-x', ''):
            with self.assertRaises(RuntimeError):
                pr.ask(t, 'start cdrs')

    def test_other_time_zone_refused(self):
        db = FakeDB({'cdr_id'}, local_max=None)
        with self.assertRaises(RuntimeError):
            self.run_pull('cdrs', db, [[{'after': 10}], [{'tz': '+1400', 'cols': ['cdr_id']}, [11]]])
        self.assertEqual(db.written, [])

    def test_non_finite_rejected(self):
        with self.assertRaises(ValueError):
            pr.decode(float('nan'))


class BackfillStart(unittest.TestCase):
    """first_after finds the first id newer than the cutoff with point reads."""

    class Cur:
        def __init__(self, rows):
            self.rows, self.result, self.reads = sorted(rows), [], 0

        def execute(self, sql, args=()):
            self.reads += 1
            if sql.startswith('SELECT MIN'):
                self.result = [(self.rows[0][0] if self.rows else None,)]
            elif sql.startswith('SELECT MAX'):
                self.result = [(self.rows[-1][0] if self.rows else None,)]
            else:
                self.result = [r for r in self.rows if r[0] >= args[0]][:1]

        def fetchall(self):
            return self.result

    def test_random_gaps(self):
        import random
        rnd = random.Random(7)
        t = lambda h: datetime.datetime(2026, 1, 1) + datetime.timedelta(hours=h)
        for _ in range(500):
            ids = sorted(rnd.sample(range(1, 10 ** 6), rnd.randint(1, 200)))
            rows = [(i, t(k)) for k, i in enumerate(ids)]
            cut = t(rnd.randint(-2, len(ids) + 2))
            newer = [i for i, ts in rows if ts >= cut]
            cur = self.Cur(rows)
            self.assertEqual(pr.first_after(cur, 't', 'id', 'ts', cut), newer[0] - 1 if newer else ids[-1])
            self.assertLess(cur.reads, 30)
        self.assertEqual(pr.first_after(self.Cur([]), 't', 'id', 'ts', t(0)), 0)


if __name__ == '__main__':
    unittest.main()
