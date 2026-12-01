"""scripts/peer_records.py: the export side only answers validated requests
with JSON, and the pull side only writes columns the local table has."""
import datetime
import decimal
import importlib.util
import io
import json
import os
import stat
import subprocess
import tempfile
import time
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
        # the boundary second is read again from its start, no offset carried
        self.assertEqual(pr.next_ts_position(rows, 1, '2026-01-01 00:00:00', 0), ('2026-01-01 00:00:02', 0))
        # same instant written differently still counts as the same timestamp
        self.assertEqual(pr.next_ts_position([[1, '2026-01-01T00:00:00.000000']], 1, '2026-01-01 00:00:00', 2),
                         ('2026-01-01 00:00:00', 3))
        # a full page all at the start timestamp moves on by offset
        same = [[i, '2026-01-01 00:00:00'] for i in range(4)]
        self.assertEqual(pr.next_ts_position(same, 1, '2026-01-01 00:00:00', 4), ('2026-01-01 00:00:00', 8))

    def test_ts_paging_mixed_formats(self):
        rows = [[1, '2026-01-01T00:00:01'], [2, '2026-01-01 00:00:02.000000'], [3, '2026-01-01T00:00:02']]
        self.assertEqual(pr.next_ts_position(rows, 1, '2026-01-01 00:00:00', 7), ('2026-01-01 00:00:02', 0))
        # one instant in several spellings is one timestamp: offset moves on
        same = [[1, '2026-01-01 00:00:05'], [2, '2026-01-01T00:00:05.000000'], [3, '2026-01-01 00:00:05.0']]
        self.assertEqual(pr.next_ts_position(same, 1, '2026-01-01 00:00:00', 0), ('2026-01-01 00:00:05', 3))
        self.assertEqual(pr.next_ts_position(same, 1, '2026-01-01T00:00:05', 4), ('2026-01-01T00:00:05', 7))
        # progress: a page spanning several timestamps ends later than its start
        self.assertGreater(pr.as_time(pr.next_ts_position(rows, 1, '2026-01-01 00:00:01', 0)[0]),
                           pr.as_time('2026-01-01 00:00:01'))

    def test_time_zones_refused(self):
        for v in ('2026-01-01T00:00:00+00:00', '2026-01-01 00:00:00Z', '2026-01-01 00:00:00-08:00'):
            with self.assertRaises(RuntimeError, msg=v):
                pr.as_time(v)
            with self.assertRaises(pr.Refused, msg=v):
                pr.parse_request("rows dsip_decline_log ts '%s' 0 10" % v)
        with self.assertRaises(RuntimeError):
            pr.as_time(datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc))
        self.assertEqual(pr.as_time('2026-01-01 00:00:00'), datetime.datetime(2026, 1, 1))

    def test_start_reply_validation(self):
        self.assertEqual(pr.check_start({'after': 0}, 'id'), 0)
        self.assertEqual(pr.check_start({'since': '2026-01-01 00:00:00'}, None), datetime.datetime(2026, 1, 1))
        for bad in (None, [], 'x', {}, {'after': True}, {'after': -1}, {'after': '5'}, {'after': 1.5},
                    {'since': '2026-01-01'}):
            with self.assertRaises(RuntimeError, msg=repr(bad)):
                pr.check_start(bad, 'id')
        for bad in (None, {}, {'since': None}, {'since': 5}, {'since': 'nottime'}, {'since': '2026-01-01T00:00:00Z'},
                    {'after': 5}):
            with self.assertRaises(RuntimeError, msg=repr(bad)):
                pr.check_start(bad, None)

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
        if sql.startswith('SELECT column_name, data_type FROM information_schema.columns'):
            self.result = [(c, self.db.types.get(c, 'datetime')) for c in self.db.local_cols]
        elif sql.startswith('SELECT 1 FROM information_schema.tables'):
            self.result = [(1,)] if self.db.has_table else []
        elif 'seq_in_index = 1' in sql:
            self.result = [(1,)] if self.db.has_tindex else []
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
    def __init__(self, local_cols, local_max=None, has_key=True, has_table=True, has_tindex=True, types=None):
        self.local_cols, self.local_max, self.has_key = local_cols, local_max, has_key
        self.has_table, self.has_tindex, self.types = has_table, has_tindex, types or {}
        self.sql, self.written = [], []
        self.broken = False

    def cursor(self):
        return FakeCursor(self)

    def commit(self):
        pass

    def rollback(self):
        if self.broken:
            raise RuntimeError('connection lost')

    def ping(self, reconnect=True):
        raise RuntimeError('cannot reconnect')

    def close(self):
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

    def test_bad_start_reply_refused(self):
        for reply in ([], [{'after': -3}], [{'after': True}], [{'x': 1}], ['str']):
            db = FakeDB({'cdr_id'}, local_max=None)
            with self.assertRaises(RuntimeError, msg=repr(reply)):
                self.run_pull('cdrs', db, [reply])
        db = FakeDB({'id', 'updated_at'}, local_max=None)
        with self.assertRaises(RuntimeError):
            self.run_pull('dsip_decline_log', db, [[{'since': '2026-01-01 00:00:00+00:00'}]])

    def test_copy_created_only_when_missing(self):
        db = FakeDB({'cdr_id'}, local_max=5000)
        self.run_pull('cdrs', db, [[{'tz': pr.local_tz(), 'cols': ['cdr_id']}]])
        self.assertFalse([s for s in db.sql if s.startswith('CREATE TABLE')])
        db = FakeDB({'cdr_id'}, local_max=5000, has_table=False)
        self.run_pull('cdrs', db, [[{'tz': pr.local_tz(), 'cols': ['cdr_id']}]])
        self.assertTrue([s for s in db.sql if s.startswith('CREATE TABLE IF NOT EXISTS')])

    def test_missing_time_index_added_to_existing_copy(self):
        reply = [[{'tz': pr.local_tz(), 'cols': ['id', 'updated_at']}]]
        db = FakeDB({'id', 'updated_at'}, local_max=NOW, has_tindex=False)
        self.run_pull('dsip_decline_log', db, [list(r) for r in reply])
        alters = [s for s in db.sql if s.startswith('ALTER TABLE')]
        self.assertEqual(alters, ['ALTER TABLE `dsip_decline_log` ADD INDEX IF NOT EXISTS `dsip_peer_ts` '
                                  '(`updated_at`), ALGORITHM=INPLACE, LOCK=NONE'])
        db = FakeDB({'id', 'updated_at'}, local_max=NOW)
        self.run_pull('dsip_decline_log', db, [list(r) for r in reply])
        self.assertFalse([s for s in db.sql if s.startswith('ALTER TABLE')])
        # id tables are paged by their key: no index added
        db = FakeDB({'cdr_id'}, local_max=5, has_tindex=False)
        self.run_pull('cdrs', db, [[{'tz': pr.local_tz(), 'cols': ['cdr_id']}]])
        self.assertFalse([s for s in db.sql if s.startswith('ALTER TABLE')])

    def test_limit_recomputed_per_page_and_by_column_type(self):
        clock = mock.Mock(side_effect=[NOW, NOW])
        tz = pr.local_tz()
        replies = [[{'tz': tz, 'cols': ['id', 'updated_at']}, [1, '2026-01-10 11:00:01'], [2, '2026-01-10 11:00:02']],
                   [{'tz': tz, 'cols': ['id', 'updated_at']}, [3, '2026-01-10 11:00:03']]]
        asked = []
        db = FakeDB({'id', 'updated_at'}, local_max=datetime.datetime(2026, 1, 10, 11, 0, 5), types={'updated_at': 'timestamp'})

        def fake_ask(target, request, key=None):
            asked.append(request)
            return replies.pop(0)
        with mock.patch.object(pr, 'ask', side_effect=fake_ask), mock.patch.object(pr, 'clock', clock), \
                mock.patch.object(pr, 'PAGE', 2):
            pr.pull_table('dsippeer@peer.example.com', None, db, 'dsip_decline_log', lambda m: None)
        self.assertEqual(clock.call_args_list, [mock.call('timestamp')] * 2)
        self.assertIn("'2026-01-10 11:00:02' 0 2", asked[1])

    def test_clock_matches_column_type(self):
        utc = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
        self.assertLess(abs(pr.clock('timestamp') - utc), datetime.timedelta(seconds=5))
        self.assertLess(abs(pr.clock('datetime') - datetime.datetime.now()), datetime.timedelta(seconds=5))
        self.assertIsNone(pr.clock('timestamp').tzinfo)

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

    def test_id_zero_is_clamped(self):
        t = datetime.datetime(2026, 1, 1)
        self.assertEqual(pr.first_after(self.Cur([(0, t), (1, t)]), 't', 'id', 'ts', t), 0)

    def test_rows_deleted_between_lookups(self):
        t = datetime.datetime(2026, 1, 1)

        class Gone(self.Cur):
            def execute(self, sql, args=()):
                if sql.startswith('SELECT MIN'):
                    self.result = [(1,)]
                elif sql.startswith('SELECT MAX'):
                    self.result = [(100,)]
                else:
                    self.result = []      # every row at or after the id is gone
        self.assertEqual(pr.first_after(Gone([]), 't', 'id', 'ts', t), 100)

        class OnlyMax(self.Cur):
            def execute(self, sql, args=()):
                self.result = [(None,)] if sql.startswith('SELECT MAX') else [(1,)]
        self.assertEqual(pr.first_after(OnlyMax([]), 't', 'id', 'ts', t), 0)


FAKE_SSH = {
    'ok': '#!/bin/sh\nprintf \'{"after": 5}\\n\'\n',
    'hang': '#!/bin/sh\nsleep 30\n',
    # exits but a background child keeps both pipes open
    'held': '#!/bin/sh\n(sleep 30) &\nprintf \'{"after": 5}\\n\'\n',
    'big': '#!/bin/sh\nhead -c 100000 /dev/zero | tr \'\\0\' x\nsleep 30\n',
    'flood': '#!/bin/sh\nhead -c 3000000 /dev/zero >&2\nsleep 30\n',
    'fail': '#!/bin/sh\necho first-line >&2\nhead -c 6000 /dev/zero | tr \'\\0\' a >&2\necho tail-marker >&2\nexit 255\n',
    'args': '#!/bin/sh\nprintf \'{"argv": "%s"}\\n\' "$*"\n',
}


class Ask(unittest.TestCase):
    """ask() with a fake ssh: one thread, one deadline, bounded buffers."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def ask(self, kind, **patches):
        path = os.path.join(self.tmp.name, 'ssh-' + kind)
        with open(path, 'w') as fh:
            fh.write(FAKE_SSH[kind])
        os.chmod(path, 0o755)
        with mock.patch.dict(os.environ, {'PEER_RECORDS_SSH': path}), \
                mock.patch.multiple(pr, **(patches or {'PAGE': pr.PAGE})):
            return pr.ask('dsippeer@peer.example.com', 'start cdrs')

    def timed_error(self, kind, **patches):
        t0 = time.monotonic()
        with self.assertRaises(RuntimeError) as cm:
            self.ask(kind, **patches)
        self.assertLess(time.monotonic() - t0, 10)
        return str(cm.exception)

    def test_normal_reply(self):
        self.assertEqual(self.ask('ok'), [{'after': 5}])

    def test_command_line(self):
        lines = self.ask('args')
        argv = lines[0]['argv']
        self.assertIn('ControlMaster=no', argv)
        self.assertTrue(argv.endswith('-- dsippeer@peer.example.com start cdrs'), argv)

    def test_deadline(self):
        self.assertIn('did not answer', self.timed_error('hang', REPLY_DEADLINE=0.5))

    def test_pipe_held_by_a_child(self):
        self.assertIn('did not answer', self.timed_error('held', REPLY_DEADLINE=0.5))

    def test_reply_too_large(self):
        self.assertIn('too large', self.timed_error('big', MAX_REPLY=1000))

    def test_stderr_flood_is_capped(self):
        self.assertIn('stderr', self.timed_error('flood', MAX_ERR=10000))

    def test_failure_keeps_the_stderr_tail(self):
        msg = self.timed_error('fail')
        self.assertIn('(255)', msg)
        self.assertIn('tail-marker', msg)
        self.assertNotIn('first-line', msg)
        self.assertLess(len(msg), 400)


class FakeSrcCursor:
    def __init__(self, db):
        self.db, self.description, self.rows = db, None, []

    def execute(self, sql, args=None):
        if self.db.fail_on and self.db.fail_on in sql:
            raise RuntimeError('query failed')
        if sql.startswith('SELECT * FROM'):
            self.description = [('cdr_id',), ('created',)]
            self.rows = [(1, datetime.datetime(2026, 1, 2, 3, 4, 5)), (2, None)]

    def __iter__(self):
        return iter(self.rows)


class FakeSrcDB:
    def __init__(self, fail_on=None):
        self.fail_on, self.closed = fail_on, False

    def cursor(self):
        return FakeSrcCursor(self)

    def rollback(self):
        raise RuntimeError('rollback masks the real error')

    def close(self):
        self.closed = True


class Export(unittest.TestCase):

    def test_reply_is_json_lines(self):
        db, out = FakeSrcDB(), io.StringIO()
        with mock.patch.object(pr, 'connect', return_value=db):
            pr.export('rows cdrs id 0 10', out)
        lines = [json.loads(l) for l in out.getvalue().splitlines()]
        self.assertEqual(lines[0]['cols'], ['cdr_id', 'created'])
        self.assertEqual(lines[1:], [[1, '2026-01-02 03:04:05'], [2, None]])
        self.assertTrue(db.closed)

    def test_unknown_requests_refused_before_connecting(self):
        for line in ('rows acc id 0 10', 'drop cdrs', '', 'rows cdrs id 0 10; x'):
            with mock.patch.object(pr, 'connect') as conn, self.assertRaises(pr.Refused):
                pr.export(line, io.StringIO())
            conn.assert_not_called()

    def test_error_keeps_its_message_and_closes(self):
        db = FakeSrcDB(fail_on='SELECT * FROM')
        with mock.patch.object(pr, 'connect', return_value=db), self.assertRaisesRegex(RuntimeError, 'query failed'):
            pr.export('rows cdrs id 0 10', io.StringIO())
        self.assertTrue(db.closed)

    def test_start_cutoff_follows_the_column_type(self):
        seen = []

        class Cur(FakeSrcCursor):
            def execute(self, sql, args=None):
                if 'information_schema.columns' in sql:
                    self.result = [('timestamp',)]
                elif sql.startswith('SELECT'):
                    self.result = [(None,)]
                    seen.append(sql)

            def fetchall(self):
                return self.result

        class DB(FakeSrcDB):
            def cursor(self):
                return Cur(self)
        with mock.patch.object(pr, 'connect', return_value=DB()), \
                mock.patch.object(pr, 'clock', return_value=NOW) as clock:
            out = io.StringIO()
            pr.export('start dsip_decline_log', out)
        clock.assert_called_once_with('timestamp')
        self.assertEqual(json.loads(out.getvalue()), {'since': '2025-10-12 12:00:00'})


class PullLoop(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        env = mock.patch.dict(os.environ, {'HOME': self.tmp.name})
        env.start()
        self.addCleanup(env.stop)

    def test_one_failing_table_does_not_stop_the_rest(self):
        done, logs = [], []

        def fake(target, key, db, table, log, now=None):
            if table == 'cdrs':
                raise RuntimeError('boom')
            done.append(table)
        with mock.patch.object(pr, 'connect', return_value=FakeDB(set())), \
                mock.patch.object(pr, 'pull_table', side_effect=fake):
            rc = pr.pull('dsippeer@peer.example.com', None, ['cdrs', 'missed_calls'], logs.append)
        self.assertEqual((rc, done), (1, ['missed_calls']))
        self.assertTrue(any('cdrs: failed: boom' in l for l in logs))

    def test_dropped_connection_is_replaced_before_the_next_table(self):
        first, second = FakeDB(set()), FakeDB(set())
        first.broken = True
        used = []

        def fake(target, key, db, table, log, now=None):
            used.append((table, db))
            if table == 'cdrs':
                raise RuntimeError('lost connection')
        with mock.patch.object(pr, 'connect', side_effect=[first, second]), \
                mock.patch.object(pr, 'pull_table', side_effect=fake):
            rc = pr.pull('dsippeer@peer.example.com', None, ['cdrs', 'missed_calls'], lambda m: None)
        self.assertEqual(rc, 1)
        self.assertEqual([(t, d is second) for t, d in used], [('cdrs', False), ('missed_calls', True)])

    def test_no_connection_at_all_stops_cleanly(self):
        first = FakeDB(set())
        first.broken = True
        calls = []

        def connect(db, source=False):
            if calls:
                raise RuntimeError('down')
            calls.append(1)
            return first
        with mock.patch.object(pr, 'connect', side_effect=connect), \
                mock.patch.object(pr, 'pull_table', side_effect=RuntimeError('x')) as pt:
            rc = pr.pull('dsippeer@peer.example.com', None, ['cdrs', 'missed_calls'], lambda m: None)
        self.assertEqual(rc, 1)
        self.assertEqual(pt.call_count, 1)


class SchemaIndexes(unittest.TestCase):

    def test_apply_indexes_every_ts_table(self):
        out = subprocess.run(['bash', os.path.join(REPO, 'resources', 'schema', 'apply.sh'), '-node', 'a', '-dryrun'],
                             capture_output=True, text=True, timeout=30).stdout
        for table, (idcol, tcol, _) in pr.TABLES.items():
            stmt = ('ALTER TABLE `%s` ADD INDEX IF NOT EXISTS `%s` (`%s`), ALGORITHM=INPLACE, LOCK=NONE;'
                    % (table, pr.TS_INDEX, tcol))
            self.assertEqual(stmt in out, idcol is None, table)


REPL = os.path.join(REPO, 'resources', 'peer', 'replication.sh')
SETUP = os.path.join(REPO, 'resources', 'peer', 'setup.sh')


def bash(script, *args):
    return subprocess.run(['bash', '-c', 'source "$1" --functions-only; shift; ' + script, 'x', REPL, *args],
                          capture_output=True, text=True, timeout=30)


class Replication(unittest.TestCase):

    def test_syntax(self):
        for f in (REPL, SETUP):
            subprocess.run(['bash', '-n', f], check=True)

    def merge(self, cur, seed, dom):
        p = bash('gtid_merge "$1" "$2" "$3"', cur, seed, dom)
        return p.returncode, p.stdout.strip()

    def test_merge_empty_current_position(self):
        self.assertEqual(self.merge('', '1-1-100', '1'), (0, '1-1-100'))

    def test_merge_keeps_other_domains_and_replaces_the_writers(self):
        self.assertEqual(self.merge('0-2-50,1-1-10', '1-1-100', '1'), (0, '0-2-50,1-1-100'))
        self.assertEqual(self.merge('0-2-50', '1-1-100', '1'), (0, '0-2-50,1-1-100'))
        # domain 1 must not match 11 or 10
        self.assertEqual(self.merge('11-3-1,10-3-2', '1-1-100', '1'), (0, '11-3-1,10-3-2,1-1-100'))

    def test_merge_takes_only_the_writers_domain_from_the_seed(self):
        self.assertEqual(self.merge('0-2-50', '0-9-999,1-1-100', '1'), (0, '0-2-50,1-1-100'))
        self.assertEqual(self.merge('', '2-4-8,1-1-100,3-5-9', '1'), (0, '1-1-100'))

    def test_merge_without_the_writers_domain_keeps_the_others(self):
        self.assertEqual(self.merge('0-2-50', '0-9-999,2-1-1', '1'), (0, '0-2-50'))
        self.assertEqual(self.merge('', '', '1'), (0, ''))
        self.assertEqual(self.merge('0-2-50', '', '1'), (0, '0-2-50'))
        self.assertEqual(self.merge('0-2-50', '1-1-1', 'x; y')[0], 1)

    def test_seed_lines_are_anchored(self):
        with tempfile.NamedTemporaryFile('w', suffix='.sql') as fh:
            fh.write("-- dsip_writer_domain=1\n"
                     "INSERT INTO t VALUES ('-- SET GLOBAL gtid_slave_pos=\\'9-9-9\\';');\n"
                     "  -- SET GLOBAL gtid_slave_pos='8-8-8';\n"
                     "-- SET GLOBAL gtid_slave_pos='0-2-50,1-1-100';\n")
            fh.flush()
            self.assertEqual(bash('seed_pos "$1"', fh.name).stdout.strip(), '0-2-50,1-1-100')
            self.assertEqual(bash('seed_domain "$1"', fh.name).stdout.strip(), '1')
        with tempfile.NamedTemporaryFile('w', suffix='.sql') as fh:
            fh.write('-- nothing\n')
            fh.flush()
            # header line missing: an error, not an empty position
            p = bash('seed_pos "$1" || echo rc=$?', fh.name)
            self.assertEqual(p.stdout.strip(), 'rc=1')
            self.assertEqual(bash('seed_domain "$1"', fh.name).stdout.strip(), '')

    def test_seed_pos_empty_and_multi_domain(self):
        for line, want in (("''", ''), ("'0-2-50,1-1-100'", '0-2-50,1-1-100'), ("'1-1-100'", '1-1-100')):
            with tempfile.NamedTemporaryFile('w', suffix='.sql') as fh:
                fh.write("-- dsip_writer_domain=1\n-- SET GLOBAL gtid_slave_pos=%s;\n" % line)
                fh.flush()
                p = bash('seed_pos "$1" || echo rc=$?', fh.name)
                self.assertEqual((p.stdout, p.returncode), ('%s\n' % want, 0))

    def test_tunnel_key_cannot_listen_and_ssh_files_are_root_owned(self):
        with open(REPL) as fh:
            text = fh.read()
        # "none" is not valid in authorized_keys (sshd skips the line)
        self.assertNotIn('permitlisten="none"', text)
        self.assertIn('permitlisten="127.0.0.1:1"', text)
        # not a mariadb-dump option: the dump would fail at once
        self.assertNotIn('--lock-wait-timeout', text)
        for f in (REPL, SETUP):
            with open(f) as fh:
                t = fh.read()
            self.assertNotIn('| head', t)
            self.assertIn('put_ssh_file', t)
            self.assertIn('mktemp', t)


class Stubbed(unittest.TestCase):
    """cmd_start / cmd_dump with a fake `mysql` first on PATH that logs its calls."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.log = os.path.join(self.tmp.name, 'calls')
        self.stub = os.path.join(self.tmp.name, 'mysql')
        with open(self.stub, 'w') as fh:
            fh.write('''#!/bin/bash
input=""
[[ -t 0 ]] || input=$(cat)
echo "ARGS: $* | $input" >> "$STUB_LOG"
case "$*" in
  *"@@log_bin"*) echo 1 ;;
  *"@@gtid_slave_pos"*) echo "${STUB_SLAVE_POS:-}" ;;
  *"@@gtid_domain_id"*) echo 1 ;;
  *"@@gtid_binlog_pos"*) echo "${STUB_BINLOG_POS:-}" ;;
  *PROCESSLIST*) echo -n "$STUB_BUSY" ;;
esac
exit 0
''')
        os.chmod(self.stub, 0o755)
        self.cnf = os.path.join(self.tmp.name, 'active.cnf')
        with open(self.cnf, 'w') as fh:
            fh.write('[mariadbd]\nlcr.replicate_do_table = kamailio.dsip_lcr_carriers\n')
        self.pw = os.path.join(self.tmp.name, 'pw')
        with open(self.pw, 'w') as fh:
            fh.write('A' * 20 + '\n')

    def run_fn(self, script, env=None):
        e = dict(os.environ, PATH=self.tmp.name + ':' + os.environ['PATH'], STUB_LOG=self.log)
        e.update(env or {})
        p = subprocess.run(['bash', '-c', 'source "$1" --functions-only; ACTIVE=$2; NODE=sbc; ' + script,
                            'x', REPL, self.cnf], capture_output=True, text=True, timeout=30, env=e, stdin=subprocess.DEVNULL)
        calls = ''
        if os.path.exists(self.log):
            with open(self.log) as fh:
                calls = fh.read()
        return p, calls

    def seed(self, text):
        path = os.path.join(self.tmp.name, 'seed.sql')
        with open(path, 'w') as fh:
            fh.write(text)
        return path

    def start(self, seed_text, slave_pos=''):
        return self.run_fn('cmd_start "%s" "%s"' % (self.seed(seed_text), self.pw), {'STUB_SLAVE_POS': slave_pos})

    def test_bad_seed_fails_before_any_destructive_step(self):
        for text in ("-- dsip_writer_domain=1\n",                       # no position header
                     "-- SET GLOBAL gtid_slave_pos='1-1-5';\n",         # no writer domain marker
                     "-- dsip_writer_domain=x\n-- SET GLOBAL gtid_slave_pos='';\n"):
            p, calls = self.start(text)
            self.assertNotEqual(p.returncode, 0, text)
            self.assertNotIn('STOP ALL SLAVES', calls)
            self.assertNotIn('kamailio', calls.replace('replicate', ''), text)

    def test_long_queries_ignore_replication_and_daemon_threads(self):
        with open(os.path.join(REPO, 'resources', 'peer', 'replication.sh')) as fh:
            src = fh.read()
        self.assertIn("COMMAND IN ('Query', 'Execute')", src)
        self.assertNotIn("COMMAND <> 'Sleep'", src)

    def test_start_with_empty_position_sets_receivers_other_domains(self):
        p, calls = self.start("-- dsip_writer_domain=1\n-- SET GLOBAL gtid_slave_pos='';\n", '0-2-50,1-1-10')
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("SET GLOBAL gtid_slave_pos = '0-2-50';", calls)
        # read only after every replica stopped, so no other domain moves after the read
        self.assertLess(calls.index('STOP ALL SLAVES'), calls.index('@@gtid_slave_pos'))

    def test_start_takes_only_the_writers_domain_from_two(self):
        p, calls = self.start("-- dsip_writer_domain=1\n-- SET GLOBAL gtid_slave_pos='0-9-9,1-1-100';\n", '0-2-50')
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("SET GLOBAL gtid_slave_pos = '0-2-50,1-1-100';", calls)

    def test_dump_refuses_while_a_long_query_runs(self):
        p, calls = self.run_fn('cmd_dump', {'STUB_BUSY': '42\t300\tSELECT 1\n'})
        self.assertNotEqual(p.returncode, 0)
        self.assertIn('over 60 s', p.stderr)
        self.assertIn('TIME > 60', calls)
        self.assertIn('ID <> CONNECTION_ID()', calls)

    def test_dump_runs_without_a_lock_wait_flag(self):
        dump = os.path.join(self.tmp.name, 'mariadb-dump')
        with open(dump, 'w') as fh:
            fh.write('#!/bin/bash\necho "DUMP $*"\n')
        os.chmod(dump, 0o755)
        p, _ = self.run_fn('cmd_dump')
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn('-- dsip_writer_domain=1', p.stdout)
        self.assertIn('DUMP --single-transaction --gtid --master-data=2', p.stdout)
        self.assertNotIn('lock-wait', p.stdout)
        self.assertIn('no binlogged transactions', p.stderr)

    # ---- cmd_stage / cmd_activate ----

    def fake_install(self):
        with open(os.path.join(self.tmp.name, 'install'), 'w') as fh:
            fh.write('#!/bin/bash\necho "INSTALL $*" >> "$STUB_LOG"\n')
        os.chmod(os.path.join(self.tmp.name, 'install'), 0o755)

    def activate(self, staged_text, mkdir=None):
        self.fake_install()
        staged = os.path.join(self.tmp.name, 'staged.cnf')
        with open(staged, 'w') as fh:
            fh.write(staged_text)
        active = os.path.join(self.tmp.name, 'act.cnf')
        p, calls = self.run_fn('STAGED=%s; ACTIVE=%s; cmd_activate' % (staged, active))
        return p, calls, staged, active

    def test_stage_writes_inert_file(self):
        d = os.path.join(self.tmp.name, 'cnfd')
        os.mkdir(d)
        p, _ = self.run_fn('cmd_stage 2 lcr', {'DSIP_CNF_DIR': d})
        self.assertEqual(p.returncode, 0, p.stderr)
        with open(os.path.join(d, '60-replication.cnf.staged')) as fh:
            t = fh.read()
        self.assertIn('log_bin           = /var/log/mysql/mariadb-bin', t)
        self.assertIn('lcr.replicate_do_table = kamailio.dsip_lcr_carriers', t)

    def test_activate_normal_creates_missing_dir_mysql_0750(self):
        b = os.path.join(self.tmp.name, 'newdir')
        p, calls, staged, active = self.activate('[mariadbd]\nlog_bin = %s/mariadb-bin\n' % b)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn('INSTALL -d -o mysql -g mysql -m 0750 %s' % b, calls)
        self.assertTrue(os.path.exists(active))
        self.assertFalse(os.path.exists(staged))

    def test_activate_bad_log_bin_aborts_before_the_rename(self):
        for text in ('[mariadbd]\nserver_id = 1\n', '[mariadbd]\nlog_bin = mariadb-bin\n',
                     '[mariadbd]\nlog_bin = rel/mariadb-bin\n', '[mariadbd]\nlog_bin = /var/log/mysql/\n',
                     '[mariadbd]\nlog_bin = /var/log/my\rsql/x\n'):
            p, calls, staged, active = self.activate(text)
            self.assertNotEqual(p.returncode, 0, text)
            self.assertTrue(os.path.exists(staged), text)
            self.assertFalse(os.path.exists(active), text)
            self.assertNotIn('INSTALL', calls)

    def test_activate_last_log_bin_wins_and_log_dash_bin_and_blanks(self):
        a, b = os.path.join(self.tmp.name, 'first'), os.path.join(self.tmp.name, 'second')
        p, calls, _, active = self.activate('[mariadbd]\nlog_bin = %s/x\n  log-bin=%s/y   \t\n' % (a, b))
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn('INSTALL -d -o mysql -g mysql -m 0750 %s\n' % b, calls)
        self.assertNotIn(a, calls)

    def test_activate_leaves_an_existing_directory_alone(self):
        d = os.path.join(self.tmp.name, 'datadir')
        os.mkdir(d)
        p, calls, _, active = self.activate('[mariadbd]\nlog_bin = %s/mariadb-bin\n' % d)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertNotIn('INSTALL', calls)
        self.assertTrue(os.path.exists(active))

    def test_activate_refuses_a_symlinked_directory(self):
        real = os.path.join(self.tmp.name, 'real')
        os.mkdir(real)
        link = os.path.join(self.tmp.name, 'link')
        os.symlink(real, link)
        p, calls, staged, active = self.activate('[mariadbd]\nlog_bin = %s/mariadb-bin\n' % link)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn('symlink', p.stderr)
        self.assertTrue(os.path.exists(staged))
        self.assertFalse(os.path.exists(active))
        self.assertNotIn('INSTALL', calls)

    # ---- fix-binlog-dir ----

    def binlog_setup(self, files=('mariadb-bin.000001', 'error.log'), base='mariadb-bin', dmode=0o2750):
        d = os.path.join(self.tmp.name, 'logs')
        os.mkdir(d)
        for name in files:
            open(os.path.join(d, name), 'w').close()
            os.chmod(os.path.join(d, name), 0o660)
        os.chmod(d, dmode)
        with open(self.cnf, 'a') as fh:
            fh.write('log_bin = %s/%s\n' % (d, base))
        # stat reports the owner/group from the environment; modes are real
        with open(os.path.join(self.tmp.name, 'stat'), 'w') as fh:
            fh.write('''#!/bin/bash
if [[ $1 == -c && $2 == %U ]]; then echo "${STUB_OWNER:-mysql}"; exit 0; fi
if [[ $1 == -c && $2 == %G ]]; then
  if [[ -d $3 ]]; then echo "${STUB_GROUP:-mysql}"; else echo "${STUB_FGROUP:-${STUB_GROUP:-mysql}}"; fi
  exit 0
fi
exec /usr/bin/stat "$@"
''')
        with open(os.path.join(self.tmp.name, 'chgrp'), 'w') as fh:
            fh.write('#!/bin/bash\necho "chgrp $*" >> "$STUB_LOG"\nexit 0\n')
        for n in ('stat', 'chgrp'):
            os.chmod(os.path.join(self.tmp.name, n), 0o755)
        return d

    def mode(self, path):
        return oct(os.stat(path).st_mode & 0o7777)

    def test_fix_binlog_dir_clears_setgid_and_only_touches_binlogs(self):
        d = self.binlog_setup()
        p, calls = self.run_fn('cmd_fix_binlog_dir', {'STUB_GROUP': 'mysql'})
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(self.mode(d), '0o750')   # setgid gone
        p, calls = self.run_fn('cmd_fix_binlog_dir', {'STUB_GROUP': 'adm'})
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn('chgrp mysql %s\n' % d, calls)
        self.assertIn('chgrp mysql %s/mariadb-bin.000001' % d, calls)
        self.assertNotIn('error.log', calls)
        self.assertEqual(self.mode(os.path.join(d, 'mariadb-bin.000001')), '0o640')
        self.assertEqual(self.mode(os.path.join(d, 'error.log')), '0o660')

    def test_fix_binlog_dir_refuses_a_dir_not_owned_by_mysql(self):
        d = self.binlog_setup()
        p, calls = self.run_fn('cmd_fix_binlog_dir', {'STUB_OWNER': 'root', 'STUB_GROUP': 'adm'})
        self.assertNotEqual(p.returncode, 0)
        self.assertIn('not owned by mysql', p.stderr)
        self.assertNotIn('chgrp', calls)
        self.assertEqual(self.mode(d), '0o2750')

    def test_fix_binlog_dir_finishes_files_after_an_interrupted_run(self):
        d = self.binlog_setup(dmode=0o750)   # dir already fixed
        p, calls = self.run_fn('cmd_fix_binlog_dir', {'STUB_GROUP': 'mysql', 'STUB_FGROUP': 'adm'})
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertNotIn('chgrp mysql %s\n' % d, calls)
        self.assertIn('chgrp mysql %s/mariadb-bin.000001' % d, calls)
        self.assertEqual(self.mode(os.path.join(d, 'mariadb-bin.000001')), '0o640')
        # group mysql but group-writable (0660) is fixed too
        d2 = os.path.join(d, 'mariadb-bin.000002')
        open(d2, 'w').close()
        os.chmod(d2, 0o660)
        p, calls = self.run_fn('cmd_fix_binlog_dir', {'STUB_GROUP': 'mysql', 'STUB_FGROUP': 'mysql'})
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(self.mode(d2), '0o640')

    def test_fix_binlog_dir_refuses_glob_and_dot_basenames(self):
        for base in ('mariadb-*', 'a?b', 'x[1]', '..'):
            self.setUp()
            d = self.binlog_setup(base=base)
            p, calls = self.run_fn('cmd_fix_binlog_dir', {'STUB_GROUP': 'adm'})
            self.assertNotEqual(p.returncode, 0, base)
            self.assertNotIn('chgrp', calls)
            self.assertEqual(self.mode(d), '0o2750')

    # ---- tunnel-sshd ----

    MARK_B = '# BEGIN dsiprepl (managed by replication.sh tunnel-sshd; keep this block last)\n'
    MARK_E = '# END dsiprepl\n'
    BASE = 'Port 22\nAllowTcpForwarding yes\n'

    def sshd_setup(self, t_ok=True, leak=False, base=BASE, camel=False, t_live_fail=False,
                   root_cur_fail=False, override=False, cp_restore_fail=False,
                   mv_restore_fail=False):
        self.cfg = os.path.join(self.tmp.name, 'sshd_config')
        with open(self.cfg, 'w') as fh:
            fh.write(base)
        with open(os.path.join(self.tmp.name, 'sshd'), 'w') as fh:
            fh.write('''#!/bin/bash
echo "sshd $*" >> "$STUB_LOG"
f=""; mode=""; c=""
while [[ $# -gt 0 ]]; do case "$1" in -f) f=$2; shift ;; -t) mode=t ;; -T) mode=T ;; -C) c=$2; shift ;; esac; shift; done
has=0; grep -q "BEGIN dsiprepl" "$f" && has=1
if [[ $mode == t ]]; then
  [[ $has == 1 && -n "$STUB_T_FAIL" ]] && { echo bad >&2; exit 255; }
  [[ $has == 1 && -n "$STUB_T_LIVE_FAIL" && $f == "$DSIP_SSHD_CONFIG" ]] && { echo bad >&2; exit 255; }
  exit 0
fi
[[ $c == *laddr=127.0.0.1,lport=22* ]] || { echo "missing laddr/lport" >&2; exit 254; }
out() {
  if [[ -n "$STUB_CAMEL" ]]; then
    sed -E 's/^allowtcpforwarding/AllowTcpForwarding/;s/^allowstreamlocalforwarding/AllowStreamLocalForwarding/;s/^permitopen/PermitOpen/;s/^permitlisten/PermitListen/;s/^allowagentforwarding/AllowAgentForwarding/;s/^x11forwarding/X11Forwarding/;s/^permittty/PermitTTY/;s/^permituserrc/PermitUserRC/;s/^forcecommand/ForceCommand/'
  else cat; fi
}
if [[ $c == user=root* && -n "$STUB_ROOT_CUR_FAIL" && $f == "$DSIP_SSHD_CONFIG" ]]; then echo bad >&2; exit 255; fi
if [[ $c == user=dsiprepl* && $has == 1 ]]; then
  po="127.0.0.1:3306"; [[ -n "$STUB_OVERRIDE" ]] && po="any"
  printf '%s\\n' "allowtcpforwarding local" "allowstreamlocalforwarding no" "permitopen $po" "permitlisten none" \\
    "allowagentforwarding no" "x11forwarding no" "permittty no" "permituserrc no" "forcecommand /bin/false" | out
else
  printf '%s\\n' "allowtcpforwarding yes" "allowstreamlocalforwarding yes" "permitopen any" | out
  [[ $has == 1 && -n "$STUB_LEAK" ]] && echo "forcecommand /bin/false"
fi
exit 0
''')
        with open(os.path.join(self.tmp.name, 'systemctl'), 'w') as fh:
            fh.write('#!/bin/bash\necho "systemctl $*" >> "$STUB_LOG"\n')
        with open(os.path.join(self.tmp.name, 'cp'), 'w') as fh:
            fh.write('#!/bin/bash\n[[ -n "$STUB_CP_FAIL" && "$*" == *.restore.* ]] && exit 1\nexec /usr/bin/cp "$@"\n')
        with open(os.path.join(self.tmp.name, 'mv'), 'w') as fh:
            # fails only when the backup itself is moved back (the fallback)
            fh.write('#!/bin/bash\n[[ -n "$STUB_MV_FAIL" && "$*" == *dsiprepl-bak.* ]] && exit 1\nexec /usr/bin/mv "$@"\n')
        for n in ('sshd', 'systemctl', 'cp', 'mv'):
            os.chmod(os.path.join(self.tmp.name, n), 0o755)
        env = {'DSIP_SSHD_CONFIG': self.cfg}
        for flag, var in ((not t_ok, 'STUB_T_FAIL'), (leak, 'STUB_LEAK'), (camel, 'STUB_CAMEL'),
                          (t_live_fail, 'STUB_T_LIVE_FAIL'), (root_cur_fail, 'STUB_ROOT_CUR_FAIL'),
                          (override, 'STUB_OVERRIDE'), (cp_restore_fail, 'STUB_CP_FAIL'),
                          (mv_restore_fail, 'STUB_MV_FAIL')):
            if flag:
                env[var] = '1'
        return env

    def cfg_text(self):
        with open(self.cfg) as fh:
            return fh.read()

    def side_files(self):
        return sorted(f for f in os.listdir(self.tmp.name) if f.startswith('sshd_config.'))

    def assert_refused_untouched(self, env, text, msg=None):
        p, calls = self.run_fn('cmd_tunnel_sshd', env)
        self.assertNotEqual(p.returncode, 0)
        if msg:
            self.assertIn(msg, p.stderr)
        self.assertEqual(self.cfg_text(), text)
        self.assertEqual(self.side_files(), [])
        self.assertNotIn('systemctl', calls)
        return p, calls

    def test_sshd_failing_t_on_the_candidate_never_replaces_the_live_file(self):
        env = self.sshd_setup(t_ok=False)
        p, calls = self.assert_refused_untouched(env, self.BASE, 'sshd -t')
        # the live file was never the target of a -t that saw the block
        self.assertNotIn('-t -f %s\n' % self.cfg, [l.split('sshd ', 1)[1] + '\n' for l in calls.splitlines() if 'BEGIN' in l])

    def test_sshd_leaked_match_refused_live_unchanged(self):
        env = self.sshd_setup(leak=True)
        self.assert_refused_untouched(env, self.BASE, 'leak')

    def test_sshd_reversed_markers_refused(self):
        t = 'Port 22\n' + self.MARK_E + 'Match User dsiprepl\n' + self.MARK_B
        self.assert_refused_untouched(self.sshd_setup(base=t), t)

    def test_sshd_nested_markers_refused(self):
        t = 'Port 22\n' + self.MARK_B + self.MARK_B + 'Match User dsiprepl\n' + self.MARK_E + self.MARK_E
        self.assert_refused_untouched(self.sshd_setup(base=t), t)

    def test_sshd_directive_after_end_refused_but_comments_ok(self):
        t = 'Port 22\n' + self.MARK_B + 'Match User dsiprepl\n' + self.MARK_E + 'PermitRootLogin no\n'
        self.assert_refused_untouched(self.sshd_setup(base=t), t, 'after the dsiprepl block')
        self.setUp()
        t = 'Port 22\n' + self.MARK_B + 'Match User dsiprepl\n' + self.MARK_E + '\n# note\n'
        p, _ = self.run_fn('cmd_tunnel_sshd', self.sshd_setup(base=t))
        self.assertEqual(p.returncode, 0, p.stderr)

    def test_sshd_root_effective_change_refused(self):
        # an earlier Match can't be modelled by the stub; the leak flag changes root's output
        env = self.sshd_setup(leak=True)
        self.assert_refused_untouched(env, self.BASE)

    def test_sshd_t_failure_for_root_on_current_config_refused(self):
        env = self.sshd_setup(root_cur_fail=True)
        self.assert_refused_untouched(env, self.BASE, 'sshd -T fails for root')

    def test_sshd_earlier_match_overriding_a_directive_refused(self):
        env = self.sshd_setup(override=True)
        self.assert_refused_untouched(env, self.BASE, 'permitopen 127.0.0.1:3306')

    def test_sshd_camelcase_output_accepted(self):
        env = self.sshd_setup(camel=True)
        p, calls = self.run_fn('cmd_tunnel_sshd', env)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn('systemctl reload ssh', calls)
        self.assertIn('laddr=127.0.0.1,lport=22', calls)

    def test_sshd_permissions_of_the_live_file_preserved(self):
        env = self.sshd_setup()
        os.chmod(self.cfg, 0o600)
        p, _ = self.run_fn('cmd_tunnel_sshd', env)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(self.mode(self.cfg), '0o600')
        self.assertEqual(self.side_files().__len__(), 1)   # only the backup is left

    def test_sshd_live_failure_after_replace_is_restored(self):
        env = self.sshd_setup(t_live_fail=True)
        p, calls = self.run_fn('cmd_tunnel_sshd', env)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn('restored', p.stderr)
        self.assertNotIn('FAILED', p.stderr)
        self.assertEqual(self.cfg_text(), self.BASE)
        self.assertNotIn('systemctl', calls)

    def test_sshd_restore_falls_back_to_moving_the_backup(self):
        # the copy fails (e.g. /etc full): moving the backup back needs no space
        env = self.sshd_setup(t_live_fail=True, cp_restore_fail=True)
        p, calls = self.run_fn('cmd_tunnel_sshd', env)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn('restored', p.stderr)
        self.assertNotIn('RESTORE FAILED', p.stderr)
        self.assertEqual(self.cfg_text(), self.BASE)
        self.assertNotIn('systemctl', calls)

    def test_sshd_failed_restore_is_loud(self):
        env = self.sshd_setup(t_live_fail=True, cp_restore_fail=True, mv_restore_fail=True)
        p, calls = self.run_fn('cmd_tunnel_sshd', env)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn('RESTORE FAILED', p.stderr)
        self.assertIn('MAY BE BROKEN', p.stderr)
        self.assertIn('sshd_config.dsiprepl-bak.', p.stderr)
        self.assertNotIn('restored', p.stderr)
        self.assertNotIn('systemctl', calls)

    def test_sshd_good_run_appends_block_reloads_and_is_idempotent(self):
        env = self.sshd_setup()
        os.chmod(self.cfg, 0o644)
        p, calls = self.run_fn('cmd_tunnel_sshd', env)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn('systemctl reload ssh', calls)
        self.assertNotIn('restart', calls)
        t = self.cfg_text()
        self.assertTrue(t.startswith('Port 22\nAllowTcpForwarding yes\n# BEGIN dsiprepl'))
        for line in ('Match User dsiprepl', 'AllowTcpForwarding local', 'AllowStreamLocalForwarding no',
                     'PermitOpen 127.0.0.1:3306', 'PermitListen none', 'AllowAgentForwarding no',
                     'X11Forwarding no', 'PermitTTY no', 'PermitUserRC no', 'ForceCommand /bin/false'):
            self.assertIn('    ' + line if not line.startswith('Match') else line, t)
        self.assertTrue(t.rstrip().endswith('# END dsiprepl'))
        self.assertEqual(self.mode(self.cfg), '0o644')
        baks = [f for f in os.listdir(self.tmp.name) if f.startswith('sshd_config.dsiprepl-bak.')]
        self.assertEqual(len(baks), 1)
        with open(self.log, 'w'):
            pass
        p, calls = self.run_fn('cmd_tunnel_sshd', env)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(self.cfg_text(), t)
        self.assertEqual(t.count('BEGIN dsiprepl'), 1)
        self.assertIn('systemctl reload ssh', calls)   # reloads even when nothing changed
        self.assertEqual(len(self.side_files()), 1)    # no new backup, no temp file

    def test_sshd_replaces_an_older_block_between_the_markers(self):
        env = self.sshd_setup(base='Port 22\n' + self.MARK_B + 'Match User dsiprepl\n    PermitTTY yes\n' + self.MARK_E)
        p, _ = self.run_fn('cmd_tunnel_sshd', env)
        self.assertEqual(p.returncode, 0, p.stderr)
        t = self.cfg_text()
        self.assertNotIn('PermitTTY yes', t)
        self.assertEqual(t.count('Match User dsiprepl'), 1)


if __name__ == '__main__':
    unittest.main()
