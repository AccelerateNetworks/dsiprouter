"""Binlog-volume reductions in ocnfraud: attest_cache's no-op-skipping upsert
and cdr_cache's delta refresh. A fake connection records the SQL."""
import importlib.util
import os
import re
import sys
import tempfile
import types
import unittest

from _helpers import GUI

PKG = '_ocnfraud_binlog_pkg'


class FakeCursor:
    def __init__(self, conn):
        self.conn = conn
        self.rowcount = 0
        self._row = None

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def execute(self, sql, params=None):
        sql = ' '.join(sql.split())
        self.conn.log.append(sql)
        self.rowcount = 7
        self._row = None
        if 'information_schema.tables' in sql:
            self._row = {'1': 1} if self.conn.exists else None
        elif sql.startswith('SELECT COUNT(*)'):
            name = re.search(r'FROM `(\w+)`', sql).group(1)
            self._row = {'c': self.conn.counts[name]}
        for needle, exc in self.conn.fail_on:
            if needle in sql:
                raise exc

    def fetchone(self):
        return self._row


class FakeConn:
    def __init__(self, exists=True, counts=None, fail_on=(), rollback_fails=False):
        self.log = []
        self.rollback_fails = rollback_fails
        self.exists = exists
        self.counts = counts or {'ocn_dedup_cdrs_full': 5, 'tmp_ocn_cdrs_new': 5}
        self.fail_on = list(fail_on)

    def cursor(self):
        return FakeCursor(self)

    def begin(self):
        self.log.append('<BEGIN>')

    def commit(self):
        self.log.append('<COMMIT>')

    def rollback(self):
        self.log.append('<ROLLBACK>')
        if self.rollback_fails:
            raise ConnectionError('connection gone')


def load(name, conn):
    """Import gui/modules/ocnfraud/<name>.py as a submodule of a stub package
    whose db.connection() yields `conn`."""
    from contextlib import contextmanager
    pkg = types.ModuleType(PKG)
    pkg.__path__ = []
    sys.modules[PKG] = pkg
    db = types.ModuleType(PKG + '.db')

    @contextmanager
    def connection():
        yield conn
    db.connection = connection
    sys.modules[PKG + '.db'] = db
    hr = types.ModuleType(PKG + '.htable_reload')
    hr.reload_htable = lambda *a, **k: None
    sys.modules[PKG + '.htable_reload'] = hr
    path = os.path.join(GUI, 'modules', 'ocnfraud', name + '.py')
    spec = importlib.util.spec_from_file_location(f'{PKG}.{name}', path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def unload():
    for k in [k for k in sys.modules if k.startswith(PKG)]:
        del sys.modules[k]


class AttestRefreshSql(unittest.TestCase):

    def setUp(self):
        self.conn = FakeConn()
        self.mod = load('attest_cache', self.conn)
        self.addCleanup(unload)

    def test_refresh_reads_committed_first(self):
        self.mod.refresh(reload=False)
        self.assertEqual(self.conn.log[0], 'SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED')
        self.assertIn('INSERT INTO dsip_tn_attest_cache', self.conn.log[1])

    def test_conditional_updated_at_first_and_null_safe(self):
        sql = ' '.join(self.mod.REFRESH_SQL.split())
        tail = sql.split('ON DUPLICATE KEY UPDATE', 1)[1]
        self.assertTrue(tail.strip().startswith('updated_at = IF('), tail)
        self.assertIn('best_rank <=> VALUES(best_rank)', tail)
        # strings compared as bytes (case-insensitive collation)
        for col in ('best_attest', 'best_ocn_code'):
            self.assertIn(f'BINARY {col} <=> BINARY VALUES({col})', tail)
        self.assertIn('updated_at, NOW())', tail)
        # the value assignments come after the updated_at one
        for col in ('best_rank', 'best_attest', 'best_ocn_code'):
            self.assertGreater(tail.index(f'{col} = VALUES({col})'), tail.index('NOW()'))
        # no unconditional NOW()
        self.assertEqual(tail.count('NOW()'), 1)

    def test_refresh_sql_still_formats(self):
        sql, params = self.mod._refresh_sql_and_params(180, ['5550100'])
        self.assertIn('%(otn0)s', sql)
        self.assertEqual(params['otn0'], '5550100')


class CdrRefresh(unittest.TestCase):

    def run_refresh(self, conn):
        mod = load('cdr_cache', conn)
        self.addCleanup(unload)
        with tempfile.TemporaryDirectory() as d:
            mod.LOCK_PATH = os.path.join(d, 'lock')
            return mod.refresh()

    def sql(self, conn):
        return [s for s in conn.log if not s.startswith('<')]

    def test_first_run_full_build_no_swap_of_missing_table(self):
        conn = FakeConn(exists=False)
        n = self.run_refresh(conn)
        log = '\n'.join(conn.log)
        self.assertEqual(n, 7)
        self.assertIn('CREATE TABLE `ocn_dedup_cdrs_full_new`', log)
        self.assertIn('RENAME TABLE `ocn_dedup_cdrs_full_new` TO `ocn_dedup_cdrs_full`', log)
        self.assertNotIn('TEMPORARY', log)
        self.assertNotIn('<BEGIN>', log)

    def test_delta_path(self):
        conn = FakeConn(exists=True)
        n = self.run_refresh(conn)
        log = conn.log
        text = '\n'.join(log)
        self.assertEqual(n, 5)
        self.assertNotIn('RENAME', text)
        self.assertNotIn('CREATE TABLE', text)
        self.assertIn('CREATE TEMPORARY TABLE `tmp_ocn_cdrs_new`', text)
        self.assertIn('KEY `idx_sip_call_id`', text)
        self.assertIn('FROM `ocn_dedup_cdrs_full_live`', text)
        # the hash covers the raw call id (length-prefixed) and a NULL flag
        self.assertIn('COUNT(*), SUM(CAST(CONV(LEFT(MD5(CONCAT_WS(0x1f, OCTET_LENGTH(sip_call_id), '
                      'sip_call_id, call_start_time, duration, dst_username IS NULL, '
                      "IFNULL(dst_username, ''), is_missed)), 15), 16, 10) AS UNSIGNED))", text)
        self.assertEqual(log[0], 'SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED')
        # delete + insert sit between BEGIN and COMMIT, in that order
        b, c = log.index('<BEGIN>'), log.index('<COMMIT>')
        inside = log[b + 1:c]
        # delete, insert, then the two counts, all before the commit
        self.assertEqual(len(inside), 4)
        self.assertTrue(inside[0].startswith('DELETE t FROM `ocn_dedup_cdrs_full` t JOIN'))
        self.assertTrue(inside[1].startswith('INSERT INTO `ocn_dedup_cdrs_full`'))
        self.assertIn('COUNT(*)', inside[2])
        self.assertIn('COUNT(*)', inside[3])
        self.assertNotIn('<ROLLBACK>', log)
        # every write to the real table is inside the transaction
        for i, s in enumerate(log):
            if re.match(r'(DELETE t FROM|INSERT INTO) `ocn_dedup_cdrs_full`', s):
                self.assertTrue(b < i < c, s)
        # a temporary table is never named twice in one statement
        for s in log:
            for t in ('tmp_ocn_cdrs_new', 'tmp_ocn_cdrs_fp_new', 'tmp_ocn_cdrs_fp_old'):
                if s.startswith('INSERT'):
                    self.assertLessEqual(s.count(f'`{t}`'), 1, s)
        # temporary tables dropped
        for t in ('tmp_ocn_cdrs_new', 'tmp_ocn_cdrs_fp_new', 'tmp_ocn_cdrs_fp_old',
                  'tmp_ocn_cdrs_changed'):
            self.assertIn(f'DROP TEMPORARY TABLE IF EXISTS `{t}`', log)

    def test_rollback_on_error(self):
        boom = RuntimeError('boom')
        conn = FakeConn(exists=True, fail_on=[('INSERT INTO `ocn_dedup_cdrs_full` (', boom)])
        mod = load('cdr_cache', conn)
        self.addCleanup(unload)
        with tempfile.TemporaryDirectory() as d:
            mod.LOCK_PATH = os.path.join(d, 'lock')
            with self.assertRaises(RuntimeError):
                mod.refresh()
        self.assertIn('<ROLLBACK>', conn.log)
        self.assertNotIn('<COMMIT>', conn.log)
        self.assertNotIn('RENAME', '\n'.join(conn.log))
        self.assertIn('DROP TEMPORARY TABLE IF EXISTS `tmp_ocn_cdrs_new`', conn.log)

    def test_count_mismatch_falls_back_to_full_rebuild(self):
        conn = FakeConn(exists=True, counts={'ocn_dedup_cdrs_full': 4, 'tmp_ocn_cdrs_new': 5})
        import io
        import contextlib
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            n = self.run_refresh(conn)
        text = '\n'.join(conn.log)
        self.assertEqual(n, 7)  # full rebuild's INSERT ... SELECT rowcount
        # the wrong delta is rolled back, never committed
        self.assertIn('<ROLLBACK>', conn.log)
        self.assertNotIn('<COMMIT>', conn.log)
        self.assertIn('RENAME TABLE `ocn_dedup_cdrs_full` TO `ocn_dedup_cdrs_full_old`, '
                      '`ocn_dedup_cdrs_full_new` TO `ocn_dedup_cdrs_full`', text)
        self.assertLess(text.index('<ROLLBACK>'), text.index('RENAME TABLE'))
        self.assertIn('rebuilding', err.getvalue())

    def test_rollback_failure_keeps_the_original_error(self):
        conn = FakeConn(exists=True, fail_on=[('INSERT INTO `ocn_dedup_cdrs_full` (', RuntimeError('boom'))],
                        rollback_fails=True)
        with self.assertRaises(RuntimeError) as cm:
            self.run_refresh(conn)
        self.assertIn('boom', str(cm.exception))


if __name__ == '__main__':
    unittest.main()
