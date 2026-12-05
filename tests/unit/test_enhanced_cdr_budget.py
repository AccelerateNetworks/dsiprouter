"""Enhanced-CDR database budget (gui/modules/enhanced_cdr/query_budget.py).

The GUI runs on bjoern (one process, one thread): a 90 s report query froze
the login page, so the health check's 5 s GET timed out and paged as a SIP
outage (2026-12-05). Each enhanced-CDR request now caps its reads with
MariaDB's SET STATEMENT max_statement_time, and the STIR fetch-IP filter
query is driven from acc's indexed date range."""
import importlib.util
import os
import re
import types
import unittest

from _helpers import GUI

ROUTES = os.path.join(GUI, 'modules', 'enhanced_cdr', 'routes.py')
spec = importlib.util.spec_from_file_location(
    'query_budget', os.path.join(GUI, 'modules', 'enhanced_cdr', 'query_budget.py'))
qb = importlib.util.module_from_spec(spec)
spec.loader.exec_module(qb)


class Clause:
    """Stand-in for sqlalchemy's TextClause: only .text is read."""

    def __init__(self, text):
        self.text = text


class FakeDb:
    def __init__(self):
        self.calls = []
        self.closed = False

    def execute(self, clause, *a, **kw):
        self.calls.append((clause.text if hasattr(clause, 'text') else clause, a, kw))
        return 'result'

    def close(self):
        self.closed = True


class Clock:
    def __init__(self):
        self.t = 100.0

    def __call__(self):
        return self.t


class BudgetedSessionTest(unittest.TestCase):

    def setUp(self):
        self.db, self.clock = FakeDb(), Clock()
        self.s = qb.BudgetedSession(self.db, 30, Clause, clock=self.clock)

    def test_select_gets_time_left(self):
        self.clock.t += 12
        self.assertEqual(self.s.execute(Clause('SELECT 1 FROM acc WHERE x = :x'), {'x': 1}), 'result')
        sql, args, _ = self.db.calls[0]
        self.assertEqual(sql, 'SET STATEMENT max_statement_time=18.00 FOR SELECT 1 FROM acc WHERE x = :x')
        self.assertEqual(args, ({'x': 1},))

    def test_with_and_parenthesised_union_are_reads(self):
        self.s.execute(Clause('\n  WITH t AS (SELECT 1) SELECT * FROM t'))
        self.s.execute(Clause('(SELECT 1) UNION ALL (SELECT 2)'))
        for sql, _, _ in self.db.calls:
            self.assertTrue(sql.startswith('SET STATEMENT max_statement_time='), sql)

    def test_writes_and_ddl_untouched(self):
        for q in ('INSERT INTO t VALUES (1)', 'CREATE TABLE IF NOT EXISTS t (i int)',
                  'UPDATE t SET i = 1', "SET SESSION time_zone = '+00:00'"):
            self.s.execute(Clause(q))
        self.assertEqual([c[0] for c in self.db.calls],
                         ['INSERT INTO t VALUES (1)', 'CREATE TABLE IF NOT EXISTS t (i int)',
                          'UPDATE t SET i = 1', "SET SESSION time_zone = '+00:00'"])

    def test_no_session_variable_is_set(self):
        """A session-level SET would stick to the pooled connection."""
        self.s.execute(Clause('SELECT 1'))
        self.assertNotIn('SESSION', self.db.calls[0][0])

    def test_refuses_once_budget_spent(self):
        self.clock.t += 29.8
        with self.assertRaises(qb.QueryBudgetExceeded):
            self.s.execute(Clause('SELECT 1'))
        self.assertEqual(self.db.calls, [])

    def test_other_attributes_pass_through(self):
        self.s.close()
        self.assertTrue(self.db.closed)

    def test_bind_markers_and_percent_escapes_survive(self):
        q = "SELECT 1 FROM acc WHERE lrn LIKE '+1%%' AND time >= :dtfilter"
        self.s.execute(Clause(q))
        self.assertTrue(self.db.calls[0][0].endswith(q))


class ErrorsAndSettings(unittest.TestCase):

    def test_is_budget_error(self):
        self.assertTrue(qb.is_budget_error(qb.QueryBudgetExceeded('x')))
        orig = Exception(1969, 'Query execution was interrupted (max_statement_time exceeded)')
        wrapped = Exception('(pymysql.err.OperationalError) ...')
        wrapped.orig = orig
        self.assertTrue(qb.is_budget_error(wrapped))
        self.assertTrue(qb.is_budget_error(Exception('... (max_statement_time exceeded)')))
        self.assertFalse(qb.is_budget_error(Exception(1146, "Table 'x' doesn't exist")))

    def test_other_errors_on_budgeted_reads_are_not_budget_errors(self):
        """SQLAlchemy echoes the statement, which now always names max_statement_time."""
        orig = Exception(1146, "Table 'kamailio.nope' doesn't exist")
        e = Exception('(pymysql.err.ProgrammingError) (1146, "Table \'kamailio.nope\' doesn\'t exist")\n'
                      '[SQL: SET STATEMENT max_statement_time=29.87 FOR SELECT 1 FROM nope]')
        e.orig = orig
        self.assertFalse(qb.is_budget_error(e))
        lost = Exception('(pymysql.err.OperationalError) (2013, \'Lost connection\')\n'
                         '[SQL: SET STATEMENT max_statement_time=12.00 FOR SELECT 1]')
        self.assertFalse(qb.is_budget_error(lost))
        timeout = Exception('(pymysql.err.OperationalError) (1969, \'Query execution was interrupted '
                            '(max_statement_time exceeded)\')\n[SQL: SET STATEMENT max_statement_time=1.00 FOR SELECT 1]')
        timeout.orig = Exception(1969, 'Query execution was interrupted (max_statement_time exceeded)')
        self.assertTrue(qb.is_budget_error(timeout))

    def test_budget_seconds(self):
        self.assertEqual(qb.budget_seconds(types.SimpleNamespace()), qb.DEFAULT_BUDGET_SEC)
        self.assertEqual(qb.budget_seconds(types.SimpleNamespace(ENHANCED_CDR_DB_BUDGET_SEC=45)), 45.0)
        for bad in (0, -1, 'x', None):
            self.assertEqual(qb.budget_seconds(types.SimpleNamespace(ENHANCED_CDR_DB_BUDGET_SEC=bad)),
                             qb.DEFAULT_BUDGET_SEC, bad)

    def test_message_is_actionable(self):
        self.assertIn('Narrow the date range', qb.budget_message(30))


def _func(src, name):
    i = src.index(f'def {name}(')
    j = src.find('\n@', i)
    return src[i:j if j > 0 else None]


class RoutesWiring(unittest.TestCase):
    SRC = open(ROUTES).read()

    def test_both_report_endpoints_are_budgeted(self):
        for name in ('getEnhancedCDRS', 'getCdrFilterValues'):
            body = _func(self.SRC, name)
            self.assertIn('db = BudgetedSession(db, budget, text)', body, name)
            # budget wraps after _ensure_table (DDL) and before the first report query
            self.assertLess(body.index('_ensure_table(db)'), body.index('BudgetedSession('), name)
            self.assertLess(body.index('BudgetedSession('), body.index('db.execute('), name)
            self.assertRegex(body, r"is_budget_error\(ex\):\n\s+return jsonify\(\{'error': budget_message\(budget\)\}\), 503",
                             name)

    def test_fetch_ip_filter_is_driven_from_acc(self):
        body = _func(self.SRC, 'getCdrFilterValues')
        q = body[body.index('ss_ip_rows = db.execute('):]
        q = q[:q.index('.fetchall()')]
        self.assertIn('STRAIGHT_JOIN dsip_stirshaken_verification ssv ON ssv.call_id = c.callid', q)
        self.assertNotIn('a.src_gwgroupid = :gwg OR a.dst_gwgroupid = :gwg', q)
        calls = body[body.index('_ss_calls = ('):body.index('ss_ip_rows')]
        self.assertIn('CONVERT(a.callid USING utf8mb4) COLLATE utf8mb4_general_ci', calls)
        self.assertIn('{side}_gwgroupid = :gwg', calls)
        self.assertIn('search_where_a', calls)   # the search box still narrows the list

    def test_fas_flag_map_raises_budget_errors_only(self):
        """a used-up budget must reach the 503 handler; a missing log table is {}"""
        src = self.SRC[self.SRC.index('def _fas_flag_map('):]
        src = src[:src.index('\n\n\n')]
        ns = {'text': lambda s: s, 'is_budget_error': qb.is_budget_error,
              '_fas_flags': lambda *a: set(), '_fas_next_leg': lambda c: None}
        exec(src, ns)

        class Db:
            def __init__(self, exc):
                self.exc = exc

            def execute(self, *a):
                raise self.exc
        with self.assertRaises(qb.QueryBudgetExceeded):
            ns['_fas_flag_map'](Db(qb.QueryBudgetExceeded('used up')), '1', {})
        with self.assertRaises(Exception):
            ns['_fas_flag_map'](Db(Exception(1969, 'Query execution was interrupted (max_statement_time exceeded)')),
                                '1', {})
        self.assertEqual(ns['_fas_flag_map'](Db(Exception(1146, "Table 'dsip_lcr_fas_guard_log' doesn't exist")),
                                             '1', {}), {})

    def test_search_where_a_has_no_format_braces(self):
        """_ss_calls is str.format()ed after search_where_a is appended."""
        body = _func(self.SRC, 'getCdrFilterValues')
        m = re.search(r'search_where_a = """(.*?)"""', body, re.S)
        self.assertNotRegex(m.group(1), r'[{}]')


class FetchIpIndex(unittest.TestCase):
    """(token, fetch_ip) covers the fetch-IP filter list: one index range per call."""

    def test_schema_and_ensure_table_have_it(self):
        sql = open(os.path.join(GUI, '..', 'resources', 'schema', 'fork_schema.sql')).read()
        create = sql[sql.index('CREATE TABLE IF NOT EXISTS `dsip_stirshaken_fetches`'):]
        create = create[:create.index(';')]
        self.assertIn('KEY `idx_token_fetch_ip` (`token`,`fetch_ip`)', create)
        self.assertRegex(sql, r'ALTER TABLE `dsip_stirshaken_fetches`\n  ADD INDEX IF NOT EXISTS `idx_token_fetch_ip` '
                              r'\(`token`,`fetch_ip`\),\n  ALGORITHM=INPLACE, LOCK=NONE;')
        src = open(ROUTES).read()
        self.assertIn('KEY idx_token_fetch_ip (token, fetch_ip)', src)


if __name__ == '__main__':
    unittest.main()
