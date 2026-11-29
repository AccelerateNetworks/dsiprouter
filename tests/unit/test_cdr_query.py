"""CDR report query (gui/modules/api/api_routes.py generateCDRS) after
upstream's date-range and sort changes (bb337d4a, 067ad00e).

- ORDER BY uses a whitelist of column names indexed by DataTables'
  column + 1. It must list the outer SELECT's columns in order: the 13
  upstream columns plus media_ip, lrn, lcr_carrier and lcr_ocn from the
  LCR fork, and cdrs.js must show them in the same order.
- The acc half of the UNION keeps the fork's filter: only INVITE rows not
  yet folded into a CDR (cdr_id = 0). Upstream lacks it, so completed
  calls were listed twice.
- The CDR email cron calls generateCDRS with dt_from/dt_to; it passed the
  removed dtfilter= keyword and raised TypeError."""
import ast
import os
import re
import unittest

from _helpers import GUI

API_ROUTES = os.path.join(GUI, 'modules', 'api', 'api_routes.py')
CDRS_JS = os.path.join(GUI, 'static', 'js', 'cdrs.js')
CDR_CRON = os.path.join(GUI, 'modules', 'cdr', 'cron_functions.py')

SRC = open(API_ROUTES).read()
GEN = SRC[SRC.index('def generateCDRS('):]
GEN = GEN[:GEN.index('\n@', 1)]


def _whitelist():
    m = re.search(r'_CDR_COLUMNS = (\[.*?\])\n', GEN, re.S)
    return ast.literal_eval(m.group(1))


def _select_aliases(select_sql):
    """Output column names of a SELECT list (top-level commas, AS aliases)."""
    body = select_sql[select_sql.index('SELECT') + 6:select_sql.index('FROM')]
    cols, depth, cur = [], 0, ''
    for ch in body:
        if ch == '(':
            depth += 1
        elif ch == ')':
            depth -= 1
        if ch == ',' and depth == 0:
            cols.append(cur)
            cur = ''
        else:
            cur += ch
    cols.append(cur)
    names = []
    for c in cols:
        c = ' '.join(c.split())
        m = re.search(r'\bAS\s+(\w+)$', c, re.I) or re.search(r'(\w+)$', c)
        names.append(m.group(1))
    return names


LCR_COLS = ast.literal_eval(re.search(r'^LCR_CDR_COLUMNS = (\(.*?\))$', SRC, re.M).group(1))


def _queries(name):
    """The SELECT text, with the LCR column placeholder expanded (the lcr
    schema; on another schema the same positions hold NULL AS <col>)."""
    lcr = ', '.join(LCR_COLS)
    return [m.group(1).replace('{t1_lcr_cols}', lcr).replace('{acc_lcr_cols}', lcr)
            for m in re.finditer(name + r' = \(\s*"""(.*?)"""', GEN, re.S)]


class CdrSort(unittest.TestCase):

    def test_whitelist_matches_the_cdrs_select(self):
        q1 = _queries('query1')
        self.assertEqual(len(q1), 2)  # with and without the cdr id filter
        for q in q1:
            self.assertEqual(_select_aliases(q), _whitelist()[1:])

    def test_acc_half_has_the_same_number_of_columns(self):
        (q2,) = _queries('query2')
        self.assertEqual(len(_select_aliases(q2)), len(_whitelist()) - 1)

    def test_cdrs_js_columns_follow_the_whitelist(self):
        js = open(CDRS_JS).read()
        names = re.findall(r'\{"data": "(\w+)"', js)
        self.assertEqual(names, _whitelist()[1:len(names) + 1])

    def test_order_by_only_from_the_whitelist(self):
        self.assertIn("order_col = _CDR_COLUMNS[col_idx] if isinstance(col_idx, int) and 0 < col_idx < len(_CDR_COLUMNS) else 'call_start_time'", GEN)
        # appended once, in one of two branches, and never inside the UNION halves
        self.assertEqual(len(re.findall(r"sql = sql \+ f?' ORDER BY", GEN)), 2)
        for q in _queries('query1') + _queries('query2'):
            self.assertNotIn('ORDER BY', q)


class LcrColumns(unittest.TestCase):
    """sbc's cdrs/acc have none of the LCR fork columns: select NULL there."""

    class FakeDb:
        def __init__(self, present):
            self.present, self.calls = present, 0

        def execute(self, stmt, params):
            self.calls += 1
            return type('R', (), {'all': lambda _s: [(c,) for c in params['cols'] if c in self.present]})()

    def helper(self):
        from _helpers import load_functions
        import sqlalchemy.sql as sql
        return load_functions(API_ROUTES, ['LCR_CDR_COLUMNS', 'SCHEMA_RECHECK_SECS', '_lcr_cdr_columns_present',
                                           'lcrCdrColumnsSql', '_tables_present', 'tableExists'],
                              inject={'text': sql.text, 'bindparam': sql.bindparam, 'time': self.clock})

    class Clock:
        """Stands in for the time module: monotonic() returns now."""
        def __init__(self):
            self.now = 1000.0

        def monotonic(self):
            return self.now

    def setUp(self):
        self.clock = self.Clock()

    def test_whitelist_order_matches(self):
        self.assertEqual(list(LCR_COLS), _whitelist()[-4:])

    def test_missing_columns_become_null(self):
        try:
            h = self.helper()
        except ImportError:
            self.skipTest('sqlalchemy not installed')
        db = self.FakeDb({'media_ip'})
        self.assertEqual(h.lcrCdrColumnsSql(db, 'acc', 'acc'),
                         'acc.media_ip, NULL AS lrn, NULL AS lcr_carrier, NULL AS lcr_ocn')
        h.lcrCdrColumnsSql(db, 'acc', 'acc')
        self.assertEqual(db.calls, 1)  # cached per table
        self.assertEqual(h.lcrCdrColumnsSql(self.FakeDb(set(LCR_COLS)), 'cdrs', 't1'),
                         't1.media_ip, t1.lrn, t1.lcr_carrier, t1.lcr_ocn')

    def test_missing_columns_are_checked_again_later(self):
        """dsiprouter schema on a running host adds them: no GUI restart needed."""
        try:
            h = self.helper()
        except ImportError:
            self.skipTest('sqlalchemy not installed')
        db = self.FakeDb(set())
        h.lcrCdrColumnsSql(db, 'acc', 'acc')
        db.present = set(LCR_COLS)
        self.assertIn('NULL AS lrn', h.lcrCdrColumnsSql(db, 'acc', 'acc'))
        self.clock.now += h.SCHEMA_RECHECK_SECS
        self.assertEqual(h.lcrCdrColumnsSql(db, 'acc', 'acc'),
                         'acc.media_ip, acc.lrn, acc.lcr_carrier, acc.lcr_ocn')
        self.clock.now += 10 * h.SCHEMA_RECHECK_SECS
        h.lcrCdrColumnsSql(db, 'acc', 'acc')
        self.assertEqual(db.calls, 2)  # complete: cached for good

    def test_missing_table_is_checked_again_later(self):
        try:
            h = self.helper()
        except ImportError:
            self.skipTest('sqlalchemy not installed')
        answers = [0, 1]
        calls = []

        class Db:
            def execute(self, stmt, params):
                calls.append(params['table'])
                n = answers.pop(0)
                return type('R', (), {'scalar': lambda _s: n})()

        db = Db()
        self.assertFalse(h.tableExists(db, 'dsip_lcr_ratedeck'))
        self.assertFalse(h.tableExists(db, 'dsip_lcr_ratedeck'))
        self.clock.now += h.SCHEMA_RECHECK_SECS
        self.assertTrue(h.tableExists(db, 'dsip_lcr_ratedeck'))
        self.clock.now += 10 * h.SCHEMA_RECHECK_SECS
        self.assertTrue(h.tableExists(db, 'dsip_lcr_ratedeck'))
        self.assertEqual(len(calls), 2)

    def test_rate_tables_are_optional(self):
        for table in ('dsip_lcr_ratedeck', 'dsip_lcr_ocn_rates'):
            with self.subTest(table=table):
                i = GEN.index('FROM ' + table)
                self.assertIn(f"if tableExists(db, '{table}')", GEN[i:i + 400])

    def test_cdr_id_filter_is_an_expanding_bind(self):
        self.assertIn("t1.cdr_id IN :cdrfilter", GEN)
        self.assertIn("sql.bindparams(bindparam('cdrfilter', expanding=True))", GEN)

    def test_both_halves_use_the_helper(self):
        self.assertIn("lcrCdrColumnsSql(db, 'cdrs', 't1')", GEN)
        self.assertIn("lcrCdrColumnsSql(db, 'acc', 'acc')", GEN)


class CdrFilters(unittest.TestCase):

    def test_acc_rows_are_uncollected_invites_in_the_window(self):
        (q2,) = _queries('query2')
        self.assertIn('acc.cdr_id = 0', q2)
        self.assertIn("acc.method = 'INVITE'", q2)
        self.assertIn('acc.time >= :dt_from AND acc.time <= :dt_to', q2)

    def test_cdr_rows_in_the_window(self):
        for q in _queries('query1'):
            self.assertIn('{t1_window}', q)
        # call time: dt_to inclusive; 'created' (the cron): half-open, so
        # consecutive runs neither overlap nor leave a gap
        self.assertIn("t1_window = 't1.call_start_time >= :dt_from AND t1.call_start_time <= :dt_to'", GEN)
        self.assertIn("t1_window = 't1.created >= :dt_from AND t1.created < :dt_to'", GEN)

    def test_acc_rows_only_for_an_unfiltered_call_time_window(self):
        self.assertIn("if nonCompletedCalls and len(cdrfilter) == 0 and window == 'call_start_time':", GEN)

    def test_standalone_errors_raise(self):
        self.assertRegex(GEN, r'if run_standalone:\n\s+raise\n\s+return showApiError\(ex\)')
        self.assertNotRegex(GEN, r'run_standalone[^\n]*\n[^\n]*\n\s+return None')


class CdrCron(unittest.TestCase):

    def test_cron_uses_the_current_keywords(self):
        tree = ast.parse(open(CDR_CRON).read())
        calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and ast.unparse(n.func) == 'generateCDRS']
        self.assertEqual(len(calls), 1)
        kws = {k.arg for k in calls[0].keywords}
        self.assertNotIn('dtfilter', kws)
        self.assertTrue({'dt_from', 'dt_to'} <= kws)
        kw = {k.arg: ast.unparse(k.value) for k in calls[0].keywords}
        # completed CDRs by when their row was written, not acc rows by call time
        self.assertEqual(kw['window'], "'created'")
        self.assertEqual(kw['nonCompletedCalls'], 'False')
        src = open(CDR_CRON).read()
        self.assertIn('if sent is True:', src)            # last_sent only after an email went out
        self.assertIn('.replace(microsecond=0)', src)     # whole seconds, like last_sent
        params = ast.parse(GEN.split('\n')[0] + '\n' + '\n'.join(
            GEN.split('\n')[1:GEN.split('\n').index('):') + 1]) + '\n    pass')
        accepted = {a.arg for a in params.body[0].args.args}
        self.assertTrue(kws <= accepted, kws - accepted)



class CdrRequestArgs(unittest.TestCase):
    """parseCdrRequestArgs(): bad input is a ValueError (400), not a 500."""

    @classmethod
    def setUpClass(cls):
        import json
        from datetime import datetime
        from _helpers import load_functions
        cls.ns = load_functions(API_ROUTES, ['CDR_PAGE_MAX', '_parseCdrDatetime', '_jsonFlag', 'parseCdrRequestArgs'],
                                {'json': json, 'datetime': datetime})

    def parse(self, **args):
        return self.ns.parseCdrRequestArgs(args)

    def test_date_only_end_covers_the_whole_day(self):
        from datetime import datetime
        a = self.parse(dt_from='2026-11-28', dt_to='2026-11-28')
        self.assertEqual(a['dt_from'], datetime(2026, 11, 28, 0, 0, 0))
        self.assertEqual(a['dt_to'], datetime(2026, 11, 28, 23, 59, 59))
        self.assertEqual(self.parse(dt_to='2026-11-28 10:00:00')['dt_to'], datetime(2026, 11, 28, 10, 0, 0))

    def test_empty_values_are_not_given(self):
        from datetime import datetime
        a = self.parse(dt_from='', dtfilter='2026-11-01', filter='', email='', nonCompletedCalls='')
        self.assertEqual(a['dt_from'], datetime(2026, 11, 1))
        self.assertIsNone(a['cdrfilter'])
        self.assertFalse(a['send_email'])
        self.assertTrue(a['nonCompletedCalls'])

    def test_bad_values_raise_value_error(self):
        for bad in ({'dt_from': 'yesterday'}, {'dt_to': '2026-13-01'}, {'filter': '1,x'},
                    {'email': 'yes'}, {'email': '1'}, {'start': '-5'}, {'start': 'a'},
                    {'order[0][column]': 'x'}, {'type': 'xml'}):
            with self.assertRaises(ValueError, msg=bad):
                self.parse(**bad)

    def test_paging_is_bounded(self):
        self.assertEqual(self.parse(start='0', length='-1')['filter_params']['page_len'], self.ns.CDR_PAGE_MAX)
        self.assertEqual(self.parse(start='0', length='999999')['filter_params']['page_len'], self.ns.CDR_PAGE_MAX)
        self.assertEqual(self.parse(start='10', length='25')['filter_params'],
                         {'paging': True, 'page_start': 10, 'page_len': 25, 'searching': False, 'ordering': False})

    def test_order_direction_defaults_and_is_limited(self):
        fp = self.parse(**{'order[0][column]': '2'})['filter_params']
        self.assertEqual((fp['order_col'], fp['order_dir']), (3, 'desc'))
        fp = self.parse(**{'order[0][column]': '2', 'order[0][dir]': 'asc; DROP'})['filter_params']
        self.assertEqual(fp['order_dir'], 'desc')

    def test_filter_ids_are_cleaned(self):
        self.assertEqual(self.parse(filter=' 5, 6,,7 ')['cdrfilter'], '5,6,7')


if __name__ == '__main__':
    unittest.main()
