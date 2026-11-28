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


def _queries(name):
    return [m.group(1) for m in re.finditer(name + r' = \(\s*"""(.*?)"""', GEN, re.S)]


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


class CdrFilters(unittest.TestCase):

    def test_acc_rows_are_uncollected_invites_in_the_window(self):
        (q2,) = _queries('query2')
        self.assertIn('acc.cdr_id = 0', q2)
        self.assertIn("acc.method = 'INVITE'", q2)
        self.assertIn('acc.time >= :dt_from AND acc.time <= :dt_to', q2)

    def test_cdr_rows_in_the_window(self):
        for q in _queries('query1'):
            self.assertIn('t1.call_start_time >= :dt_from AND t1.call_start_time <= :dt_to', q)


class CdrCron(unittest.TestCase):

    def test_cron_uses_the_current_keywords(self):
        tree = ast.parse(open(CDR_CRON).read())
        calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and ast.unparse(n.func) == 'generateCDRS']
        self.assertEqual(len(calls), 1)
        kws = {k.arg for k in calls[0].keywords}
        self.assertNotIn('dtfilter', kws)
        self.assertTrue({'dt_from', 'dt_to'} <= kws)
        params = ast.parse(GEN.split('\n')[0] + '\n' + '\n'.join(
            GEN.split('\n')[1:GEN.split('\n').index('):') + 1]) + '\n    pass')
        accepted = {a.arg for a in params.body[0].args.args}
        self.assertTrue(kws <= accepted, kws - accepted)


if __name__ == '__main__':
    unittest.main()
