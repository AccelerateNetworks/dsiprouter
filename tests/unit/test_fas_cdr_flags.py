"""FAS guard decisions shown as quality flags in Enhanced CDRs (_fas_flags and
friends in gui/modules/enhanced_cdr/routes.py). The helpers are pure or take a
database handle, so they are pulled out of the module source and run on their
own (importing the blueprint needs Flask and a database)."""
import ast
import importlib.util
import os
import re
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ROUTES = os.path.join(REPO, 'gui', 'modules', 'enhanced_cdr', 'routes.py')
JS = os.path.join(REPO, 'gui', 'static', 'js', 'enhanced_cdrs.js')


def _load():
    tree = ast.parse(open(ROUTES).read())
    spec = importlib.util.spec_from_file_location(
        'query_budget', os.path.join(REPO, 'gui', 'modules', 'enhanced_cdr', 'query_budget.py'))
    qb = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(qb)
    ns = {'re': re, 'text': lambda s: s, 'is_budget_error': qb.is_budget_error}
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name in ('_fas_flags', '_fas_next_leg', '_fas_flag_map',
                                                                '_fas_flags_for_row'):
            exec(compile(ast.Module([node], []), ROUTES, 'exec'), ns)
        if isinstance(node, ast.Assign) and any(getattr(t, 'id', '') in ('FAS_FLAGS', 'NUMBER_INVALID_CODES')
                                                 for t in node.targets):
            exec(compile(ast.Module([node], []), ROUTES, 'exec'), ns)
    return ns


NS = _load()


class FakeDB:
    def __init__(self, rows=None, fail=False):
        self.rows, self.fail, self.sql = rows or [], fail, None

    def execute(self, sql, params=None):
        if self.fail:
            raise RuntimeError("table does not exist")
        self.sql = sql
        return self

    def all(self):
        return self.rows


class Flags(unittest.TestCase):
    def test_each_kind_of_decision(self):
        f = NS['_fas_flags']
        self.assertEqual(f('verifier', 'retried', 'Trigger without Required in 4200ms'), {'fas_retried'})
        self.assertEqual(f('verifier', 'limit', 'Trigger without Required in 13237ms'), {'fas_unverified'})
        self.assertEqual(f('verifier', 'answered', 'Trigger without Required in 14010ms'), {'fas_unverified'})
        self.assertEqual(f('verifier', 'answered', 'Trigger without Required in 8114ms; redialed'),
                         {'fas_unverified', 'fas_redialed'})
        self.assertEqual(f('verifier', 'answered', 'fake ringback after answer (1500 ms); redialed'),
                         {'fas_fake_ringback', 'fas_redialed'})
        self.assertEqual(f('verifier', 'answered', 'suspected fake voicemail after answer (x)'),
                         {'fas_fake_voicemail'})
        self.assertEqual(f('media', 'retried', 'rtp from 192.0.2.9 Somewhere'), {'fas_media_source', 'fas_retried'})
        self.assertEqual(f('media', 'answered', 'rtp from 192.0.2.9 Somewhere'), {'fas_media_source'})
        self.assertEqual(f('verifier', 'answered', None), {'fas_unverified'})

    def test_every_flag_is_known_to_the_page(self):
        js = open(JS).read()
        for flag in NS['FAS_FLAGS']:
            self.assertEqual(js.count("'%s'" % flag), 1, flag)          # the filter list
            self.assertRegex(js, r"%s:\s+'(danger|warning|info)'" % flag)  # its badge colour
        produced = set()
        for args in (('verifier', 'retried', 'x'), ('verifier', 'limit', 'x'), ('verifier', 'answered', 'x; redialed'),
                     ('verifier', 'answered', 'fake ringback'), ('verifier', 'answered', 'fake voicemail'),
                     ('media', 'answered', 'x')):
            produced |= NS['_fas_flags'](*args)
        self.assertEqual(produced | {'fas_redial_leg'}, set(NS['FAS_FLAGS']))

    def test_redial_marks_the_leg_that_replaced_it(self):
        self.assertEqual(NS['_fas_next_leg']('abc-fas1'), 'abc-fas2')
        self.assertEqual(NS['_fas_next_leg']('abc-fas9'), 'abc-fas10')
        self.assertIsNone(NS['_fas_next_leg']('abc'))
        db = FakeDB([('abc-fas1', 'verifier', 'answered', 'T without R in 8100ms; redialed'),
                     ('zzz', 'verifier', 'retried', 'T without R in 4000ms'),
                     ('zzz', 'verifier', 'limit', 'T without R in 13000ms')])
        m = NS['_fas_flag_map'](db, 'call_id IN (:a)', {'a': 1})
        self.assertEqual(m, {'abc-fas1': {'fas_unverified', 'fas_redialed'}, 'abc-fas2': {'fas_redial_leg'},
                             'zzz': {'fas_retried', 'fas_unverified'}})
        self.assertIn('dsip_lcr_fas_guard_log WHERE call_id IN (:a)', db.sql)

    def test_host_without_the_log_table(self):
        self.assertEqual(NS['_fas_flag_map'](FakeDB(fail=True), '1=1', {}), {})

    def test_wired_into_the_grid_and_the_filter(self):
        src = open(ROUTES).read()
        self.assertIn("quality_flags |= _fas_flags_for_row(fas_map.get(call_id, set()), row[15])", src)
        self.assertIn("matched_call_ids.update(c for c, flags in fas_all.items() if flags & wanted_fas)", src)



class InvalidNumber(unittest.TestCase):
    """A call to a number that does not exist falls through carrier after carrier and is
    never looked up by a terminating verifier: that is not a sign of a bad route."""

    def test_guard_flags_become_number_invalid_when_the_number_does_not_exist(self):
        f = NS['_fas_flags_for_row']
        for code in ('404', '410', '484', '604', 404):
            self.assertEqual(f({'fas_retried', 'fas_unverified'}, code), {'number_invalid'}, code)

    def test_other_outcomes_keep_their_flags(self):
        f = NS['_fas_flags_for_row']
        for code in ('200', '487', '408', '503', '', None):
            self.assertEqual(f({'fas_retried', 'fas_unverified'}, code), {'fas_retried', 'fas_unverified'}, code)
        self.assertEqual(f({'fas_redialed', 'fas_fake_voicemail'}, '200'), {'fas_redialed', 'fas_fake_voicemail'})

    def test_a_call_without_guard_decisions_gets_nothing(self):
        self.assertEqual(NS['_fas_flags_for_row'](set(), '404'), set())

    def test_wired_and_known_to_the_page(self):
        self.assertIn("_fas_flags_for_row(fas_map.get(call_id, set()), row[15])", open(ROUTES).read())
        js = open(JS).read()
        self.assertEqual(js.count("'number_invalid'"), 1)
        self.assertIn("number_invalid:     'secondary'", js)


if __name__ == '__main__':
    unittest.main()
