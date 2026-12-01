"""Real-time caller-ID reputation: Kamailio blocks DNO/spam caller IDs with a
603+ from htables over dsip_did_reputation_cache, prefers Hiya's name over a
CNAM dip, and the didrepinbound cron job looks up new inbound callers inside a
daily credit budget."""
import importlib.util
import os
import re
import sys
import types
import unittest
from contextlib import contextmanager
from unittest import mock

from _helpers import REPO, GUI, preprocess_roles, extract_route

CFG = os.path.join(REPO, 'kamailio', 'configs', 'kamailio.cfg')
SS = os.path.join(REPO, 'kamailio', 'configs', 'stir-shaken.cfg')
VIEWS = os.path.join(REPO, 'kamailio', 'defaults', 'dsip_did_reputation_views.sql')
PKG = '_didrep_rt_pkg'


def read(path):
    with open(path) as fh:
        return fh.read()


class Config(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.cfg = read(CFG)
        cls.ss_sbc = preprocess_roles(read(SS), 'SBC')
        cls.ss_lcr = preprocess_roles(read(SS), 'LCR')

    def test_params_and_htables(self):
        for line in ('did_reputation.enabled = 1', 'did_reputation.dno_action = 2',
                     'did_reputation.spam_action = 1', 'did_reputation.redress_url = ""'):
            self.assertIn(line, self.cfg)
        for line in (
                "didrep=>size=10;autoexpire=0;dmqreplicate=DMQ_REPLICATE_ENABLED;dbtable=dsip_did_reputation_h;cols='orig_tn,verdict';",
                "didname=>size=10;autoexpire=0;dmqreplicate=DMQ_REPLICATE_ENABLED;dbtable=dsip_did_name_h;cols='orig_tn,name';",
                "didrepallow=>size=8;autoexpire=0;dmqreplicate=DMQ_REPLICATE_ENABLED;dbtable=dsip_did_reputation_allow;cols='orig_tn,reason';"):
            self.assertIn(line, self.cfg)

    def test_htables_and_check_gated_by_toggle_on_by_default(self):
        self.assertRegex(self.cfg, r'#!ifndef WITHOUT_DID_REPUTATION\n#!trydef WITH_DID_REPUTATION\n#!endif')
        m = re.search(r'#!ifdef WITH_DID_REPUTATION\n((?:(?!#!endif).*\n)*?)#!endif', self.cfg)
        self.assertIsNotNone(m)
        self.assertEqual(m.group(1).count('modparam("htable"'), 3)
        i = self.cfg.index('route(DID_REPUTATION_CHECK);')
        self.assertIn('#!ifdef WITH_DID_REPUTATION', self.cfg[i - 400:i])
        self.assertIn('#!ifdef WITH_DID_REPUTATION', read(SS))

    def test_check_runs_for_unsigned_calls_independent_of_stir_shaken(self):
        # not inside STIRSHAKEN_INBOUND (which returns early without Identity)
        inbound = extract_route(self.ss_sbc, 'STIRSHAKEN_INBOUND')
        self.assertNotIn('route(DID_REPUTATION_CHECK)', inbound)
        self.assertNotIn('route[DID_REPUTATION_CHECK]', self.ss_lcr)
        rr = preprocess_roles(self.cfg, 'SBC')
        i = rr.index('route(STIRSHAKEN_INBOUND);')
        j = rr.index('route(DID_REPUTATION_CHECK);')
        self.assertGreater(j, i)
        between = rr[i:j]
        # after the closing brace of the stir_shaken_enabled test
        self.assertRegex(between, r'route\(STIRSHAKEN_INBOUND\);\n\t\}')
        # and not in the LCR role
        self.assertNotIn('route(DID_REPUTATION_CHECK);', preprocess_roles(self.cfg, 'LCR'))
        # TN_SPAM_CHECK still precedes it (inside STIRSHAKEN_INBOUND)
        self.assertIn('route(TN_SPAM_CHECK);', inbound)

    def test_stir_vars_reset_before_any_return(self):
        inbound = extract_route(self.ss_sbc, 'STIRSHAKEN_INBOUND')
        first_return = inbound.index('return;')
        for var in ('orig_tn', 'dest_tn', 'attest_value', 'ocn_code', 'x5u', 'iat'):
            at = inbound.index('$var(%s) = "";' % var)
            self.assertLess(at, first_return, var)
        self.assertLess(inbound.index('$var(ss_verified) = 0;'), first_return)
        self.assertIn('$var(ss_verified) = 1;', inbound)
        # LCR role resets too
        self.assertIn('$var(orig_tn) = "";', extract_route(self.ss_lcr, 'STIRSHAKEN_INBOUND'))

    def test_consumers_of_reset_vars_treat_empty_as_unsigned(self):
        full = preprocess_roles(self.cfg, 'SBC') + self.ss_sbc
        for route in ('TN_SPAM_CHECK', 'ATTEST_DOWNGRADE_CHECK'):
            body = extract_route(full, route)
            self.assertRegex(body, r'strempty\(\$var\(orig_tn\)\)\) \{\s*return;')

    def test_603plus_format(self):
        body = extract_route(self.ss_sbc, 'SEND_603PLUS')
        self.assertIn('Reason: SIP;cause=603;text=\\"v=analytics1;url=$ccp(did_reputation.redress_url);'
                      'id=$var(blk_id)\\";location=RLN\\r\\n', body)
        self.assertNotIn('location=LN', body)
        self.assertIn('blk_id=$var(blk_id)', body)   # logged for redress inquiries
        self.assertIn('sl_reply("603", "Network Blocked");', body)
        self.assertIn('exit;', body)

    def test_redress_url_regex_is_strict(self):
        body = extract_route(self.ss_sbc, 'DID_REP_REDRESS_CHECK')
        m = re.search(r'=~ "(\^https://[^"]*)"', body)
        self.assertIsNotNone(m)
        rx = re.compile(m.group(1))
        self.assertTrue(rx.match('https://redress.example.com/dispute?id=1&x=%20'))
        for bad in ('http://x.example', 'https://x.example;y=1', 'https://x"y', 'https://x\\y',
                    'https://x y', 'https://x\r\nVia: z', 'https://x\n', 'ftp://x', '', 'https://'):
            self.assertIsNone(rx.fullmatch(bad), bad)
        # Kamailio's =~ is line-anchored (REG_NEWLINE), so CR/LF is refused explicitly
        self.assertRegex(body, r'=~ "\[\\r\\n\]"')
        self.assertIn('L_ERR', body)

    def test_check_is_carrier_only_and_never_blocks_without_valid_redress(self):
        body = extract_route(self.ss_sbc, 'DID_REPUTATION_CHECK')
        self.assertIn('isbflagset(FLB_SRC_CARRIER)', body)
        self.assertNotIn('allow_source_address', body)
        self.assertRegex(body, r'route\(DID_REP_REDRESS_CHECK\);\s*if \(\$var\(redress_ok\) == 0\) \{[^}]*best_act\) = 1;')
        norm = extract_route(self.ss_sbc, 'DID_REP_NORM')
        self.assertIn('!($var(rep_out) =~ "^1[0-9]{10}$")', norm)
        self.assertNotIn('"caution"', body)

    def test_check_both_keys_worst_wins_and_allowlist(self):
        body = extract_route(self.ss_sbc, 'DID_REPUTATION_CHECK')
        self.assertIn('$var(rep_in) = $var(orig_tn);', body)
        self.assertIn('$var(rep_in) = $(fU{s.unescape.user});', body)
        self.assertIn('if ($var(rep_from) != $var(rep_key))', body)
        self.assertIn('$var(ev_act) > $var(best_act)', body)
        ev = extract_route(self.ss_sbc, 'DID_REP_EVAL')
        self.assertLess(ev.index('didrepallow'), ev.index('$sht(didrep=>'))

    def test_spam_exempt_only_for_verified_a_attested(self):
        body = extract_route(self.ss_sbc, 'DID_REPUTATION_CHECK')
        self.assertIn('$var(ss_verified) == 1 && $var(attest_value) == "A"', body)
        ev = extract_route(self.ss_sbc, 'DID_REP_EVAL')
        self.assertIn('"spam" && $var(ev_spam_exempt) == 0', ev)
        # DNO has no exemption
        dno = ev[ev.index('"dno"'):ev.index('"spam"')]
        self.assertNotIn('exempt', dno)

    def test_log_built_with_jansson_and_carries_blk_id(self):
        body = extract_route(self.ss_sbc, 'DID_REPUTATION_CHECK')
        self.assertNotIn('\\"callid\\":\\"$ci\\"', body)
        self.assertIn('jansson_set("string", "callid", "$ci"', body)
        self.assertIn('jansson_set("string", "blk_id", "$var(blk_id)"', body)
        self.assertIn('DIDREP $var(didrep_log)', body)

    def test_spam_list_uses_603plus_only_with_valid_redress(self):
        body = extract_route(self.ss_sbc, 'TN_SPAM_CHECK')
        self.assertRegex(body, r'route\(DID_REP_REDRESS_CHECK\);\s*if \(\$var\(redress_ok\) == 1\) \{\s*route\(SEND_603PLUS\);')

    def test_hiya_name_before_cnam_dip(self):
        body = extract_route(self.cfg, 'CNAM_LOOKUP_PBX_SINCH')
        self.assertLess(body.index('$sht(didname=>$var(e164))'), body.index('exec_avp('))

    def test_ai_triage_counts_hiya_name_as_cnam_hit(self):
        body = extract_route(self.cfg, 'AI_TRIAGE')
        self.assertRegex(body, r'\$sht\(didname=>\$var\(caller_key\)\) != \$null[^{]*\{\s*\$var\(cnam_hit\) = 1;')

    def test_views(self):
        sql = read(VIEWS)
        self.assertNotRegex(sql, r'(?i)\bdrop\b')
        self.assertEqual(sql.count('CREATE OR REPLACE SQL SECURITY INVOKER VIEW'), 2)
        self.assertIn("IF(`dno_listed` = 1, 'dno', `risk`)", sql)
        self.assertIn("`lookup_error` = ''", sql)
        self.assertIn("'no name available'", sql)
        self.assertEqual(sql.count('`looked_up_at` >= NOW() - INTERVAL 90 DAY'), 2)
        self.assertNotIn("'caution'", '\n'.join(l for l in sql.split('\n') if not l.startswith('--')))
        self.assertIn("WHERE `name` <> ''", sql)
        self.assertIn('TRIM(LEFT(TRIM(REGEXP_REPLACE(', sql)
        for label in ('scam likely', 'unavailable', 'anonymous', 'telemarketer', 'toll free', 'out of area'):
            self.assertIn("'%s'" % label, sql)

    def test_allow_table_and_indexes(self):
        sql = read(VIEWS)
        self.assertIn('CREATE TABLE IF NOT EXISTS `dsip_did_reputation_allow`', sql)
        for col in ('`orig_tn`', '`reason`', '`created_at`'):
            self.assertIn(col, sql)
        for table in ('acc', 'missed_calls'):
            self.assertRegex(sql, r'ALTER TABLE `%s`\s+ADD INDEX IF NOT EXISTS `\w+` \(`calltype`, `method`, `time`\),\s+ALGORITHM=INPLACE, LOCK=NONE;' % table)

    def test_fork_schema_not_hand_edited(self):
        self.assertNotIn('dsip_did_reputation_h', read(os.path.join(REPO, 'resources', 'schema', 'fork_schema.sql')))

    def test_settings_declares_budget(self):
        st = read(os.path.join(GUI, 'settings.py'))
        self.assertIn('DID_REPUTATION_MONTHLY_BUDGET = 20000', st)


class FakeCursor:
    def __init__(self, conn):
        self.conn = conn
        self.rows = []

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def execute(self, sql, params=None):
        self.conn.log.append(' '.join(sql.split()))
        if 'COUNT(*) AS n' in sql:
            n = self.conn.today if 'CURDATE()' in sql and "'%Y-%m-01'" not in sql else self.conn.month
            self.rows = [{'n': n}]
        elif 'FROM acc' in sql:
            self.rows = [{'src_user': u, 't': None} for u in self.conn.callers]
        elif 'dsip_did_reputation_allow' in sql:
            self.rows = [{'orig_tn': t} for t in params['tns'] if t in self.conn.allowed]
        elif 'FROM dsip_did_reputation_cache WHERE orig_tn IN' in sql:
            self.rows = [{'orig_tn': t} for t in params['tns'] if t in self.conn.fresh]
        else:
            self.rows = []

    def fetchone(self):
        return self.rows[0]

    def fetchall(self):
        return self.rows


class FakeConn:
    def __init__(self, today=0, month=0, callers=(), allowed=(), fresh=()):
        self.today, self.month, self.callers = today, month, list(callers)
        self.allowed, self.fresh, self.log = set(allowed), set(fresh), []

    def cursor(self):
        return FakeCursor(self)


def load(conn, settings_attrs):
    pkg = types.ModuleType(PKG)
    pkg.__path__ = []
    sys.modules[PKG] = pkg
    db = types.ModuleType(PKG + '.db')

    @contextmanager
    def connection():
        yield conn
    db.connection = connection
    sys.modules[PKG + '.db'] = db
    lrn_path = os.path.join(GUI, 'modules', 'ocnfraud', 'lrn.py')
    src = read(lrn_path)
    lrn = types.ModuleType(PKG + '.lrn')
    exec(compile(re.search(r'def normalize_tn\(tn\):.*?\n(?=\n\S)', src, re.S).group(0), lrn_path, 'exec'),
         {'re': re}, lrn.__dict__)
    sys.modules[PKG + '.lrn'] = lrn
    saved = sys.modules.get('settings')
    sys.modules['settings'] = types.SimpleNamespace(**settings_attrs)
    try:
        path = os.path.join(GUI, 'modules', 'ocnfraud', 'did_reputation.py')
        spec = importlib.util.spec_from_file_location(f'{PKG}.did_reputation', path)
        mod = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = mod
        spec.loader.exec_module(mod)
        return mod
    finally:
        if saved is None:
            sys.modules.pop('settings', None)
        else:
            sys.modules['settings'] = saved


class Base(unittest.TestCase):
    def tearDown(self):
        for k in [k for k in sys.modules if k.startswith(PKG)]:
            del sys.modules[k]


class WarmInbound(Base):

    def run_warm(self, today=0, month=0, budget=20000, callers=('+12065550101', '2065550102', 'anonymous'), **extra):
        conn = FakeConn(today=today, month=month, callers=callers)
        attrs = {'CALLERAPI_API_KEY': 'k', 'DID_REPUTATION_MONTHLY_BUDGET': budget, **extra}
        m = load(conn, attrs)
        with mock.patch.object(m, 'warm', return_value=(1, 0, 0)) as warm:
            result = m.warm_inbound()
        return result, warm, conn

    def test_remaining_monthly_budget_limits_run(self):
        result, warm, conn = self.run_warm(month=19998)
        tns, = warm.call_args.args
        self.assertEqual(tns, ['12065550101', '12065550102'])   # anonymous dropped
        self.assertEqual(warm.call_args.kwargs['limit'], 2)
        self.assertEqual(result, (1, 0, 0, 2))
        self.assertTrue(any("calltype = 'inbound'" in q for q in conn.log))

    def test_query_covers_answered_and_missed_calls_sargably(self):
        _, _, conn = self.run_warm()
        q = [q for q in conn.log if 'FROM acc' in q][0]
        self.assertIn('FROM missed_calls', q)
        self.assertIn('UNION ALL', q)
        self.assertEqual(q.count('time >= NOW() - INTERVAL %(m)s MINUTE'), 2)   # bare column

    def test_spent_month_never_dips(self):
        result, warm, _ = self.run_warm(month=20000)
        warm.assert_not_called()
        self.assertEqual(result, (0, 0, 0, 0))

    def test_month_count_starts_at_first_of_month(self):
        _, _, conn = self.run_warm()
        self.assertTrue(any("looked_up_at >= DATE_FORMAT(CURDATE(), '%Y-%m-01')" in q for q in conn.log))

    def test_per_run_cap(self):
        _, warm, _ = self.run_warm(budget=10 ** 7)
        self.assertEqual(warm.call_args.kwargs['limit'], 60)

    def test_no_fixed_daily_cap_even_share_times_three(self):
        m = load(FakeConn(), {'DID_REPUTATION_MONTHLY_BUDGET': 20000})
        now = m.datetime(2026, 12, 5)   # 31 days
        self.assertEqual(m.daily_soft_max(now), int(20000 / 31 * 3))
        self.assertGreater(m.daily_soft_max(now), 1500)   # not the old 300/day

    def test_daily_soft_max_paces_a_run(self):
        soft = int(20000 / m_days() * 3)
        _, warm, _ = self.run_warm(today=soft - 5)
        self.assertEqual(warm.call_args.kwargs['limit'], 5)
        result, warm, _ = self.run_warm(today=soft)
        warm.assert_not_called()

    def test_soft_max_setting_overrides(self):
        _, warm, _ = self.run_warm(today=8, DID_REPUTATION_DAILY_SOFT_MAX=10)
        self.assertEqual(warm.call_args.kwargs['limit'], 2)

    def test_bad_budget_setting_falls_back(self):
        m = load(FakeConn(), {'CALLERAPI_API_KEY': 'k', 'DID_REPUTATION_MONTHLY_BUDGET': 'lots'})
        self.assertEqual(m.monthly_budget(), m.MONTHLY_BUDGET_DEFAULT)

    def test_default_budget_is_20000(self):
        m = load(FakeConn(), {})
        self.assertEqual(m.monthly_budget(), 20000)


def m_days():
    import calendar
    from datetime import datetime
    n = datetime.now()
    return calendar.monthrange(n.year, n.month)[1]


class Warm(Base):

    def go(self, rows, allowed=(), fresh=(), tns=('2065550101', '2065550102')):
        conn = FakeConn(allowed=allowed, fresh=fresh)
        m = load(conn, {'CALLERAPI_API_KEY': 'k'})
        calls = []

        def fake_lookup(tn, max_age_days=None):
            calls.append(tn)
            return rows[len(calls) - 1]
        with mock.patch.object(m, 'lookup', side_effect=fake_lookup):
            return m.warm(list(tns)), calls

    def test_allowlisted_number_never_looked_up(self):
        res, calls = self.go([{'lookup_error': ''}], allowed={'12065550101'})
        self.assertEqual(calls, ['12065550102'])
        self.assertEqual(res, (1, 0, 0))

    def test_refresh_error_counts_as_failed(self):
        res, _ = self.go([{'lookup_error': '', 'refresh_error': 'boom'}, {'lookup_error': ''}])
        self.assertEqual(res, (1, 1, 0))

    def test_global_refresh_error_stops_the_run(self):
        res, calls = self.go([{'lookup_error': '', 'refresh_error': '402', 'global_error': True}])
        self.assertEqual(len(calls), 1)
        self.assertEqual(res[1], 1)

    def test_missing_allow_table_is_not_fatal(self):
        conn = FakeConn()
        m = load(conn, {'CALLERAPI_API_KEY': 'k'})
        with mock.patch.object(m, 'connection', side_effect=RuntimeError('no table')):
            self.assertEqual(m.allowlisted(['12065550101']), set())


class CronReload(Base):
    """warmInboundDidReputation / warmDidReputation: flock, per-table reload, retry marker."""

    def setUp(self):
        import tempfile
        self.dir = tempfile.mkdtemp()
        self.addCleanup(__import__('shutil').rmtree, self.dir, True)
        self.reloads, self.fail = [], set()

        def reload_htable(name):
            self.reloads.append(name)
            if name in self.fail:
                raise RuntimeError('rpc down')
        self.dr = types.SimpleNamespace(
            DID_REPUTATION_HTABLES=('didrep', 'didname', 'didrepallow'),
            configured=lambda: True,
            warm_inbound=lambda: (self.looked_up, 0, 0, 100),
            warm=lambda tns, limit=None: (self.looked_up, 0, 0),
            run_allowance=lambda n: (n, 1000))
        self.looked_up = 3
        import fcntl
        ns = {'fcntl': fcntl, 'os': os, 'did_reputation': self.dr, 'reload_htable': reload_htable,
              'debugException': lambda e: None, 'DID_REPUTATION_MAX_LOOKUPS': 150,
              'tn_spam': types.SimpleNamespace(list_entries=lambda: [], candidates=lambda: []),
              'DID_REPUTATION_LOCK_PATH': os.path.join(self.dir, 'l.lock'),
              'DID_REPUTATION_RELOAD_MARKER': os.path.join(self.dir, 'pending')}
        self.ns = ns
        from _helpers import load_functions
        fns = load_functions(os.path.join(GUI, 'modules', 'ocnfraud', 'cron_functions.py'),
                             ['_reload_didrep_htables', '_locked_didrep', 'warmDidReputation',
                              'warmInboundDidReputation'], inject=ns)
        self.fns = fns
        # helpers call each other through the shared namespace
        self.marker = ns['DID_REPUTATION_RELOAD_MARKER']

    def test_reloads_all_three_and_isolates_failures(self):
        self.fail = {'didrep'}
        self.fns.warmInboundDidReputation()
        self.assertEqual(self.reloads, ['didrep', 'didname', 'didrepallow'])
        self.assertTrue(os.path.exists(self.marker))     # failure remembered

    def test_failed_reload_is_retried_next_run_without_new_lookups(self):
        self.fail = {'didname'}
        self.fns.warmInboundDidReputation()
        self.fail = set()
        self.reloads.clear()
        self.looked_up = 0
        self.fns.warmInboundDidReputation()
        self.assertEqual(self.reloads, ['didrep', 'didname', 'didrepallow'])
        self.assertFalse(os.path.exists(self.marker))
        self.reloads.clear()
        self.fns.warmInboundDidReputation()
        self.assertEqual(self.reloads, [])

    def test_overlapping_run_is_skipped(self):
        import fcntl
        held = open(self.ns['DID_REPUTATION_LOCK_PATH'], 'a')
        fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            called = []
            self.dr.warm_inbound = lambda: called.append(1) or (1, 0, 0, 1)
            self.assertEqual(self.fns.warmInboundDidReputation(), (0, 0, 0, 0))
            self.assertEqual(self.fns.warmDidReputation(), (0, 0, 0))
            self.assertEqual(called, [])
        finally:
            held.close()

    def test_spam_page_warmer_uses_budget_and_reloads(self):
        seen = []
        self.dr.run_allowance = lambda n: (seen.append(n) or 7, 100)
        self.dr.warm = lambda tns, limit=None: seen.append(limit) or (2, 0, 0)
        self.assertEqual(self.fns.warmDidReputation(), (2, 0, 0))
        self.assertEqual(seen, [150, 7])
        self.assertEqual(self.reloads, ['didrep', 'didname', 'didrepallow'])

    def test_spent_budget_skips_spam_page_warm(self):
        self.dr.run_allowance = lambda n: (0, 0)
        self.assertEqual(self.fns.warmDidReputation(), (0, 0, 0))


if __name__ == '__main__':
    unittest.main()
