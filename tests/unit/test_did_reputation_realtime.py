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
                     'did_reputation.spam_action = 2', 'did_reputation.redress_url = ""'):
            self.assertIn(line, self.cfg)
        self.assertIn("didrep=>size=10;autoexpire=0;dbtable=dsip_did_reputation_h;cols='orig_tn,verdict';", self.cfg)
        self.assertIn("didname=>size=10;autoexpire=0;dbtable=dsip_did_name_h;cols='orig_tn,name';", self.cfg)

    def test_check_runs_after_spam_list_on_sbc_only(self):
        inbound = extract_route(self.ss_sbc, 'STIRSHAKEN_INBOUND')
        self.assertLess(inbound.index('route(TN_SPAM_CHECK);'), inbound.index('route(DID_REPUTATION_CHECK);'))
        self.assertNotIn('DID_REPUTATION_CHECK', self.ss_lcr)

    def test_603plus_format(self):
        body = extract_route(self.ss_sbc, 'SEND_603PLUS')
        self.assertIn('Reason: SIP;cause=603;text=\\"v=analytics1;url=$ccp(did_reputation.redress_url);'
                      'id=$var(blk_id)\\";location=LN\\r\\n', body)
        self.assertIn('sl_reply("603", "Network Blocked");', body)
        self.assertIn('exit;', body)

    def test_check_is_carrier_only_and_never_blocks_without_redress(self):
        body = extract_route(self.ss_sbc, 'DID_REPUTATION_CHECK')
        self.assertIn('allow_source_address(FLT_CARRIER)', body)
        self.assertRegex(body, r'rep_action\) == 2 && strempty\(\$ccp\(did_reputation\.redress_url\)\)\)\s*\{[^}]*rep_action\) = 1;')
        # only a validated 11-digit key reaches the log line
        self.assertIn('!($var(rep_key) =~ "^1[0-9]{10}$")', body)
        self.assertNotIn('$var(attest_value)\\"', body)
        # caution is never acted on
        self.assertNotIn('"caution"', body)

    def test_spam_list_uses_603plus_when_redress_set(self):
        body = extract_route(self.ss_sbc, 'TN_SPAM_CHECK')
        self.assertRegex(body, r'if \(!strempty\(\$ccp\(did_reputation\.redress_url\)\)\) \{\s*route\(SEND_603PLUS\);')

    def test_hiya_name_before_cnam_dip(self):
        body = extract_route(self.cfg, 'CNAM_LOOKUP_PBX_SINCH')
        self.assertLess(body.index('$sht(didname=>$var(e164))'), body.index('exec_avp('))

    def test_views(self):
        sql = read(VIEWS)
        self.assertNotRegex(sql, r'(?i)\bdrop\b')
        self.assertEqual(sql.count('CREATE SQL SECURITY INVOKER VIEW IF NOT EXISTS'), 2)
        self.assertIn("IF(`dno_listed` = 1, 'dno', `risk`)", sql)
        self.assertIn("`lookup_error` = ''", sql)
        self.assertIn("'No name available'", sql)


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
            self.rows = [{'n': self.conn.today}]
        elif 'FROM acc' in sql:
            self.rows = [{'src_user': u, 't': None} for u in self.conn.callers]
        else:
            self.rows = []

    def fetchone(self):
        return self.rows[0]

    def fetchall(self):
        return self.rows


class FakeConn:
    def __init__(self, today=0, callers=()):
        self.today, self.callers, self.log = today, list(callers), []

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


class WarmInbound(unittest.TestCase):

    def tearDown(self):
        for k in [k for k in sys.modules if k.startswith(PKG)]:
            del sys.modules[k]

    def run_warm(self, today, cap, callers=('+12065550101', '2065550102', 'anonymous')):
        conn = FakeConn(today=today, callers=callers)
        m = load(conn, {'CALLERAPI_API_KEY': 'k', 'DID_REPUTATION_DAILY_CAP': cap})
        with mock.patch.object(m, 'warm', return_value=(1, 0, 0)) as warm:
            result = m.warm_inbound()
        return result, warm, conn

    def test_budget_limits_run(self):
        result, warm, conn = self.run_warm(today=298, cap=300)
        tns, = warm.call_args.args
        self.assertEqual(tns, ['12065550101', '12065550102'])   # anonymous dropped
        self.assertEqual(warm.call_args.kwargs['limit'], 2)
        self.assertEqual(result, (1, 0, 0, 2))
        self.assertTrue(any("calltype = 'inbound'" in q for q in conn.log))

    def test_spent_budget_never_dips(self):
        result, warm, _ = self.run_warm(today=300, cap=300)
        warm.assert_not_called()
        self.assertEqual(result, (0, 0, 0, 0))

    def test_per_run_cap(self):
        _, warm, _ = self.run_warm(today=0, cap=10000)
        self.assertEqual(warm.call_args.kwargs['limit'], 60)

    def test_bad_cap_setting_falls_back(self):
        conn = FakeConn()
        m = load(conn, {'CALLERAPI_API_KEY': 'k', 'DID_REPUTATION_DAILY_CAP': 'lots'})
        self.assertEqual(m.daily_cap(), m.DAILY_CAP_DEFAULT)


if __name__ == '__main__':
    unittest.main()
