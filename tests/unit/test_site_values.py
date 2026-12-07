"""Site values (Rule 67 TN, fraud-draft CC and phone) come from the host's
settings.py or environment, never from code; the placeholders in the repo are
only fallbacks. And the STIR/SHAKEN ingest refuses to save state when a log it
reads is missing, so a wrong path can't look like a healthy ingest."""
import ast
import contextlib
import importlib.util
import io
import json
import os
import sys
import types
import unittest
from unittest import mock

from _helpers import GUI, load_functions

from test_stirshaken_ingest_state import Base, write

PKG = '_site_values_pkg'
OCNFRAUD = os.path.join(GUI, 'modules', 'ocnfraud')
DSIPROUTER = os.path.join(GUI, 'dsiprouter.py')


class _Cur:
    def __init__(self):
        self._rows = []

    def execute(self, sql, params=None):
        self._rows = [{'ocn_code': 'X', 'carrier_name': 'Carrier',
                       'robocall_mitigation_contact_name': 'Pat Doe',
                       'robocall_mitigation_contact_email': 'rmd@example.com'}] \
            if 'ocn_registry' in sql and 'WHERE' in sql else \
            ([_call_row()] if 'FROM ocn_flagged_calls' not in sql else [])

    def fetchone(self):
        return self._rows[0]

    def fetchall(self):
        return self._rows

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _call_row():
    from datetime import datetime
    return {'callid': 'c1', 'call_start_time': datetime(2026, 1, 2, 3, 4, 5),
            'orig_tn': '2065550101', 'dest_tn': '2065550102', 'duration': 3,
            'attest': 'A', 'ocn_code': 'X', 'identity_jwt': 'jwt', 'reason': None}


class _Conn:
    def cursor(self):
        return _Cur()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def load_ocnfraud(name, settings=None, env=None, real=()):
    """Import gui/modules/ocnfraud/<name>.py with stubbed siblings (except
    those in `real`) and an optional fake `settings` module (None = no
    settings.py importable). sys.path and sys.modules are restored."""
    saved_mods = {k: sys.modules.get(k) for k in ('settings',)}
    saved_path = list(sys.path)
    pkg = types.ModuleType(PKG)
    pkg.__path__ = [OCNFRAUD]
    sys.modules[PKG] = pkg
    stubs = {
        'db': dict(connection=lambda *a, **k: _Conn()),
        'tn_mismatch': dict(_normalize_tn_sql=lambda col: col, format_tn10=lambda t: t),
        'registry': dict(EXEMPT_OCNS=set()),
    }
    for sub, attrs in stubs.items():
        if sub in real:
            continue
        m = types.ModuleType(f'{PKG}.{sub}')
        m.__dict__.update(attrs)
        sys.modules[m.__name__] = m
    if settings is None:
        sys.modules['settings'] = None          # makes `import settings` raise ImportError
    else:
        sys.modules['settings'] = types.SimpleNamespace(**settings)
    try:
        with mock.patch.dict(os.environ):
            os.environ.pop('RULE67_TN', None)
            os.environ.update(env or {})
            for n in list(real) + [name]:
                if f'{PKG}.{n}' in sys.modules:
                    continue
                spec = importlib.util.spec_from_file_location(
                    f'{PKG}.{n}', os.path.join(OCNFRAUD, n + '.py'))
                mod = importlib.util.module_from_spec(spec)
                sys.modules[spec.name] = mod
                spec.loader.exec_module(mod)
        return sys.modules[f'{PKG}.{name}']
    finally:
        for k in [k for k in sys.modules if k.startswith(PKG)]:
            del sys.modules[k]
        for k, v in saved_mods.items():
            if v is None:
                sys.modules.pop(k, None)
            else:
                sys.modules[k] = v
        sys.path[:] = saved_path


class FraudSiteValues(unittest.TestCase):

    def test_draft_values_from_settings(self):
        m = load_ocnfraud('email_template', settings={
            'OCNFRAUD_CC_ADDRESS': 'kyc@site.invalid',
            'OCNFRAUD_SIGNATURE_PHONE': '425-555-0103'})
        self.assertEqual(m.CC_ADDRESS, 'kyc@site.invalid')
        self.assertEqual(m.SIGNATURE_PHONE, '425-555-0103')
        self.assertIn('425-555-0103 (call/text)', m.SIGNATURE)

    def test_draft_placeholders_without_settings(self):
        m = load_ocnfraud('email_template', settings=None)
        self.assertTrue(m.CC_ADDRESS.endswith('@example.com'))
        self.assertIn(m.SIGNATURE_PHONE, m.SIGNATURE)

    def test_draft_placeholders_when_keys_absent_or_empty(self):
        for cfg in ({}, {'OCNFRAUD_CC_ADDRESS': '', 'OCNFRAUD_SIGNATURE_PHONE': ''},
                    {'OCNFRAUD_CC_ADDRESS': None, 'OCNFRAUD_SIGNATURE_PHONE': None}):
            m = load_ocnfraud('email_template', settings=cfg)
            self.assertEqual(m.CC_ADDRESS, 'kyc@example.com', cfg)
            self.assertEqual(m.SIGNATURE_PHONE, '206-555-0105', cfg)
            self.assertIn('206-555-0105 (call/text)', m.SIGNATURE)

    def test_email_template_puts_site_settings_dir_first(self):
        with open(os.path.join(OCNFRAUD, 'email_template.py')) as fh:
            src = fh.read()
        self.assertLess(src.index("sys.path.insert(0, '/etc/dsiprouter/gui')"),
                        src.index('import settings'))

    def test_rule67_env_beats_settings(self):
        m = load_ocnfraud('detect', settings={'RULE67_TN': '2065550101'},
                          env={'RULE67_TN': '2065550102'})
        self.assertEqual(m.RULE67_TN, '2065550102')

    def test_rule67_from_settings(self):
        m = load_ocnfraud('detect', settings={'RULE67_TN': '2065550101'})
        self.assertEqual(m.RULE67_TN, '2065550101')

    def test_rule67_placeholder_without_either(self):
        for cfg in (None, {}, {'RULE67_TN': ''}, {'RULE67_TN': None}):
            m = load_ocnfraud('detect', settings=cfg)
            self.assertEqual(m.RULE67_TN, '2065550199', cfg)

    def test_rule67_normalized_to_bare_10_digits(self):
        for raw in ('+12065550101', '12065550101', '206-555-0101', '(206) 555-0101'):
            m = load_ocnfraud('detect', settings={'RULE67_TN': raw})
            self.assertEqual(m.RULE67_TN, '2065550101', raw)
        m = load_ocnfraud('detect', settings={}, env={'RULE67_TN': '+1 206 555 0102'})
        self.assertEqual(m.RULE67_TN, '2065550102')

    def test_report_generate_carries_site_values(self):
        m = load_ocnfraud('report', settings={
            'OCNFRAUD_CC_ADDRESS': 'kyc@site.invalid',
            'OCNFRAUD_SIGNATURE_PHONE': '425-555-0103'},
            real=('email_template', 'detect'))
        draft = m.generate('X')
        self.assertEqual(draft['cc'], 'kyc@site.invalid')
        self.assertEqual(draft['signature_phone'], '425-555-0103')
        self.assertIn('425-555-0103 (call/text)', draft['text_body'])

    def test_draft_template_renders_signature_phone(self):
        import jinja2
        with open(os.path.join(GUI, 'templates', 'ocnfraud_draft_section.html')) as fh:
            src = fh.read()
        self.assertNotIn('555-0105', src)
        marker = 'Sincerely,'
        line = [l for l in src.splitlines() if marker in l][0]
        out = jinja2.Template(line).render(draft={'signature_phone': '425-555-0103'})
        self.assertIn('425-555-0103 (call/text)', out)


class GuiRule67Display(unittest.TestCase):

    def setUp(self):
        self.nanp = load_functions(DSIPROUTER, ['_nanp_display'])._nanp_display

    def test_nanp_formats(self):
        for raw in ('4255550100', '+14255550100', '14255550100', '425-555-0100', 4255550100):
            self.assertEqual(self.nanp(raw), '425-555-0100', raw)

    def test_non_nanp_unchanged(self):
        for raw in ('+442079460958', '12345', '', 'abc', '+9912345678901'):
            self.assertEqual(self.nanp(raw), str(raw), raw)

    def test_before_first_request_keeps_its_decorator(self):
        with open(DSIPROUTER) as fh:
            tree = ast.parse(fh.read())
        funcs = {n.name: n for n in tree.body if isinstance(n, ast.FunctionDef)}
        decos = [ast.unparse(d) for d in funcs['before_first_request'].decorator_list]
        self.assertEqual(decos, ['app.before_first_request'])
        self.assertEqual(funcs['_nanp_display'].decorator_list, [])

    def test_templates_render_derived_value_not_literal(self):
        for name in ('ocnfraud.html', 'ocnfraud_signer.html',
                     'ocnfraud_carrier_search.html', 'ai_screening_outcomes.html'):
            with open(os.path.join(GUI, 'templates', name)) as fh:
                src = fh.read()
            self.assertNotIn('2065550199', src, name)
            self.assertIn('{{ rule67_display }}', src, name)

    def test_render_calls_pass_rule67_display(self):
        with open(DSIPROUTER) as fh:
            tree = ast.parse(fh.read())
        seen = {}
        for n in ast.walk(tree):
            if isinstance(n, ast.Call) and getattr(n.func, 'id', '') == 'render_template' \
                    and n.args and isinstance(n.args[0], ast.Constant):
                seen[n.args[0].value] = {k.arg for k in n.keywords}
        for t in ('ocnfraud.html', 'ocnfraud_signer.html',
                  'ocnfraud_carrier_search.html', 'ai_screening_outcomes.html'):
            self.assertIn('rule67_display', seen[t], t)


class IngestMissingLog(Base):

    # matches SIGN_RE, so a run that reads it really does reach the SQL path
    SIGN = ('Dec  1 00:00:00 host kamailio[1]: [STIRSHAKEN_SIGN] callid=c1 '
            'token=0123456789 gw=192.0.2.1 dest=+12065550101 from=+12065550102 '
            'x5u=https://certs.example.net/0123456789 ts=1700000000\n')

    def _run(self, kam='present', nginx='present', state=True):
        """kam/nginx: 'present' | 'missing' | 'dir' | 'fifo' | 'unreadable'."""
        if state:
            write(self.new, {'kamailio': {'inode': 1, 'offset': 0},
                             'nginx': {'inode': 1, 'offset': 0}})
            old = (1_000_000_000, 1_000_000_000)
            os.utime(self.new, old)             # backdated: any rewrite moves mtime
            self.old_ino = os.stat(self.new).st_ino
        m = self.mod()
        paths = {'kamailio': os.path.join(self.tmp.name, 'kamailio.log'),
                 'nginx': os.path.join(self.tmp.name, 'access.log')}
        for key, kind in (('kamailio', kam), ('nginx', nginx)):
            p = paths[key]
            if kind in ('present', 'unreadable'):
                with open(p, 'w') as fh:
                    if key == 'kamailio':
                        fh.write(self.SIGN)
                if kind == 'unreadable':
                    os.chmod(p, 0)
            elif kind == 'dir':
                os.mkdir(p)
            elif kind == 'fifo':
                os.mkfifo(p)
        m.KAMAILIO_LOG, m.NGINX_LOG = paths['kamailio'], paths['nginx']
        with mock.patch.object(m, '_run_sql') as sql, \
                mock.patch.object(m.subprocess, 'run') as run, \
                contextlib.redirect_stderr(io.StringIO()) as err:
            try:
                m.main()
                code = 0
            except SystemExit as ex:
                code = ex.code
        return code, err.getvalue(), sql, run

    def _assert_stopped(self, code, sql, run):
        self.assertEqual(code, 1)
        sql.assert_not_called()
        run.assert_not_called()
        st = os.stat(self.new)
        self.assertEqual(st.st_mtime, 1_000_000_000)
        self.assertEqual(st.st_ino, self.old_ino)
        with open(self.new) as fh:
            self.assertEqual(json.load(fh)['kamailio'], {'inode': 1, 'offset': 0})

    def test_missing_nginx_log_exits_without_saving_state(self):
        code, err, sql, run = self._run(nginx='missing')
        self._assert_stopped(code, sql, run)    # kamailio.log has a real sign line
        self.assertIn('log file missing', err)
        self.assertIn('access.log', err)

    def test_missing_kamailio_log_exits_without_saving_state(self):
        code, err, sql, run = self._run(kam='missing')
        self._assert_stopped(code, sql, run)
        self.assertIn('kamailio.log', err)

    def test_non_regular_file_exits_without_saving_state(self):
        code, err, sql, run = self._run(nginx='dir')
        self._assert_stopped(code, sql, run)

    def test_non_regular_file_exits_without_saving_state_fifo(self):
        code, err, sql, run = self._run(nginx='fifo')
        self._assert_stopped(code, sql, run)

    @unittest.skipIf(os.getuid() == 0, 'root can read mode-0 files')
    def test_unreadable_log_exits_without_saving_state(self):
        code, err, sql, run = self._run(nginx='unreadable')
        self._assert_stopped(code, sql, run)

    def test_first_run_with_missing_log_creates_no_state(self):
        code, err, sql, run = self._run(nginx='missing', state=False)
        self.assertEqual(code, 1)
        self.assertFalse(os.path.exists(self.new))
        sql.assert_not_called()

    def test_both_present_saves_state(self):
        code, err, sql, run = self._run()
        self.assertEqual(code, 0, err)
        st = os.stat(self.new)
        self.assertGreater(st.st_mtime, 1_000_000_000)      # rewritten
        with open(self.new) as fh:
            saved = json.load(fh)
        for key, name in (('kamailio', 'kamailio.log'), ('nginx', 'access.log')):
            self.assertEqual(saved[key]['inode'],
                             os.stat(os.path.join(self.tmp.name, name)).st_ino)
        self.assertEqual(saved['kamailio']['offset'], len(self.SIGN))
        self.assertGreater(sql.call_count, 0)           # the sign line was ingested


if __name__ == '__main__':
    unittest.main()
