"""Site values (Rule 67 TN, fraud-draft CC and phone) come from the host's
settings.py or environment, never from code; the placeholders in the repo are
only fallbacks. And the STIR/SHAKEN ingest refuses to save state when a log it
reads is missing, so a wrong path can't look like a healthy ingest."""
import contextlib
import importlib.util
import io
import json
import os
import sys
import types
import unittest
from unittest import mock

from _helpers import GUI

from test_stirshaken_ingest_state import Base, write

PKG = '_site_values_pkg'
OCNFRAUD = os.path.join(GUI, 'modules', 'ocnfraud')


def load_ocnfraud(name, settings=None, env=None):
    """Import gui/modules/ocnfraud/<name>.py with stubbed siblings and an
    optional fake `settings` module (None = no settings.py importable)."""
    saved = {k: sys.modules.get(k) for k in ('settings',)}
    pkg = types.ModuleType(PKG)
    pkg.__path__ = [OCNFRAUD]
    sys.modules[PKG] = pkg
    db = types.ModuleType(PKG + '.db')
    db.connection = lambda *a, **k: None
    sys.modules[PKG + '.db'] = db
    tm = types.ModuleType(PKG + '.tn_mismatch')
    tm._normalize_tn_sql = lambda col: col
    sys.modules[PKG + '.tn_mismatch'] = tm
    if settings is None:
        sys.modules['settings'] = None          # makes `import settings` raise ImportError
    else:
        sys.modules['settings'] = types.SimpleNamespace(**settings)
    try:
        with mock.patch.dict(os.environ):
            os.environ.pop('RULE67_TN', None)
            os.environ.update(env or {})
            spec = importlib.util.spec_from_file_location(
                f'{PKG}.{name}', os.path.join(OCNFRAUD, name + '.py'))
            mod = importlib.util.module_from_spec(spec)
            sys.modules[spec.name] = mod
            spec.loader.exec_module(mod)
        return mod
    finally:
        for k in [k for k in sys.modules if k.startswith(PKG)]:
            del sys.modules[k]
        for k, v in saved.items():
            if v is None:
                sys.modules.pop(k, None)
            else:
                sys.modules[k] = v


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

    def test_rule67_env_beats_settings(self):
        m = load_ocnfraud('detect', settings={'RULE67_TN': '2065550101'},
                          env={'RULE67_TN': '2065550102'})
        self.assertEqual(m.RULE67_TN, '2065550102')

    def test_rule67_from_settings(self):
        m = load_ocnfraud('detect', settings={'RULE67_TN': '2065550101'})
        self.assertEqual(m.RULE67_TN, '2065550101')

    def test_rule67_placeholder_without_either(self):
        m = load_ocnfraud('detect', settings=None)
        self.assertEqual(m.RULE67_TN, '2065550199')

    def test_draft_template_uses_signature_phone(self):
        with open(os.path.join(GUI, 'templates', 'ocnfraud_draft_section.html')) as fh:
            html = fh.read()
        self.assertIn('{{ draft.signature_phone }} (call/text)', html)
        self.assertNotIn('555-0105', html)

    def test_report_drafts_carry_signature_phone(self):
        with open(os.path.join(OCNFRAUD, 'report.py')) as fh:
            src = fh.read()
        self.assertEqual(src.count("'signature_phone': SIGNATURE_PHONE,"), 2)

    def test_gui_derives_rule67_display(self):
        with open(os.path.join(GUI, 'dsiprouter.py')) as fh:
            src = fh.read()
        self.assertNotIn("rule67_display='", src)
        self.assertIn('rule67_display=_nanp_display(ocnfraud_detect.RULE67_TN)', src)


class IngestMissingLog(Base):

    def _run(self, kam_exists, nginx_exists):
        write(self.new, {'kamailio': {'inode': 1, 'offset': 0},
                         'nginx': {'inode': 1, 'offset': 0}})
        before = os.stat(self.new).st_mtime_ns
        m = self.mod()
        kam = os.path.join(self.tmp.name, 'kamailio.log')
        ngx = os.path.join(self.tmp.name, 'access.log')
        for path, exists in ((kam, kam_exists), (ngx, nginx_exists)):
            if exists:
                open(path, 'w').close()
        m.KAMAILIO_LOG, m.NGINX_LOG = kam, ngx
        with mock.patch.object(m, '_run_sql') as sql, \
                mock.patch.object(m.subprocess, 'run') as run, \
                contextlib.redirect_stderr(io.StringIO()) as err:
            try:
                m.main()
                code = 0
            except SystemExit as ex:
                code = ex.code
        return code, err.getvalue(), sql, run, before

    def test_missing_nginx_log_exits_without_saving_state(self):
        code, err, sql, run, before = self._run(kam_exists=True, nginx_exists=False)
        self.assertEqual(code, 1)
        self.assertIn('log file missing', err)
        self.assertIn('access.log', err)
        sql.assert_not_called()
        run.assert_not_called()
        self.assertEqual(os.stat(self.new).st_mtime_ns, before)

    def test_missing_kamailio_log_exits_without_saving_state(self):
        code, err, sql, run, before = self._run(kam_exists=False, nginx_exists=True)
        self.assertEqual(code, 1)
        self.assertIn('kamailio.log', err)
        sql.assert_not_called()
        self.assertEqual(os.stat(self.new).st_mtime_ns, before)

    def test_both_present_saves_state(self):
        code, err, sql, run, before = self._run(kam_exists=True, nginx_exists=True)
        self.assertEqual(code, 0, err)
        with open(self.new) as fh:
            self.assertIn('nginx', json.load(fh))


if __name__ == '__main__':
    unittest.main()
