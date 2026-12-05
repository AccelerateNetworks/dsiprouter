"""The GUI's own MariaDB account (gui/util/gui_db_account.py, createDBURI)."""
import importlib.util
import os
import tempfile
import unittest

from _helpers import GUI, REPO

spec = importlib.util.spec_from_file_location('gui_db_account', os.path.join(GUI, 'util', 'gui_db_account.py'))
acct = importlib.util.module_from_spec(spec)
spec.loader.exec_module(acct)


class Credentials(unittest.TestCase):

    def test_from_systemd_credential(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, 'gui_db_pass'), 'w') as f:
                f.write('s3cret\n')
            env = {'DSIP_GUI_DB_USER': 'dsip_gui', 'CREDENTIALS_DIRECTORY': d}
            self.assertEqual(acct.guiDbCredentials(env), ('dsip_gui', 's3cret'))

    def test_absent_means_kamailio_account(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertIsNone(acct.guiDbCredentials({}))
            self.assertIsNone(acct.guiDbCredentials({'DSIP_GUI_DB_USER': 'dsip_gui'}))      # cron job, no credential
            self.assertIsNone(acct.guiDbCredentials({'DSIP_GUI_DB_USER': 'dsip_gui', 'CREDENTIALS_DIRECTORY': d}))
            with open(os.path.join(d, 'gui_db_pass'), 'w') as f:
                f.write('\n')
            self.assertIsNone(acct.guiDbCredentials({'DSIP_GUI_DB_USER': 'dsip_gui', 'CREDENTIALS_DIRECTORY': d}))


class Wiring(unittest.TestCase):
    SRC = open(os.path.join(GUI, 'database', '__init__.py')).read()

    def test_gui_account_first_kamailio_fallback(self):
        body = self.SRC[self.SRC.index('def createDBURI('):self.SRC.index('def createValidEngine(')]
        self.assertIn('gui_creds = guiDbCredentials() if db_user is None and db_pass is None else None', body)
        self.assertIn('quote_plus(gui_creds[1])', body)
        # GUI URIs are added before the KAM_DB_USER ones, which stay as the fallback
        self.assertLess(body.index('uri_list.extend(gui_uri_str'), body.index('uri_list.append(db_uri_str'))

    def test_fallback_logged_without_uri(self):
        body = self.SRC[self.SRC.index('def createValidEngine('):self.SRC.index('def startSession(')]
        self.assertIn('db_engine.url.username', body)
        self.assertNotRegex(body, r'print\w*\([^)]*conn_uri')

    def test_dropin_and_script(self):
        conf = open(os.path.join(REPO, 'resources', 'systemd', 'dsiprouter-gui-db-user.conf')).read()
        self.assertIn('LoadCredential=gui_db_pass:/etc/credstore/dsiprouter-gui-db-pass', conf)
        self.assertIn('Environment=DSIP_GUI_DB_USER=', conf)
        sh = open(os.path.join(REPO, 'resources', 'systemd', 'create-gui-db-user.sh')).read()
        self.assertIn('SET SESSION sql_log_bin = 0;', sh)
        self.assertIn('chmod 600', sh)
        self.assertNotRegex(sh, r'echo[^\n]*\$\(cat "\$TMP"\)[^\n]*>&2')
        self.assertNotIn('set -x', sh)


if __name__ == '__main__':
    unittest.main()
