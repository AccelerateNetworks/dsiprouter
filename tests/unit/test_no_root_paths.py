"""Step 3 of the upstream v0.794 integration: the GUI never asks for root.

Restarts and upgrades go through the dsip-request FIFOs, backups and
restores run with the kamailio DB credentials (util/kamdb_backup.py), and
the sudoers file is gone. A sudo call in GUI code would need it back."""
import os
import re
import unittest

from _helpers import GUI, REPO

SUDO = re.compile(r"""(['"])sudo\1|\bsudo\s+\S""")


class NoRoot(unittest.TestCase):

    def test_gui_code_never_calls_sudo(self):
        hits = []
        for root, _, files in os.walk(GUI):
            for name in files:
                if not name.endswith('.py'):
                    continue
                path = os.path.join(root, name)
                for n, line in enumerate(open(path, encoding='utf-8', errors='replace'), 1):
                    code = line.split('#', 1)[0]
                    if SUDO.search(code):
                        hits.append(f'{os.path.relpath(path, REPO)}:{n}')
        self.assertEqual(hits, [])

    def test_sudoers_file_removed(self):
        self.assertFalse(os.path.exists(os.path.join(REPO, 'dsiprouter', 'sudoers.d', '99-dsiprouter')))

    def test_request_units_present(self):
        for name in ('restart', 'upgrade', 'provisioner'):
            for kind in ('socket', 'service'):
                self.assertTrue(os.path.exists(os.path.join(
                    REPO, 'dsiprouter', 'systemd', f'dsip-request-{name}.{kind}')), (name, kind))

    def test_upgrade_source_not_in_gui_settings(self):
        """The upgrade repo URL must come from root-owned upgrade_settings.py,
        not from settings.py, which the dsiprouter user can rewrite."""
        settings = open(os.path.join(GUI, 'settings.py')).read()
        self.assertNotRegex(settings, r'(?m)^GIT_REPO_URL\s*=')
        self.assertNotRegex(settings, r'(?m)^GIT_RELEASE_URL\s*=')

    def test_kamailio_units_have_no_chown_capability(self):
        for v in ('v1', 'v2'):
            unit = open(os.path.join(REPO, 'kamailio', 'systemd', f'kamailio-{v}.service')).read()
            self.assertNotRegex(unit, r'(?m)^AmbientCapabilities=.*CAP_CHOWN', v)
            # installed as a drop-in: must reset the package unit's capability
            self.assertRegex(unit, r'(?m)^AmbientCapabilities=$', v)

    def test_cli_stays_a_symlink(self):
        """DSIP_PROJECT_DIR is found with readlink -f "$0": a copy in
        /usr/bin breaks the request handlers and service hooks."""
        sh = open(os.path.join(REPO, 'dsiprouter.sh')).read()
        self.assertIn('ln -sfn ${DSIP_PROJECT_DIR}/dsiprouter.sh /usr/bin/dsiprouter', sh)
        self.assertNotRegex(sh, r'install [^\n]*dsiprouter\.sh /usr/bin/dsiprouter')

    def test_values_from_settings_never_reach_bash_arithmetic_unchecked(self):
        sh = open(os.path.join(REPO, 'dsiprouter.sh')).read()
        self.assertIn('if [[ ! "$NETWORK_MODE" =~ ^[012]$ ]]; then', sh)
        self.assertNotIn('(( ${DEFAULT_CERT_UPLOADED', sh)
        lib = open(os.path.join(REPO, 'dsiprouter', 'dsip_lib.sh')).read()
        self.assertNotIn("PK_FILE=$(getConfigAttrib 'DSIP_PRIV_KEY'", lib)
        self.assertIn('[[ "$KAM_DB_USER" =~ ^[A-Za-z0-9_.-]+$ ]] || return 1', lib)
        # rows returned by the DB server are checked before root's client runs them
        grant = lib[lib.index('function grantKamDBRoutinePrivs'):]
        grant = grant[:grant.index('export -f grantKamDBRoutinePrivs')]
        self.assertIn('mysql --sandbox -e "$GRANTS"', grant)
        self.assertIn('^GRANT\\ SELECT\\ ON\\ mysql\\.proc', grant)


if __name__ == '__main__':
    unittest.main()
