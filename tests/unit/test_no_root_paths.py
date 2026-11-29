"""Step 3 of the upstream v0.794 integration: the GUI never asks for root.

Restarts and upgrades go through the dsip-request FIFOs, backups and
restores run with the kamailio DB credentials (util/kamdb_backup.py), and
the sudoers file is gone. A sudo call in GUI code would need it back."""
import os
import re
import subprocess
import tempfile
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
        self.assertIn('mysql "${OPTS[@]}" -e "$GRANTS"', grant)
        # clients without --sandbox (MySQL, older MariaDB) must still run the checked rows
        self.assertIn("grep -q -- '--sandbox'", grant)
        self.assertIn('^GRANT\\ SELECT\\ ON\\ mysql\\.proc', grant)
        apply = open(os.path.join(REPO, 'resources', 'schema', 'apply.sh')).read()
        self.assertIn('(( 10#$CUR_LEN >= WANT ))', apply)
        self.assertIn('--local-infile=0', apply)

    def test_in_place_edits_of_config_dirs_run_as_their_owner(self):
        """sed -i / perl -i as root in a directory the dsiprouter user owns
        follow a link that user put at the file's path (settings.py,
        kamailio configs), handing it a root-only file."""
        lib = open(os.path.join(REPO, 'dsiprouter', 'dsip_lib.sh')).read()
        sh = open(os.path.join(REPO, 'dsiprouter.sh')).read()
        for name in ('setConfigAttrib', 'enableKamailioConfigAttrib', 'disableKamailioConfigAttrib',
                     'setKamailioConfigDburl', 'setKamailioConfigSubst', 'setKamailioConfigGlobal',
                     'enableRtpengineConfigAttrib', 'disableRtpengineConfigAttrib'):
            body = lib[lib.index(f'function {name}()'):]
            body = body[:body.index(f'export -f {name}')]
            for line in body.splitlines():
                if re.search(r'\b(sed|perl)\b.*\s-\w*i', line):
                    self.assertIn('asFileDirOwner "$CONFIG_FILE"', line, name)
        for line in sh.splitlines():
            if re.search(r'sed -i\b.*(DSIP_CONFIG_FILE|DSIP_KAMAILIO_CONFIG_FILE)', line):
                self.assertRegex(line, r'^\s*(withConfigOwner|asFileDirOwner )', line)
        self.assertNotIn('cp -f ${PROJECT_KAMAILIO_CONFIG_DIR}/*.cfg', sh)
        upg = sh[sh.index('function installUpgradeConfig'):]
        upg = upg[:upg.index('\n}\n')]
        self.assertIn('withConfigOwner cat "$DSIP_CONFIG_FILE" >"$CONFIG_COPY"', upg)
        self.assertNotRegex(upg, r'getConfigAttrib "\$NAME" "\$DSIP_CONFIG_FILE"')

    def test_config_helpers_still_edit(self):
        with tempfile.TemporaryDirectory() as d:
            py, cfg = os.path.join(d, 'settings.py'), os.path.join(d, 'k.cfg')
            open(py, 'w').write("DEBUG = False\nNAME = 'x'\n")
            open(cfg, 'w').write('##!define WITH_X\n')
            subprocess.run(['bash', '-c', 'source "$1" >/dev/null 2>&1; setConfigAttrib NAME y "$2" -q && '
                            'setConfigAttrib DEBUG True "$2" && enableKamailioConfigAttrib WITH_X "$3"',
                            '_', os.path.join(REPO, 'dsiprouter', 'dsip_lib.sh'), py, cfg], check=True)
            self.assertEqual(open(py).read(), "DEBUG = True\nNAME = 'y'\n")
            self.assertEqual(open(cfg).read(), '#!define WITH_X\n')

    def test_ipv4_subnet_helper(self):
        def rc(ip, net):
            return subprocess.run(['bash', '-c', 'source "$1" >/dev/null 2>&1; ipv4AddrInSubnet "$2" "$3"',
                                   '_', os.path.join(REPO, 'dsiprouter', 'dsip_lib.sh'), ip, net]).returncode
        self.assertEqual(rc('10.0.0.5', '10.0.0.0/24'), 0)
        self.assertEqual(rc('10.0.1.5', '10.0.0.0/24'), 1)
        self.assertEqual(rc('10.0.0.5', '10.0.0.0/24/99'), 2)
        self.assertEqual(rc('10.0.0.5', '10.0.0.0/'), 2)

    def test_root_writes_only_to_root_only_places(self):
        sh = open(os.path.join(REPO, 'dsiprouter.sh')).read()
        req = sh[sh.index('function handleRequest'):]
        req = req[:req.index('\n}\n')]
        self.assertLess(req.index('-user root ! -perm /022'), req.index('install -o root -g dsiprouter -m 640'))
        nginx = sh[sh.index('setNginxPerms() {'):]
        nginx = nginx[:nginx.index('\n    }\n')]
        self.assertIn('-type l -print0', nginx)


if __name__ == '__main__':
    unittest.main()
