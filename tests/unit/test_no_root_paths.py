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
            for line in body.replace('\\\n', ' ').splitlines():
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

    def lib_run(self, script, *args):
        return subprocess.run(['bash', '-c', 'source "$1" >/dev/null 2>&1; shift; ' + script, '_',
                               os.path.join(REPO, 'dsiprouter', 'dsip_lib.sh'), *args],
                              capture_output=True, text=True)

    def test_config_values_are_data_not_code(self):
        """Values from settings.py or the DB reach perl through the
        environment: quotes, $, @{[ ]} and sed's e flag stay text."""
        evil = "x'; system('touch PWNED'); '@{[system(\"touch PWNED\")]}|e%e~e"
        with tempfile.TemporaryDirectory() as d:
            py, cfg, rtp = (os.path.join(d, n) for n in ('settings.py', 'k.cfg', 'rtpengine.conf'))
            open(py, 'w').write("NAME = 'a'\n")
            open(cfg, 'w').write('#!define DBURL "mysql://a"\n#!substdef "!HOMER_ID!1!g"\n'
                                 'server.role = "lcr" desc "role"\n')
            open(rtp, 'w').write('homer = 1.2.3.4:9060\n')
            p = self.lib_run('cd "$1" && setConfigAttrib NAME "$2" settings.py -q && '
                             'setKamailioConfigDburl DBURL "$2" k.cfg && '
                             'setKamailioConfigSubst HOMER_ID "$2" k.cfg && '
                             'setKamailioConfigGlobal server.role "$2" k.cfg && '
                             'setRtpengineConfigAttrib homer "$2" rtpengine.conf', d, evil)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertFalse(os.path.exists(os.path.join(d, 'PWNED')))
            self.assertEqual(open(py).read(), "NAME = '%s'\n" % evil)
            k = open(cfg).read()
            self.assertIn('#!define DBURL "%s"' % evil, k)
            self.assertIn('#!substdef "!HOMER_ID!%s!g"' % evil, k)
            self.assertIn('server.role = "%s" desc "role"' % evil, k)
            self.assertEqual(open(rtp).read(), 'homer = %s\n' % evil)

    def test_no_values_pasted_into_perl_code(self):
        sh = open(os.path.join(REPO, 'dsiprouter.sh')).read()
        lib = open(os.path.join(REPO, 'dsiprouter', 'dsip_lib.sh')).read()
        for name, text in (('dsiprouter.sh', sh), ('dsip_lib.sh', lib)):
            for line in text.splitlines():
                if line.lstrip().startswith('#'):
                    continue
                m = re.search(r'perl[^|]*?-e "([^"]*)"', line)
                if m:
                    # only constants of the script itself are allowed there
                    for var in re.findall(r'\$\{?([A-Z_]+)', m.group(1)):
                        self.assertIn(var, ('HASHED_CREDS_ENCODED_MAX_LEN', 'AESCTR_CREDS_ENCODED_MAX_LEN', 'SERVICE'),
                                      (name, line))
        upd = sh[sh.index('function updateRtpengineConfig'):]
        upd = upd[:upd.index('\n}\n')]
        self.assertNotRegex(upd, r'(set|enable|disable)RtpengineConfigAttrib [^\n]*SYSTEM_RTPENGINE_CONFIG_FILE')
        self.assertIn('if (( $(id -u) == 0 )) && [[ -L "$FILE" ]]; then', lib)
        dns = sh[sh.index('function updateDnsConfig'):]
        dns = dns[:dns.index('\n}\n')]
        self.assertIn('ipv4Test "${INTERNAL_CLUSTER_HOSTS[$i]}"', dns)

    def test_cert_and_settings_copies_never_follow_links(self):
        sh = open(os.path.join(REPO, 'dsiprouter.sh')).read()
        self.assertNotRegex(sh, r'cp -f [^\n]*(DSIP_SSL_|DSIP_CONFIG_FILE|DSIP_SYSTEM_CONFIG_DIR\}/rtpengine)')
        self.assertNotRegex(sh, r'openssl req [^\n]*\$\{DSIP_SSL')
        ca = sh[sh.index('function updateCACertsDir'):]
        ca = ca[:ca.index('\n}\n')]
        self.assertIn('asFileDirOwner "${DSIP_CERTS_DIR}/ca/." awk', ca)
        self.assertNotIn('<${DSIP_SSL_CA}', ca)

    def test_db_user_dump_runs_only_checked_rows(self):
        """dumpDBUser runs, as DB root, statements the DB server returned."""
        with tempfile.TemporaryDirectory() as d:
            fake = os.path.join(d, 'mysql')
            with open(fake, 'w') as fh:
                fh.write('#!/bin/bash\nprintf "%s\\n" "$*" >>"$FAKE_LOG"\n'
                         'case "$*" in *mysql.user*) printf "%s\\n" "$FAKE_ROWS" ;; '
                         '*SHOW\\ GRANTS*) echo "GRANT USAGE ON *.* TO \'kam\'@\'localhost\'" ;; esac\n')
            os.chmod(fake, 0o755)
            env = {**os.environ, 'PATH': d + ':' + os.environ['PATH'], 'FAKE_LOG': os.path.join(d, 'log')}

            def run(user, rows):
                if os.path.exists(env['FAKE_LOG']):
                    os.remove(env['FAKE_LOG'])
                return subprocess.run(['bash', '-c', 'source "$1" >/dev/null 2>&1; dumpDBUser "$2"', '_',
                                       os.path.join(REPO, 'dsiprouter', 'dsip_lib.sh'), user],
                                      capture_output=True, text=True, env={**env, 'FAKE_ROWS': rows})
            good = "SHOW GRANTS FOR 'kam'@'localhost';"
            p = run('kam@kamailio', good)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertIn("GRANT USAGE ON *.* TO 'kam'@'localhost';", p.stdout)
            self.assertIn('--local-infile=0', open(env['FAKE_LOG']).read())
            for rows in (good + "\nsystem touch /tmp/x", "\\! touch /tmp/x", "DROP DATABASE kamailio;"):
                with self.subTest(rows=rows):
                    p = run('kam@kamailio', rows)
                    self.assertNotEqual(p.returncode, 0)
                    self.assertNotIn('SHOW GRANTS', open(env['FAKE_LOG']).read().split('\n', 1)[1])
            self.assertNotEqual(run("x' OR '1'='1", good).returncode, 0)

    def test_db_clients_never_send_local_files(self):
        lib = open(os.path.join(REPO, 'dsiprouter', 'dsip_lib.sh')).read()
        for fn in ('withKamDB', 'withRootDBConn'):
            body = lib[lib.index(f'function {fn}()'):lib.index(f'export -f {fn}')]
            self.assertIn('CONN_OPTS+=( "--local-infile=0" )', body, fn)

    def test_letsencrypt_paths_need_a_host_name(self):
        sh = open(os.path.join(REPO, 'dsiprouter.sh')).read()
        for fn in ('renewSSLCert', 'configureSSL'):
            body = sh[sh.index(f'function {fn}()'):]
            body = body[:body.index('\n}\n')]
            self.assertLess(body.index('invalid EXTERNAL_FQDN'), body.index('/etc/letsencrypt/live/'), fn)
        self.assertNotRegex(sh, r'[^"]/etc/letsencrypt/live/\$\{EXTERNAL_FQDN\}')
        upd = sh[sh.index('function updateRtpengineConfig'):]
        upd = upd[:upd.index('\n}\n')]
        self.assertNotIn('SYSTEM_RTPENGINE_CONFIG_FILE', upd)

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
