"""Debian 13 (trixie) support in the installer.

dsiprouter.sh runs <component>/<distro>/<major version>.sh for kamailio,
mysql, nginx and dsiprouter, dnsmasq/<distro>/<version>.sh when it exists,
rtpengine/<distro>/install.sh, and copies resources/apt/<distro>/<version>/.
On 13 Kamailio (6.0) and RTPEngine (12.5) come from the Debian archive."""
import os
import re
import subprocess
import unittest

from _helpers import REPO

DSIP = os.path.join(REPO, 'dsiprouter.sh')
KAM13 = os.path.join(REPO, 'kamailio', 'debian', '13.sh')
RTP = os.path.join(REPO, 'rtpengine', 'debian', 'install.sh')
PER_VERSION = [os.path.join(REPO, d, 'debian', '13.sh') for d in ('kamailio', 'mysql', 'nginx', 'dsiprouter', 'dnsmasq')]


def read(path):
    with open(path, encoding='utf-8') as f:
        return f.read()


def validate_os(distro, ver):
    """Run validateOSInfo from dsiprouter.sh with a faked distro/version."""
    script = (
        'eval "$(sed -n "/^function validateOSInfo()/,/^}/p" "$1")"; '
        'FAKE_DISTRO="$2" FAKE_VER="$3"; '
        'getDistroName() { echo "$FAKE_DISTRO"; }; getDistroVer() { echo "$FAKE_VER"; }; '
        'printerr() { echo "ERR $*"; }; printwarn() { echo "WARN $*"; }; '
        'validateOSInfo; echo "KAM=$KAM_VERSION RTP=$RTPENGINE_VER MAJOR=$DISTRO_MAJOR_VER"')
    env = {k: v for k, v in os.environ.items() if k not in ('KAM_VERSION', 'RTPENGINE_VER')}
    return subprocess.run(['bash', '-c', script, '_', DSIP, distro, ver],
                          capture_output=True, text=True, timeout=30, env=env)


class Syntax(unittest.TestCase):

    def test_bash_syntax(self):
        for path in PER_VERSION + [RTP, DSIP]:
            p = subprocess.run(['bash', '-n', path], capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, (path, p.stderr))


class Dispatch(unittest.TestCase):

    def test_every_per_version_script_exists_and_is_executable(self):
        for path in PER_VERSION:
            self.assertTrue(os.access(path, os.X_OK), path)

    def test_every_major_version_dispatch_point_has_a_13_script(self):
        comps = set(re.findall(r'\$\{DSIP_PROJECT_DIR\}/(\w+)/\$\{DISTRO\}/\$\{DISTRO_MAJOR_VER\}\.sh', read(DSIP)))
        self.assertEqual(comps, {'kamailio', 'mysql', 'nginx', 'dsiprouter'})
        for comp in comps:
            self.assertTrue(os.path.exists(os.path.join(REPO, comp, 'debian', '13.sh')), comp)

    def test_scripts_take_install_and_uninstall(self):
        for path in PER_VERSION + [RTP]:
            src = read(path)
            self.assertRegex(src, r'\n\s+install\)', path)
            self.assertRegex(src, r'\n\s+uninstall(\|remove)?\)', path)

    def test_apt_sources(self):
        d = os.path.join(REPO, 'resources', 'apt', 'debian', '13')
        sources = read(os.path.join(d, 'official-releases.list'))
        self.assertIn('Suites: trixie trixie-updates trixie-backports', sources)
        self.assertIn('Suites: trixie-security', sources)
        self.assertNotIn('bookworm', sources)
        prefs = read(os.path.join(d, 'official-releases.pref'))
        self.assertIn('n=trixie-security', prefs)
        self.assertNotIn('bookworm', prefs)

    def test_debian13_uses_deb822_sources(self):
        src = read(DSIP)
        self.assertEqual(src.count('APT_OFFICIAL_SOURCES="/etc/apt/sources.list.d/debian.sources"'), 2)

    def test_dnsmasq_dispatch_uses_the_version_script_when_present(self):
        self.assertIn('if [[ -f "${DSIP_PROJECT_DIR}/dnsmasq/${DISTRO}/${DISTRO_VER}.sh" ]]; then', read(DSIP))


class ValidateOS(unittest.TestCase):

    def test_debian13_supported(self):
        p = validate_os('debian', '13')
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn('KAM=6.0.1 RTP=mr12.5.1.31 MAJOR=13', p.stdout)
        self.assertNotIn('ERR', p.stdout)

    def test_debian12_unchanged(self):
        p = validate_os('debian', '12')
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn('KAM=5.8.3 RTP=mr11.5.1.11 MAJOR=12', p.stdout)

    def test_unknown_debian_rejected(self):
        p = validate_os('debian', '14')
        self.assertEqual(p.returncode, 1)
        self.assertIn('not supported', p.stdout)


class Mysql13(unittest.TestCase):
    """An existing mysql user is kept: recreating it changes its uid and an
    already installed MariaDB can no longer open its datadir."""

    def test_mysql_user_created_only_when_missing(self):
        with open(os.path.join(REPO, 'mysql', 'debian', '13.sh')) as f:
            src = f.read()
        body = src[src.index('function install {'):]
        self.assertNotIn('userdel mysql', body)
        i = body.index('if ! id mysql &>/dev/null; then')
        self.assertLess(i, body.index('useradd --system --user-group'))
        self.assertLess(body.index('useradd --system --user-group'), body.index('apt-get install -y mariadb-server'))


class FreshInstallSchema(unittest.TestCase):
    """A fresh install creates the fork's tables before Kamailio first starts:
    the config loads fork-only tables into htables (sbc3, 2026-12-02:
    "Table 'kamailio.ai_screening_settings' doesn't exist")."""

    def test_install_applies_fork_schema_before_config(self):
        with open(DSIP) as f:
            src = f.read()
        body = src[src.index('function installKamailio() {'):]
        body = body[:body.index('\n}\n')]
        g = body.index('generateKamailioConfig')
        m = body.index('installModuleSchemas')
        j = body.index('updateForkSchema')
        # module tables (cdrs, dsip_dnid_lnp_mapping) then the fork schema (it alters cdrs),
        # after the config is generated (modules set flags in it), before Kamailio starts
        self.assertLess(g, m)
        self.assertLess(m, j)
        self.assertLess(j, body.index('systemctl restart kamailio'))

    def test_module_schemas_are_the_sql_only_modules(self):
        with open(DSIP) as f:
            src = f.read()
        fn = src[src.index('function installModuleSchemas() {'):]
        fn = fn[:fn.index('\n}\n')]
        for m in ('cdr', 'dnid_enrichment'):
            self.assertIn(m, fn)
        self.assertNotIn('fusionpbx', fn.split('for MODULE in')[1].split(';')[0])

    def test_schema_completed_after_modules(self):
        """cdrs comes from gui/modules/cdr/install.sh (installModules), after Kamailio."""
        with open(DSIP) as f:
            src = f.read()
        body = src[src.index('function installDsiprouter() {'):]
        body = body[:body.index('\n}\n')]
        i = body.index('    installModules\n')
        self.assertIn('updateForkSchema', body[i:i + 200])


class Kamailio13(unittest.TestCase):

    def setUp(self):
        self.src = read(KAM13)

    def test_debian_packages_not_kamailio_org(self):
        self.assertNotIn('deb-archive.kamailio.org/repos', self.src)
        self.assertNotIn('bookworm', self.src)
        self.assertIn('rm -f ${KAM_SOURCES_LIST} ${KAM_PREFS_CONF}', self.src)

    def test_no_uac_patch(self):
        # stock uac in 6.0 already has reload_delta
        self.assertNotRegex(self.src, r'patch\s.*uac\.patch')

    def test_libjwt_from_debian(self):
        self.assertIn('libjwt-dev', self.src)
        self.assertNotIn('benmcollins/libjwt', self.src)

    def test_libks_full_history(self):
        line = next(l for l in self.src.splitlines() if 'signalwire/libks' in l)
        self.assertIn('--single-branch', line)
        self.assertNotIn('--depth', line)
        self.assertIn('-b v1.8.3', line)

    def test_libstirshaken_pinned(self):
        self.assertIn("LIBSTIRSHAKEN_COMMIT='cb6ede40b3ce12ab76e370186a14dc141839ef07'", self.src)

    def test_module_built_from_the_installed_version(self):
        self.assertNotIn('${KAM_VERSION}', self.src)
        self.assertIn('-b ${KAM_SRC_VER} https://github.com/kamailio/kamailio.git', self.src)
        expr = re.search(r"dpkg-query -W -f '\$\{Version\}' kamailio 2>/dev/null \| sed -E '([^']+)'", self.src).group(1)
        for deb, upstream in (('6.0.1-1+deb13u2', '6.0.1'), ('6.0.1-1', '6.0.1'), ('1:6.0.4-2~bpo13+1', '6.0.4')):
            out = subprocess.run(['sed', '-E', expr], input=deb, capture_output=True, text=True).stdout.strip()
            self.assertEqual(out, upstream, deb)


class Mysql13(unittest.TestCase):

    def setUp(self):
        self.src = read(os.path.join(REPO, 'mysql', 'debian', '13.sh'))

    def test_mysql_tool_names(self):
        # mariadb 11.8 ships mysqlimport, mysqldump, ... only in the compat packages
        self.assertIn('apt-get install -y mariadb-server mariadb-client-compat mariadb-server-compat', self.src)

    def test_keeps_mariadb10_collations(self):
        self.assertIn('character_set_collations = utf8mb3=utf8mb3_general_ci,utf8mb4=utf8mb4_general_ci', self.src)
        self.assertIn('collation_server = utf8mb4_general_ci', self.src)
        self.assertIn('rm -f /etc/mysql/mariadb.conf.d/99-dsiprouter.cnf', self.src)


class Rtpengine13(unittest.TestCase):

    def setUp(self):
        self.src = read(RTP)

    def test_debian_archive_packages(self):
        self.assertIn('apt-get install -y rtpengine-daemon rtpengine-utils rtpengine-kernel-dkms', self.src)
        self.assertIn('apt-get remove -y rtpengine-daemon rtpengine-utils rtpengine-kernel-dkms', self.src)

    def test_package_unit_diverted(self):
        self.assertIn('dpkg-divert --package dsiprouter --rename --divert ${RTPENGINE_DEBIAN_UNIT}.debian --add', self.src)
        self.assertIn('dpkg-divert --package dsiprouter --rename --remove ${RTPENGINE_DEBIAN_UNIT}', self.src)

    def test_unit_without_ngcp_iptables_setup(self):
        exprs = re.findall(r"-e '(s%\^Exec[^']+)'", self.src)
        self.assertEqual(len(exprs), 2)
        args = ['perl', '-p']
        for e in exprs:
            args += ['-e', e]
        unit = subprocess.run(args + [os.path.join(REPO, 'rtpengine', 'systemd', 'rtpengine-v3.service')],
                              capture_output=True, text=True, check=True).stdout
        self.assertNotIn('ngcp-rtpengine-iptables-setup', unit)
        self.assertIn('ExecStartPre=-+/sbin/modprobe xt_RTPENGINE\n', unit)
        self.assertIn('ExecStart=/usr/bin/rtpengine ', unit)



class PatchedModules(unittest.TestCase):
    """dialog (dlg_bye("all") can skip the second leg, fixed upstream in 6.0.5) and
    http_async_client (stale socket event, in no upstream release yet) are rebuilt
    from the installed version's source with our patches; one helper does both and
    sets the packaged file aside the way the routers have it: a local diversion to
    <module>.so.distrib. tests/installer/debian13_patched_modules.sh runs the helper
    for real in a Debian 13 container."""

    @classmethod
    def setUpClass(cls):
        cls.src = read(KAM13)
        cls.helper = cls.src.split('function kamPatchedModule() {')[1].split('\nfunction install() {')[0]
        cls.install = cls.src.split('\nfunction install() {')[1].split('function uninstall()')[0]
        cls.uninstall = cls.src.split('function uninstall()')[1]

    def test_patch_files_are_shipped(self):
        patch = read(os.path.join(REPO, 'kamailio', 'dialog-bye-all.patch'))
        self.assertIn('src/modules/dialog/dlg_req_within.c', patch)
        self.assertIn('send_bye(dlg, DLG_CALLEE_LEG, &all_hdrs, 1)', patch)
        patch = read(os.path.join(REPO, 'kamailio', 'http-async-stale-event.patch'))
        self.assertIn('src/modules/http_async_client/http_multi.c', patch)
        self.assertIn('event_del(cell->ev);', patch)

    def test_dialog_only_below_the_upstream_fix(self):
        self.assertRegex(self.install,
            r'if dpkg --compare-versions "\$\{KAM_SRC_VER\}" lt 6\.0\.5; then\s+'
            r'kamPatchedModule dialog \$\{DSIP_PROJECT_DIR\}/kamailio/dialog-bye-all\.patch require\s+'
            r'else\s+kamPatchedModule dialog \$\{DSIP_PROJECT_DIR\}/kamailio/dialog-bye-all\.patch remove\s+fi \|\| \{')

    def test_guard_semantics(self):
        for ver, want in (('6.0.1', 0), ('6.0.4', 0), ('6.0.5', 1), ('6.0.10', 1), ('6.1.0', 1)):
            p = subprocess.run(['dpkg', '--compare-versions', ver, 'lt', '6.0.5'])
            self.assertEqual(p.returncode, want, ver)

    def test_http_async_client_for_as_long_as_the_patch_applies(self):
        # no upstream release carries the fix, so no version test
        self.assertIn('kamPatchedModule http_async_client ${DSIP_PROJECT_DIR}/kamailio/http-async-stale-event.patch if-applies || {', self.install)
        self.assertNotRegex(self.install, r'compare-versions[^\n]*\n\s*kamPatchedModule http_async_client')

    def test_build_dependencies(self):
        deps = self.install.split('apt-get install -y curl')[1].split('\n\n')[0]
        for pkg in ('libevent-dev', 'libcurl4-openssl-dev', 'patch', 'git', 'build-essential'):
            self.assertIn(pkg, deps)

    def test_built_after_the_installed_versions_source_is_cloned(self):
        clone = self.install.index('-b ${KAM_SRC_VER} https://github.com/kamailio/kamailio.git')
        self.assertLess(clone, self.install.index('kamPatchedModule dialog'))
        self.assertLess(clone, self.install.index('kamPatchedModule http_async_client'))
        self.assertIn('cd ${SRC}/src/modules/${MOD} && make', self.helper)

    def test_already_applied_patch_is_not_applied_twice(self):
        rev = self.helper.index('patch -p1 -R -s -f --dry-run <${PATCH}')
        fwd = self.helper.index('patch -p1 -s -f --dry-run <${PATCH}')
        self.assertLess(rev, fwd)

    def test_diversion_is_the_form_the_routers_run(self):
        self.assertIn('dpkg-divert --local --rename --divert ${SO}.distrib --add ${SO}', self.helper)
        self.assertNotIn('--package dsiprouter', self.src)
        self.assertNotIn('.so.debian', self.src)

    def test_existing_diversion_is_kept_not_added_again(self):
        self.assertIn('OWNER=$(dpkg-divert --listpackage ${SO} 2>/dev/null)', self.helper)
        self.assertIn('TRUENAME=$(dpkg-divert --truename ${SO} 2>/dev/null)', self.helper)
        add = self.helper.index('--add ${SO}')
        guard = self.helper.rindex('if [[ -z "$OWNER" ]]; then', 0, add)
        self.assertNotIn('\n        fi\n', self.helper[guard:add])

    def test_packaged_copy_must_exist_before_ours_goes_in(self):
        check = self.helper.index('if [[ ! -e ${TRUENAME} ]]; then')
        copy = self.helper.index('install -m 644 ${SRC}/src/modules/${MOD}/${MOD}.so ${SO}')
        self.assertLess(self.helper.index('--add ${SO}'), check)
        self.assertLess(check, copy)

    def test_removal_matches_whoever_made_the_diversion(self):
        self.assertIn('dpkg-divert --local --rename --remove ${SO}', self.helper)
        self.assertIn('dpkg-divert --package ${OWNER} --rename --remove ${SO}', self.helper)
        # our build is deleted only when the packaged file is there to replace it
        self.assertRegex(self.helper, r'if \[\[ -e \$\{TRUENAME\} \]\]; then\s+rm -f \$\{SO\}\s+fi')

    def test_required_patch_that_does_not_apply_fails(self):
        self.assertRegex(self.helper, r'elif \[\[ "\$MODE" == "require" \]\]; then\s+printerr [^\n]*does not apply[^\n]*\s+return 1')

    def test_failure_stops_the_install(self):
        self.assertIn("printerr 'Failed to compile and install the patched dialog module'", self.install)
        self.assertIn("printerr 'Failed to compile and install the patched http_async_client module'", self.install)

    def test_uninstall_removes_both_before_the_purge(self):
        d = self.uninstall.index('kamPatchedModule dialog "" remove')
        h = self.uninstall.index('kamPatchedModule http_async_client "" remove')
        self.assertLess(max(d, h), self.uninstall.index('apt-get -y remove --purge'))

    def test_container_check_uses_the_installers_own_helper(self):
        t = read(os.path.join(REPO, 'tests', 'installer', 'debian13_patched_modules.sh'))
        self.assertIn("sed -n '/^function kamPatchedModule() {/,/^}/p'", t)


if __name__ == '__main__':
    unittest.main()
