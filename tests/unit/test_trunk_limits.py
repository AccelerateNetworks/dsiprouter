"""Carrier trunk capacity (WITH_TRUNK_LIMITS): calls are counted per trunk in
the dialog profile "trunk" from branch_route, and a full trunk is skipped
like any other unusable carrier -- in LCR's candidate loop on lcr, after
do_routing() and on failover on sbc."""
import os
import re
import unittest

from _helpers import REPO, preprocess_roles, extract_route

CFG = os.path.join(REPO, 'kamailio', 'configs', 'kamailio.cfg')
DDL = os.path.join(REPO, 'kamailio', 'defaults', 'dsip_trunk_limits.sql')


def read(path):
    with open(path) as fh:
        return fh.read()


class TrunkLimits(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.cfg = read(CFG)
        cls.lcr = preprocess_roles(cls.cfg, 'LCR')
        cls.sbc = preprocess_roles(cls.cfg, 'SBC')

    def test_enabled_profile_and_htable(self):
        self.assertIn('#!define WITH_TRUNK_LIMITS\n', self.cfg)
        self.assertIn('modparam("dialog", "profiles_with_value", "gwgroup;trunk")', self.cfg)
        self.assertRegex(self.cfg, r"trunk_limit=>[^\"]*dbtable=dsip_trunk_limits_h;cols='ip,trunk,max_calls'")
        # per-host share: the htable must never be DMQ-replicated
        line = next(l for l in self.cfg.splitlines() if 'trunk_limit=>' in l)
        self.assertNotIn('dmqreplicate', line)

    def test_lcr_skips_full_trunk_in_candidate_loop(self):
        body = extract_route(self.lcr, 'LCR_CHECK_CARRIER_VALID')
        self.assertIn('route(TRUNK_IS_FULL);', body)
        # rejection, then the loop's own use_next_gw() advances
        self.assertRegex(body, r'tl_full\) == 1\)\s*\{[^}]*cand_rejected\) = 1;')
        # the FLT_OUTBOUND fallback re-checks capacity
        self.assertIn('route(TRUNK_SKIP_FULL);', extract_route(self.lcr, 'LCR_DO_ROUTING'))

    def test_sbc_skips_full_trunk_on_route_and_failover(self):
        self.assertEqual(self.sbc.count('route(TRUNK_SKIP_FULL);'), 2)
        self.assertIn('route(NEXTHOP_FAILOVER)', extract_route(self.sbc, 'MANAGE_FAILURE'))
        fail = extract_route(self.sbc, 'MANAGE_FAILURE')
        self.assertIn('route(TRUNK_SKIP_FULL);', fail)
        self.assertIn('t_reply("503", "Trunk Capacity Exceeded");', fail)

    def test_counting_only_from_branch_route(self):
        for role in (self.lcr, self.sbc):
            branch = extract_route(role, 'MANAGE_BRANCH')
            self.assertIn('route(TRUNK_PROFILE_BRANCH);', branch)
            # unset_dlg_profile() is not allowed in request routes
            self.assertEqual(role.count('route(TRUNK_PROFILE_BRANCH);'), 1)
            prof = extract_route(role, 'TRUNK_PROFILE_BRANCH')
            self.assertIn('unset_dlg_profile("trunk"', prof)
            # only in branch_route (via TRUNK_PROFILE_BRANCH) and failure_route (directly,
            # and via FAS_GUARD_RETRY where WITH_LCR, called from MANAGE_FAILURE only)
            fas = role.count('route(FAS_GUARD_RETRY);')
            self.assertLessEqual(fas, 1)
            if fas:
                self.assertIn('route(FAS_GUARD_RETRY);', extract_route(role, 'MANAGE_FAILURE'))
                self.assertIn('unset_dlg_profile("trunk"', extract_route(role, 'FAS_GUARD_RETRY'))
            self.assertEqual(len(re.findall(r'unset_dlg_profile\("trunk"', role)), 2 + fas)
            self.assertIn('unset_dlg_profile("trunk"', extract_route(role, 'MANAGE_FAILURE'))

    def test_failover_releases_failed_trunk_first(self):
        for role in (self.lcr, self.sbc):
            fail = extract_route(role, 'MANAGE_FAILURE')
            rel = fail.index('unset_dlg_profile("trunk", "$dlg_var(trunk_dst)");')
            self.assertLess(fail.index('if (use_next_gw()) {'), rel)
            check = 'route(LCR_CHECK_CARRIER_VALID);' if role is self.lcr else 'route(TRUNK_SKIP_FULL);'
            self.assertLess(rel, fail.index(check))

    def test_capacity_checked_before_sql_in_lcr_loop(self):
        body = extract_route(self.lcr, 'LCR_CHECK_CARRIER_VALID')
        self.assertLess(body.index('route(TRUNK_IS_FULL);'), body.index('sql_xquery('))

    def test_skip_loop_never_routes_unchecked(self):
        body = extract_route(self.cfg, 'TRUNK_SKIP_FULL')
        self.assertIn('< 32', body)
        self.assertIn('route(TRUNK_IS_FULL);', body[body.index('candidate limit reached') - 200:])

    def test_du_null_guard(self):
        body = extract_route(self.cfg, 'TRUNK_PROFILE_BRANCH')
        self.assertIn('if ($du != $null) {', body)
        self.assertNotIn('strempty($var(tl_dip))', body)

    def test_requires_call_settings(self):
        self.assertIn('#!ifdef WITH_CALL_SETTINGS\n#!define WITH_TRUNK_LIMITS\n#!endif', self.cfg)

    def test_bad_row_never_blocks(self):
        body = extract_route(self.cfg, 'TRUNK_IS_FULL')
        self.assertIn('$var(tl_max) <= 0', body)

    def test_ddl_idempotent_and_installed(self):
        ddl = read(DDL)
        self.assertIn('CREATE TABLE IF NOT EXISTS `dsip_trunk_limits`', ddl)
        self.assertIn('CREATE SQL SECURITY INVOKER VIEW IF NOT EXISTS `dsip_trunk_limits_h`', ddl)
        self.assertNotRegex(ddl, r'(?i)\bdrop\b')
        self.assertIn('dsip_trunk_limits.sql', read(os.path.join(REPO, 'dsiprouter.sh')))


if __name__ == '__main__':
    unittest.main()
