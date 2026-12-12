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

from _helpers import REPO, GUI, KAMCFG, STIRCFG, preprocess_roles, extract_route

CFG = os.path.join(REPO, 'kamailio', 'configs', 'kamailio.cfg')
SS = os.path.join(REPO, 'kamailio', 'configs', 'stir-shaken.cfg')
VIEWS = os.path.join(REPO, 'kamailio', 'defaults', 'dsip_did_reputation_views.sql')
PKG = '_didrep_rt_pkg'


def slice_route(text, name):
    """route[NAME] up to its column-0 closing brace. extract_route's brace
    counter cannot parse the SBC render of NEXTHOP (quotes it mis-tracks)."""
    i = text.index('\nroute[%s] {' % name)
    return text[i:text.index('\n}', i) + 2]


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
                     'did_reputation.spam_action = DID_REP_SPAM_ACTION', 'did_reputation.redress_url = DID_REP_REDRESS_URL',
                     '#!trydef DID_REP_REDRESS_URL ""'):
            self.assertIn(line, self.cfg)
        for line in (
                "didrep=>size=10;autoexpire=0;dmqreplicate=DMQ_REPLICATE_ENABLED;dbtable=dsip_did_reputation_h;cols='orig_tn,verdict';",
                "didname=>size=10;autoexpire=0;dmqreplicate=DMQ_REPLICATE_ENABLED;dbtable=dsip_did_name_h;cols='orig_tn,name';",
                "didrepallow=>size=8;autoexpire=0;dmqreplicate=DMQ_REPLICATE_ENABLED;dbtable=dsip_did_reputation_allow;cols='orig_tn,reason';"):
            self.assertIn(line, self.cfg)

    def test_htables_and_check_gated_by_toggle_on_by_default(self):
        self.assertRegex(self.cfg, r'#!ifndef WITHOUT_DID_REPUTATION\n#!trydef WITH_DID_REPUTATION\n#!endif')
        blocks = [m.group(1) for m in re.finditer(r'#!ifdef WITH_DID_REPUTATION\n((?:(?!#!endif).*\n)*?)#!endif',
                                                  self.cfg) if 'modparam("htable"' in m.group(1)]
        self.assertEqual(len(blocks), 1)
        self.assertEqual(blocks[0].count('modparam("htable"'), 7)
        # nanp is shared with the outbound caller-ID check (WITH_NANP_HTABLE)
        self.assertRegex(self.cfg, r'#!ifdef WITH_DID_REPUTATION\n#!trydef WITH_NANP_HTABLE\n#!endif')
        self.assertRegex(self.cfg, r'#!ifdef WITH_NANP_HTABLE\nmodparam\("htable", "htable", "nanp=>')
        i = self.cfg.index('route(DID_REPUTATION_CHECK);')
        self.assertIn('#!ifdef WITH_DID_REPUTATION', self.cfg[i - 400:i])
        self.assertIn('#!ifdef WITH_DID_REPUTATION', read(SS))

    def test_check_runs_for_unsigned_calls_independent_of_stir_shaken(self):
        # not inside STIRSHAKEN_INBOUND (which returns early without Identity)
        inbound = extract_route(self.ss_sbc, 'STIRSHAKEN_INBOUND')
        self.assertNotIn('route(DID_REPUTATION_CHECK)', inbound)
        rr = self.cfg
        i = rr.index('route(STIRSHAKEN_INBOUND);')
        j = rr.index('route(DID_REPUTATION_CHECK);')
        self.assertGreater(j, i)
        between = rr[i:j]
        # after the closing brace of the stir_shaken_enabled test
        self.assertRegex(between, r'route\(STIRSHAKEN_INBOUND\);\n\t\}')
        # inbound only: the route itself ignores anything not from a carrier
        self.assertIn('if (!isbflagset(FLB_SRC_CARRIER)) {', extract_route(self.ss_sbc, 'DID_REPUTATION_CHECK'))
        # TN_SPAM_CHECK still precedes it (inside STIRSHAKEN_INBOUND)
        self.assertIn('route(TN_SPAM_CHECK);', inbound)

    def test_stir_vars_reset_before_any_return(self):
        inbound = extract_route(self.ss_sbc, 'STIRSHAKEN_INBOUND')
        self.assertLess(inbound.index('route(STIR_VARS_RESET);'), inbound.index('return;'))
        for ss in (self.ss_sbc, self.ss_lcr):
            reset = extract_route(ss, 'STIR_VARS_RESET')
            for var in ('orig_tn', 'dest_tn', 'attest_value', 'ocn_code', 'x5u', 'iat'):
                self.assertIn('$var(%s) = "";' % var, reset)
            self.assertIn('$var(ss_verified) = 0;', reset)
        self.assertIn('$var(ss_verified) = 1;', inbound)

    def test_stir_vars_reset_for_every_request_even_when_disabled(self):
        rr = preprocess_roles(self.cfg, 'SBC')
        i = rr.index('\nrequest_route {')
        body = rr[i:rr.index('\nreply_route {')]
        self.assertLess(body.index('route(STIR_VARS_RESET);'),
                        body.index('stir_shaken.stir_shaken_enabled'))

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
        self.assertIn('$var(fr_code) = 603;', body)
        self.assertIn('resetflag(FLT_ACC);', body)       # a blocked suspended call leaves no acc row
        self.assertLess(body.index('resetflag(FLT_ACCMISSED);'), body.index('t_flush_flags();'))
        self.assertLess(body.index('t_flush_flags();'), body.index('route(FINAL_REPLY);'))
        self.assertIn('$var(fr_text) = "Network Blocked";', body)
        self.assertIn('route(FINAL_REPLY);', body)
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

    # ---- real-time first-call lookup ----------------------------------

    def lookup_body(self):
        return extract_route(self.ss_sbc, 'DID_REPUTATION_LOOKUP')

    def reply_body(self):
        return extract_route(self.ss_sbc, 'DID_REPUTATION_REPLY')

    CARRIED = ('orig_tn', 'dest_tn', 'attest_value', 'ocn_code', 'x5u', 'iat', 'ss_verified')

    def test_lookup_lives_in_nexthop_not_request_route(self):
        sbc = self.cfg
        rr = sbc[sbc.index('\nrequest_route {'):sbc.index('\nreply_route {')]
        self.assertNotIn('DID_REPUTATION_LOOKUP', rr)
        self.assertNotIn('t_newtran', rr)
        nh = slice_route(sbc, 'NEXTHOP')
        i = nh.index('route(DID_REPUTATION_LOOKUP);')
        self.assertRegex(nh[i:i + 80], r'route\(DID_REPUTATION_LOOKUP\);\s*if \(\$rc == 2\) \{\s*exit;')
        self.assertLess(i, nh.index('do_routing('))
        # outbound never suspends: the route returns for anything not from a carrier
        self.assertIn('if (!isbflagset(FLB_SRC_CARRIER)) {', self.lookup_body())
        # gated by the toggle
        self.assertIn('#!ifdef WITH_DID_REPUTATION', nh[max(0, i - 400):i])

    def test_suspends_only_for_unknown_initial_carrier_invites(self):
        b = self.lookup_body()
        self.assertIn('!is_method("INVITE") || has_totag()', b)
        self.assertIn('!isbflagset(FLB_SRC_CARRIER)', b)
        self.assertIn('$avp(didrep_state) != $null', b)      # once per call (resume / failover re-entry)
        for table in ('didrep', 'didrepseen', 'didrepretry', 'didrepallow'):
            self.assertIn('$sht(%s=>$var(lk_a)) == $null' % table, b)
            self.assertIn('$sht(%s=>$var(lk_b)) == $null' % table, b)
        # a known caller returns before anything that creates a transaction
        known = b.index('if (strempty($var(lk_key))) {')
        self.assertLess(known, b.index('t_newtran()'))
        self.assertLess(known, b.index('http_async_query'))
        self.assertRegex(b[known:known + 80], r'strempty\(\$var\(lk_key\)\)\) \{\s*return\(1\);')

    def test_transaction_set_up_like_lcr_lnp_query(self):
        b = self.lookup_body()
        self.assertLess(b.index('setflag(FLT_ACC);'), b.index('t_newtran()'))
        self.assertLess(b.index('setflag(FLT_ACCMISSED);'), b.index('t_newtran()'))
        self.assertLess(b.index('t_newtran()'), b.index('http_async_query'))
        self.assertIn('$http_req(suspend) = 1;', b)
        self.assertIn('$http_req(timeout) = (int)$ccp(did_reputation.lookup_timeout_ms);', b)
        self.assertIn('$http_req(hdr) = "Authorization: Bearer " + $ccp(server.api_token);', b)
        self.assertIn('http_async_query("$ccp(did_reputation.lookup_url)/v1/reputation/$var(lk_key)", "DID_REPUTATION_REPLY")', b)
        self.assertIn('$http_req(all) = $null;', b)
        self.assertLess(b.index('$http_req(all) = $null;'), b.index('$http_req(method)'))
        self.assertNotIn('api_server', b)
        self.assertNotIn('callerapi', b.lower().replace('did_reputation', ''))   # never CallerAPI directly
        self.assertIn('return(2);', b)

    def test_avp_carry_and_restore_lists_match(self):
        for v in self.CARRIED:
            self.assertIn('$avp(didrep_c_%s) = $var(%s);' % (v, v), self.lookup_body(), v)
            self.assertIn('$var(%s) = $avp(didrep_c_%s);' % (v, v), self.reply_body(), v)
        carry = [c for c in re.findall(r'\$avp\(didrep_c_(\w+)\) = \$var', self.lookup_body()) if c != 'key']
        restore = [c for c in re.findall(r'\$var\((\w+)\) = \$avp\(didrep_c_', self.reply_body()) if c != 'lk_key']
        self.assertEqual(sorted(carry), sorted(self.CARRIED))
        self.assertEqual(sorted(restore), sorted(set(self.CARRIED)))

    CARRIED_DLG = ('src_oruri', 'src_ofuri', 'src_oturi', 'src_duri', 'src_gwgroupid', 'src_gwid',
                   'src_gwtype', 'src_msteams_domain')
    CARRIED_XAVU = (('src_call_settings', 'limit'), ('src_call_settings', 'timeout'))

    def test_xavu_carry_and_restore(self):
        lk, rp = self.lookup_body(), self.reply_body()
        for g, f in self.CARRIED_XAVU:
            self.assertIn('$avp(didrep_c_xu_%s_%s) = $xavu(%s=>%s);' % (g, f, g, f), lk)
            self.assertIn('$xavu(%s=>%s) = $avp(didrep_c_xu_%s_%s);' % (g, f, g, f), rp)

    def test_dlg_vars_bridged_by_avp_and_written_after_setup_dialog(self):
        """A $dlg_var() can be neither read nor written before dlg_manage():
        carrying it inside the lookup route (both ends before SETUP_DIALOG) is a
        no-op. SET_CALLSRC_INFO mirrors each value in an AVP and
        PERSIST_SRC_DLGVARS writes the dialog var after SETUP_DIALOG."""
        lk, rp = self.lookup_body(), self.reply_body()
        self.assertNotRegex(lk, r'\$dlg_var\(\w+\)')
        self.assertNotRegex(rp, r'\$dlg_var\(\w+\)')
        sbc = self.cfg
        src = slice_route(sbc, 'SET_CALLSRC_INFO')
        persist = slice_route(sbc, 'PERSIST_SRC_DLGVARS')
        for v in self.CARRIED_DLG:
            self.assertIn('$avp(pending_%s) = ' % v, src, v)
            self.assertIn('$dlg_var(%s) = $avp(pending_%s);' % (v, v), persist, v)
            self.assertIn('if ($avp(pending_%s) != $null)' % v, persist, v)   # null is not ""
        self.assertIn('$avp(didrep_tm) != 1', persist)
        nh = slice_route(sbc, 'NEXTHOP')
        i = nh.index('route(PERSIST_SRC_DLGVARS);')
        self.assertEqual(nh[:i].rstrip().split('\n')[-1].strip(), 'route(SETUP_DIALOG);')

    def test_carry_list_covers_every_var_set_before_and_read_after(self):
        """Audit: every $var(), $dlg_var() and $xavu() that a route which only
        runs BEFORE NEXTHOP writes and a route reachable from NEXTHOP reads must
        be carried across the suspend (none of the three survives it)."""
        full = preprocess_roles(self.cfg, 'SBC') + '\n' + self.ss_sbc
        routes = {}
        for m in re.finditer(r'^route\[(\w+)\]\s*\{', full, re.M):
            end = full.index('\n}', m.end())
            routes[m.group(1)] = re.sub(r'(?m)^\s*#.*$', '', full[m.end():end])

        def reach(roots):
            seen, todo = set(), list(roots)
            while todo:
                r = todo.pop()
                if r in seen or r not in routes:
                    continue
                seen.add(r)
                todo += re.findall(r'route\((\w+)\)', routes[r])
            return seen
        post = reach(['NEXTHOP'])
        pre = reach(['REQINIT', 'STIRSHAKEN_INBOUND', 'NATDETECT', 'CHECK_DLG_ALLOWED', 'AUTH', 'SET_CALLSRC_INFO',
                     'NATMANAGE', 'ENRICH_DNID', 'TRANSNEXUS_INBOUND']) - post   # routes that only run before

        # $var(): written by STIRSHAKEN_INBOUND, read before being written in a post route
        written = set(re.findall(r'\$var\((\w+)\)\s*=[^=~]', routes['STIRSHAKEN_INBOUND']))
        written |= set(re.findall(r'"\$var\((\w+)\)"', routes['STIRSHAKEN_INBOUND']))
        needed = set()
        for r in post:
            b = routes[r]
            for v in set(re.findall(r'\$var\((\w+)\)', b)) & written:
                first = re.search(r'\$var\(%s\)' % v, b)
                is_write = re.match(r'\s*=[^=~]', b[first.end():first.end() + 4]) or b[first.start() - 1] == '"'
                if not is_write:
                    needed.add(v)
        self.assertTrue({'orig_tn', 'attest_value', 'ocn_code', 'iat'} <= needed, needed)
        self.assertLessEqual(needed, set(self.CARRIED), needed - set(self.CARRIED))

        # $dlg_var(): written by a pre-only route, used by a post route
        dlg_w = {m for r in pre for m in re.findall(r'\$dlg_var\((\w+)\)\s*=[^=~]', routes[r])}
        dlg_r = {m for r in post for m in re.findall(r'\$dlg_var\((\w+)\)', routes[r])}
        self.assertTrue({'src_gwgroupid', 'src_gwid', 'src_oruri'} <= dlg_w, dlg_w)
        # every dlg_var a pre-only route writes has an AVP mirror written back after
        # SETUP_DIALOG (a carry inside the lookup route would run before dlg_manage())
        mirrored = set(re.findall(r'\$avp\(pending_(\w+)\) = ', routes['SET_CALLSRC_INFO']))
        restored = set(re.findall(r'\$dlg_var\((\w+)\) = \$avp\(pending_', routes['PERSIST_SRC_DLGVARS']))
        self.assertLessEqual(dlg_w, mirrored, dlg_w - mirrored)
        self.assertLessEqual(dlg_w, restored, dlg_w - restored)
        self.assertNotIn('$dlg_var(', routes['DID_REPUTATION_LOOKUP'] + routes['DID_REPUTATION_REPLY'])

        # $xavu(): same
        xu_w = {m for r in pre for m in re.findall(r'\$xavu\((\w+=>\w+)\)\s*=[^=~]', routes[r])}
        xu_r = {m for r in post for m in re.findall(r'\$xavu\((\w+=>\w+)\)', routes[r])}
        carried_xu = {'%s=>%s' % gf for gf in self.CARRIED_XAVU}
        self.assertTrue(xu_w, xu_w)
        self.assertLessEqual(xu_w, carried_xu, xu_w - carried_xu)
        self.assertLessEqual(xu_w & xu_r, carried_xu)

    def test_reply_restores_state_applies_verdict_then_continues(self):
        b = self.reply_body()
        self.assertLess(b.index('$var(orig_tn) = $avp(didrep_c_orig_tn);'), b.index('route(DID_REPUTATION_CHECK);'))
        self.assertIn('setbflag(FLB_SRC_CARRIER);', b)
        self.assertLess(b.index('route(DID_REPUTATION_CHECK);'), b.index('route(NEXTHOP);'))
        self.assertRegex(b, r'route\(NEXTHOP\);\s*exit;')
        # htables are filled so the next call needs no lookup
        for tbl in ('didrep', 'didrepseen', 'didname', 'didrepallow', 'didrepretry'):
            self.assertIn('$sht(%s=>$var(lk_key)) =' % tbl, b)

    def test_every_failure_fails_open_with_a_log_line(self):
        b = self.reply_body()
        # transport/non-200
        self.assertIn('$http_ok && $http_rs == 200', b)
        self.assertRegex(b, r'xlog\("L_WARN", "\[DID_REPUTATION_REPLY\][^"]*lookup for \$var\(lk_key\) failed \(err=\'\$http_err\' status=\$http_rs\), failing open')
        # bad JSON / unexpected values
        self.assertIn('unusable lookup response', b)
        self.assertIn('^(dno|spam|clean|unknown)$', b)
        self.assertIn('^[A-Za-z0-9 .,&\'-]{1,32}$', b)
        # failure: negative-cache and never call the verdict route
        fail = b[b.index('if ($var(lk_ok) == 0) {'):b.index('else {', b.index('if ($var(lk_ok) == 0) {'))]
        self.assertIn('$sht(didrepretry=>$var(lk_key)) = "1";', fail)
        self.assertNotIn('DID_REPUTATION_CHECK', fail)
        self.assertNotIn('SEND_603PLUS', b)
        # start failures in the lookup route
        lk = self.lookup_body()
        self.assertRegex(lk, r'if \(!t_newtran\(\)\) \{[^}]*exit;')      # never routes on a lost newtran race
        self.assertIn('could not start the lookup (failing open)', lk)
        self.assertNotRegex(lk, r'(sl_reply|send_reply|t_reply)\("[45]')

    def test_final_reply_is_stateful_in_a_transaction_and_takes_an_int_code(self):
        body = extract_route(self.cfg, 'FINAL_REPLY')
        # Kamailio 5.8 will not convert a string PV to the integer code
        self.assertIn('$var(fr_code_int) = $(var(fr_code){s.int});', body)
        self.assertRegex(body, r'\$avp\(didrep_tm\) == 1 \|\| isflagset\(FLT_FAILOVER\)\) \{(?:\s*if \(.*\{\s*(?:#.*\s*)*route\(ACC_ROW_WRITTEN\);\s*\})?\s*t_reply\("\$var\(fr_code_int\)", "\$var\(fr_text\)"\);')
        self.assertRegex(body, r'else \{\s*sl_reply\("\$var\(fr_code_int\)", "\$var\(fr_text\)"\);')
        # tm flag is set as soon as the transaction exists, before any failure path
        lk = self.lookup_body()
        self.assertLess(lk.index('t_newtran()'), lk.index('$avp(didrep_tm) = 1;'))
        self.assertLess(lk.index('$avp(didrep_tm) = 1;'), lk.index('http_async_query'))
        # callers assign integer literals, never quoted strings
        sbc = self.cfg + self.ss_sbc
        self.assertEqual(re.findall(r'\$var\(fr_code\) = "', sbc), [])
        # 12: the unified config answers the early rejects (acc row + 503) with send_reply()
        self.assertGreaterEqual(len(re.findall(r'\$var\(fr_code\) = \d{3};', sbc)), 12)
        # and every reject downstream of the resume goes through it, or through
        # send_reply() (stateful whenever a transaction exists)
        sbc = self.cfg
        for route in ('NEXTHOP', 'CNAM_LOOKUP_PBX_SINCH', 'ATTEST_DOWNGRADE_CHECK', 'LRN_IPES_CHECK',
                      'LRN_OCN_BLOCK_CHECK', 'RULE67_ONVOY_MISMATCH', 'CHECK_CALL_LIMIT', 'MAINTMODE_CHECK'):
            body = slice_route(sbc, route)
            self.assertNotRegex(body, r'\bsl_(send_)?reply\("', route)
            self.assertTrue('route(FINAL_REPLY);' in body or 'send_reply(' in body, route)

    def test_canceled_call_is_not_routed_after_the_resume(self):
        b = self.reply_body()
        i = b.index('t_is_canceled()')
        self.assertRegex(b[i:i + 200], r't_is_canceled\(\)\) \{[^}]*exit;')
        self.assertLess(i, b.index('route(DID_REPUTATION_CHECK);'))
        self.assertLess(i, b.index('route(NEXTHOP);'))
        # the cache is still filled (the credit is spent)
        self.assertLess(b.index('$sht(didrep=>$var(lk_key)) ='), i)

    def test_msg_apply_changes_not_needed_after_the_resume(self):
        sbc = preprocess_roles(self.cfg, 'SBC')
        nh = slice_route(sbc, 'NEXTHOP')
        self.assertRegex(nh, r'\$avp\(didrep_enriched\) == \$null\) \{\s*route\(ENRICH_CARRIER_INBOUND\);')
        lk = self.lookup_body()
        self.assertLess(lk.index('route(ENRICH_CARRIER_INBOUND);'), lk.index('t_newtran()'))
        self.assertIn('$avp(didrep_enriched) = 1;', lk)
        # the CNAM name is only kept (resumed or not); FROM_DISPLAY writes it
        cnam = slice_route(sbc, 'CNAM_LOOKUP_PBX_SINCH')
        self.assertIn('$avp(cnam_display) = $var(cnam_name);', cnam)
        code = '\n'.join(l.split('#', 1)[0] for l in cnam.split('\n'))
        self.assertNotIn('msg_apply_changes(', code)
        self.assertNotRegex(code, r'\$fn\s*=')

    def test_calltype_set_before_the_transaction_for_acc(self):
        lk = self.lookup_body()
        self.assertLess(lk.index('$avp(calltype) = "inbound";'), lk.index('t_newtran()'))

    def test_cancel_while_suspended_gets_its_missed_call_row(self):
        lk, rp = self.lookup_body(), self.reply_body()
        self.assertIn('$sht(didrepwait=>$ci) = $TS;', lk)
        i = rp.index('t_is_canceled()')
        self.assertIn('$sht(didrepwait=>$ci) = $null;', rp[i:])
        # flushing flags at the resume broke the answered rows (harness i01/i05)
        self.assertNotIn('t_flush_flags()', rp)
        # HANDLE_CANCEL writes the row for a call still waiting
        hc = extract_route(self.cfg, 'HANDLE_CANCEL')
        self.assertLess(hc.index('route(DID_REPUTATION_CANCELLED);'), hc.index('t_check_trans()'))
        cancelled = extract_route(self.ss_sbc, 'DID_REPUTATION_CANCELLED')
        self.assertIn('INSERT INTO missed_calls', cancelled)
        self.assertIn("'487','Request Terminated'", cancelled)
        self.assertIn('modparam("htable", "htable", "didrepwait=>size=8;autoexpire=60;")', self.cfg)

    def test_reject_after_resume_writes_no_failing_acc_row(self):
        body = extract_route(self.cfg, 'FINAL_REPLY')
        i = body.index('if ($avp(didrep_tm) == 1 && !is_known_dlg()) {')
        self.assertLess(body.index('route(ACC_ROW_WRITTEN);', i), body.index('t_reply('))

    def test_async_workers_not_a_single_one_on_sbc(self):
        # one config for every node: as many async workers as SIP workers
        self.assertIn('modparam("http_async_client", "workers", KAM_CHILDREN)', self.cfg)

    def test_lookup_params_and_negative_caches(self):
        self.assertIn('did_reputation.lookup_enabled = 1', self.cfg)
        self.assertIn('did_reputation.lookup_timeout_ms = 3500', self.cfg)
        self.assertIn('did_reputation.lookup_url = "http://127.0.0.1:5071"', self.cfg)
        self.assertIn('"didrepseen=>size=14;autoexpire=86400;"', self.cfg)
        self.assertIn('"didrepretry=>size=12;autoexpire=300;"', self.cfg)
        self.assertIn('DID_REPUTATION_REALTIME_TIMEOUT = 3.0', read(os.path.join(GUI, 'settings.py')))

    def test_fork_schema_not_hand_edited(self):
        # the htable view lives in dsip_did_reputation_views.sql (dsip_did_reputation_history is a table)
        self.assertNotRegex(read(os.path.join(REPO, 'resources', 'schema', 'fork_schema.sql')),
                            r'\bdsip_did_reputation_h\b')

    def test_settings_declares_budget(self):
        st = read(os.path.join(GUI, 'settings.py'))
        self.assertIn('DID_REPUTATION_MONTHLY_BUDGET = 1000000000', st)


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
            keys = params['tns'] if 'tns' in params else (params['k'],)
            self.rows = [{'orig_tn': t} for t in keys if t in self.conn.allowed]
        elif 'FROM dsip_did_reputation_cache WHERE orig_tn = %(orig_tn)s AND looked_up_at' in ' '.join(sql.split()):
            self.rows = [self.conn.cached] if self.conn.cached else []
        elif 'FROM dsip_did_reputation_cache WHERE orig_tn IN' in sql:
            self.rows = [{'orig_tn': t} for t in params['tns'] if t in self.conn.fresh]
        else:
            self.rows = []

    def fetchone(self):
        return self.rows[0] if self.rows else None

    def fetchall(self):
        return self.rows


class FakeConn:
    def __init__(self, today=0, month=0, callers=(), allowed=(), fresh=(), cached=None):
        self.cached = cached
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

    def test_no_per_run_cap(self):
        # only the monthly budget and the daily soft max bound a run
        _, warm, _ = self.run_warm(budget=10 ** 7)
        limit = warm.call_args.kwargs['limit']
        self.assertGreater(limit, 60)
        self.assertLessEqual(limit, 10 ** 7)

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

    def test_default_budget_is_no_cap(self):
        # a settings.py without the setting is not held to an old plan's allowance
        m = load(FakeConn(), {})
        self.assertEqual(m.monthly_budget(), 1000000000)


def m_days():
    import calendar
    from datetime import datetime
    n = datetime.now()
    return calendar.monthrange(n.year, n.month)[1]


def _row(**kw):
    row = {'orig_tn': '12065550101', 'risk': 'clean', 'hiya_display_name': '', 'dno_listed': 0,
           'lookup_error': ''}
    row.update(kw)
    return row


class Realtime(Base):

    def setup_module(self, conn, **attrs):
        m = load(conn, {'CALLERAPI_API_KEY': 'k', 'DID_REPUTATION_MONTHLY_BUDGET': 20000, **attrs})
        return m

    def run_rt(self, conn=None, lookup_row=None, tn='+12065550101', **attrs):
        conn = conn or FakeConn()
        m = self.setup_module(conn, **attrs)
        with mock.patch.object(m, 'lookup', return_value=lookup_row) as lk:
            return m.realtime_lookup(tn), lk

    def test_cache_hit_never_dips(self):
        out, lk = self.run_rt(FakeConn(cached=_row(risk='spam', hiya_display_name='Acme Corp')))
        lk.assert_not_called()
        self.assertEqual(out, {'verdict': 'spam', 'name': 'Acme Corp', 'allowlisted': 0, 'from_cache': 1})

    def test_miss_looks_up_with_short_timeout_and_does_not_cache_failures(self):
        out, lk = self.run_rt(lookup_row=_row(dno_listed=1, risk='spam', hiya_display_name='Scam Likely'))
        self.assertEqual(lk.call_args.kwargs, {'timeout': 3.0, 'persist_errors': False})
        self.assertEqual(out['verdict'], 'dno')          # DNO outranks the derived risk
        self.assertEqual(out['name'], '')                # a label is not a name
        self.assertEqual(out['from_cache'], 0)

    def test_timeout_setting(self):
        _, lk = self.run_rt(lookup_row=_row(), DID_REPUTATION_REALTIME_TIMEOUT=1.5)
        self.assertEqual(lk.call_args.kwargs['timeout'], 1.5)

    def test_timeout_path_is_unknown_and_never_written(self):
        out, _ = self.run_rt(lookup_row=_row(lookup_error='Read timed out', transient_error=True))
        self.assertEqual((out['verdict'], out['name']), ('unknown', ''))
        # and lookup() itself does not persist a transient failure
        conn = FakeConn()
        m = self.setup_module(conn)
        with mock.patch.object(m, '_fetch', side_effect=RuntimeError('Read timed out')), \
                mock.patch.object(m, 'get_cached', return_value=None):
            row = m.lookup('2065550101', timeout=3.0, persist_errors=False)
        self.assertTrue(row['transient_error'])
        self.assertFalse(any('INSERT' in q for q in conn.log))
        with mock.patch.object(m, '_fetch', side_effect=RuntimeError('boom')), \
                mock.patch.object(m, 'get_cached', side_effect=[None, None]):
            m.lookup('2065550101')
        self.assertTrue(any('INSERT' in q for q in conn.log))     # batch callers still cache failures

    def test_budget_exhausted_answers_from_cache_only(self):
        out, lk = self.run_rt(FakeConn(month=20000))
        lk.assert_not_called()
        self.assertEqual(out, {'verdict': 'unknown', 'name': '', 'allowlisted': 0, 'from_cache': 1})
        out, lk = self.run_rt(FakeConn(month=20000, cached=_row(risk='spam')))
        lk.assert_not_called()
        self.assertEqual(out['verdict'], 'spam')

    def test_daily_soft_max_also_stops_lookups(self):
        soft = int(20000 / m_days() * 3)
        _, lk = self.run_rt(FakeConn(today=soft))
        lk.assert_not_called()

    def test_allowlisted_is_reported_and_never_looked_up(self):
        out, lk = self.run_rt(FakeConn(allowed={'12065550101'}))
        lk.assert_not_called()
        self.assertEqual((out['allowlisted'], out['verdict']), (1, 'unknown'))

    def test_unconfigured_key_never_dips(self):
        conn = FakeConn()
        m = load(conn, {})
        with mock.patch.object(m, 'lookup') as lk:
            self.assertEqual(m.realtime_lookup('2065550101')['verdict'], 'unknown')
        lk.assert_not_called()

    def test_not_nanp_raises(self):
        with self.assertRaises(ValueError):
            self.run_rt(tn='anonymous')

    def test_name_sanitised_like_the_view(self):
        m = load(FakeConn(), {})
        self.assertEqual(m.safe_name('  Acme <b>Corp</b>; "x"\r\n'), 'Acme bCorpb x')
        self.assertEqual(m.safe_name('A' * 40 + ' '), 'A' * 32)
        self.assertEqual(m.safe_name('Scam Likely'), '')
        self.assertEqual(m.safe_name('!!!'), '')
        self.assertEqual(m.safe_name(None), '')

    def test_label_list_matches_the_view(self):
        m = load(FakeConn(), {})
        sql = read(VIEWS)
        listed = re.search(r'NOT IN \(([^)]*)\)', sql).group(1)
        self.assertEqual(tuple(re.findall(r"'([^']*)'", listed)), m.NON_NAME_LABELS)


class Service(unittest.TestCase):
    """gui/didrep_service.py over real HTTP on an ephemeral loopback port."""

    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location('_didrep_service', os.path.join(GUI, 'didrep_service.py'))
        cls.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.mod)

    def serve(self, lookup, max_inflight=8, token='good-token'):
        import threading
        srv = self.mod.ReputationServer(('127.0.0.1', 0), lookup, lambda: token, max_inflight)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close(), t.join(5)))
        return srv.server_address[1]

    def get(self, port, path='/v1/reputation/12065550101', auth='Bearer good-token', method='GET'):
        import http.client
        import json
        c = http.client.HTTPConnection('127.0.0.1', port, timeout=10)
        try:
            c.request(method, path, headers={'Authorization': auth} if auth else {})
            r = c.getresponse()
            body = r.read()
            return r.status, (json.loads(body) if body else None)
        finally:
            c.close()

    def test_token_required(self):
        calls = []
        port = self.serve(lambda tn: calls.append(tn) or {'verdict': 'clean'})
        self.assertEqual(self.get(port, auth=None)[0], 401)
        self.assertEqual(self.get(port, auth='Bearer wrong')[0], 401)
        self.assertEqual(self.get(port, auth='good-token')[0], 401)
        self.assertEqual(self.get(port, auth='Basic good-token')[0], 401)
        self.assertEqual(calls, [])                # nothing is looked up (or spent) unauthenticated

    def test_returns_the_compact_json(self):
        result = {'verdict': 'dno', 'name': '', 'allowlisted': 0, 'from_cache': 1}
        port = self.serve(lambda tn: result)
        self.assertEqual(self.get(port), (200, result))

    def test_bad_number_and_path_and_method(self):
        def lookup(tn):
            raise ValueError('x')
        port = self.serve(lookup)
        self.assertEqual(self.get(port)[0], 400)
        self.assertEqual(self.get(port, path='/v1/reputation/abc')[0], 404)
        self.assertEqual(self.get(port, path='/other')[0], 404)
        self.assertEqual(self.get(port, method='POST')[0], 405)

    def test_lookup_error_is_a_500_not_a_hang(self):
        def lookup(tn):
            raise RuntimeError('db down')
        self.assertEqual(self.get(self.serve(lookup))[0], 500)

    def test_budget_exhausted_and_timeout_paths_answer_unknown(self):
        """The two cases realtime_lookup turns into an `unknown` answer."""
        port = self.serve(lambda tn: {'verdict': 'unknown', 'name': '', 'allowlisted': 0, 'from_cache': 1})
        self.assertEqual(self.get(port)[1]['verdict'], 'unknown')

    def test_concurrent_lookups_and_the_inflight_bound(self):
        import threading
        gate, started = threading.Event(), threading.Semaphore(0)

        def slow(tn):
            started.release()
            gate.wait(10)
            return {'verdict': 'clean', 'name': '', 'allowlisted': 0, 'from_cache': 0}
        port = self.serve(slow, max_inflight=2)
        out = []
        threads = [threading.Thread(target=lambda: out.append(self.get(port)[0])) for _ in range(2)]
        for t in threads:
            t.start()
        for _ in range(2):
            self.assertTrue(started.acquire(timeout=10))   # both run at once: not serialized
        self.assertEqual(self.get(port)[0], 503)           # a third is refused at once, not queued
        gate.set()
        for t in threads:
            t.join(10)
        self.assertEqual(sorted(out), [200, 200])

    def test_none_or_empty_expected_token_never_authenticates(self):
        for tok in (None, '', b'bytes'):
            port = self.serve(lambda tn: {'verdict': 'clean'}, token=tok)
            self.assertEqual(self.get(port, auth='Bearer None')[0], 401)
            self.assertEqual(self.get(port, auth='Bearer ')[0], 401)
            self.assertEqual(self.get(port, auth="Bearer b'bytes'")[0], 401)

    def test_start_refuses_without_a_token(self):
        src = read(os.path.join(GUI, 'didrep_service.py'))
        self.assertIn("refusing to start", src)
        self.assertLess(src.index('refusing to start'), src.index("ReputationServer(('127.0.0.1'"))

    def test_stalled_client_is_dropped_by_the_socket_timeout(self):
        self.assertEqual(self.mod.Handler.timeout, self.mod.SOCKET_TIMEOUT)
        self.assertLessEqual(self.mod.SOCKET_TIMEOUT, 10)

    def test_client_that_hangs_up_is_not_an_error(self):
        class Boom:
            def write(self, data):
                raise BrokenPipeError()
        h = self.mod.Handler.__new__(self.mod.Handler)
        h.wfile = Boom()
        h.close_connection = False
        h.send_response = lambda *a, **k: None
        h.send_header = lambda *a, **k: None
        h.end_headers = lambda: (_ for _ in ()).throw(ConnectionResetError())
        h._send(200, {})          # must not raise
        self.assertTrue(h.close_connection)

    def test_open_connections_are_capped_at_accept(self):
        import socket
        import time
        port = self.serve(lambda tn: {'verdict': 'clean'}, max_inflight=1)   # CONNS_PER_SLOT connections
        held = [socket.create_connection(('127.0.0.1', port)) for _ in range(self.mod.CONNS_PER_SLOT)]
        try:
            time.sleep(0.3)
            extra = socket.create_connection(('127.0.0.1', port))
            extra.settimeout(5)
            self.assertEqual(extra.recv(1), b'')     # closed at accept: no thread, no answer
            extra.close()
        finally:
            for c in held:
                c.close()

    def test_binds_loopback_only_and_is_a_systemd_unit(self):
        src = read(os.path.join(GUI, 'didrep_service.py'))
        self.assertIn("('127.0.0.1', port)", src)
        unit = read(os.path.join(REPO, 'resources', 'systemd', 'dsiprouter-didrep.service'))
        self.assertIn('ExecStart=/opt/dsiprouter/venv/bin/python /opt/dsiprouter/gui/didrep_service.py', unit)
        self.assertIn('Restart=on-failure', unit)
        self.assertIn('NoNewPrivileges=yes', unit)

    def test_glue_not_in_the_single_threaded_gui(self):
        self.assertNotIn('/api/v1/reputation', read(os.path.join(GUI, 'modules', 'api', 'api_routes.py')))
        st = read(os.path.join(GUI, 'settings.py'))
        self.assertIn('DID_REPUTATION_SERVICE_PORT = 5071', st)


class Locks(Base):

    def test_lock_is_held_exclusively_and_dropped_when_unused(self):
        import threading
        m = load(FakeConn(), {})
        order = []
        inside = threading.Event()
        release = threading.Event()

        def first():
            with m._key_lock('k'):
                inside.set()
                release.wait(5)
                order.append('first')

        def second():
            inside.wait(5)
            with m._key_lock('k'):
                order.append('second')
        t1, t2 = threading.Thread(target=first), threading.Thread(target=second)
        t1.start(); t2.start()
        inside.wait(5)
        import time
        time.sleep(0.1)
        release.set()
        t1.join(5); t2.join(5)
        self.assertEqual(order, ['first', 'second'])
        self.assertEqual(m._locks, {})

    def test_one_connection_per_realtime_decision(self):
        conn = FakeConn()
        opens = []
        m = load(conn, {'CALLERAPI_API_KEY': 'k'})
        orig = m.connection

        def counting():
            opens.append(1)
            return orig()
        with mock.patch.object(m, 'connection', counting), mock.patch.object(m, 'lookup', return_value=_row()):
            m.realtime_lookup('2065550101')
        self.assertEqual(len(opens), 1)

    def test_expired_row_whose_refresh_failed_is_unknown_not_resurrected(self):
        m = load(FakeConn(), {'CALLERAPI_API_KEY': 'k'})
        stale = _row(risk='spam', dno_listed=1, hiya_display_name='Acme', refresh_error='timed out')
        with mock.patch.object(m, 'lookup', return_value=stale):
            out = m.realtime_lookup('2065550101')
        self.assertEqual((out['verdict'], out['name']), ('unknown', ''))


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


class Dec2026Policy(unittest.TestCase):
    """2026-12-03: verified A no longer exempts a spam-labelled caller, and calls to
    unassigned numbers (the canary) are not worth a paid real-time lookup."""

    def test_verified_a_exemption_is_a_setting_and_off(self):
        stir = open(STIRCFG).read()
        self.assertIn('did_reputation.exempt_verified_a = 0 desc', open(KAMCFG).read())
        self.assertIn('if ((int)$ccp(did_reputation.exempt_verified_a) && $var(ss_verified) == 1 '
                      '&& $var(attest_value) == "A") {\n\t\t$var(rep_exempt) = 1;', stir)
        self.assertEqual(stir.count('$var(rep_exempt) = 1;'), 1)

    def test_no_lookup_for_calls_to_unassigned_numbers(self):
        r = extract_route(open(STIRCFG).read(), 'DID_REPUTATION_LOOKUP')
        self.assertIn('did_reputation.lookup_unassigned = 0 desc', open(KAMCFG).read())
        skip = r.index('if (!(int)$ccp(did_reputation.lookup_unassigned)) {')
        self.assertIn('$sht(unassigned_numbers=>$var(lk_dial)) != $null) {\n\t\t\treturn(1);', r[skip:])
        # before the call is suspended or anything is sent to the lookup service
        for later in ('route(ENRICH_CARRIER_INBOUND);', 't_suspend', 'http_async_query'):
            if later in r:
                self.assertLess(skip, r.index(later), later)


class FromDisplay(unittest.TestCase):
    """The From display name a PBX gets (CNAM name, STIR/SHAKEN prefix) is
    written in one place, route[FROM_DISPLAY], from branch_route[MANAGE_BRANCH].
    A second writer put two lumps on the one span: a verified new caller lost
    its CNAM name (the resumed call skipped it), a known one got the number and
    the name side by side, or a From Kamailio itself could not parse."""

    @classmethod
    def setUpClass(cls):
        cls.cfg = read(CFG)
        cls.ss = read(SS)

    def renders(self):
        for role in ('SBC', 'LCR'):
            yield role, preprocess_roles(self.cfg, role), preprocess_roles(self.ss, role)

    def test_only_from_display_writes_the_from_display_name(self):
        for role, cfg, ss in self.renders():
            fd = extract_route(cfg, 'FROM_DISPLAY')
            rest = (cfg + ss).replace(fd, '')
            for line in rest.split('\n'):
                code = line.split('#', 1)[0]
                self.assertNotRegex(code, r'\$fn\s*=[^=]', (role, line))
            # uac_replace_from is left to the outbound/topology-hiding URI rewrites,
            # which keep the display name as it is ("$fn")
            # (two arguments: display, URI; one argument: the URI only)
            for m in re.finditer(r'uac_replace_from\((.*)\);', rest):
                args = m.group(1)
                if re.fullmatch(r'"[^"]*"', args.strip()):
                    continue
                self.assertRegex(args, r'^"\$fn",', (role, m.group(0)))

    def test_stir_inbound_only_records_flag_and_nonempty_prefix(self):
        for role, cfg, ss in self.renders():
            stir = extract_route(ss, 'STIRSHAKEN_INBOUND')
            self.assertNotIn('uac_replace_from', stir)
            self.assertNotIn('stir_from_replaced', cfg + ss)
            self.assertEqual(stir.count('$avp(stir_disp) = 1;'), 2)   # verified and invalid
            for p in ('a', 'b', 'c', 'invalid'):
                ccp = '$ccp(stir_shaken.stir_shaken_prefix_%s)' % p
                self.assertRegex(stir, r'if \(!strempty\(%s\)\) \{\s*\$avp\(stir_disp_prefix\) = %s;'
                                 % (re.escape(ccp), re.escape(ccp)), (role, p))
            # attestation other than A/B/C keeps its fixed prefix
            self.assertIn('$avp(stir_disp_prefix) = "VERIFIED";', stir)

    def test_from_display_called_from_every_branch_outside_feature_ifdefs(self):
        for role, cfg, ss in self.renders():
            br = extract_route(cfg, 'MANAGE_BRANCH')
            i = br.index('route(FROM_DISPLAY);')
            # after the B2BUA hairpin early return, before any SDP/signing work
            self.assertLess(br.index('FLB_FAS_HAIRPIN'), i)
            self.assertLess(i, br.index('route(RTPENGINEOFFER);'))
            # not inside an #!ifdef (lcr builds WITHOUT_DID_REPUTATION)
            depth = 0
            for line in br[:i].split('\n'):
                if re.match(r'#!if(n?def)\b', line):
                    depth += 1
                elif line.startswith('#!endif'):
                    depth -= 1
            self.assertEqual(depth, 0, role)
        raw = self.cfg[:self.cfg.index('\nroute[FROM_DISPLAY] {')]
        self.assertEqual(raw.count('#!ifdef') + raw.count('#!ifndef'), raw.count('#!endif'))

    def test_from_display_composition(self):
        fd = extract_route(self.cfg, 'FROM_DISPLAY')
        # initial INVITEs only; nothing to say leaves the carrier's From alone
        self.assertRegex(fd, r'if \(!is_method\("INVITE"\) \|\| has_totag\(\)\) \{\s*return;')
        self.assertRegex(fd, r'if \(\$avp\(cnam_display\) == \$null && \$avp\(stir_disp\) != 1\) \{\s*return;')
        # CNAM name first, else the number
        self.assertRegex(fd, r'\$avp\(cnam_display\) != \$null\) \{\s*\$var\(fd_name\) = \$avp\(cnam_display\);')
        # else the number: $fU up to the first ';' (no ;cpc= user parameters), and
        # no user part at all leaves the carrier's display alone (never "0")
        self.assertIn('$var(fd_name) = $(fU{s.select,0,;});', fd)
        self.assertRegex(fd, r'if \(strempty\(\$var\(fd_name\)\)\) \{\s*xlog\([^\n]*no caller number in From[^\n]*\n\s*return;')
        # prefix + two spaces + name; a bare-token number unquoted; everything else a
        # quoted-string with control characters dropped and \ and " escaped
        self.assertIn('$var(fd_disp) = $avp(stir_disp_prefix) + "  " + $var(fd_name);', fd)
        self.assertIn('$var(fd_name) =~ "^[-A-Za-z0-9.!%*_+`\'~]+$"', fd)
        self.assertIn('$fn = $var(fd_name);', fd)
        self.assertIn('$var(fd_disp) = $(var(fd_disp){re.subst,/[[:cntrl:]]+//g});', fd)
        self.assertIn('$var(fd_disp) = $(var(fd_disp){re.subst,/([\\\\"])/\\\\\\1/g});', fd)
        self.assertIn('$fn = "\\"" + $var(fd_disp) + "\\"";', fd)
        self.assertEqual(len(re.findall(r'\$fn\s*=[^=]', fd)), 2)
        # one positive log line per branch, with the Call-ID
        self.assertIn('xlog("L_INFO", "[FROM_DISPLAY] <$ci>', fd)
        self.assertNotIn('$var(cnam_name)', fd)     # a $var does not survive the suspension

    def test_inputs_are_avps_that_survive_the_reputation_suspension(self):
        # STIR's prefix and the CNAM name reach a resumed call only as AVPs
        stir = extract_route(self.ss, 'STIRSHAKEN_INBOUND')
        self.assertNotRegex(stir, r'\$var\(ss_prefix\)')
        for avp in ('stir_disp', 'stir_disp_prefix'):
            self.assertIn('$avp(%s)' % avp, stir)


if __name__ == '__main__':
    unittest.main()
