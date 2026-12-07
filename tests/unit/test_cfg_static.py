"""Static checks on the combined Kamailio config. No Kamailio needed."""
import os
import re
import unittest

from _helpers import KAMCFG, STIRCFG, REPO, preprocess_roles, sql_statements, RAW_PV, extract_route

with open(KAMCFG) as _f:
    CFG = _f.read()
with open(STIRCFG) as _f:
    STIR = _f.read()
ROLES = ('LCR', 'SBC')


class SqlEscaping(unittest.TestCase):
    """Live Call-IDs are UUIDs or token@host and callers +1/1/10-digit, but
    every one of those reaches SQL from the wire, so all must be escaped."""

    def test_every_pv_in_sql_is_escaped(self):
        for role in ROLES:
            text = preprocess_roles(CFG, role)
            raw = []
            for line, sql in sql_statements(text):
                if sql.strip() == '"$var(query)"':
                    continue  # built (and escaped) where it is assigned
                raw += [(line, pv.group(0)) for pv in RAW_PV.finditer(sql)]
            self.assertEqual(raw, [], f'{role}: unescaped PVs in SQL')

    def test_var_query_assignments_are_escaped(self):
        for m in re.finditer(r'\$var\(query\)\s*=\s*"([^"]*)"', CFG):
            self.assertEqual(RAW_PV.findall(m.group(1)), [], m.group(0))


class UnifiedStructure(unittest.TestCase):
    """One config runs every node in both directions (no host roles)."""

    def test_no_role_switches_left(self):
        self.assertNotIn('WITH_ROLE_', CFG)
        self.assertNotIn('WITH_ROLE_', STIR)

    def test_routes_defined_once(self):
        names = re.findall(r'^route\[([A-Z0-9_]+)\]', CFG, re.M)
        self.assertEqual(sorted({n for n in names if names.count(n) > 1}), [])

    def test_host_values_have_safe_defaults(self):
        i = CFG.index('#!import_file "/etc/dsiprouter/kamailio/kamailio_local.cfg"')
        for name in ('GWG_CARRIERX', 'GWG_AMRWB_GW'):
            # -1 matches no gateway group: a node that does not name it skips the rule
            self.assertIn(f'#!ifndef {name}\n#!substdef "!{name}!-1!g"\n#!endif', CFG)
            self.assertLess(i, CFG.index(f'#!ifndef {name}'))
        for name, default in (('KAM_CHILDREN', '5'), ('KAM_MHOMED', '0'), ('SIPTRACE_ON', '0')):
            self.assertLess(i, CFG.index(f'#!trydef {name} {default}'))
        self.assertIn('#!ifdef WITH_WG_TUNNEL\n#!define WG_TUNNEL_ON 1', CFG)

    def test_direction_reaches_the_dialog(self):
        body = extract_route(CFG, 'SETUP_DIALOG')
        self.assertLess(body.index('dlg_manage();'), body.index('$dlg_var(calltype) = $avp(calltype);'))


class DirectionSplit(unittest.TestCase):
    """Where the former roles differed: inbound (from a carrier) behaves as the
    sbc role did, outbound as the lcr role did. route[CALL_DIRECTION] decides,
    from $avp(calltype) or (reply routes, in-dialog requests) $dlg_var(calltype)."""

    def test_direction_helper(self):
        body = extract_route(CFG, 'CALL_DIRECTION')
        self.assertIn('if ($avp(calltype) == "inbound" || $dlg_var(calltype) == "inbound") {', body)
        for route in ('RELAY', 'SET_DST_MEDIA', 'RTPENGINEOFFER', 'RTPENGINEANSWER'):
            self.assertTrue(extract_route(CFG, route).split('\n', 2)[1].strip() == 'route(CALL_DIRECTION);', route)
        for fr in ('MANAGE_FAILURE', 'DISPATCHER_NEXT'):
            body = re.search(r'failure_route\[%s\]\s*\{\n(.*?)\n' % fr, CFG).group(1)
            self.assertEqual(body.strip(), 'route(CALL_DIRECTION);', fr)
        # only the helper (and NEXTHOP's assignment) reads calltype directly
        reads = [l for l in CFG.split('\n') if re.search(r'\$avp\(calltype\) [!=]= "', l) and not l.lstrip().startswith('#')]
        self.assertEqual(len(reads), 1, reads)

    def test_failover_codes_by_direction(self):
        fail = extract_route(CFG, 'MANAGE_FAILURE')
        self.assertIn('($var(dir_in) == 1 && (t_check_status("408|5[0-9][0-9]") || !t_any_replied()))', fail)
        self.assertIn('($var(dir_in) == 0 && (t_check_status("[0-6][0-9][0-9]") || !t_any_replied()))', fail)
        self.assertLess(fail.index('if ($var(dir_in) == 0) {'), fail.index('route(LCR_CHECK_CARRIER_VALID);'))
        self.assertIn('route(TRUNK_SKIP_FULL);', fail)
        disp = re.search(r'failure_route\[DISPATCHER_NEXT\]\s*\{(.*?)\n\}', CFG, re.S).group(1)
        self.assertIn('$var(dir_in) == 1 && (t_check_status("408|5[0-9][0-9]")', disp)

    def test_in_dialog_failures_relayed_untouched(self):
        fail = extract_route(CFG, 'MANAGE_FAILURE')
        guard = fail.index('if (has_totag()) {\n\t\texit;')
        # before anything that could tear down media (cancel handling) or fail over
        self.assertLess(guard, fail.index('if (t_is_canceled()) {'))
        self.assertLess(guard, fail.index('if (use_next_gw()) {'))
        self.assertNotIn('#!ifdef', fail[:guard])
        self.assertIn('!strempty($dlg_var(lcr_trk)) && !strempty($dlg_var(carrier_tag)) && !strempty($dlg_var(media_ip)) && $dlg_var(answer_ts) == $null',
                      extract_route(CFG, 'RTPENGINEDELETE'))

    def test_accounting(self):
        relay = extract_route(CFG, 'RELAY')
        i = relay.index('setflag(FLT_ACCMISSED);')
        self.assertIn('if ($var(dir_in) == 1) {', relay[i - 900:i])
        self.assertIn('setflag(FLT_ACCFAILED);', relay[i:i + 120])
        self.assertLess(relay.index('if ($dlg_var(invite_ts) == $null) {'), i)
        self.assertIn('dst_user=$avp(acc_dst_user)', CFG)
        # every initial INVITE has a dialog for acc's dlg_var columns
        self.assertLess(relay.index('if (is_method("INVITE") && !has_totag() && !is_known_dlg()) {\n\t\tdlg_manage();'),
                        relay.index('setflag(FLT_ACC);'))
        # BYE accounting only for a known dialog, with dst_user set
        wd = extract_route(CFG, 'WITHINDLG')
        self.assertEqual(wd.count('if (is_known_dlg()) {\n\t\t\t\troute(CALL_DIRECTION);'), 2)
        self.assertEqual(len(re.findall(r'if \(is_method\("BYE"\)\) \{\n(?:\t+#[^\n]*\n)*\t+setflag\(FLT_ACC\)', wd)), 0)
        # the union db_extra columns exist on missed_calls too
        mig = open(os.path.join(os.path.dirname(KAMCFG), '..', 'defaults', 'missed_calls_acc_extra_columns.sql')).read()
        for col in ('media_ip', 'lrn', 'lata', 'lcr_carrier', 'lcr_ocn', 'invite_ts', 'ring_ts', 'x_ai_call_id'):
            self.assertRegex(mig, r'ALTER TABLE missed_calls[^;]*ADD COLUMN IF NOT EXISTS %s ' % col)

    def test_lcr_quality_only_for_lcr_calls(self):
        reply = re.search(r'onreply_route\[MANAGE_REPLY\]\s*\{(.*?)\n\}', CFG, re.S).group(1)
        self.assertIn('if (t_check_status("183") && has_body("application/sdp") && !strempty($dlg_var(lcr_trk))) {', reply)
        self.assertIn('(is_present_hf("Reason") || is_present_hf("Warning")) && !strempty($dlg_var(lcr_trk))) {', reply)
        self.assertIn('if (strempty($dlg_var(lcr_trk)) || strempty($dlg_var(media_ip))) {', extract_route(CFG, 'CARRIER_MEDIA_RECORD'))
        self.assertIn('if (!strempty($dlg_var(lcr_trk)) && !strempty($dlg_var(carrier_tag))', extract_route(CFG, 'RTPENGINEDELETE'))

    def test_codec_rules_by_direction(self):
        for route in ('RTPENGINEOFFER', 'RTPENGINEANSWER'):
            body = extract_route(CFG, route)
            carrierx = body.index('$dlg_var(dst_gwgroupid) == "GWG_CARRIERX" && $var(dir_in) == 0')
            self.assertLess(carrierx, body.index('else if ($var(dir_in) == 1) {'), route)
            self.assertNotIn('== "12"', body)
            self.assertNotIn('== "30"', body)
        self.assertIn('route(AMRWB_BELOW_OPUS);', extract_route(CFG, 'RTPENGINEOFFER'))
        self.assertIn('if (WG_TUNNEL_ON == 1 && is_in_subnet($var(rtpe_dst_host)', extract_route(CFG, 'RTPENGINEOFFER'))

    def test_host_only_paths(self):
        self.assertIn('if (!isbflagset(FLB_SRC_CARRIER)) {', extract_route(CFG, 'ENRICH_DNID_LNP'))
        self.assertEqual(CFG.count('route(FORCE_SOCKET_SELECT);'), 1)
        self.assertRegex(CFG, r'#!ifdef WITH_WG_TUNNEL\n(?:\t#[^\n]*\n|\n)*\troute\(FORCE_SOCKET_SELECT\);\n#!endif')
        # every literal tunnel socket is behind WITH_WG_TUNNEL: Kamailio fails at startup on a
        # force_send_socket() to an address it does not listen on, even in an uncalled route
        fss = extract_route(CFG, 'FORCE_SOCKET_SELECT')
        self.assertLess(fss.index('#!ifdef WITH_WG_TUNNEL'), fss.index('force_send_socket(tcp:192.168.249.1'))
        self.assertLess(fss.rindex('force_send_socket(udp:INTERNAL_IP_ADDR'), fss.index('#!endif'))
        # never an empty route without the tunnel: Kamailio rejects 'route[X] { }'
        self.assertIn('#!endif\n\treturn;\n', fss)
        rr = extract_route(CFG, 'SET_RECORD_ROUTE')
        self.assertEqual(rr.count('is_in_subnet('), rr.count('WG_TUNNEL_ON == 1 && is_in_subnet('))
        relay = extract_route(CFG, 'RELAY')
        self.assertIn('if (!has_totag() && !is_method("CANCEL")) {', relay)


class NodeCap(unittest.TestCase):
    """KAM_MAX_CALLS (kamailio_local.cfg): a failover node caps concurrent calls."""

    def test_cap_only_when_defined_and_only_new_invites(self):
        self.assertIn('#!ifdef KAM_MAX_CALLS\n#!define KAM_MAX_CALLS_ON\n#!endif', CFG)
        body = re.search(r'^request_route \{(.*?)^\}', CFG, re.S | re.M).group(1)
        i = body.index('#!ifdef KAM_MAX_CALLS_ON')
        # after retransmission handling and AUTH (silent drop for unknown sources)
        self.assertLess(body.index('route(HANDLE_RETRANS);'), i)
        self.assertLess(body.index('route(AUTH);'), i)
        blk = body[i:body.index('#!endif', i)]
        self.assertIn('if (is_method("INVITE") && !has_totag()) {', blk)
        self.assertIn('$var(cur_calls) = $stat(active_dialogs) + $stat(early_dialogs);', blk)
        self.assertIn('if ($var(cur_calls) >= $var(max_calls)) {', blk)
        self.assertNotIn('KAM_MAX_CALLS:', blk)   # a #!define is not expanded inside strings
        self.assertIn('sl_send_reply("503", "Node Call Capacity Exceeded");', blk)


class EarlyRejectAccounting(unittest.TestCase):
    """A request rejected before its dialog exists gets one complete acc row
    written by the config, and the acc module writes none (its db_extra reads
    dialog vars that are not set yet, so its insert failed: lcr 2026-12-02
    05:51:06, an async-LNP call rejected with 500 "No rules defined" left no
    row). Rejects for a missing route are 503 so the PBX can fail over."""

    def test_helper_flushes_flags_into_the_transaction(self):
        b = extract_route(CFG, 'ACC_ROW_WRITTEN')
        for f in ('FLT_ACC', 'FLT_ACCFAILED', 'FLT_ACCMISSED'):
            self.assertIn(f'resetflag({f});', b)
        self.assertIn('if (defined $T(id_index)) {', b)   # 0 is a valid index
        self.assertIn('t_flush_flags();', b)

    def test_every_request_route_acc_insert_suppresses_the_module_row(self):
        """Each sql_query INSERT INTO acc outside the failure/reply routes is
        followed by route(ACC_ROW_WRITTEN) before the reply that ends it."""
        for role in ('LCR', 'SBC'):
            cfg = preprocess_roles(CFG, role)
            for m in re.finditer(r'sql_query\("kam", "INSERT INTO acc ', cfg):
                head = cfg[:m.start()]
                route = re.findall(r'^(?:failure_route|onreply_route|route)\[(\w+)\]', head, re.M)[-1]
                if route in ('MANAGE_FAILURE',):
                    continue
                tail = cfg[m.end():]
                reply = re.search(r'(sl_reply|send_reply|sl_send_reply|t_reply)\(', tail)
                self.assertIsNotNone(reply, f'{role} route[{route}]: no reply after the acc insert')
                self.assertIn('route(ACC_ROW_WRITTEN);', tail[:reply.start()],
                              f'{role} route[{route}] acc insert at offset {m.start()}')

    def test_no_route_rejects_are_503_with_a_row(self):
        self.assertNotIn('"500", "No rules defined for number"', CFG)
        self.assertNotIn("'500','No LCR Routes'", CFG)
        self.assertNotIn("'500','No Inbound Route'", CFG)
        # inbound: the DID is not ours -> 404 (503 would mark the node down at the carrier)
        self.assertIn("'404','No Inbound Route'", CFG)
        self.assertIn('send_reply("404", "No rules defined for number");', CFG)
        b = extract_route(preprocess_roles(CFG, 'LCR'), 'LCR_DO_ROUTING')
        tail = b[b.rindex('No rules defined for $fu going to $tu'):]
        self.assertIn("'503','No LCR Routes'", tail)
        self.assertIn('route(ACC_ROW_WRITTEN);', tail)
        self.assertIn('send_reply("503", "No rules defined for number");', tail)

    def test_carrier_503s_reach_the_pbx_as_503(self):
        """All carriers 503: TM relays the best reply, and a relayed 503 becomes
        500 (RFC 3261 16.7). MANAGE_FAILURE replies 503 itself when no gateway is
        left and the request did not come from a carrier."""
        b = extract_route(preprocess_roles(CFG, 'LCR'), 'MANAGE_FAILURE')
        i = b.index('if (!route(NEXTHOP_FAILOVER)) {')
        tail = b[i:]
        j = tail.index('else if (t_check_status("503")) {')
        self.assertIn('t_reply("503", "Service Unavailable");', tail[j:j + 120])
        self.assertLess(j, tail.index('route(RTPENGINEDELETE);'))


class RingGuard(unittest.TestCase):
    """A branch to a carrier that answers 100 Trying and never rings for the
    call's terminating network gets a short first-response timer; 18x/2xx
    restores the defaults; a timeout advances to the next carrier, and the PBX
    gets 503 if none is left."""

    def test_htables_from_the_views(self):
        self.assertIn("ringguard=>size=6;autoexpire=0;dbtable=dsip_lcr_ring_guard_h;cols='guard_key,timeout_ms';", CFG)
        self.assertIn("ringguardocn=>size=12;autoexpire=0;dbtable=dsip_lcr_ring_guard_ocn;cols='ocn,network';", CFG)
        with open(os.path.join(REPO, 'resources', 'schema', 'fork_schema.sql')) as f:
            schema = f.read()
        for obj in ('TABLE IF NOT EXISTS `dsip_lcr_ring_guard`', 'VIEW IF NOT EXISTS `dsip_lcr_ring_guard_h`',
                    'VIEW IF NOT EXISTS `dsip_lcr_ring_guard_ocn`'):
            self.assertIn(obj, schema)
        # the views come after dsip_npanxx_carrier exists
        self.assertLess(schema.index('TABLE IF NOT EXISTS `dsip_npanxx_carrier`'),
                        schema.index('VIEW IF NOT EXISTS `dsip_lcr_ring_guard_ocn`'))

    def test_armed_per_outbound_branch(self):
        lcr = preprocess_roles(CFG, 'LCR')
        br = extract_route(lcr, 'MANAGE_BRANCH')
        self.assertIn('route(RING_GUARD_ARM);', br)
        arm = extract_route(lcr, 'RING_GUARD_ARM')
        self.assertLess(arm.index('if ($var(dir_in) == 1) {'), arm.index('t_set_fr('))
        self.assertIn('t_set_fr($var(rg_ms), $var(rg_ms));', arm)        # also covers no 100 at all
        self.assertIn('$(avp(dr_attrs){s.select,0,,})', arm)              # follows use_next_gw()
        self.assertIn('$sht(ringguard=>$var(rg_gwid):ANY)', arm)      # keyed on the gateway
        self.assertNotIn('gw2gwgroup', arm)                               # a gateway is in several lists
        # a later unguarded branch gets the default timers back
        self.assertIn('else if ($var(rg_prev) == "1") {\n\t\tt_reset_fr();', arm)

    def test_disarmed_on_ringing_or_answer_of_its_own_branch(self):
        lcr = preprocess_roles(CFG, 'LCR')
        rep = extract_route(lcr, 'MANAGE_REPLY')
        i = rep.index('if ($dlg_var(ring_guard) == "1" && t_check_status("18[03]|2[0-9][0-9]")')
        self.assertIn('&& $T_branch_idx == $(dlg_var(ring_guard_br){s.int})) {', rep[i:i + 160])
        self.assertLess(i, rep.index('t_reset_fr();'))
        self.assertIn('$dlg_var(ring_guard_br) = $T_branch_idx;', extract_route(lcr, 'RING_GUARD_ARM'))

    def test_capped_and_ocn_map_reloaded(self):
        lcr = preprocess_roles(CFG, 'LCR')
        arm = extract_route(lcr, 'RING_GUARD_ARM')
        self.assertLess(arm.index('if ($var(rg_ms) > 30000) {'), arm.index('t_set_fr('))
        # no dialog var write on unguarded branches
        self.assertNotIn('$dlg_var(ring_guard) = "0";\n\tif ($var(dir_in)', arm)
        self.assertIn('modparam("rtimer", "exec", "timer=ringguardocn;route=RING_GUARD_OCN_RELOAD")', CFG)
        self.assertIn('"method": "htable.reload", "params": ["ringguardocn"]', extract_route(lcr, 'RING_GUARD_OCN_RELOAD'))

    @staticmethod
    def open_ifdefs(text, pos):
        """#!ifdef/#!ifndef names still open at pos (#!else keeps the name)."""
        stack = []
        for m in re.finditer(r'^#!(ifdef|ifndef|endif)\b ?(\S*)', text[:pos], re.M):
            if m.group(1) == 'endif':
                stack.pop()
            else:
                stack.append(m.group(2))
        return stack

    def test_guard_code_only_under_with_lcr(self):
        """It once landed inside #!ifdef WITH_BLOCK3XX (undefined) and never ran."""
        lcr = preprocess_roles(CFG, 'LCR')
        for marker in ('$var(rg_fired) = 1;', 'else if ($var(rg_fired) == 1) {', 'route(RING_GUARD_ARM);',
                       'if ($dlg_var(ring_guard) == "1" && t_check_status("18[03]|2[0-9][0-9]")',
                       'modparam("rtimer", "exec", "timer=ringguardocn'):
            names = self.open_ifdefs(lcr, lcr.index(marker))
            self.assertIn('WITH_LCR', names, marker)
            for n in names:   # every enclosing #!ifdef is one the config defines
                self.assertRegex(lcr, rf'(?m)^#!define {n}\b', f'{marker} sits under #!ifdef {n}')

    def test_timeout_advances_and_last_gets_503(self):
        fr = extract_route(preprocess_roles(CFG, 'LCR'), 'MANAGE_FAILURE')
        self.assertIn('[RING_GUARD] <$ci> no 180/183 within', fr)
        self.assertLess(fr.index('[RING_GUARD] <$ci> no 180/183 within'), fr.index('use_next_gw()'))
        # expiry is TM's faked 408 with FL_TIMEOUT; a carrier's own 487 is not a guard expiry
        self.assertIn('if ($dlg_var(ring_guard) == "1" && t_branch_timeout()) {', fr)
        self.assertNotIn('t_check_status("487")', fr[fr.index('$var(rg_fired) = 0;'):fr.index('$var(rg_fired) = 1;')])
        self.assertLess(fr.index('if (t_is_canceled()) {'), fr.index('$var(rg_fired) = 1;'))
        j = fr.index('else if ($var(rg_fired) == 1) {')
        self.assertIn('t_reply("503", "No Ringback");', fr[j:j + 120])

    def test_each_abandoned_attempt_gets_its_own_acc_row(self):
        fr = extract_route(preprocess_roles(CFG, 'LCR'), 'MANAGE_FAILURE')
        i = fr.index('$var(rg_fired) = 1;')
        blk = fr[i:fr.index('#!ifdef WITH_BLOCK3XX') if '#!ifdef WITH_BLOCK3XX' in fr else fr.index('use_next_gw()')]
        self.assertIn('INSERT INTO acc', blk)
        # written before the failover moves lcr_trk/dst_gwgroupid/invite_ts on to the next carrier
        self.assertLess(fr.index('INSERT INTO acc', i), fr.index('use_next_gw()'))
        ins = blk[blk.index('INSERT INTO acc'):]
        # no to-tag (kamailio_cdrs() pairs INVITE and BYE on tags); the CDR views key on the reason
        self.assertIn("VALUES ('INVITE','$(ft{s.escape.common})','',", ins)
        self.assertIn("'408','Ring Guard: ", ins)
        self.assertIn('if (!($avp(lcr_override_stop) == 1)) {', blk)

    def test_cdr_views_keep_guard_rows_apart(self):
        with open(os.path.join(REPO, 'gui', 'modules', 'enhanced_cdr', 'routes.py')) as f:
            ecdr = f.read()
        self.assertIn("CASE WHEN sip_reason LIKE 'Ring Guard%%' THEN cdr_id ELSE 0 END", ecdr)
        with open(os.path.join(REPO, 'gui', 'modules', 'ai_screening', 'outcomes.py')) as f:
            self.assertIn("sip_reason NOT LIKE 'Ring Guard%%'", f.read())


class DeclinePath(unittest.TestCase):
    """Live until this fix: every carrier 603 reached the caller as 500
    (1-20/day since 2026-11-19). MANAGE_REPLY stores the code with
    pv_printf (a string) and Kamailio 5.8's t_reply() only takes an integer
    PV ("Could not convert PV to int")."""

    def block(self):
        b = extract_route(preprocess_roles(CFG, 'LCR'), 'MANAGE_FAILURE')
        return b[b.index('if (t_check_status("603"))'):]

    def test_603_reply_code_is_integer(self):
        b = self.block()
        self.assertIn('$(dlg_var(decline_rs){s.int})', b)
        self.assertIn('t_reply("$var(decline_code)", "$var(decline_reason)")', b)

    def test_reason_header_goes_on_the_reply(self):
        self.assertIn('append_to_reply("Reason: $dlg_var(decline_reason_hdr)', self.block())

    def test_no_reply_takes_its_code_from_a_raw_pv(self):
        raw = re.findall(r'(?:t_reply|sl_send_reply|send_reply|sl_reply)\("\$(?!var\()[^"]*"', CFG)
        self.assertEqual(raw, [])


class StirShakenSignsDialogInitiatingOnly(unittest.TestCase):
    """A mid-call re-INVITE was signed again (same cert-URL token as the call's
    INVITE): only the initial INVITE of each branch gets an Identity."""

    def test_reinvite_not_signed(self):
        r = extract_route(STIR, 'STIRSHAKEN_OUTBOUND')
        i = r.index('if (has_totag()) {')
        self.assertLess(i, r.index('stirshaken_add_identity_with_key('))
        self.assertIn('remove_hf("Identity");\n        return;', r[i:i + 80])


class CarrierRtpSource(unittest.TestCase):
    """carrier_call_media.actual_rtp_ip recorded the PBX: the PBX's reply to a carrier's
    re-INVITE overwrote carrier_tag, and teardown also fell back to the caller's tag."""

    def test_tag_only_from_replies_to_invites_toward_the_carrier(self):
        lcr = preprocess_roles(CFG, 'LCR')
        self.assertIn('if ($rm == "INVITE" && !isbflagset(FLB_SRC_CARRIER)) {\n\t\t\t\t\t\tpv_printf("$dlg_var(carrier_tag)", "$tt");', lcr)

    def test_resolution_prefers_the_callee_side_and_never_a_pbx(self):
        lcr = preprocess_roles(CFG, 'LCR')
        r = extract_route(lcr, 'RTPE_CARRIER_ENDPOINT')
        self.assertLess(r.index('$dlg_var(carrier_tag)'), r.index('$dlg(to_tag)'))
        self.assertLess(r.index('$dlg(to_tag)'), r.index('$dlg(from_tag)'))
        self.assertIn('if (!allow_address(FLT_PBX, "$var(ce_ip)", 0)) {', extract_route(lcr, 'RTPE_CARRIER_ENDPOINT_TRY'))
        d = extract_route(lcr, 'RTPENGINEDELETE')
        self.assertEqual(d.count('route(RTPE_CARRIER_ENDPOINT);'), 2)
        self.assertNotIn('$var(res_tag) = $dlg(from_tag);', d)


class CnamCacheDurability(unittest.TestCase):
    """dbmode=1 wrote the whole cnam_cache back row by row on shutdown: with ~6k entries a
    stop outlasted the 60 s shutdown timeout (~70 s downtime per restart, a partly lost
    cache). Entries are written as they are cached instead."""

    def test_no_shutdown_write_back(self):
        line = [l for l in CFG.split('\n') if l.startswith('modparam("htable", "htable", "cnam_cache=>')][0]
        self.assertIn('dbtable=htable;dbmode=0;', line)
        self.assertNotIn('dbmode=1', ''.join(l for l in CFG.split('\n') if l.startswith('modparam("htable"')))

    def test_each_cached_result_is_stored(self):
        i = CFG.index('$sht(cnam_cache=>$var(e164)) = (str)$var(period_key)')
        self.assertIn('route(CNAM_CACHE_STORE);', CFG[i:i + 250])
        st = extract_route(CFG, 'CNAM_CACHE_STORE')
        self.assertLess(st.index('DELETE FROM htable WHERE key_name='), st.index('INSERT INTO htable (key_name'))

    def test_past_periods_cleaned_hourly(self):
        self.assertIn('modparam("rtimer", "timer", "name=cnamclean;interval=3600;mode=1;")', CFG)
        c = extract_route(CFG, 'CNAM_CACHE_CLEAN')
        # the period rule of CNAM_LOOKUP_PBX_SINCH: a period starts on the 15th
        self.assertIn("LEFT(key_value, 6) < DATE_FORMAT(NOW() - INTERVAL 14 DAY, '%Y%m')", c)
        self.assertIn('if ($time(mday) < 15) {', CFG)


class ProtectedNumberDowngradeDeclines(unittest.TestCase):
    def test_rule_b_declines_and_rule_a_still_503(self):
        b = extract_route(preprocess_roles(CFG, 'SBC'), 'ATTEST_DOWNGRADE_CHECK')
        rule_b = b[b.index('routed to protected destination, downgraded'):]
        # through FINAL_REPLY: stateful when the call was suspended for the
        # reputation lookup
        self.assertIn('$var(fr_code) = 603; $var(fr_text) = "Declined', rule_b)
        rule_a = b[:b.index('# Rule B')]
        self.assertIn('$var(fr_code) = 503;', rule_a)


class AccTimestampsFromTransactionAvps(unittest.TestCase):
    """acc wrote '' for a dlg_var the writing process could not see, and the
    NOT NULL INT invite_ts/ring_ts columns rejected the whole row."""

    def test_db_extra_reads_avps(self):
        with open(os.path.join(REPO, 'kamailio', 'configs', 'kamailio.cfg')) as f:
            cfg = f.read()
        i = cfg.index('modparam("acc", "db_extra"')
        extra = cfg[i:cfg.index(')', cfg.index('x_ai_call_id', i))]
        self.assertIn('invite_ts=$avp(acc_its)', extra)
        self.assertIn('ring_ts=$avp(acc_rts)', extra)
        self.assertNotIn('$dlg_var(invite_ts)', extra)

    def test_sync_defaults_to_zero_and_runs_where_values_change(self):
        for role in ('LCR', 'SBC'):
            c = preprocess_roles(CFG, role)
            sync = extract_route(c, 'ACC_TS_SYNC')
            self.assertIn('$avp(acc_its) = 0;', sync)
            self.assertIn('$avp(acc_rts) = 0;', sync)
            self.assertIn('route(ACC_TS_SYNC);', extract_route(c, 'RELAY'))
            reply = extract_route(c, 'MANAGE_REPLY')
            j = reply.index('pv_printf("$dlg_var(ring_ts)", "$TS");')
            self.assertIn('route(ACC_TS_SYNC);', reply[j:j + 120])


class SpamBlocksRealSubscribersOnly(unittest.TestCase):
    def test_spam_block_skips_unassigned_numbers_dno_does_not(self):
        with open(STIRCFG) as f:
            stir = f.read()
        b = extract_route(stir, 'DID_REPUTATION_CHECK')
        i = b.index('$var(rep_dest) = "unassigned";')
        self.assertIn('$sht(unassigned_numbers=>$var(rep_dial))', b[i - 200:i])
        j = b.index('$var(best_verdict) == "spam" && $var(rep_dest) == "unassigned"')
        self.assertIn('$var(best_act) = 1;', b[j:j + 200])
        self.assertLess(j, b.index('route(DID_REP_REDRESS_CHECK);'))
        self.assertIn('"dest", "$var(rep_dest)"', b)

    def test_spam_action_is_a_host_define(self):
        self.assertIn('#!trydef DID_REP_SPAM_ACTION 1', CFG)
        self.assertIn('did_reputation.spam_action = DID_REP_SPAM_ACTION', CFG)
        self.assertIn('did_reputation.spam_block_unassigned = 0', CFG)


class HttpAsyncClientNoSharedTlsParams(unittest.TestCase):
    def test_no_tls_file_params(self):
        # freed once per SIP worker from one shared block: double free with >1 worker
        for p in ('tls_client_cert', 'tls_client_key', 'tls_ca_path'):
            self.assertNotIn('modparam("http_async_client", "%s"' % p, CFG)


class SiptraceSendSocket(unittest.TestCase):
    def test_hep_send_socket_is_opt_in(self):
        with open(os.path.join(REPO, 'kamailio', 'configs', 'kamailio.cfg')) as f:
            cfg = f.read()
        i = cfg.index('modparam("siptrace", "send_sock_addr"')
        self.assertIn('#!ifdef SIPTRACE_SEND_SOCK', cfg[i - 120:i])


class NoRealNumbers(unittest.TestCase):
    """Configs ship to a public fork: only 555-01xx fictional numbers (plus
    upstream's MS Teams example) may appear."""
    NUM = re.compile(r'(?<![\w.$/-])(\+?1)?([2-9]\d{2})([2-9]\d{6})(?!\w)(?!\.\d)')

    def test_configs(self):
        for name, text in (('kamailio.cfg', CFG), ('stir-shaken.cfg', STIR)):
            bad = sorted({m.group(0) for m in self.NUM.finditer(text)
                          if m.group(3)[:4] != '5550' and m.group(2) + m.group(3) not in
                          ('6467687570', '6467687572')})
            self.assertEqual(bad, [], name)


class LcrExhaustedFallback(unittest.TestCase):
    """Lab 2026-12-07: an ANI override with stop_on_failure=1 whose only gateway
    (pri_prefix, strip=1) was excluded for the OCN fell back to FLT_OUTBOUND and
    reached another carrier with the excluded gateway's prefix still in the R-URI."""

    def code(self, name):
        b = extract_route(preprocess_roles(CFG, 'LCR'), name)
        return re.sub(r'(?m)^\s*#(?!!).*$', '', b)

    def exhausted_block(self):
        b = self.code('LCR_DO_ROUTING')
        i = b.index('if ($avp(lcr_skip_exhausted) == 1) {')
        return b, i, b.index('do_routing(FLT_OUTBOUND)', i)

    def test_override_stop_rejects_instead_of_falling_back(self):
        b, i, fb = self.exhausted_block()
        s = b.index('if ($avp(lcr_override_stop) == 1) {', i)
        self.assertLess(s, fb)
        stop = b[s:b.index('\n\t\t\t}\n', s)]
        self.assertNotIn('do_routing(', stop)
        self.assertNotIn('use_next_gw(', stop)
        self.assertIn('send_reply("$var(ov_code)", "$var(ov_text)");', stop)
        self.assertTrue(stop.rstrip().endswith('exit;'), stop[-200:])
        self.assertIn('$var(ov_code) = 503;', stop)
        for code in ('486', '600', '404', '480'):
            self.assertIn(f'$avp(lcr_override_reply) == {code}', stop)
        self.assertIn('route(ACC_ROW_WRITTEN);', stop)

    def test_fallback_restores_ruri_before_rerouting(self):
        b, i, fb = self.exhausted_block()
        save = b.index('$avp(lcr_pre_dr_ruri) = $ru;')
        self.assertLess(save, b.index('do_routing($avp(carrier_groupid))'))
        restore = b.index('$ru = $avp(lcr_pre_dr_ruri);', i)
        self.assertLess(restore, fb)
        self.assertIn('$du = $null;', b[restore:fb])

    def test_no_second_do_routing_on_a_rewritten_ruri(self):
        # do_routing() applies strip/pri_prefix to the current R-URI user; a
        # second call in the same route must first reset the R-URI
        for role in ROLES:
            text = preprocess_roles(CFG, role)
            for name in re.findall(r'(?m)^(?:[a-z]+_)?route\[([A-Z0-9_]+)\]', text):
                code = re.sub(r'(?m)^\s*#(?!!).*$', '', extract_route(text, name))
                calls = [m.start() for m in re.finditer(r'\bdo_routing\(', code)]
                for a, b in zip(calls, calls[1:]):
                    with self.subTest(role=role, route=name, at=b):
                        self.assertRegex(code[a:b], r'\$r[uU] = ')

    def test_failover_exhaustion_does_not_reroute(self):
        f = self.code('MANAGE_FAILURE')
        i = f.index('route(LCR_CHECK_CARRIER_VALID);')
        blk = f[i:f.index('exit;', i)]
        self.assertIn('t_reply("503", "No Routes available, Please Route Advance");', blk)
        self.assertNotIn('do_routing(', f)


if __name__ == '__main__':
    unittest.main()
