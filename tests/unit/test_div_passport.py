"""STIR "div" PASSporT for forwarded calls (RFC 8946): signed in-process by the
secsipid module (lcr), gated behind WITH_STIRSHAKEN_DIV (off by default) and a
per-carrier gateway list, and only for an Identity we marked (X-Div-Prov) when
we delivered the call to the PBX."""
import os
import re
import unittest

from _helpers import STIRCFG, KAMCFG, REPO, preprocess_roles, extract_route


def read(path):
    with open(path) as fh:
        return fh.read()


class DivPassport(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.stir = read(STIRCFG)
        cls.kam = read(KAMCFG)
        cls.lcr = preprocess_roles(cls.stir, 'LCR')
        cls.sbc = preprocess_roles(cls.stir, 'SBC')
        cls.lcr_kam = preprocess_roles(cls.kam, 'LCR')
        cls.sbc_kam = preprocess_roles(cls.kam, 'SBC')

    # ------------------------------------------------------------- gating
    def test_define_off_by_default_and_module_gated(self):
        self.assertIn('\n##!define WITH_STIRSHAKEN_DIV\n', self.kam)
        self.assertNotRegex(self.kam, r'(?m)^#!define WITH_STIRSHAKEN_DIV')
        self.assertTrue(re.search(
            r'#!ifdef WITH_STIRSHAKEN_DIV\nloadmodule "secsipid.so"\n#!endif', self.kam))
        self.assertEqual(self.kam.count('loadmodule "secsipid.so"'), 1)

    def test_everything_div_is_inside_the_define(self):
        for name, text in (('stir', self.stir), ('kam', self.kam)):
            stack = []
            for n, line in enumerate(text.split('\n'), 1):
                m = re.match(r'#!(ifdef|ifndef|endif)\b\s*(\S*)', line)
                if m:
                    if m.group(1) == 'endif':
                        stack.pop()
                    else:
                        stack.append(m.group(2))
                code = '' if line.lstrip().startswith('#') or line.startswith('stir_shaken.') else line
                if re.search(r'secsipid_|\$secsipid\(|STIRSHAKEN_DIV_|div_vfy|div_ru|X-Div-Prov', code):
                    self.assertIn('WITH_STIRSHAKEN_DIV', stack, '%s:%d' % (name, n))

    def test_no_state_written_when_define_off(self):
        # no dialog variable, no htable: only an AVP, only under the define
        self.assertNotIn('orig_dst_ru', self.kam + self.stir)
        self.assertNotIn('divorig', self.kam + self.stir)
        self.assertNotIn('stir_shaken_div_mode', self.kam + self.stir)

    def test_no_exec_or_python_helper(self):
        self.assertNotIn('exec_avp("timeout', self.stir)
        # exec.so is loaded for other features of the unified config; nothing in
        # the STIR/SHAKEN routes may run an external program
        self.assertNotRegex(self.stir, r'(?m)^[^#\n]*\bexec_\w+\(')

    def test_params(self):
        self.assertIn('stir_shaken.stir_shaken_div_gateways = "STIR_DIV_GATEWAYS" ', self.kam)
        self.assertIn('stir_shaken.stir_shaken_div_require_hdr = 1 ', self.kam)
        self.assertIn('stir_shaken.stir_shaken_div_max_age = 60 ', self.kam)
        self.assertIn('stir_shaken.stir_shaken_div_secret = "STIR_DIV_SECRET" ', self.kam)

    def test_every_node_gets_all_div_routes_once(self):
        """One config for every node (no host roles): the mark (inbound) and the
        signing routes (outbound) are all there, each once, and secsipid is only
        named inside WITH_STIRSHAKEN_DIV (test_everything_div_is_inside_the_define)."""
        for name in ('MARK', 'PREP', 'SIGN', 'NORM', 'ENTRY'):
            self.assertEqual(self.stir.count('route[STIRSHAKEN_DIV_%s]' % name), 1, name)
        self.assertNotIn('WITH_ROLE_', self.stir)
        self.assertNotIn('WITH_ROLE_', self.kam)

    # ------------------------------------------------- R-URI capture (#1)
    def test_ru_captured_before_any_routing(self):
        i = self.kam.index('$avp(div_ru) = $rU;')
        self.assertLess(i, self.kam.index('route(STIRSHAKEN_INBOUND);'))
        self.assertLess(i, self.kam.index('if (!do_routing($avp(dr_groupid)))'))
        self.assertLess(i, self.kam.index('if (do_routing($avp(carrier_groupid)))'))
        self.assertIn('is_method("INVITE") && !has_totag()', self.kam[i - 200:i])
        self.assertIn('$avp(div_ru)', extract_route(self.lcr, 'STIRSHAKEN_DIV_PREP'))

    # ---------------------------------------------------- outbound flow
    def test_outbound_strips_identity_unless_div_candidate(self):
        body = extract_route(self.lcr, 'STIRSHAKEN_OUTBOUND')
        # (the first one strips a re-INVITE's Identity; it returns before any div work)
        self.assertEqual(body.count('remove_hf("Identity");'), 3)
        reinvite = body.index('remove_hf("Identity");')
        self.assertIn('if (has_totag()) {', body[reinvite - 40:reinvite])
        first = body.index('remove_hf("Identity");', reinvite + 1)
        self.assertIn('$var(div_ok) != 1', body[first - 80:first])
        self.assertLess(body.index('route(STIRSHAKEN_DIV_PREP);'), first)
        # the mark is removed once per branch, by STIRSHAKEN_DIV_MARK, not here
        self.assertNotIn('remove_hf("X-Div-Prov")', body)
        second = body.rindex('remove_hf("Identity");')
        self.assertGreater(second, body.index('route(STIRSHAKEN_DIV_SIGN);'))
        self.assertLess(second, body.index('stirshaken_add_identity_with_key'))
        # a successful div returns before the fresh shaken signature
        self.assertRegex(body, r'div_done\) == 1\) \{[^}]*return;')
        line = next(l for l in body.split('\n') if '[STIRSHAKEN_SIGN]' in l and 'ppt=div' in l)
        for field in ('token=', 'gw=$rd', 'x5u=', 'ts=$TS', 'dest=', 'div='):
            self.assertIn(field, line)

    # ------------------------------------------------------------ PREP
    def test_gateway_matching(self):
        body = extract_route(self.lcr, 'STIRSHAKEN_DIV_PREP')
        self.assertLess(body.index('stir_shaken_div_gateways'), body.index('$hdrc(Identity)'))
        # :port stripped, empty slots skipped (no early exit on ",,")
        self.assertIn('{s.trim}{s.select,0,:}', body)
        self.assertIn('!strempty($var(d_e)) && $var(d_e) == $rd', body)
        self.assertNotRegex(body, r'strempty\(\$var\(d_e\)\)\)\s*\{\s*\$var\(d_i\) = 32')
        # no secret, no div
        self.assertIn('stir_shaken_div_secret', body.split('$hdrc(Identity)')[0])

    def test_prep_parsing(self):
        body = extract_route(self.lcr, 'STIRSHAKEN_DIV_PREP')
        self.assertIn('$hdrc(Identity) != 1 || $hdr(Identity) =~ ","', body)
        self.assertIn(r'^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$', body)
        self.assertIn('info=<', body)
        self.assertNotRegex(body, r'\$var\([a-z_]+\) == \$null')
        for claim in ('"passport"', '"ES256"', '"shaken"'):
            self.assertIn(claim, body)
        # digits-only TNs (no "+"), iat that fits a 32-bit script int
        self.assertIn('^[0-9]{10,11}$', body)
        self.assertIn('^1[0-9]{9}$', body)
        self.assertNotIn('{10}$")) {\n        return;\n    }\n    $var(n_in) = $var(d_orig)', body)
        self.assertIn('$var(d_dest_c) == $var(d_new_c)', body)
        self.assertIn('$var(d_orig_c) != $var(d_from_c)', body)
        self.assertIn('stir_shaken_div_max_age', body)
        self.assertEqual(body.count('$var(div_ok) = 1;'), 1)
        for forbidden in ('remove_hf', 'append_hf', 'secsipid_'):
            self.assertNotIn(forbidden, body)

    def test_every_diversion_and_history_info_header_is_checked(self):
        body = extract_route(self.lcr, 'STIRSHAKEN_DIV_PREP')
        self.assertIn('$hdrc(Diversion)', body)
        self.assertIn('$hdrc(History-Info)', body)
        self.assertIn('$(hdr(Diversion)[$var(d_k)])', body)
        self.assertIn('$(hdr(History-Info)[$var(d_k)])', body)
        entry = extract_route(self.lcr, 'STIRSHAKEN_DIV_ENTRY')
        # comma separated entries, URI user parameters dropped
        self.assertIn('{s.select,$var(h_j),,}', entry)
        self.assertIn('{nameaddr.uri}{uri.user}{s.select,0,;}', entry)

    def test_normalizer(self):
        body = extract_route(self.lcr, 'STIRSHAKEN_DIV_NORM')
        self.assertIn(r'"^\+1[2-9][0-9]{2}[2-9][0-9]{6}$"', body)
        self.assertIn('"^1[2-9][0-9]{2}[2-9][0-9]{6}$"', body)
        self.assertIn('"^[2-9][0-9]{2}[2-9][0-9]{6}$"', body)
        # a "+" is never stripped blindly: international +NXXXXXXXXX stays rejected
        self.assertNotRegex(body, r'if \(\$var\(n_c\) =~ "\^\\\+"\)')

    # ------------------------------------------------------- provenance
    def test_mark_route(self):
        body = extract_route(self.sbc, 'STIRSHAKEN_DIV_MARK')
        self.assertIn('isbflagset(FLB_SRC_CARRIER)', body)
        self.assertIn('$avp(div_vfy) != 1', body)
        # only the first INVITE, only to a PBX (never carrier to carrier)
        self.assertIn('!is_method("INVITE") || has_totag()', body)
        self.assertIn('$dlg_var(dst_gwtype) != FLT_PBX', body)
        # no secret / multi-value Identity: no mark
        self.assertIn('stir_shaken_div_secret', body)
        self.assertIn('$hdr(Identity) =~ ","', body)
        # next-hop IP, IPv4 only
        self.assertIn('$var(m_ip) = $rd;', body)
        self.assertIn('$var(m_ip) = $dd;', body)
        self.assertIn(r'^[0-9]{1,3}(\.[0-9]{1,3}){3}$', body)
        self.assertNotIn('+ $rd +', body)
        # whole JWT hashed, secret on both ends of the keyed hash
        self.assertIn('{s.sha256}', body)
        self.assertIn('$var(m_tok)', body)
        self.assertRegex(body, r'secret\) \+ "\|" \+ \$var\(m_msg\) \+ "\|" \+ \$ccp\(stir_shaken\.stir_shaken_div_secret\)')
        self.assertEqual(body.count('remove_hf("X-Div-Prov")'), 1)
        # removal comes first, before every early return, then the append
        self.assertLess(body.index('remove_hf("X-Div-Prov")'), body.index('return;'))
        self.assertLess(body.index('remove_hf("X-Div-Prov")'), body.index('append_hf("X-Div-Prov:'))
        for kam in (self.lcr_kam, self.sbc_kam):
            self.assertIn('route(STIRSHAKEN_DIV_MARK);', extract_route(kam, 'MANAGE_BRANCH'))

    def test_x_div_prov_removed_exactly_once_per_path(self):
        # branch path: only in MARK; the OUTBOUND route (same branch) must not
        # delete it again (duplicate delete lumps)
        branch = extract_route(self.lcr_kam, 'MANAGE_BRANCH')
        self.assertNotIn('remove_hf("X-Div-Prov")', branch)
        self.assertEqual(self.stir.count('remove_hf("X-Div-Prov")'), 1)
        # methods that never reach MANAGE_BRANCH are stripped in request_route
        self.assertEqual(self.kam.count('remove_hf("X-Div-Prov")'), 1)
        i = self.kam.index('remove_hf("X-Div-Prov")')
        self.assertIn('!is_method("INVITE|BYE|SUBSCRIBE|UPDATE")', self.kam[i - 80:i])
        self.assertIn('t_on_branch("MANAGE_BRANCH")', self.kam[i:i + 700])

    def test_mark_call_is_inside_the_stirshaken_define(self):
        i = self.kam.index('route(STIRSHAKEN_DIV_MARK);')
        before = self.kam[:i].split('\n')
        stack = []
        for line in before:
            m = re.match(r'#!(ifdef|ifndef|endif)\b\s*(\S*)', line)
            if m:
                stack.pop() if m.group(1) == 'endif' else stack.append(m.group(2))
        self.assertIn('WITH_STIRSHAKEN', stack)
        self.assertIn('WITH_STIRSHAKEN_DIV', stack)
        # likewise the request_route strip
        j = self.kam.index('remove_hf("X-Div-Prov")')
        stack = []
        for line in self.kam[:j].split('\n'):
            m = re.match(r'#!(ifdef|ifndef|endif)\b\s*(\S*)', line)
            if m:
                stack.pop() if m.group(1) == 'endif' else stack.append(m.group(2))
        self.assertIn('WITH_STIRSHAKEN', stack)

    def test_verified_flag_set_only_after_check_identity(self):
        i = self.stir.index('stirshaken_check_identity() == 1')
        j = self.stir.index('$avp(div_vfy) = 1;')
        self.assertLess(i, j)
        self.assertLess(j - i, 450)
        self.assertEqual(self.stir.count('$avp(div_vfy) = 1;'), 1)

    def test_prep_checks_the_mark(self):
        body = extract_route(self.lcr, 'STIRSHAKEN_DIV_PREP')
        tail = body[body.index('$hdrc(X-Div-Prov)'):]
        self.assertIn('$hdrc(X-Div-Prov) != 1', tail)
        self.assertIn('$var(p_ip) != $var(p_src)', tail)
        self.assertIn('$var(p_chk) != $var(p_mac)', tail)
        self.assertIn('$(var(d_tok){s.sha256})', tail)
        self.assertRegex(tail, r'\[0-9a-f\]\{64\}')
        # the mac covers the same message layout as the mark
        self.assertIn('"1|" + $(var(d_tok){s.sha256}) + "|" + $var(p_ip) + "|" + $var(p_ts)', tail)

    # ------------------------------------------------------------- SIGN
    def test_sign_route(self):
        body = extract_route(self.lcr, 'STIRSHAKEN_DIV_SIGN')
        self.assertIn('secsipid_sign("$var(div_hdr)", "$var(div_pay)", "$ccp(stir_shaken.stir_shaken_key_path)")', body)
        self.assertLess(body.index('^https://'), body.index('secsipid_sign'))
        self.assertIn('\\"ppt\\":\\"div\\"', body)
        self.assertRegex(body, r'\\"dest\\".*\\"div\\".*\\"iat\\":" \+ \$var\(div_iat\) .*\\"orig\\"')
        self.assertIn('$var(div_iat) = $TS;', body)
        # Date is replaced (consistent with iat), Identity appended after a good token
        self.assertIn('remove_hf("Date");', body)
        self.assertLess(body.index('remove_hf("Date")'), body.index('append_hf("Date:'))
        self.assertLess(body.index('secsipid(val)'), body.index('append_hf("Identity:'))
        self.assertEqual(body.count('$var(div_done) = 1;'), 1)



class IdentityReject(unittest.TestCase):
    """A carrier that refuses a call over its Identity header(s) is logged; a refused
    forward (two Identity headers) is retried once at the same gateway with one."""

    def setUp(self):
        self.cfg = open(KAMCFG).read()
        self.stir = open(STIRCFG).read()
        self.r = extract_route(self.cfg, 'IDENTITY_REJECT')

    def test_which_replies_count(self):
        self.assertIn('if (!(t_check_status("428|436|437|438") || $var(ir_reason) =~ "[Ii]dentit|PASSpor|[Pp]assport")) {', self.r)
        self.assertIn('if (!t_check_status("[456][0-9][0-9]")) {\n\t\treturn;', self.r)

    def test_every_one_is_logged_as_json_with_escaped_text(self):
        line = re.search(r'IDENTITYREJECT (\{.*?\})\\n"\);', self.r).group(1)
        for key in ('callid', 'carrier', 'gw', 'code', 'reason', 'identity_headers', 'dest', 'action'):
            self.assertIn('\\"%s\\":' % key, line)
        self.assertIn('$(var(ir_reason){s.escape.common})', line)
        self.assertLess(self.r.index('IDENTITYREJECT'), self.r.index('if ($var(ir_act) != "retry_single") {'))

    def test_retry_only_for_two_headers_and_only_once(self):
        self.assertIn('if ($avp(id_div) == 1) {', self.r)
        self.assertIn('if ($avp(id_retried) != 1 && !strempty($avp(idr_ru))) {', self.r)
        retry = self.r[self.r.index('$(avp(id_retried)[*]) = 1;'):]
        self.assertIn('$(avp(id_div_off)[*]) = 1;', retry)
        self.assertIn('$ru = $avp(idr_ru);', retry)
        self.assertIn('$var(ir_retry) = 1;', retry)
        # sent from the failure route itself (t_drop_replies() is only allowed there)
        f = self.cfg[self.cfg.index('failure_route[MANAGE_FAILURE] {'):]
        send = f[f.index('if ($var(ir_retry) == 1) {'):][:400]
        self.assertLess(send.index('t_drop_replies();'), send.index('route(RELAY);'))
        self.assertLess(send.index('route(RTPENGINEDELETE);'), send.index('route(RELAY);'))
        self.assertNotIn('t_drop_replies();', self.r)
        # the retry has no div: PREP gives up first thing, so the Identity is stripped and re-signed
        prep = extract_route(self.stir, 'STIRSHAKEN_DIV_PREP')
        self.assertLess(prep.index('if ($avp(id_div_off) == 1) {'), prep.index('stir_shaken_div_gateways'))
        self.assertIn('$(avp(id_div)[*]) = 1;', extract_route(self.stir, 'STIRSHAKEN_DIV_SIGN'))
        self.assertIn('$(avp(id_div)[*]) = 0;', extract_route(self.stir, 'STIRSHAKEN_OUTBOUND'))

    def test_wired_into_the_failure_route_after_cancel_and_hairpin(self):
        f = self.cfg[self.cfg.index('failure_route[MANAGE_FAILURE] {'):]
        self.assertLess(f.index('if (t_is_canceled()) {'), f.index('route(IDENTITY_REJECT);'))
        self.assertLess(f.index('if (isbflagset(FLB_FAS_HAIRPIN)) {'), f.index('route(IDENTITY_REJECT);'))
        relay = extract_route(self.cfg, 'RELAY')
        self.assertLess(relay.index('$(avp(idr_ru)[*]) = $ru;'), relay.index('t_relay()'))

    def test_settings_come_from_the_host_file_and_default_to_off(self):
        self.assertIn('stir_shaken.stir_shaken_div_gateways = "STIR_DIV_GATEWAYS" desc', self.cfg)
        self.assertIn('stir_shaken.stir_shaken_div_secret = "STIR_DIV_SECRET" desc', self.cfg)
        for name in ('STIR_DIV_GATEWAYS', 'STIR_DIV_SECRET'):
            self.assertIn('#!ifndef %s\n#!substdef "!%s!!g"\n#!endif' % (name, name), self.cfg)

    def test_delivery_mark_through_the_b2bua(self):
        prep = extract_route(self.stir, 'STIRSHAKEN_DIV_PREP')
        self.assertIn('if ($avp(fas_bleg) == 1 && $avp(fas_src_ip) != $null) {\n        $var(p_src) = $avp(fas_src_ip);', prep)
        self.assertIn('if ($var(p_ip) != $var(p_src) ||', prep)
        b2b = open(os.path.join(REPO, 'scripts', 'fas_b2bua.py')).read()
        self.assertIn('k.lower() not in ("content-type", "c", "x-fas-src")]', b2b)



class DateHeader(unittest.TestCase):
    def test_every_signed_request_gets_a_date_header(self):
        # RFC 8224 sec 4.1: an authentication service adds Date when the request has none
        out = extract_route(open(STIRCFG).read(), 'STIRSHAKEN_OUTBOUND')
        ok = out[out.index('stirshaken_add_identity_with_key('):]
        block = ok[:ok.index('[STIRSHAKEN_SIGN] callid')]
        self.assertIn('remove_hf("Date");\n        append_hf("Date: $utimef(%a, %d %b %Y %H:%M:%S GMT)\\r\\n");', block)
        # (the div path sets its own, once)
        self.assertEqual(open(STIRCFG).read().count('append_hf("Date: $utimef('), 2)


if __name__ == '__main__':
    unittest.main()
