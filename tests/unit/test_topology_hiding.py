"""Topology hiding toward carriers (WITH_TOPOLOGY_HIDING, topoh) and its audit
line. Structural checks on the template and the rsyslog/logrotate files: the
feature is off by default, masks only messages the script tags for a carrier,
keeps state out of the database and writes one compact JSON line per
carrier-facing dialog."""
import os
import re
import unittest

from _helpers import REPO, KAMCFG, preprocess_roles, extract_route

CFG = os.path.join(REPO, 'kamailio', 'configs', 'kamailio.cfg')
RSYSLOG = os.path.join(REPO, 'resources', 'syslog', '10-sip-topology-audit.conf')
LOGROTATE = os.path.join(REPO, 'resources', 'logrotate', 'sip-topology-audit')
DEFINE = 'WITH_TOPOLOGY_HIDING'


def read(path):
    with open(path) as fh:
        return fh.read()


def without_feature(text):
    """Template with every #!ifdef WITH_TOPOLOGY_HIDING block removed."""
    out, depth, skip_from = [], 0, None
    for line in text.split('\n'):
        d = re.match(r'#!(ifdef|ifndef)\b\s*(\S*)', line)
        if d:
            depth += 1
            if skip_from is None and d.group(1) == 'ifdef' and d.group(2) == DEFINE:
                skip_from = depth
            if skip_from is None:
                out.append(line)
            continue
        if re.match(r'#!endif\b', line):
            if skip_from is not None and depth == skip_from:
                skip_from = None
            elif skip_from is None:
                out.append(line)
            depth -= 1
            continue
        if skip_from is None:
            out.append(line)
    return '\n'.join(out)


def code_only(text):
    return '\n'.join(l for l in text.split('\n') if not l.lstrip().startswith('#'))


class TopologyHiding(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.cfg = read(CFG)
        cls.plain = code_only(without_feature(cls.cfg))
        cls.lcr = preprocess_roles(cls.cfg, 'LCR')
        cls.sbc = preprocess_roles(cls.cfg, 'SBC')

    def test_off_by_default(self):
        self.assertRegex(self.cfg, r'(?m)^##!define WITH_TOPOLOGY_HIDING$')
        self.assertNotRegex(self.cfg, r'(?m)^#!define WITH_TOPOLOGY_HIDING\b')

    def test_everything_sits_behind_the_define(self):
        # nothing topoh-related is left once the guarded blocks are removed
        for word in ('topoh', 'TOPOH', 'TOPOLOGY', 'th_att', 'th_sv', 'th_rct', 'LOG_LOCAL4'):
            self.assertNotIn(word, self.plain, word)
        # and the guarded blocks are balanced
        self.assertEqual(len(re.findall(r'(?m)^#!(?:ifdef|ifndef)\b', self.cfg)),
                         len(re.findall(r'(?m)^#!endif\b', self.cfg)))

    def test_requires_ipauth(self):
        # #!error is ignored by 5.8.3, so the guard is a deliberate syntax error
        self.assertRegex(self.cfg, r'#!ifndef WITH_IPAUTH\n(?:#.*\n)*WITH_TOPOLOGY_HIDING_needs_WITH_IPAUTH\w*\n#!endif')
        self.assertNotIn('#!error', self.cfg)

    def test_topoh_not_topos(self):
        self.assertIn('loadmodule "topoh.so"', self.cfg)
        self.assertNotIn('loadmodule "topos', self.cfg)
        self.assertNotIn('topos_redis', self.cfg)
        self.assertNotIn('topos_d', code_only(self.cfg))

    def test_module_params(self):
        self.assertIn('modparam("topoh", "mask_key", "TOPOH_MASK_KEY")', self.cfg)
        # no topoh event routes: a drop there leaks the TH: cookie header
        self.assertIn('modparam("topoh", "event_mode", 0)', self.cfg)
        self.assertNotRegex(self.cfg, r'(?m)^event_route\[topoh:')
        self.assertIn('modparam("topoh", "mask_callid", 0)', self.cfg)
        # a "myself" mask address, so topoh can tell our r2=on Record-Routes apart
        self.assertIn('modparam("topoh", "mask_ip", "EXTERNAL_IP_ADDR")', self.cfg)
        self.assertIn('modparam("topoh", "uparam_name", "tph")', self.cfg)
        self.assertIn('modparam("topoh", "uri_prefix_checks", 0)', self.cfg)

    def test_mask_key_has_no_default(self):
        self.assertNotRegex(self.cfg, r'(?m)^#!substdef "!TOPOH_MASK_KEY!')
        self.assertRegex(self.cfg, r'#!ifndef TOPOH_MASK_KEY\n(?:#.*\n)*WITH_TOPOLOGY_HIDING_needs_TOPOH_MASK_KEY\w*\n#!endif')
        self.assertNotIn('CHANGE_ME', self.cfg)

    def test_only_tagged_messages_are_masked(self):
        # every received request and reply loses the TH cookie before routing
        self.assertRegex(self.cfg, r'request_route \{\n#!ifdef WITH_TOPOLOGY_HIDING\n\troute\(TOPOH_STRIP\);')
        self.assertRegex(self.cfg, r'(?m)^reply_route \{\n#!ifdef WITH_TOPOLOGY_HIDING\n(?:\t#.*\n)?\troute\(TOPOH_STRIP\);')
        self.assertRegex(extract_route(self.lcr, 'TOPOH_STRIP'), r'remove_hf\("TH"\);')
        # no per-reply strip left to double up on the core one
        # REFER/PRACK/NOTIFY replies only re-tag; the strip is the core one
        self.assertNotIn('remove_hf', extract_route(self.lcr, 'TOPOH_REPLY'))
        self.assertRegex(extract_route(self.lcr, 'TOPOH_TAG_REQ'), r'if \(is_method\("REFER\|PRACK\|NOTIFY\|BYE\|INFO\|MESSAGE\|OPTIONS"\)\) \{\n\t\tt_on_reply\("TOPOH_REPLY"\);')
        rtag = extract_route(self.lcr, 'TOPOH_REPLY_TAG')
        self.assertNotIn('remove_hf("TH")', rtag)
        # the PBX's product headers do not go to the carrier in a masked reply
        self.assertLess(rtag.index('!isbflagset(FLB_SRC_CARRIER)'), rtag.index('remove_hf("User-Agent");'))
        self.assertIn('remove_hf("Server");', rtag)
        self.assertIn('$dlg_var(th_rep) != "1"', rtag)
        self.assertIn('append_hf', rtag)
        for role in (self.lcr, self.sbc):
            reply = extract_route(role, 'MANAGE_REPLY')
            self.assertTrue(reply.index('route(TOPOH_REPLY_TAG);') < reply.index('route(TOPOH_AUDIT_REPLY);'))

    def test_requests_to_a_carrier_lose_pbx_identity(self):
        tag = extract_route(self.lcr, 'TOPOH_TAG')
        for line in ('remove_hf("User-Agent");', 'remove_hf("X-FS-Support");'):
            self.assertLess(tag.index(line), tag.index('append_hf("TH: dch'))
        # Remote-Party-ID host is replaced by this router's public address
        m = re.search(r'subst_hf\("Remote-Party-ID", "/([^/]+)/([^/]+)/", "f"\);', tag)
        self.assertIsNotNone(m)
        pat = m.group(1)
        out = re.sub(pat, r'\g<1>192.0.2.9', 'Remote-Party-ID: "Lab" <sip:+12065550150@198.51.100.7:5060>;party=calling;screen=yes')
        self.assertEqual(out, 'Remote-Party-ID: "Lab" <sip:+12065550150@192.0.2.9>;party=calling;screen=yes')

    def test_audit_reads_the_branch_without_the_param_parser(self):
        body = extract_route(self.lcr, 'TOPOH_AUDIT_REPLY')
        code = '\n'.join(l for l in body.split('\n') if not l.strip().startswith('#'))
        self.assertNotIn('{param.value,branch}', code)
        m = re.search(r'\{re\.subst,/([^/]+)/', body)
        self.assertIsNotNone(m)
        via = 'SIP/2.0/UDP 192.0.2.9;branch=z9hG4bKabc.1;rport'
        self.assertEqual(re.sub(m.group(1), r'\1', via), 'z9hG4bKabc.1')

    def test_request_tag_is_branch_local_for_failover_methods(self):
        # lumps added in a request route belong to the transaction: a serial
        # failover would carry the first attempt's TH to the next carrier
        req = extract_route(self.lcr, 'TOPOH_TAG_REQ')
        self.assertIn('!is_method("INVITE|BYE|SUBSCRIBE|UPDATE")', req)
        self.assertRegex(req, r'(?m)^\tif \(!is_method\("INVITE\|BYE\|SUBSCRIBE\|UPDATE"\)\) \{\n\t\troute\(TOPOH_TAG\);')
        # decided per attempt (RELAY runs again on failover), in RELAY
        self.assertIn('route(TOPOH_DECIDE);', req)
        relay = extract_route(self.lcr, 'RELAY')
        self.assertLess(relay.index('route(TOPOH_TAG_REQ);'), relay.index('t_relay()'))
        for role in (self.lcr, self.sbc):
            branch = extract_route(role, 'MANAGE_BRANCH')
            self.assertLess(branch.index('route(TOPOH_TAG);'), branch.index('route(TOPOH_AUDIT_BRANCH);'))
        # the UAC-auth retry is a new branch and is re-armed, with or without
        # topology hiding (its branch route also strips the PBX's X-PBX-* tags)
        self.assertRegex(self.cfg, r'#!ifdef WITH_UAC\n(?:\t\t#[^\n]*\n)*\t\tt_on_branch\("AUTH_RETRY_BRANCH"\);\n'
                                   r'\t\tif \(!\(uac_auth\(\) && t_relay\(\)\)\)')
        retry = extract_route(self.lcr, 'AUTH_RETRY_BRANCH')
        self.assertRegex(retry, r'route\(PBX_HDR_STRIP\);\n#!ifdef WITH_TOPOLOGY_HIDING\n\troute\(TOPOH_TAG\);\n#!endif')
        self.assertNotIn('TOPOH_BRANCH', self.cfg)
        for role in (self.lcr, self.sbc):
            self.assertIn('route(PBX_HDR_STRIP);', extract_route(role, 'MANAGE_BRANCH'))
        self.assertIn('remove_hf_re("^X-PBX-");', extract_route(self.lcr, 'PBX_HDR_STRIP'))
        # every t_on_branch() names a branch route that strips the tags
        for name in set(re.findall(r't_on_branch\("(\w+)"\)', self.cfg)):
            self.assertIn('route(PBX_HDR_STRIP);', extract_route(self.cfg, name), name)
        # the auth retry's branch route is not inside an #!ifdef
        depth = 0
        for line in self.cfg[:self.cfg.index('branch_route[AUTH_RETRY_BRANCH]')].split('\n'):
            if re.match(r'#!if(n?def)\b', line):
                depth += 1
            elif line.startswith('#!endif'):
                depth -= 1
        self.assertEqual(depth, 0)
        # the only append_hf of the cookie in a request is the shared tag route
        tag = extract_route(self.lcr, 'TOPOH_TAG')
        self.assertIn('append_hf("TH: dch\\r\\n");', tag)
        # ... and the in-dialog requests the FAS guard B2BUA sends to the PBX (no
        # failover there), tagged in RELAY so its loopback Via is masked as well
        self.assertEqual(self.cfg.count('append_hf("TH: dch'), 3)
        relay = extract_route(self.lcr, 'RELAY')
        self.assertIn('has_totag() && $dlg_var(fas_hairpin) == "1") {\n\t\tappend_hf("TH: dch', relay)
        # a request from the carrier is going to the other side: never tagged in-dialog
        self.assertIn('isbflagset(FLB_SRC_CARRIER)', tag)

    def test_never_masks_a_non_udp_socket(self):
        # sbc FORCE_SOCKET_SELECT can force tcp/tls after the URI said udp
        for name in ('TOPOH_DECIDE', 'TOPOH_TAG'):
            body = extract_route(self.lcr, name)
            self.assertIn('$fs != $null && !($fs =~ "^(udp|tcp):")', body)
        # in DECIDE the forced socket only counts when the carrier is the
        # destination: toward the PBX (call from a carrier) it says nothing
        # about the carrier leg, which is checked by $proto
        decide = extract_route(self.lcr, 'TOPOH_DECIDE')
        self.assertLess(decide.index('if ($dlg_var(dst_gwtype) == "8") {\n\t\t#'), decide.index('$fs != $null'))
        self.assertLess(decide.index('$fs != $null'), decide.index('else if ($proto != "udp")'))
        relay = extract_route(self.sbc, 'RELAY')
        self.assertLess(relay.index('route(FORCE_SOCKET_SELECT);'), relay.index('route(TOPOH_TAG_REQ);'))

    def test_decide_skips_unproven_cases(self):
        body = extract_route(self.lcr, 'TOPOH_DECIDE')
        # exactly one carrier end
        self.assertIn('if ($var(th_n) != 1) {', body)
        # only Record-Route shapes 1 and 2
        self.assertIn('$dlg_var(th_rr) != "1" && $dlg_var(th_rr) != "2"', body)
        # Teams on either end
        for word in ('FLB_SRC_MSTEAMS', 'FLB_DST_MSTEAMS', 'src_msteams_domain', 'dst_msteams_domain'):
            self.assertIn(word, body)
        # plain UDP carrier leg: masked Contact has no port/transport/scheme
        self.assertIn('=~ "^sips:"', body)
        # udp or tcp toward a carrier, nothing else (tls/ws/sctp stay unmasked)
        self.assertIn('if (!strempty($var(th_t)) && $var(th_t) != "udp" && $var(th_t) != "tcp") {', body)
        self.assertIn('$proto != "udp"', body)
        # replies only with a single Record-Route
        # replies are masked for every dialog that is masked (shapes 1 and 2)
        self.assertRegex(body, r'\$dlg_var\(th_on\) = "1";\n(?:\t#.*\n)*\t\$dlg_var\(th_rep\) = "1";')
        # the tunnel pair is shape 2 in both directions
        rr = extract_route(self.sbc, 'SET_RECORD_ROUTE')
        self.assertEqual(len(re.findall(r'192\.168\.249\.1:\$Rp;r2=on"[^\n]*\n\t\t\$dlg_var\(sbc_translate\) = "0";\n#!ifdef WITH_TOPOLOGY_HIDING\n(?:\t\t#.*\n)?\t\t\$dlg_var\(th_rr\) = "2";', rr)), 2)

    def test_record_route_shapes(self):
        rr = extract_route(self.sbc, 'SET_RECORD_ROUTE')
        self.assertEqual(re.findall(r'\$dlg_var\(th_rr\) = "(\d)";', rr), ['0', '2', '2', '2', '2', '1'])
        # the NLB, Teams and TLS branches are the ones left at 0
        for marker in ('OUTBOUND_NLB_FQDN', 'isbflagset(FLB_DST_MSTEAMS)', 'isbflagset(FLB_SRC_MSTEAMS)',
                       '$proto == "tls"'):
            seg = rr[rr.index(marker):]
            seg = seg[:seg.index('\n\t}\n')]
            self.assertNotIn('th_rr', seg, marker)
        # th_rr 1 follows the single-Record-Route presets, 2 the r2=on pairs
        for m in re.finditer(r'(record_route_preset\(("[^"]*")(?:, ("[^"]*"))?\);)\n#!ifdef WITH_TOPOLOGY_HIDING\n\s*\$dlg_var\(th_rr\) = "(\d)"', rr):
            self.assertEqual(m.group(4), '2' if m.group(3) else '1', m.group(1))

    def test_no_per_message_or_database_cost(self):
        for name in ('TOPOH_AUDIT_BRANCH', 'TOPOH_AUDIT_REPLY', 'TOPOH_AUDIT_LOG', 'TOPOH_DECIDE'):
            body = extract_route(self.lcr, name)
            self.assertNotRegex(body, r'sql_query|sql_xquery|acc_|db_')
        # the audit line is written once per dialog, from the dialog events only
        self.assertEqual(self.cfg.count('route(TOPOH_AUDIT_LOG);'), 2)
        # a FAS guard hairpinned A-leg leaves first: its B-legs are the carrier dialogs
        hairpin = r'(?:\t#[^\n]*\n)*\tif \(\$dlg_var\(fas_hairpin\) == "1"\) \{\n\t\treturn;\n\t\}\n'
        self.assertRegex(self.cfg, r'(?s)event_route\[dialog:end\] \{\n' + hairpin + r'#!ifdef WITH_TOPOLOGY_HIDING\n.{0,400}?route\(TOPOH_AUDIT_LOG\);\n#!endif')
        self.assertRegex(self.cfg, r'event_route\[dialog:failed\] \{\n' + hairpin + r'\t\$var\(th_ev\) = "fail";')
        self.assertRegex(self.cfg, r'(?s)event_route\[dialog:failed\] \{.{0,450}?route\(TOPOH_AUDIT_LOG\);')
        self.assertEqual(len(re.findall(r'xlog\("LOG_LOCAL4"', self.cfg)), 1)

    def test_audit_only_for_carrier_dialogs(self):
        body = extract_route(self.lcr, 'TOPOH_AUDIT_LOG')
        self.assertRegex(body, r'if \(\$dlg_var\(src_gwtype\) != "8" && \$dlg_var\(dst_gwtype\) != "8"\) \{\s*return;')
        branch = extract_route(self.lcr, 'TOPOH_AUDIT_BRANCH')
        # re-INVITEs and BYE/UPDATE branches must not count as attempts
        self.assertIn('!is_method("INVITE") || has_totag()', branch)
        self.assertIn('$dlg_var(dst_gwtype) != "8"', branch)
        # each failover attempt starts a fresh Via capture
        self.assertIn('$dlg_var(th_sv) = $null;', branch)
        # carrier-to-carrier keeps both ends
        self.assertIn('"both"', body)
        self.assertIn('"ps"', body)

    def test_audit_line_is_valid_json_by_construction(self):
        body = extract_route(self.lcr, 'TOPOH_AUDIT_LOG')
        self.assertIn('$var(th_aj) = "{}";', body)
        keys = re.findall(r'jansson_set\("(?:string|integer)", "(\w+)"', body)
        for k in ('v', 'ev', 'ci', 't0', 't1', 'ans', 'dur', 'rs', 'fu', 'tu', 'ru', 'sg', 'dg',
                  'trk', 'hid', 'hr', 'dir', 'pd', 'ps', 'att', 'rc', 'rci', 'rv', 'sv', 'sb'):
            self.assertIn(k, keys)
        # no hand-built JSON around caller-controlled text
        self.assertNotRegex(body, r'\{\\"')
        # the Call-ID is left unmasked, so the logged one is what carriers see
        self.assertIn('"$dlg(callid)"', body)
        # integers come from $var() after an (int) cast, never straight from a dialog variable
        for m in re.finditer(r'jansson_set\("integer", "(\w+)", ([^,]+),', body):
            self.assertNotIn('$dlg_var', m.group(2), m.group(1))
        # a null dialog variable would be logged as the text "<null>": guard every string
        for m in re.finditer(r'jansson_set\("string", "(\w+)", "(\$dlg_var\([a-z_]+\))"', body):
            self.assertIn('if (!strempty(%s)) {' % m.group(2), body, m.group(1))
        # failed/timed-out dialogs get a word instead of a null code
        self.assertIn('"timeout"', self.cfg)

    def test_failed_dialog_without_reply_code(self):
        # $var cannot hold a null: test $rs itself
        m = re.search(r'event_route\[dialog:failed\] \{.*?\n\}\n', self.cfg, re.S).group(0)
        self.assertIn('if ($rs == $null) {', m)

    def test_internal_to_internal_is_not_masked(self):
        rr = extract_route(self.sbc, 'SET_RECORD_ROUTE')
        seg = rr[rr.index('record_route_preset("INTERNAL_IP_ADDR:$Rp");'):]
        seg = seg[:seg.index('#!endif')]
        self.assertNotIn('th_rr) = "', seg)

    def test_hooks_are_wired_in_both_roles(self):
        for role in (self.lcr, self.sbc):
            self.assertIn('route(TOPOH_AUDIT_BRANCH);', extract_route(role, 'MANAGE_BRANCH'))
            self.assertIn('route(TOPOH_AUDIT_REPLY);', role)

    def test_rsyslog_snippet(self):
        conf = read(RSYSLOG)
        self.assertEqual(os.path.basename(RSYSLOG), '10-sip-topology-audit.conf')
        self.assertIn("$syslogfacility-text == 'local4'", conf)
        self.assertRegex(conf, r'(?m)^\s*stop$')
        # stop applies to every local4 line, also one that failed the brace check
        self.assertRegex(conf, r"(?s)contains '\}'\) then \{.*?\n    \}\n    stop\n\}")
        self.assertIn('file="/var/log/sip-topology-audit.log"', conf)
        # only the JSON object is kept: no per-line syslog prefix on disk
        self.assertIn('string="%msg:R,ERE,0,ZERO:\\\\{.*\\\\}--end%\\n"', conf)
        # the facility is not taken by another resource file
        for f in os.listdir(os.path.dirname(RSYSLOG)):
            if f != os.path.basename(RSYSLOG):
                self.assertNotRegex(read(os.path.join(os.path.dirname(RSYSLOG), f)), r'local4')

    def test_logrotate_snippet(self):
        conf = read(LOGROTATE)
        self.assertRegex(conf, r'(?m)^/var/log/sip-topology-audit\.log \{')
        for word in ('daily', 'compress', 'delaycompress', 'missingok', 'notifempty', 'dateext'):
            self.assertRegex(conf, r'(?m)^\s*%s$' % word)
        self.assertRegex(conf, r'(?m)^\s*rotate \d{2,3}$')
        # kamailio's own rule globs /var/log/kamailio*.log: a duplicate entry makes logrotate fail
        self.assertFalse(re.fullmatch(r'/var/log/kamailio.*\.log', '/var/log/sip-topology-audit.log'))
        self.assertIn('kamailio*.log', read(os.path.join(REPO, 'resources', 'logrotate', 'kamailio')))



class CarrierFromTo(unittest.TestCase):
    """The carrier is given its own address as the From/To domain in the INVITE; the
    ACK, BYE and re-INVITEs we send it later must not fall back to the PBX's
    originals (the PBX's address in From)."""

    def setUp(self):
        self.cfg = open(KAMCFG).read()

    def test_kept_from_the_carriers_answer_to_the_initial_invite(self):
        r = self.cfg[self.cfg.index('onreply_route[MANAGE_REPLY] {'):][:3000]
        self.assertIn('if ($rm == "INVITE" && $rs >= 200 && $rs < 300 && $dlg_var(dst_gwtype) == "8"\n'
                      '\t\t\t&& $T_req($tt) == $null) {\n\t\t$dlg_var(car_fu) = $fu;\n\t\t$dlg_var(car_tu) = $tu;', r)

    def test_applied_to_our_sides_requests_only(self):
        w = extract_route(self.cfg, 'WITHINDLG')
        cond = ('if ($dlg_var(car_fu) != $null && $dlg_var(dst_gwtype) == "8" && $dlg_var(fas_hairpin) != "1"\n'
                '\t\t\t\t&& !isbflagset(FLB_SRC_CARRIER) && is_direction("downstream")) {')
        self.assertIn(cond, w)
        blk = w[w.index(cond):][:700]
        self.assertIn('uac_replace_from("$fn", "$dlg_var(car_fu)");', blk)
        self.assertIn('uac_replace_to("$tn", "$dlg_var(car_tu)");', blk)

    def test_no_display_name_never_becomes_the_text_null(self):
        # uac_replace_from("$fn", ...) with $fn null wrote: <null> <sip:...>
        for m in re.finditer(r'uac_replace_(?:from|to)\("\$(fn|tn)", ', self.cfg):
            before = self.cfg[:m.start()].rstrip().split('\n')[-1]
            self.assertRegex(before, r'if \(\$%s != \$null && !strempty\(\$%s\)\) \{' % (m.group(1), m.group(1)))
        self.assertEqual(len(re.findall(r'uac_replace_from\("\$fn", ', self.cfg)), 2)


if __name__ == '__main__':
    unittest.main()
