"""FAS guard B2BUA: Kamailio hairpins calls a redial rule covers through
scripts/fas_b2bua.py, which can move an answered call to another carrier while the
PBX's call stays up."""
import importlib.util
import os
import unittest

from _helpers import KAMCFG, REPO, preprocess_roles, extract_route

with open(KAMCFG) as f:
    CFG = f.read()
LCR = preprocess_roles(CFG, 'LCR')
spec = importlib.util.spec_from_file_location('fas_b2bua', os.path.join(REPO, 'scripts', 'fas_b2bua.py'))
b2b = importlib.util.module_from_spec(spec)
spec.loader.exec_module(b2b)


class Kamailio(unittest.TestCase):
    def test_bleg_identity_only_from_the_b2bua_and_only_a_pbx(self):
        r = extract_route(LCR, 'REQINIT')
        i = r.index('if ($si == "127.0.0.1" && $sp == FAS_B2BUA_PORT')
        blk = r[i:r.index('#!endif', i)]
        self.assertIn('if (!allow_address(FLT_PBX, "$avp(fas_src_ip)", 0)) {', blk)
        self.assertIn('sl_send_reply("403", "Forbidden");', blk)
        self.assertIn('setbflag(FLB_SRC_PBX);', blk)
        for h in ('X-FAS-Src', 'X-FAS-A-Callid', 'X-FAS-Skip-Carrier', 'X-FAS-Redial', 'X-FAS-Rcv'):
            self.assertIn(f'remove_hf("{h}");', blk)
        self.assertLess(i, r.index('if (allow_source_address(FLT_PBX)) {'))
        # the gateway (and gwgroup) of the PBX, not of 127.0.0.1
        self.assertIn("address like '$(var(src_ip_eff){s.escape.common})%'", LCR)
        self.assertIn('src_ip=$avp(acc_src_ip);', LCR)

    def test_hairpin_before_any_carrier_work(self):
        d = extract_route(LCR, 'LCR_DO_ROUTING')
        self.assertLess(d.index('route(FAS_B2BUA_HAIRPIN);'), d.index('route(SET_CALLDST_INFO);'))
        self.assertLess(d.index('route(FAS_B2BUA_HAIRPIN);'), d.index('uac_replace_from('))
        h = extract_route(LCR, 'FAS_B2BUA_HAIRPIN')
        self.assertIn('$sht(fasb2b=>alive) == $null', h)               # no heartbeat, no hairpin
        self.assertIn('$avp(fas_bleg) == 1', h)                         # never a B-leg
        for s in ('$ru = $ou;', '$du = FAS_B2BUA_SIP;', 'resetflag(FLT_ACC);', 'setbflag(FLB_FAS_HAIRPIN);',
                  '$dlg_var(fas_hairpin) = "1";', 'append_hf("X-FAS-Src: $si\\r\\n");', 'exit;'):
            self.assertIn(s, h)
        self.assertLess(h.index('dlg_manage();'), h.index('$dlg_var(fas_hairpin) = "1";'))

    def test_bleg_leaves_from_the_pbx_calls_socket(self):
        # the B-leg arrives on 127.0.0.1; with mhomed=0 Kamailio would send from it
        h = extract_route(LCR, 'FAS_B2BUA_HAIRPIN')
        self.assertIn('append_hf("X-FAS-Rcv: $var(hp_rcv)\\r\\n");', h)
        self.assertIn('$var(hp_rcv) = $pr + ":[" + $Ri + "]:" + $Rp;', h)
        r = extract_route(LCR, 'RELAY')
        i = r.index('$fs = $avp(fas_rcv);')
        self.assertLess(i, r.index('t_relay('))
        raw = extract_route(CFG, 'RELAY')
        self.assertLess(raw.index('$fs = $avp(fas_rcv);'), raw.index('route(FORCE_SOCKET_SELECT);'))
        # its in-dialog requests (ACK, BYE, re-INVITE) on both legs too
        self.assertIn('$dlg_var(fas_rcv) = $var(hp_rcv);', h)
        self.assertIn('$dlg_var(fas_rcv) = $avp(fas_rcv);', r)
        self.assertIn('else if ($si == "127.0.0.1" && $sp == FAS_B2BUA_PORT && has_totag() && $dlg_var(fas_rcv) != $null) {\n\t\t$fs = $dlg_var(fas_rcv);', r)

    def test_hairpinned_leg_does_no_carrier_work(self):
        for r in ('MANAGE_BRANCH', 'MANAGE_REPLY'):
            body = LCR[LCR.index(('branch_route[' if r == 'MANAGE_BRANCH' else 'onreply_route[') + r + '] {'):]
            self.assertIn('if (isbflagset(FLB_FAS_HAIRPIN)) {', body[:200])
        self.assertIn('if (isbflagset(FLB_FAS_HAIRPIN)) {\n\t\texit;', extract_route(LCR, 'MANAGE_FAILURE'))
        for r in ('RTPENGINEOFFER', 'RTPENGINEANSWER', 'RTPENGINEDELETE'):
            self.assertIn('$dlg_var(fas_hairpin) == "1"', extract_route(LCR, r)[:400])
        end = LCR[LCR.index('event_route[dialog:end] {'):]
        self.assertIn('if ($dlg_var(fas_hairpin) == "1") {', end[:300])
        self.assertEqual(LCR.count('if ($dlg_var(fas_hairpin) != "1") {\n\t\t\t\t\tsetflag(FLT_ACC);'), 2)

    def test_redial_skips_the_carrier_and_is_sent_to_the_b2bua(self):
        v = extract_route(LCR, 'LCR_CHECK_CARRIER_VALID')
        self.assertIn("c.name='$(avp(fas_skip_carrier){s.escape.common})'", v)
        r = extract_route(LCR, 'FAS_B2BUA_REDIAL')
        self.assertIn('if ($sht(fascall=>$var(rd_ci)::b2b) == $null) {', r)
        self.assertIn('send_data("$var(rd_dst)", "$var(rd_msg)");', r)
        e = extract_route(LCR, 'FAS_GUARD_EVAL')
        self.assertIn('$(var(fe_rule){s.select,8,:}) == "1" && $sht(fascall=>$var(fe_ci)::b2b) != $null', e)
        self.assertIn('if ($var(tr_kind) == "ringback" && $(var(tr_gate){s.select,4,|}) == "1") {', extract_route(LCR, 'FAS_GUARD_TONE_RESULT'))


class B2BUA(unittest.TestCase):
    INV = ('INVITE sip:+12065550199@kam.invalid SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKx\r\n'
           'From: "Harness" <sip:+12065550150@pbx.invalid>;tag=abc\r\nTo: <sip:+12065550199@kam.invalid>\r\n'
           'Call-ID: a1\r\nCSeq: 1 INVITE\r\nContent-Length: 4\r\n\r\nv=0\r\nextra')

    def test_parse(self):
        m = b2b.Msg.parse(self.INV.encode())
        self.assertEqual((m.method, m.call_id, m.cseq, m.body), ('INVITE', 'a1', (1, 'INVITE'), 'v=0\r'))
        self.assertEqual(b2b.tag_of(m.get('From')), 'abc')

    def test_bleg_keeps_the_pbx_from_and_to(self):
        self.assertEqual(b2b.strip_tag('"Harness" <sip:+12065550150@pbx.invalid>;tag=abc;x=1'),
                         '"Harness" <sip:+12065550150@pbx.invalid>;x=1')

    def test_leg_headers_rebuilt_per_leg(self):
        for h in ('via', 'route', 'record-route', 'contact', 'call-id', 'cseq', 'from', 'to', 'x-fas-redial'):
            self.assertIn(h, b2b.LEG_HEADERS)


if __name__ == '__main__':
    unittest.main()
