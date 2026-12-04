"""FAS guard B2BUA: Kamailio hairpins calls a redial rule covers through
scripts/fas_b2bua.py, which can move an answered call to another carrier while the
PBX's call stays up."""
import asyncio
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
        # the header lists every carrier already tried, so the check is list membership
        self.assertIn("FIND_IN_SET(c.name,'$(avp(fas_skip_carrier){s.escape.common})')>0", v)
        self.assertNotIn("c.name='$(avp(fas_skip_carrier)", v)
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


class FakeB2B:
    """stands in for the SIP side: records requests, answers A-leg re-INVITEs with 200"""
    lhost, lport, peer = '127.0.0.1', 5090, ('127.0.0.1', 5060)

    def __init__(self, reinvite_code=200):
        self.by_b, self.sent, self.logs, self.reinvite_code = {}, [], [], reinvite_code
        self.stats = {'calls': 0, 'redials': 0, 'ringbacks': 0}
        self.gate = None

    def log(self, s):
        self.logs.append(s)

    async def cancel(self, leg):
        self.sent.append(('CANCEL', leg.side, None))

    async def send_request(self, leg, msg, dest, invite=False):
        self.sent.append((msg.method, leg.side, msg))
        fut = asyncio.get_running_loop().create_future()
        if leg.side == 'A' and msg.method == 'INVITE':
            async def answer():
                if self.gate:
                    await self.gate.wait()
                fut.set_result(b2b.Msg(f'SIP/2.0 {self.reinvite_code} X', [['CSeq', '2 INVITE']],
                                       'v=0\r\nm=audio 30000 RTP/AVP 0\r\n' if self.reinvite_code == 200 else ''))
            asyncio.ensure_future(answer())
        return fut


class Redial(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.ng = []
        self._saved = (b2b.ng, b2b.RTPENGINE)

        async def fake_ng(command, **args):
            self.ng.append((command, args))
            return {'result': 'ok', 'sdp': 'v=0\r\nm=audio 40002 RTP/AVP 0 101\r\n'}
        b2b.ng, b2b.RTPENGINE = fake_ng, '127.0.0.1:7722'

    def tearDown(self):
        b2b.ng, b2b.RTPENGINE = self._saved

    def call(self, fake, answered=True):
        c = b2b.Call(fake, b2b.Msg.parse(B2BUA.INV.encode()), ('127.0.0.1', 5060))
        if answered:
            c.a_final = b2b.Msg('SIP/2.0 200 OK', [])
            c.a_sdp = 'v=0\r\nm=audio 20000 RTP/AVP 8 101\r\n'
        return c

    @staticmethod
    def skips(fake):
        return [m.get('X-FAS-Skip-Carrier') for meth, side, m in fake.sent if meth == 'INVITE' and side == 'B']

    async def settle(self):
        for _ in range(20):
            await asyncio.sleep(0)

    async def test_every_carrier_already_tried_is_skipped(self):
        fake = FakeB2B()
        c = self.call(fake)
        c.carrier = 'CarrierA'
        self.assertTrue(await c.redial(''))
        await c.b_sdp('v=0\r\nm=audio 5 RTP/AVP 0\r\n')
        c.carrier = 'CarrierB'                       # the second leg was answered by B
        self.assertTrue(await c.redial('CarrierB'))
        self.assertEqual(self.skips(fake), ['CarrierA', 'CarrierA,CarrierB'])
        self.assertFalse(await c.redial(''))         # MAX_REDIALS

    async def test_ringback_then_the_new_legs_media(self):
        fake = FakeB2B()
        c = self.call(fake)
        c.carrier = 'CarrierA'
        await c.redial('')
        await self.settle()
        self.assertEqual([n for n, _ in self.ng], ['offer', 'answer', 'play media'])
        offer, answer, play = (a for _, a in self.ng)
        self.assertEqual(offer['call_id'], 'a1-rb1')
        self.assertIn('RTP/AVP 8 101', offer['sdp'])                 # the codec the PBX already uses
        self.assertNotIn('sendonly', offer['sdp'])                   # a PBX would treat that as hold
        self.assertEqual((answer['from_tag'], answer['to_tag']), ('rb', 'pbx'))
        self.assertEqual((play['from_tag'], play['file']), ('pbx', b2b.RINGBACK))
        reinv = [m for meth, side, m in fake.sent if meth == 'INVITE' and side == 'A']
        self.assertEqual(len(reinv), 1)
        self.assertIn('m=audio 40002', reinv[0].body)                # rtpengine's ringback port
        await c.b_sdp('v=0\r\nm=audio 5 RTP/AVP 0\r\n')
        reinv = [m for meth, side, m in fake.sent if meth == 'INVITE' and side == 'A']
        self.assertIn('m=audio 5 ', reinv[1].body)
        self.assertEqual(self.ng[-1][0], 'delete')
        self.assertIsNone(c.rb)
        self.assertEqual(fake.stats['ringbacks'], 1)

    async def test_carrier_media_waits_for_the_ringback_reinvite(self):
        fake = FakeB2B()
        fake.gate = asyncio.Event()                  # the PBX has not answered the ringback re-INVITE yet
        c = self.call(fake)
        await c.redial('CarrierA')
        await self.settle()
        t = asyncio.ensure_future(c.b_sdp('v=0\r\nm=audio 5 RTP/AVP 0\r\n'))
        await self.settle()
        self.assertEqual(len([1 for meth, side, _ in fake.sent if meth == 'INVITE' and side == 'A']), 1)
        fake.gate.set()
        await t
        bodies = [m.body for meth, side, m in fake.sent if meth == 'INVITE' and side == 'A']
        self.assertEqual(len(bodies), 2)
        self.assertIn('m=audio 5 ', bodies[1])
        self.assertEqual(self.ng[-1][0], 'delete')

    async def test_no_ringback_when_the_new_leg_has_media_first_or_pbx_refuses(self):
        fake = FakeB2B()
        c = self.call(fake)
        async with c.a_lock:                          # ringback cannot start yet
            await c.redial('CarrierA')
            c.redialing = False                       # the new leg's SDP won the race
        await self.settle()
        self.assertEqual(self.ng, [])
        fake = FakeB2B(reinvite_code=488)
        c = self.call(fake)
        await c.redial('CarrierA')
        await self.settle()
        self.assertEqual([n for n, _ in self.ng], ['offer', 'delete'])
        self.assertIsNone(c.rb)

    async def test_ringback_off_without_rtpengine_or_before_answer(self):
        fake = FakeB2B()
        c = self.call(fake, answered=False)
        await c.redial('CarrierA')
        await self.settle()
        b2b.RTPENGINE = ''
        c2 = self.call(fake)
        await c2.redial('CarrierA')
        await self.settle()
        self.assertEqual(self.ng, [])


class Cleanup(unittest.IsolatedAsyncioTestCase):
    async def test_cancelled_call_is_forgotten(self):
        class T:
            def sendto(self, data, dest):
                pass
        ua = b2b.B2BUA()
        ua.transport, forgotten = T(), []
        ua._forget = forgotten.append
        src = ('127.0.0.1', 5060)
        await ua.request(b2b.Msg.parse(B2BUA.INV.encode()), src)
        cancel = b2b.Msg.parse(B2BUA.INV.replace('INVITE', 'CANCEL').encode())
        await ua.request(cancel, src)
        self.assertEqual(forgotten, [ua.by_a['a1']])
        for leg, msg, dest, fut in ua.tx.values():
            fut.set_result(None)                      # stop the retransmit timers


class Media(unittest.TestCase):
    def test_bencode_round_trip(self):
        d = {'command': 'offer', 'replace': ['origin', 'session-connection'], 'repeat-times': 20, 'sdp': 'v=0\r\n'}
        enc = b2b.bencode(d)
        self.assertTrue(enc.startswith(b'd7:command5:offer'))
        self.assertEqual(b2b.bdecode(enc)[0], d)

    def test_ringback_file(self):
        import tempfile, wave
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, 'rb.wav')
            b2b.write_ringback(path)
            with wave.open(path) as w:
                self.assertEqual((w.getnchannels(), w.getframerate(), w.getsampwidth(), w.getnframes()),
                                 (1, 8000, 2, 48000))
                pcm = w.readframes(48000)
            self.assertGreater(max(abs(int.from_bytes(pcm[i:i + 2], 'little', signed=True))
                                   for i in range(0, 32000, 2)), 4000)       # 2 s of tone
            self.assertEqual(set(pcm[32000:]), {0})                          # 4 s of silence
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o644)

    def test_ringback_offer_defaults_to_pcmu(self):
        self.assertIn('RTP/AVP 0 101', b2b.ringback_sdp('v=0\r\nm=audio 5 RTP/AVP 9 0\r\n'))
        self.assertIn('a=rtpmap:8 PCMA/8000', b2b.ringback_sdp('m=audio 5 RTP/AVP 8\r\n'))



class NoLoopbackOnTheWire(unittest.TestCase):
    """The B2BUA listens on 127.0.0.1; neither a PBX nor a carrier may see that."""

    def test_contact_is_the_configured_public_address(self):
        src = open(os.path.join(REPO, 'scripts', 'fas_b2bua.py')).read()
        self.assertIn('CONTACT = os.environ.get("FAS_B2BUA_CONTACT", "") or LISTEN', src)
        self.assertEqual(src.count('f"<sip:fasb2b@{CONTACT}>"'), 2)
        self.assertNotIn('fasb2b@{b.lhost}', src)
        self.assertNotIn('fasb2b@{self.lhost}', src)

    def test_requests_for_that_contact_go_back_to_the_b2bua(self):
        w = extract_route(LCR, 'WITHINDLG')
        self.assertIn('if ($rU == "fasb2b" && uri == myself) {\n\t\t\t$du = FAS_B2BUA_SIP;', w)

    def test_its_requests_to_the_pbx_are_masked(self):
        r = extract_route(LCR, 'RELAY')
        self.assertIn('if ($si == "127.0.0.1" && $sp == FAS_B2BUA_PORT && has_totag() && $dlg_var(fas_hairpin) == "1") {'
                      '\n\t\tappend_hf("TH: dch\\r\\n");', r)


if __name__ == '__main__':
    unittest.main()
