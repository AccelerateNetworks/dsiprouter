#!/usr/bin/env python3
"""fas_b2bua: a small signalling-only B2BUA that lets the FAS guard redial an
answered call without the PBX.

Kamailio hairpins a scoped outbound call through it: the PBX's INVITE (A-leg)
arrives here from Kamailio; this process sends its own INVITE (B-leg, Call-ID
"<A Call-ID>-fas<n>") back to Kamailio, which routes it to a carrier as usual
(LCR, signing, the FAS guard, rtpengine -- media never touches this process).
Replies, ACK, BYE, CANCEL and in-dialog requests are relayed between the legs.

Redial: a datagram "redial <A Call-ID> [<carrier to skip>]" on the control port
(Kamailio's guard sends it with send_data()) ends the current B-leg and sends a
new one, with "X-FAS-Redial: <n>" and "X-FAS-Skip-Carrier: <carriers>": every
carrier this call has already been answered by (comma separated), so a later
redial never goes back to an earlier one. The PBX's call stays up: when the new
B-leg's SDP arrives the A-leg is re-INVITEd with it (rtpengine gives every B-leg
its own ports), so the PBX's media follows. If the new B-leg fails, the A-leg is
ended.

Ringback: between the old leg ending and the new leg's SDP the caller would hear
nothing, and some hang up. With FAS_B2BUA_RTPENGINE set, the B2BUA opens a
media session of its own on rtpengine ("<A Call-ID>-rb<n>"), re-INVITEs the PBX
to it and has rtpengine play a ringback tone there until the new leg's SDP
takes over. Any failure on the way just leaves the silence there was before.

Heartbeat: every 5 s it sets Kamailio's htable fasb2b "alive" (15 s expiry) with
FAS_B2BUA_KAMCMD; while that is missing Kamailio routes those calls directly.

Environment: FAS_B2BUA_LISTEN (127.0.0.1:5090), FAS_B2BUA_PEER (Kamailio,
127.0.0.1:5060), FAS_B2BUA_CONTROL (127.0.0.1:5091), FAS_B2BUA_MAX_REDIALS (2),
FAS_B2BUA_KAMCMD (kamcmd; "" = no heartbeat), FAS_B2BUA_CONTACT (host:port put in
our Contact: Kamailio's public address, so the loopback address this process
listens on is never shown to a PBX or a carrier; Kamailio sends requests for
"fasb2b" at that address back here. Default: the listen address),
FAS_B2BUA_RTPENGINE (rtpengine's
ng address, e.g. 127.0.0.1:7722; "" = no ringback), FAS_B2BUA_RINGBACK (the tone
file, written at start if missing; rtpengine must be able to read it).
"""
import asyncio
import os
import random
import re
import shlex
import struct
import sys
import time
import wave

LISTEN = os.environ.get("FAS_B2BUA_LISTEN", "127.0.0.1:5090")
PEER = os.environ.get("FAS_B2BUA_PEER", "127.0.0.1:5060")
CONTROL = os.environ.get("FAS_B2BUA_CONTROL", "127.0.0.1:5091")
MAX_REDIALS = int(os.environ.get("FAS_B2BUA_MAX_REDIALS", "2"))
KAMCMD = os.environ.get("FAS_B2BUA_KAMCMD", "kamcmd")
CONTACT = os.environ.get("FAS_B2BUA_CONTACT", "") or LISTEN
RTPENGINE = os.environ.get("FAS_B2BUA_RTPENGINE", "")
RINGBACK = os.environ.get("FAS_B2BUA_RINGBACK", "/var/lib/dsiprouter/fas_ringback.wav")
RINGBACK_REPEATS = 20            # x 6 s: longer than any ring we wait for
T1 = 0.5
CRLF = "\r\n"
# headers that belong to one leg's dialog/transaction and are rebuilt per leg
LEG_HEADERS = {"via", "v", "route", "record-route", "contact", "m", "call-id", "i", "cseq", "from", "f",
               "to", "t", "content-length", "l", "max-forwards", "x-fas-redial", "x-fas-skip-carrier"}


def hostport(s):
    h, p = s.rsplit(":", 1)
    return h, int(p)


def rnd(n=10):
    return "%0*x" % (n, random.getrandbits(4 * n))


# ------------------------------------------------------------------ rtpengine (ng protocol)
def bencode(v):
    if isinstance(v, bool):
        v = int(v)
    if isinstance(v, int):
        return b"i%de" % v
    if isinstance(v, str):
        v = v.encode()
    if isinstance(v, bytes):
        return b"%d:%s" % (len(v), v)
    if isinstance(v, (list, tuple)):
        return b"l" + b"".join(bencode(x) for x in v) + b"e"
    if isinstance(v, dict):
        return b"d" + b"".join(bencode(k) + bencode(x) for k, x in v.items()) + b"e"
    raise TypeError(type(v))


def bdecode(data, i=0):
    """(value, next index); strings come back as str"""
    c = data[i:i + 1]
    if c == b"i":
        j = data.index(b"e", i)
        return int(data[i + 1:j]), j + 1
    if c in (b"l", b"d"):
        out, i = [], i + 1
        while data[i:i + 1] != b"e":
            v, i = bdecode(data, i)
            out.append(v)
        return (out if c == b"l" else dict(zip(out[::2], out[1::2]))), i + 1
    j = data.index(b":", i)
    n = int(data[i:j])
    return data[j + 1:j + 1 + n].decode(errors="replace"), j + 1 + n


class _NgReply(asyncio.DatagramProtocol):
    def __init__(self, cookie, fut):
        self.cookie, self.fut = cookie, fut

    def datagram_received(self, data, addr):
        if data.startswith(self.cookie + b" ") and not self.fut.done():
            self.fut.set_result(data[len(self.cookie) + 1:])

    def error_received(self, exc):
        if not self.fut.done():
            self.fut.set_result(b"")


async def ng(command, timeout=1.0, tries=2, **args):
    """one rtpengine ng command; the reply dict, or {} when rtpengine did not answer"""
    if not RTPENGINE:
        return {}
    loop = asyncio.get_running_loop()
    cookie = rnd(12).encode()
    req = cookie + b" " + bencode({"command": command, **{k.replace("_", "-"): v for k, v in args.items()}})
    fut = loop.create_future()
    try:
        t, _ = await loop.create_datagram_endpoint(lambda: _NgReply(cookie, fut), remote_addr=hostport(RTPENGINE))
    except OSError:
        return {}
    try:
        for _ in range(tries):
            t.sendto(req)
            try:
                data = await asyncio.wait_for(asyncio.shield(fut), timeout)
                res = bdecode(data)[0] if data else {}
                return res if isinstance(res, dict) else {}
            except asyncio.TimeoutError:
                continue
            except (ValueError, IndexError):
                return {}
        return {}
    finally:
        t.close()


def write_ringback(path, cycles=1):
    """the North American ringback tone (440 + 480 Hz, 2 s on, 4 s off) as an 8 kHz mono wav"""
    import math
    rate, frames = 8000, bytearray()
    for _ in range(cycles):
        for n in range(rate * 6):
            v = 0
            if n < rate * 2:
                v = 0.12 * (math.sin(2 * math.pi * 440 * n / rate) + math.sin(2 * math.pi * 480 * n / rate))
                v *= min(1.0, n / 80, (rate * 2 - n) / 80)          # 10 ms fade: no clicks
            frames += struct.pack("<h", int(v * 32767))
    tmp = f"{path}.{os.getpid()}.tmp"
    with wave.open(tmp, "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(rate)
        w.writeframes(bytes(frames))
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


RB_CODECS = {"0": "PCMU/8000", "8": "PCMA/8000"}


def ringback_sdp(like=""):
    """the offer for the ringback session: the codec the PBX is already using when it is G.711"""
    m = re.search(r"^m=audio \d+ \S+ (\d+)", like or "", re.M)
    pt = m.group(1) if m and m.group(1) in RB_CODECS else "0"
    return ("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n"
            f"m=audio 40000 RTP/AVP {pt} 101\r\na=rtpmap:{pt} {RB_CODECS[pt]}\r\n"
            "a=rtpmap:101 telephone-event/8000\r\na=fmtp:101 0-16\r\na=ptime:20\r\na=sendrecv\r\n")


# ------------------------------------------------------------------ messages
class Msg:
    def __init__(self, first, headers, body=""):
        self.first, self.headers, self.body = first, headers, body

    @classmethod
    def parse(cls, data):
        text = data.decode(errors="replace")
        head, _, body = text.partition(CRLF + CRLF)
        lines = head.split(CRLF)
        hdrs = []
        for l in lines[1:]:
            if l[:1] in (" ", "\t") and hdrs:
                hdrs[-1][1] += " " + l.strip()
            elif ":" in l:
                k, v = l.split(":", 1)
                hdrs.append([k.strip(), v.strip()])
        m = cls(lines[0], hdrs, body)
        cl = m.get("Content-Length")
        if cl and cl.isdigit():
            m.body = body[:int(cl)]
        return m

    @property
    def is_request(self):
        return not self.first.startswith("SIP/2.0")

    @property
    def method(self):
        return self.first.split(" ", 1)[0] if self.is_request else self.get("CSeq", "0 X").split()[-1]

    @property
    def ruri(self):
        return self.first.split(" ")[1]

    @property
    def code(self):
        return int(self.first.split(" ")[1])

    @property
    def reason(self):
        return self.first.split(" ", 2)[2] if len(self.first.split(" ", 2)) > 2 else ""

    def get(self, name, default=None):
        names = {name.lower(), {"call-id": "i", "via": "v", "from": "f", "to": "t", "contact": "m",
                                "content-length": "l", "content-type": "c"}.get(name.lower(), "")}
        for k, v in self.headers:
            if k.lower() in names:
                return v
        return default

    def all(self, name):
        return [v for k, v in self.headers if k.lower() == name.lower()]

    @property
    def call_id(self):
        return self.get("Call-ID", "")

    @property
    def cseq(self):
        n, m = self.get("CSeq", "0 X").split()
        return int(n), m

    def encode(self):
        hdrs = [(k, v) for k, v in self.headers if k.lower() not in ("content-length", "l")]
        hdrs.append(("Content-Length", str(len(self.body.encode()))))
        return (self.first + CRLF + "".join(f"{k}: {v}{CRLF}" for k, v in hdrs) + CRLF + self.body).encode()


def tag_of(v):
    m = re.search(r";\s*tag=([^;>\s]+)", v or "")
    return m.group(1) if m else None


def strip_tag(v):
    return re.sub(r";\s*tag=[^;>\s]+", "", v or "").strip()


def uri_of(v):
    m = re.search(r"<([^>]+)>", v or "")
    return m.group(1) if m else (v or "").split(";")[0].strip()


def uri_dest(uri):
    m = re.match(r"sips?:(?:[^@]+@)?([^;:>]+)(?::(\d+))?", uri)
    return (m.group(1), int(m.group(2) or 5060)) if m else None


# ------------------------------------------------------------------ legs
class Leg:
    """one dialog side: A (we are UAS toward Kamailio/PBX) or B (we are UAC toward Kamailio/carrier)"""

    def __init__(self, call, side, call_id, local_tag):
        self.call, self.side, self.call_id, self.local_tag = call, side, call_id, local_tag
        self.remote_tag = None
        self.local_uri = self.remote_uri = None
        # the From/To as the PBX wrote them (display name, URI, params), tags aside:
        # Kamailio's carrier rewrite reuses the display name
        self.local_hdr = self.remote_hdr = None
        self.route = []                 # route set (in sending order)
        self.remote_target = None       # Contact of the far side
        self.local_cseq = random.randint(100, 9000)
        self.invite = None              # B: our INVITE; A: their INVITE
        self.answered = False
        self.ended = False
        self.pending = {}               # our client transactions: branch -> (msg, future, dest)

    def build(self, method, body="", extra=(), cseq=None):
        self.local_cseq = cseq if cseq is not None else self.local_cseq + 1
        b = self.call.b2b
        hdrs = [["Via", f"SIP/2.0/UDP {b.lhost}:{b.lport};branch=z9hG4bK{rnd(12)};rport"],
                ["Max-Forwards", "70"]]
        hdrs += [["Route", r] for r in self.route]
        frm = self.local_hdr or f"<{self.local_uri}>"
        to = self.remote_hdr or f"<{self.remote_uri}>"
        hdrs += [["From", f"{frm};tag={self.local_tag}"],
                 ["To", to + (f";tag={self.remote_tag}" if self.remote_tag else "")],
                 ["Call-ID", self.call_id], ["CSeq", f"{self.local_cseq} {method}"],
                 ["Contact", f"<sip:fasb2b@{CONTACT}>"]]
        hdrs += [list(h) for h in extra]
        if body:
            hdrs.append(["Content-Type", "application/sdp"])
        target = self.remote_target or self.remote_uri
        return Msg(f"{method} {target} SIP/2.0", hdrs, body)


class Call:
    def __init__(self, b2b, a_invite, src):
        self.b2b, self.src = b2b, src
        self.a = Leg(self, "A", a_invite.call_id, rnd())
        self.a.invite = a_invite
        self.a.remote_tag = tag_of(a_invite.get("From"))
        self.a.local_uri = uri_of(a_invite.get("To"))
        self.a.remote_uri = uri_of(a_invite.get("From"))
        self.a.remote_target = uri_of(a_invite.get("Contact"))
        self.a.route = list(a_invite.all("Record-Route"))     # UAS: route set = RR in order
        self.a_final = None
        self.b = None
        self.redials = 0
        self.redialing = False
        self.carrier = ""
        self.tried = []                 # carriers that answered legs we gave up on
        self.a_sdp = ""                 # the SDP the PBX has from us now
        self.a_lock = asyncio.Lock()    # one re-INVITE toward the PBX at a time
        self.rb = None                  # Call-ID of the ringback session on rtpengine
        self.created = time.monotonic()
        self.a_ack = asyncio.Event()

    # ---- B-leg
    async def new_b_leg(self, skip=""):
        n = self.redials + 1
        leg = Leg(self, "B", f"{self.a.call_id}-fas{n}", rnd())
        leg.local_uri = uri_of(self.a.invite.get("From"))
        leg.remote_uri = self.a.invite.ruri
        leg.local_hdr = strip_tag(self.a.invite.get("From"))
        leg.remote_hdr = strip_tag(self.a.invite.get("To"))
        extra = [[k, v] for k, v in self.a.invite.headers if k.lower() not in LEG_HEADERS
                 and k.lower() not in ("content-type", "c", "x-fas-src")]
        # (the PBX's Identity and X-Div-Prov go along: on a forwarded call Kamailio adds
        # a div PASSporT to the original Identity, and strips it on any other call)
        extra.append(["X-FAS-A-Callid", self.a.call_id])
        src = self.a.invite.get("X-FAS-Src")
        if src:
            extra.append(["X-FAS-Src", src])
        if self.redials:
            extra.append(["X-FAS-Redial", str(self.redials)])
        if skip:
            extra.append(["X-FAS-Skip-Carrier", skip])
        inv = leg.build("INVITE", self.a.invite.body, extra)
        inv.headers = [h for h in inv.headers if h[0] != "Route"]
        leg.invite = inv
        self.b = leg
        self.b2b.by_b[leg.call_id] = self
        await self.b2b.send_request(leg, inv, self.b2b.peer, invite=True)
        return leg

    async def redial(self, skip):
        if self.redialing or self.a.ended or self.redials >= MAX_REDIALS:
            return False
        self.redialing = True
        self.redials += 1
        old = self.b
        if old and not old.ended:
            old.ended = True
            if old.answered:
                await self.b2b.send_request(old, old.build("BYE"), self.b2b.peer)
            else:
                await self.b2b.cancel(old)
        for name in (skip, self.carrier):
            name = (name or "").strip()
            if name and "," not in name and name not in self.tried:
                self.tried.append(name)
        skip = ",".join(self.tried)
        self.b2b.log(f"{self.a.call_id[:20]} redial {self.redials} skip={skip or '-'}")
        if RTPENGINE and self.a_answered:
            asyncio.ensure_future(self.ringback())
        await self.new_b_leg(skip)
        return True

    @property
    def a_answered(self):
        return bool(self.a_final and 200 <= self.a_final.code < 300)

    async def reinvite_a(self, body):
        """re-INVITE the PBX (caller holds a_lock); its 2xx, or None"""
        fut = await self.b2b.send_request(self.a, self.a.build("INVITE", body), self.b2b.peer)
        res = await fut
        if res is not None and 200 <= res.code < 300:
            self.a_sdp = body
            return res
        return None

    async def ringback(self):
        """play ringback to the PBX until the redialed leg has media"""
        try:
            async with self.a_lock:
                if not self.redialing or self.a.ended or self.rb:
                    return                              # the new leg's SDP got here first
                rb = f"{self.a.call_id}-rb{self.redials}"
                res = await ng("offer", call_id=rb, from_tag="rb", sdp=ringback_sdp(self.a_sdp),
                               replace=["origin", "session-connection"], ICE="remove",
                               transport_protocol="RTP/AVP")
                if res.get("result") != "ok" or not res.get("sdp"):
                    return
                self.rb = rb
                ans = await self.reinvite_a(res["sdp"])
                if ans is None or not ans.body or self.a.ended:
                    await self.rb_stop()
                    return
                res = await ng("answer", call_id=rb, from_tag="rb", to_tag="pbx", sdp=ans.body,
                               replace=["origin", "session-connection"], ICE="remove")
                if res.get("result") == "ok":
                    res = await ng("play media", call_id=rb, from_tag="pbx", file=RINGBACK,
                                   repeat_times=RINGBACK_REPEATS)
                if res.get("result") != "ok":
                    self.b2b.log(f"{self.a.call_id[:20]} ringback not started: {res.get('error-reason', 'no reply')}")
                else:
                    self.b2b.stats["ringbacks"] += 1
        except Exception as ex:                         # never let the tone cost the call
            self.b2b.log(f"{self.a.call_id[:20]} ringback failed: {ex!r}")

    async def rb_stop(self):
        rb, self.rb = self.rb, None
        if rb:
            await ng("delete", call_id=rb, from_tag="rb")

    async def b_sdp(self, body):
        """the (new) B-leg's SDP for an A-leg that already has an answer: re-INVITE the PBX"""
        if body and self.a_answered and self.redialing:
            self.redialing = False
            async with self.a_lock:                     # after a ringback re-INVITE still in progress
                if not self.a.ended:
                    await self.reinvite_a(body)
            await self.rb_stop()

    async def end_a(self):
        if self.a.ended:
            return
        self.a.ended = True
        if self.a_final and 200 <= self.a_final.code < 300:
            await self.b2b.send_request(self.a, self.a.build("BYE"), self.b2b.peer)
        elif not self.a_final:
            await self.b2b.reply_a(self, 503, "Service Unavailable")


# ------------------------------------------------------------------ the B2BUA
class B2BUA(asyncio.DatagramProtocol):
    def __init__(self):
        self.lhost, self.lport = hostport(LISTEN)
        self.peer = hostport(PEER)
        self.by_a, self.by_b = {}, {}
        self.tx = {}                 # our client transactions: branch -> (leg, msg, dest, future)
        self.transport = None
        self.stats = {"calls": 0, "redials": 0, "ringbacks": 0}

    def log(self, s):
        print("fas_b2bua: " + s, flush=True)

    def connection_made(self, t):
        self.transport = t

    def send(self, msg, dest):
        self.transport.sendto(msg.encode(), dest)

    async def send_request(self, leg, msg, dest, invite=False):
        branch = re.search(r"branch=([^;\s]+)", msg.get("Via")).group(1)
        fut = asyncio.get_running_loop().create_future()
        self.tx[branch] = (leg, msg, dest, fut)
        asyncio.ensure_future(self._retransmit(branch, msg, dest, fut, invite))
        self.send(msg, dest)
        return fut

    async def _retransmit(self, branch, msg, dest, fut, invite):
        t = T1
        for _ in range(7):
            await asyncio.sleep(t)
            if fut.done() or (invite and getattr(fut, "provisional", False)):
                return
            self.send(msg, dest)
            t = min(t * 2, 4)
        if not fut.done():
            fut.set_result(None)
            leg = self.tx.get(branch, (None,))[0]
            self.tx.pop(branch, None)
            if invite and leg is not None:
                await self.b_final(leg, None)

    async def cancel(self, leg):
        inv = leg.invite
        via = inv.get("Via")
        c = Msg(f"CANCEL {inv.ruri} SIP/2.0",
                [["Via", via], ["Max-Forwards", "70"], ["From", inv.get("From")], ["To", inv.get("To")],
                 ["Call-ID", inv.call_id], ["CSeq", f"{inv.cseq[0]} CANCEL"]])
        self.send(c, self.peer)

    async def reply_a(self, call, code, reason, body="", req=None):
        req = req or call.a.invite
        hdrs = [["Via", v] for v in req.all("Via") or req.all("v")]
        hdrs += [["Record-Route", r] for r in req.all("Record-Route")]
        to = req.get("To")
        if not tag_of(to) and code > 100:
            to += f";tag={call.a.local_tag}"
        hdrs += [["From", req.get("From")], ["To", to], ["Call-ID", req.call_id], ["CSeq", req.get("CSeq")]]
        if code >= 180 or code == 101:
            hdrs.append(["Contact", f"<sip:fasb2b@{CONTACT}>"])
        if body:
            hdrs.append(["Content-Type", "application/sdp"])
        r = Msg(f"SIP/2.0 {code} {reason}", hdrs, body)
        self.send(r, call.src)
        if req is call.a.invite and code >= 200:
            call.a_final = r
            call.a_sdp = body
            if code < 300:
                asyncio.ensure_future(self._retransmit_200(call, r))
        return r

    async def _retransmit_200(self, call, r):
        t = T1
        for _ in range(7):
            try:
                await asyncio.wait_for(call.a_ack.wait(), t)
                return
            except asyncio.TimeoutError:
                self.send(r, call.src)
                t = min(t * 2, 4)

    def datagram_received(self, data, addr):
        try:
            msg = Msg.parse(data)
        except Exception:
            return
        asyncio.ensure_future(self.handle(msg, addr))

    async def handle(self, msg, src):
        if msg.is_request:
            await self.request(msg, src)
        else:
            await self.response(msg)

    # ---- requests from Kamailio (either leg)
    async def request(self, msg, src):
        m, cid = msg.method, msg.call_id
        call, side = (self.by_a.get(cid), "A") if cid in self.by_a else (self.by_b.get(cid), "B")
        if m == "INVITE" and not tag_of(msg.get("To")):
            if cid in self.by_a:
                return                                   # retransmission
            call = Call(self, msg, src)
            self.by_a[cid] = call
            self.stats["calls"] += 1
            await self.reply_a(call, 100, "Trying", req=msg)
            await call.new_b_leg()
            return
        if call is None:
            self.send(self._resp(msg, 481, "Call/Transaction Does Not Exist"), src)
            return
        if m == "ACK":
            if side == "A":
                call.a_ack.set()
            return
        if m == "CANCEL" and side == "A":
            self.send(self._resp(msg, 200, "OK"), src)
            if call.b and not call.b.answered:
                call.b.ended = True
                await self.cancel(call.b)
            if not call.a_final:
                await self.reply_a(call, 487, "Request Terminated")
            call.a.ended = True
            self._forget(call)                       # or a cancelled call stays in by_a for good
            return
        if m == "BYE":
            self.send(self._resp(msg, 200, "OK"), src)
            if side == "A":
                call.a.ended = True
                if call.b and not call.b.ended:
                    call.b.ended = True
                    await self.send_request(call.b, call.b.build("BYE"), self.peer)
                self._forget(call)
            else:
                leg = call.b
                if leg is not None and leg.call_id == cid and not call.redialing:
                    leg.ended = True
                    await call.end_a()
                    self._forget(call)
            return
        # in-dialog request (re-INVITE, UPDATE, INFO, ...): relay to the other leg
        other = call.b if side == "A" else call.a
        if other is None or other.ended:
            self.send(self._resp(msg, 481, "Call/Transaction Does Not Exist"), src)
            return
        fwd = other.build(m, msg.body, [[k, v] for k, v in msg.headers if k.lower() not in LEG_HEADERS
                                         and k.lower() not in ("content-type", "c")])
        fut = await self.send_request(other, fwd, self.peer, invite=(m == "INVITE"))
        res = await fut
        code, reason, body = (res.code, res.reason, res.body) if res else (408, "Request Timeout", "")
        self.send(self._resp(msg, code, reason, body, local_tag=(call.a.local_tag if side == "A" else None)), src)

    def _resp(self, req, code, reason, body="", local_tag=None):
        hdrs = [["Via", v] for v in req.all("Via") or req.all("v")]
        to = req.get("To")
        if local_tag and not tag_of(to):
            to += f";tag={local_tag}"
        hdrs += [["From", req.get("From")], ["To", to], ["Call-ID", req.call_id], ["CSeq", req.get("CSeq")]]
        if body:
            hdrs.append(["Content-Type", "application/sdp"])
        return Msg(f"SIP/2.0 {code} {reason}", hdrs, body)

    def _forget(self, call):
        asyncio.ensure_future(call.rb_stop())

        async def later():
            await asyncio.sleep(32)
            self.by_a.pop(call.a.call_id, None)
            for k in [k for k, v in self.by_b.items() if v is call]:
                self.by_b.pop(k, None)
        asyncio.ensure_future(later())

    # ---- responses to our requests
    async def response(self, msg):
        m = re.search(r"branch=([^;\s]+)", msg.get("Via", ""))
        if not m or m.group(1) not in self.tx:
            if msg.method == "INVITE" and 200 <= msg.code < 300:
                await self._ack_2xx(msg)             # retransmitted 200: ACK again
            return
        leg, req, dest, fut = self.tx[m.group(1)]
        if msg.code < 200:
            fut.provisional = True
            if leg.side == "B" and req.method == "INVITE":
                await self.b_provisional(leg, msg)
            return
        self.tx.pop(m.group(1), None)
        if not fut.done():
            fut.set_result(msg)
        if leg.side == "B" and req.method == "INVITE" and req is leg.invite:
            await self.b_final(leg, msg)
        elif req.method == "INVITE" and 200 <= msg.code < 300:
            await self._ack_2xx(msg, leg)

    async def _ack_2xx(self, resp, leg=None):
        if leg is None:
            call = self.by_b.get(resp.call_id) or self.by_a.get(resp.call_id)
            if not call:
                return
            leg = call.b if call.b and call.b.call_id == resp.call_id else call.a
        ack = leg.build("ACK", cseq=resp.cseq[0])
        self.send(ack, self.peer)

    async def b_provisional(self, leg, resp):
        call = leg.call
        if leg is not call.b or leg.ended:
            return
        if resp.code > 100 and not call.a_final:
            await self.reply_a(call, resp.code, resp.reason, resp.body)
        await call.b_sdp(resp.body)

    async def b_final(self, leg, resp):
        call = leg.call
        if resp is not None and 200 <= resp.code < 300:
            leg.remote_tag = tag_of(resp.get("To"))
            leg.remote_target = uri_of(resp.get("Contact"))
            leg.route = list(reversed(resp.all("Record-Route")))
            leg.answered = True
            await self._ack_2xx(resp, leg)
            if leg is not call.b or leg.ended:
                await self.send_request(leg, leg.build("BYE"), self.peer)   # a leg we gave up on
                return
            trk = re.search(r"Trk=([^;>\s]+)", resp.get("P-Charge-Info", "") or "")
            call.carrier = trk.group(1) if trk else call.carrier
            if not call.a_final:
                await self.reply_a(call, 200, "OK", resp.body)
            else:
                await call.b_sdp(resp.body)
            return
        if leg is not call.b or leg.ended:
            return
        # B-leg failed (or timed out)
        leg.ended = True
        if call.redialing or (call.a_final and 200 <= call.a_final.code < 300):
            # a redial that did not connect: the PBX's call cannot be completed
            call.redialing = False
            await call.end_a()
            self._forget(call)
        elif not call.a_final:
            code, reason = (resp.code, resp.reason) if resp is not None else (408, "Request Timeout")
            await self.reply_a(call, code, reason)
            self._forget(call)


class Control(asyncio.DatagramProtocol):
    def __init__(self, b2b):
        self.b2b = b2b

    def connection_made(self, t):
        self.t = t

    def datagram_received(self, data, addr):
        parts = data.decode(errors="replace").split()
        if parts[:1] == ["redial"] and len(parts) >= 2:
            call = self.b2b.by_a.get(parts[1]) or self.b2b.by_b.get(parts[1])
            if call:
                self.b2b.stats["redials"] += 1
                asyncio.ensure_future(call.redial(parts[2] if len(parts) > 2 else ""))
                self.t.sendto(b"ok", addr)
                return
            self.t.sendto(b"unknown call", addr)
        elif parts[:1] == ["stats"]:
            self.t.sendto(f"calls={self.b2b.stats['calls']} active={len(self.b2b.by_a)} "
                          f"redials={self.b2b.stats['redials']} ringbacks={self.b2b.stats['ringbacks']}".encode(),
                          addr)


async def heartbeat(b2b):
    """tell Kamailio we are up (htable fasb2b "alive", 15 s expiry there)"""
    if not KAMCMD:
        return
    cmd = shlex.split(KAMCMD) + ["htable.sets", "fasb2b", "alive", "s:1"]
    warned = False
    while True:
        try:
            p = await asyncio.create_subprocess_exec(*cmd, stdout=asyncio.subprocess.PIPE,
                                                     stderr=asyncio.subprocess.STDOUT)
            out, _ = await asyncio.wait_for(p.communicate(), 4)
            failed = p.returncode != 0 or b"error" in out.lower()
        except (OSError, asyncio.TimeoutError):
            failed, out = True, b"timeout"
        if failed and not warned:
            b2b.log("heartbeat failed: " + out.decode(errors="replace").strip()[:100])
        warned = failed
        await asyncio.sleep(5)


async def main():
    loop = asyncio.get_running_loop()
    b2b = B2BUA()
    await loop.create_datagram_endpoint(lambda: b2b, local_addr=hostport(LISTEN))
    await loop.create_datagram_endpoint(lambda: Control(b2b), local_addr=hostport(CONTROL))
    b2b.log(f"listening {LISTEN}, peer {PEER}, control {CONTROL}, ringback {RTPENGINE or 'off'}")
    if RTPENGINE and not os.path.exists(RINGBACK):
        try:
            write_ringback(RINGBACK)
        except OSError as ex:
            b2b.log(f"cannot write {RINGBACK}: {ex}")
    await heartbeat(b2b)
    while True:
        await asyncio.sleep(3600)


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        sys.exit(0)
