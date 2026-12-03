# Run on a host with python3 >= 3.9: python3 tests/integration/fas_b2bua_drive.py (copies of
# scripts/fas_b2bua.py and this file in /root). Ports 5070 (fake Kamailio), 5090, 5091.
# Drives fas_b2bua.py as Kamailio would: sends the PBX's INVITE (A-leg), answers the
# B2BUA's INVITEs (B-legs) as a carrier, asks for a redial, checks the A-leg re-INVITE;
# then a load test for memory and CPU.
import asyncio, os, re, subprocess, sys, time, random
sys.path.insert(0, "/root")
import fas_b2bua as B

PEER = ("127.0.0.1", 5070)
B2B = ("127.0.0.1", 5090)
CTL = ("127.0.0.1", 5091)


class Fake(asyncio.DatagramProtocol):
    def __init__(self):
        self.q = asyncio.Queue()
        self.carrier_behaviour = {}      # B call-id -> list of steps

    def connection_made(self, t):
        self.t = t

    def datagram_received(self, data, addr):
        self.q.put_nowait((B.Msg.parse(data), addr))

    def send(self, m, dest=B2B):
        self.t.sendto(m.encode(), dest)


def sdp(name, port):
    return f"v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns={name}\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio {port} RTP/AVP 0\r\n"


def a_invite(cid, ftag):
    return B.Msg("INVITE sip:+12065550199@carrier.invalid SIP/2.0", [
        ["Via", f"SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK{B.rnd(10)}"],
        ["Record-Route", "<sip:127.0.0.1:5060;lr>"],
        ["From", f"<sip:+12065550150@pbx.invalid>;tag={ftag}"], ["To", "<sip:+12065550199@carrier.invalid>"],
        ["Call-ID", cid], ["CSeq", "10 INVITE"], ["Contact", "<sip:pbx@127.0.0.1:5060>"],
        ["X-FAS-Src", "pbx-gwgroup-13"], ["P-Asserted-Identity", "<sip:+12065550150@pbx.invalid>"],
        ["Content-Type", "application/sdp"]], sdp("pbx", 30000))


def resp(req, code, reason, totag=None, body="", extra=()):
    hdrs = [["Via", v] for v in req.all("Via")]
    to = req.get("To") + (f";tag={totag}" if totag and not B.tag_of(req.get("To")) else "")
    hdrs += [["From", req.get("From")], ["To", to], ["Call-ID", req.call_id], ["CSeq", req.get("CSeq")]]
    if code >= 180 and req.method == "INVITE":
        hdrs.append(["Contact", f"<sip:carrier@127.0.0.1:5060>"])
    hdrs += [list(e) for e in extra]
    if body:
        hdrs.append(["Content-Type", "application/sdp"])
    return B.Msg(f"SIP/2.0 {code} {reason}", hdrs, body)


STASH = []


async def expect(f, pred, what, timeout=5):
    for i, m in enumerate(STASH):
        if pred(m):
            return STASH.pop(i)
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            m, a = await asyncio.wait_for(f.q.get(), end - time.monotonic())
        except asyncio.TimeoutError:
            break
        if pred(m):
            return m
        STASH.append(m)
    raise AssertionError("timeout waiting for " + what)


async def functional(f):
    ok = []
    cid = "a-" + B.rnd(8)
    f.send(a_invite(cid, "pbxtag"))
    b1 = await expect(f, lambda m: m.is_request and m.method == "INVITE" and m.call_id == cid + "-fas1", "B-leg 1 INVITE")
    ok.append(("B-leg 1 carries PBX identity header and the SDP", b1.get("X-FAS-Src") == "pbx-gwgroup-13" and "s=pbx" in b1.body
               and b1.get("X-FAS-A-Callid") == cid and b1.get("P-Asserted-Identity") is not None))
    f.send(resp(b1, 180, "Ringing", "c1"), B2B)
    await expect(f, lambda m: not m.is_request and m.call_id == cid and m.code == 180, "180 on A")
    f.send(resp(b1, 200, "OK", "c1", sdp("carrier1", 40000), [["P-Charge-Info", "<tel:12065550150>;Trk=BulkVS"]]))
    a200 = await expect(f, lambda m: not m.is_request and m.call_id == cid and m.code == 200, "200 on A")
    ok.append(("A gets carrier 1's SDP", "s=carrier1" in a200.body))
    await expect(f, lambda m: m.is_request and m.method == "ACK" and m.call_id == cid + "-fas1", "ACK of B-leg 1")
    # PBX ACK
    ack = B.Msg("ACK sip:fasb2b@127.0.0.1:5090 SIP/2.0", [["Via", f"SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK{B.rnd(10)}"],
            ["From", a200.get("From")], ["To", a200.get("To")], ["Call-ID", cid], ["CSeq", "10 ACK"]])
    f.send(ack)
    t0 = time.monotonic()
    # redial
    f.send(B.Msg("x", []), CTL) if False else f.t.sendto(f"redial {cid}".encode(), CTL)
    bye1 = await expect(f, lambda m: m.is_request and m.method == "BYE" and m.call_id == cid + "-fas1", "BYE of B-leg 1")
    f.send(resp(bye1, 200, "OK"))
    b2 = await expect(f, lambda m: m.is_request and m.method == "INVITE" and m.call_id == cid + "-fas2", "B-leg 2 INVITE")
    ok.append(("B-leg 2 asks to skip carrier 1", b2.get("X-FAS-Redial") == "1" and b2.get("X-FAS-Skip-Carrier") == "BulkVS"))
    ok.append(("B-leg 2 offers the PBX's SDP again", "s=pbx" in b2.body))
    f.send(resp(b2, 183, "Session Progress", "c2", sdp("carrier2", 41000)))
    reinv = await expect(f, lambda m: m.is_request and m.method == "INVITE" and m.call_id == cid, "re-INVITE on A")
    ok.append(("A re-INVITEd with carrier 2's SDP within 1 s", "s=carrier2" in reinv.body and time.monotonic() - t0 < 1.0
               and B.tag_of(reinv.get("To")) == "pbxtag"))
    f.send(resp(reinv, 200, "OK", body=sdp("pbx", 30000)))
    await expect(f, lambda m: m.is_request and m.method == "ACK" and m.call_id == cid, "ACK of the A re-INVITE")
    f.send(resp(b2, 200, "OK", "c2", sdp("carrier2", 41000)))
    await expect(f, lambda m: m.is_request and m.method == "ACK" and m.call_id == cid + "-fas2", "ACK of B-leg 2")
    # PBX hangs up
    bye = B.Msg("BYE sip:fasb2b@127.0.0.1:5090 SIP/2.0", [["Via", f"SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK{B.rnd(10)}"],
            ["From", "<sip:+12065550150@pbx.invalid>;tag=pbxtag"], ["To", a200.get("To")], ["Call-ID", cid], ["CSeq", "11 BYE"]])
    f.send(bye)
    await expect(f, lambda m: not m.is_request and m.call_id == cid and m.code == 200 and m.method == "BYE", "200 to the PBX's BYE")
    bye2 = await expect(f, lambda m: m.is_request and m.method == "BYE" and m.call_id == cid + "-fas2", "BYE of B-leg 2")
    f.send(resp(bye2, 200, "OK"))
    ok.append(("PBX BYE ends B-leg 2", True))
    for what, good in ok:
        print(("PASS " if good else "FAIL ") + what)
    return all(g for _, g in ok)


async def load(f, n):
    """n concurrent answered calls held up, answered by the fake carrier at once"""
    ans = {}

    async def carrier():
        while True:
            m, a = await f.q.get()
            if m.is_request and m.method == "INVITE" and "-fas" in m.call_id:
                f.send(resp(m, 200, "OK", "c" + B.rnd(4), sdp("c", 40000)))
            elif not m.is_request and m.code == 200 and m.method == "INVITE":
                ans[m.call_id] = m
    task = asyncio.ensure_future(carrier())
    cids = []
    for i in range(n):
        cid = f"load-{i}-{B.rnd(6)}"
        cids.append(cid)
        f.send(a_invite(cid, "t" + str(i)))
        if i % 50 == 49:
            await asyncio.sleep(0.05)
    for _ in range(100):
        if len(ans) >= n:
            break
        await asyncio.sleep(0.1)
    task.cancel()
    return len(ans)


def rss(pid):
    for l in open(f"/proc/{pid}/status"):
        if l.startswith("VmRSS"):
            return int(l.split()[1]) / 1024


def cpu(pid):
    st = open(f"/proc/{pid}/stat").read().split()
    return (int(st[13]) + int(st[14])) / os.sysconf("SC_CLK_TCK")


async def main():
    p = subprocess.Popen([sys.executable, "/root/fas_b2bua.py"], stdout=subprocess.DEVNULL, env=dict(os.environ, FAS_B2BUA_PEER="127.0.0.1:5070"))
    await asyncio.sleep(1.0)
    loop = asyncio.get_running_loop()
    f = Fake()
    await loop.create_datagram_endpoint(lambda: f, local_addr=PEER)
    try:
        print(f"idle RSS {rss(p.pid):.1f} MB")
        good = await functional(f)
        for n in (100, 500):
            c0, t0 = cpu(p.pid), time.monotonic()
            got = await load(f, n)
            print(f"{n} concurrent calls: answered {got}, RSS {rss(p.pid):.1f} MB, "
                  f"CPU {cpu(p.pid) - c0:.2f} s for {n} call setups")
        print("RESULT", "PASS" if good else "FAIL")
    finally:
        p.terminate()


asyncio.run(main())
