"""Minimal, deterministic SIP user agent for the harness (stdlib only).

One process binds every peer endpoint of the topology (carriers, PBXs, ...) on
UDP and, where the topology says so, TCP. It is UAS for anything Kamailio sends
to a peer (behaviour chosen per scenario, see UASPolicy) and UAC for whatever
the scenario script originates. Everything a run could vary is fixed:
Call-IDs ("hs-<scenario>-<n>"), tags, branches, CSeqs, SDP origin/ports.
Requests are never retransmitted by the UA (loopback does not lose packets);
Kamailio's own retransmissions are visible in the capture as they happen.
"""
import asyncio
import re
import socket
import time

CRLF = "\r\n"
COMPACT = {"i": "Call-ID", "f": "From", "t": "To", "v": "Via", "m": "Contact", "l": "Content-Length",
           "c": "Content-Type", "k": "Supported", "s": "Subject", "e": "Content-Encoding", "r": "Refer-To",
           "b": "Referred-By", "o": "Event", "u": "Allow-Events", "x": "Session-Expires"}
REASONS = {100: "Trying", 180: "Ringing", 183: "Session Progress", 200: "OK", 202: "Accepted",
           404: "Not Found", 405: "Method Not Allowed", 480: "Temporarily Unavailable", 481: "Call/Transaction Does Not Exist",
           486: "Busy Here", 487: "Request Terminated", 488: "Not Acceptable Here", 500: "Server Internal Error",
           503: "Service Unavailable", 603: "Decline"}


def split_commas(v):
    out, depth, q, cur = [], 0, False, ""
    for ch in v:
        if ch == '"':
            q = not q
        elif not q and ch == "<":
            depth += 1
        elif not q and ch == ">":
            depth -= 1
        if ch == "," and depth == 0 and not q:
            out.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out


def param(v, name):
    m = re.search(r";\s*" + re.escape(name) + r"=([^;>\s,]+)", v, re.I)
    return m.group(1) if m else None


def uri_of(v):
    m = re.search(r"<([^>]+)>", v)
    return m.group(1) if m else v.split(";")[0].strip()


def uri_hostport(uri):
    """sip:user@host:port;params -> (host, port, transport)"""
    m = re.match(r"sips?:(?:[^@]+@)?(\[[^\]]+\]|[^:;>]+)(?::(\d+))?(.*)", uri)
    if not m:
        return None, None, "udp"
    t = param(m.group(3) or "", "transport")
    return m.group(1).strip("[]"), int(m.group(2) or 5060), (t or "udp").lower()


class Msg:
    def __init__(self, first, headers=None, body=""):
        self.first, self.headers, self.body = first, headers or [], body

    @staticmethod
    def parse(text):
        head, _, body = text.partition(CRLF + CRLF)
        lines = head.split(CRLF)
        hdrs = []
        for l in lines[1:]:
            if l[:1] in (" ", "\t") and hdrs:
                hdrs[-1][1] += " " + l.strip()
                continue
            if ":" not in l:
                continue
            k, v = l.split(":", 1)
            k = k.strip()
            hdrs.append([COMPACT.get(k, k) if len(k) == 1 else k, v.strip()])
        return Msg(lines[0], hdrs, body)

    @property
    def is_request(self):
        return not self.first.startswith("SIP/2.0")

    @property
    def method(self):
        return self.first.split(" ", 1)[0] if self.is_request else self.cseq[1]

    @property
    def ruri(self):
        return self.first.split(" ")[1]

    @property
    def code(self):
        return int(self.first.split(" ")[1])

    @property
    def cseq(self):
        n, m = self.get("CSeq").split()
        return int(n), m

    def get(self, name, default=None):
        for k, v in self.headers:
            if k.lower() == name.lower():
                return v
        return default

    def getall(self, name):
        out = []
        for k, v in self.headers:
            if k.lower() == name.lower():
                out.extend(split_commas(v))
        return out

    def remove(self, name):
        self.headers = [h for h in self.headers if h[0].lower() != name.lower()]

    def set(self, name, value):
        for h in self.headers:
            if h[0].lower() == name.lower():
                h[1] = value
                return
        self.headers.append([name, value])

    def tag(self, which):
        return param(self.get(which, ""), "tag")

    def encode(self):
        hdrs = [h for h in self.headers if h[0].lower() != "content-length"]
        hdrs.append(["Content-Length", str(len(self.body.encode()))])
        return (self.first + CRLF + "".join(f"{k}: {v}{CRLF}" for k, v in hdrs) + CRLF + self.body).encode()


def sdp(ip, port, sess, ver=1, direction="sendrecv"):
    return (f"v=0{CRLF}o=harness {sess} {ver} IN IP4 {ip}{CRLF}s=harness{CRLF}c=IN IP4 {ip}{CRLF}t=0 0{CRLF}"
            f"m=audio {port} RTP/AVP 0 8 101{CRLF}a=rtpmap:0 PCMU/8000{CRLF}a=rtpmap:8 PCMA/8000{CRLF}"
            f"a=rtpmap:101 telephone-event/8000{CRLF}a=fmtp:101 0-16{CRLF}a=ptime:20{CRLF}a=maxptime:150{CRLF}"
            f"a={direction}{CRLF}")


# ------------------------------------------------------------------ transport
class Endpoint:
    def __init__(self, ua, ip, port, label, roles, tcp):
        self.ua, self.ip, self.port, self.label, self.roles, self.tcp = ua, ip, port, label, roles, tcp
        self.udp = None
        self.conns = {}   # (ip, port) -> writer

    async def start(self):
        loop = asyncio.get_running_loop()
        ep = self

        class P(asyncio.DatagramProtocol):
            def datagram_received(self, data, addr):
                ep.ua.on_data(ep, data, addr, "udp", None)

        self.udp, _ = await loop.create_datagram_endpoint(P, local_addr=(self.ip, self.port))
        if self.tcp:
            self.server = await asyncio.start_server(self.on_tcp, self.ip, self.port)

    async def on_tcp(self, reader, writer):
        peer = writer.get_extra_info("peername")[:2]
        self.conns[peer] = writer
        await self.read_stream(reader, writer, peer)

    async def read_stream(self, reader, writer, peer):
        buf = b""
        try:
            while True:
                chunk = await reader.read(65536)
                if not chunk:
                    break
                buf += chunk
                while True:
                    i = buf.find(b"\r\n\r\n")
                    if i < 0:
                        break
                    m = re.search(rb"(?im)^(?:content-length|l)\s*:\s*(\d+)", buf[:i])
                    n = int(m.group(1)) if m else 0
                    if len(buf) < i + 4 + n:
                        break
                    data, buf = buf[:i + 4 + n], buf[i + 4 + n:]
                    if data.strip():
                        self.ua.on_data(self, data, peer, "tcp", writer)
        except (ConnectionError, OSError):
            pass
        finally:
            if self.conns.get(peer) is writer:
                del self.conns[peer]

    async def send(self, msg, dest, transport="udp", writer=None):
        data = msg.encode()
        self.ua.trace("tx", self, dest, transport, msg)
        if transport == "tcp":
            if writer is None:
                writer = self.conns.get(tuple(dest))
                if writer is None:
                    for (ip, _p), w in self.conns.items():
                        if ip == dest[0]:
                            writer = w
                            break
            if writer is None:
                reader, writer = await asyncio.open_connection(dest[0], dest[1], local_addr=(self.ip, 0))
                peer = writer.get_extra_info("peername")[:2]
                self.conns[peer] = writer
                asyncio.ensure_future(self.read_stream(reader, writer, peer))
            writer.write(data)
            await writer.drain()
        else:
            self.udp.sendto(data, tuple(dest))


# ------------------------------------------------------------------ dialogs
class Dialog:
    def __init__(self, ua, ep, call_id, local_tag, local_uri, remote_uri, cseq=1, display=None):
        self.ua, self.ep, self.call_id = ua, ep, call_id
        self.display = display
        self.local_tag, self.remote_tag = local_tag, None
        self.local_uri, self.remote_uri = local_uri, remote_uri
        self.remote_target, self.route_set = None, []
        self.cseq, self.remote_cseq = cseq, None
        self.transport, self.writer, self.peer = "udp", None, None
        self.events = asyncio.Queue()
        self.ended = False

    def next_hop(self):
        if self.route_set and ";lr" in self.route_set[0]:
            h, p, t = uri_hostport(uri_of(self.route_set[0]))
        else:
            h, p, t = uri_hostport(self.remote_target)
        return (self.ua.resolve(h), p), t

    def request(self, method, body="", extra=None, cseq=None):
        if cseq is None:
            self.cseq += 1
            cseq = self.cseq
        uri = self.remote_target
        routes = list(self.route_set)
        if routes and ";lr" not in routes[0]:
            uri = uri_of(routes.pop(0))
            routes.append(f"<{self.remote_target}>")
        (dest, transport) = self.next_hop()
        hdrs = [["Via", self.ua.via(self.ep, transport)], ["Max-Forwards", "70"]]
        for r in routes:
            hdrs.append(["Route", r])
        dn = f'"{self.display}" ' if self.display else ""
        hdrs += [["From", f"{dn}<{self.local_uri}>;tag={self.local_tag}"],
                 ["To", f"<{self.remote_uri}>" + (f";tag={self.remote_tag}" if self.remote_tag else "")],
                 ["Call-ID", self.call_id], ["CSeq", f"{cseq} {method}"],
                 ["Contact", self.ua.contact(self.ep, transport)], ["User-Agent", "sip-harness"]]
        for k, v in (extra or []):
            hdrs.append([k, v])
        if body:
            hdrs.append(["Content-Type", "application/sdp"])
        return Msg(f"{method} {uri} SIP/2.0", hdrs, body), dest, transport

    async def send_request(self, method, body="", extra=None, timeout=10, cseq=None):
        msg, dest, transport = self.request(method, body, extra, cseq)
        w = self.writer if transport == "tcp" else None
        txn = self.ua.client_txn(msg, dest, transport, w)
        await self.ep.send(msg, dest, transport, w)
        return await txn.final(timeout)


class ClientTxn:
    def __init__(self, ua, msg):
        self.ua, self.msg = ua, msg
        self.branch = param(msg.get("Via"), "branch")
        self.method = msg.cseq[1]
        self.q = asyncio.Queue()
        self.responses = []
        self.dest, self.transport, self.writer = None, "udp", None

    async def next(self, timeout):
        try:
            return await asyncio.wait_for(self.q.get(), timeout)
        except asyncio.TimeoutError:
            return None

    async def final(self, timeout=10):
        end = time.monotonic() + timeout
        while True:
            r = await self.next(max(0.01, end - time.monotonic()))
            if r is None or r.code >= 200:
                return r


# ------------------------------------------------------------------ UAS policy
class UASPolicy:
    """Per scenario: what each role does with the n-th INVITE of a call.

    behaviours are strings:
      "answer"       100, 180 (+60ms), 200 with SDP (+120ms)
      "answer183"    100, 183 with SDP, 200 with SDP
      "ring"         100, 180, then nothing (wait for CANCEL)
      "noanswer"     no response at all (dead peer)
      "trying"       100, then nothing (never rings; wait for CANCEL)
      "slowanswer"   100, 180, 200 with SDP after 5 s
      "ring183@IP"   100, 183 with SDP whose media IP is IP, then nothing
      "answer183@IP" 100, 183 with SDP from IP, 200 with SDP from IP
      "<code>"       100, then that final code (e.g. "503", "486", "404")
    A list is indexed by attempt number per Call-ID within the role; the last
    entry repeats. A dict maps peer label/ip -> behaviour list, with "*" default.
    """

    def __init__(self):
        self.rules = {}

    def set(self, role, behaviours):
        self.rules[role] = behaviours

    def pick(self, ep, attempt):
        for role in ep.roles:
            r = self.rules.get(role)
            if r is None:
                continue
            if isinstance(r, dict):
                r = r.get(ep.ip, r.get(ep.label, r.get("*", ["answer"])))
            return r[min(attempt, len(r) - 1)]
        r = self.rules.get("*", ["answer"])
        return r[min(attempt, len(r) - 1)]


class IncomingCall:
    def __init__(self, ua, ep, invite, src, transport, writer, tag, behaviour, attempt):
        self.ua, self.ep, self.invite, self.src = ua, ep, invite, src
        self.transport, self.writer = transport, writer
        self.tag, self.behaviour, self.attempt = tag, behaviour, attempt
        self.final_sent = None
        self.cancelled = False
        self.dialog = None
        self.acked = asyncio.Event()

    def response(self, code, body="", to_tag=True):
        inv = self.invite
        hdrs = [[k, v] for k, v in inv.headers if k.lower() in ("via", "record-route", "from", "call-id", "cseq")]
        to = inv.get("To")
        if to_tag and code > 100 and "tag=" not in to:
            to += f";tag={self.tag}"
        hdrs.insert(len([h for h in hdrs if h[0].lower() == "via"]), ["To", to])
        if code < 300 and code > 100:
            hdrs.append(["Contact", self.ua.contact(self.ep, self.transport)])
        hdrs.append(["Server", "sip-harness"])
        if body:
            hdrs.append(["Content-Type", "application/sdp"])
        if code == 100:
            hdrs = [h for h in hdrs if h[0].lower() != "record-route"]
        reason = getattr(self, "reason", None) if code >= 300 else None
        return Msg(f"SIP/2.0 {code} {reason or REASONS.get(code, 'Response')}", hdrs, body)

    async def reply(self, code, body=""):
        r = self.response(code, body)
        if code >= 200:
            self.final_sent = r
        await self.ep.send(r, self.reply_dest(), self.transport, self.writer)
        if code < 300 and code > 100 and self.dialog is None:
            self.make_dialog()

    def reply_dest(self):
        if self.transport == "tcp":
            return self.src
        via = self.invite.getall("Via")[0]
        m = re.match(r"SIP/2.0/\w+\s+([^;:\s]+)(?::(\d+))?", via)
        host, port = m.group(1), int(m.group(2) or 5060)
        rport = param(via, "rport")
        rec = param(via, "received")
        return (rec or self.ua.resolve(host), int(rport) if rport and rport.isdigit() else port)

    def make_dialog(self):
        inv = self.invite
        d = Dialog(self.ua, self.ep, inv.get("Call-ID"), self.tag, uri_of(inv.get("To")), uri_of(inv.get("From")))
        d.remote_tag = inv.tag("From")
        d.remote_target = uri_of(inv.get("Contact", f"<sip:{self.src[0]}:{self.src[1]}>"))
        d.route_set = inv.getall("Record-Route")
        d.remote_cseq = inv.cseq[0]
        d.cseq = 100
        d.transport, d.writer, d.peer = self.transport, self.writer, self.src
        self.dialog = d
        self.ua.dialogs[(d.call_id, d.local_tag)] = d

    async def run(self):
        sess = 2000 + self.attempt
        port = self.ua.rtp_port()
        b = self.behaviour
        media_ip = self.ep.ip
        if "@" in b:
            b, media_ip = b.split("@", 1)
        body = sdp(media_ip, port, sess)
        steps = {"answer": [(100, 0, False), (180, 0.06, False), (200, 0.12, True)],
                 "answer183": [(100, 0, False), (183, 0.06, True), (200, 0.12, True)],
                 "ring": [(100, 0, False), (180, 0.06, False)],
                 "ring183": [(100, 0, False), (183, 0.06, True)],
                 "trying": [(100, 0, False)],
                 "slowanswer": [(100, 0, False), (180, 0.06, False), (200, 5.0, True)],
                 "noanswer": []}.get(b)
        if steps is None:
            # "438" or "400:Multiple Identity headers" (a final reply with that reason phrase)
            if ":" in b:
                b, self.reason = b.split(":", 1)
            steps = [(100, 0, False), (int(b), 0.06, False)]
        for code, delay, with_sdp in steps:
            if delay:
                await asyncio.sleep(delay)
            if self.cancelled or self.final_sent:
                return
            await self.reply(code, body if with_sdp else "")


# ------------------------------------------------------------------ the UA
class UA:
    def __init__(self, topo, kam_ip, trace_cb=None):
        self.topo, self.kam_ip = topo, kam_ip
        self.endpoints, self.by_ip = [], {}
        self.txns, self.dialogs, self.incoming = {}, {}, {}
        self.policy = UASPolicy()
        self.prefix = "hs-x"
        self.counter = 0
        self.attempts = {}
        self.rtp = 0
        self.trace_cb = trace_cb
        self.new_calls = asyncio.Queue()
        self.unsolicited = []
        self.names = {**topo.get("dns", {})}
        for f in topo["kamailio"].get("fqdns", []):
            self.names[f.lower()] = kam_ip

    async def start(self, extra=()):
        seen = set()
        for e in list(self.topo["endpoints"]) + list(extra):
            for port in e.get("ports", [5060]):
                if (e["ip"], port) in seen:
                    continue
                seen.add((e["ip"], port))
                ep = Endpoint(self, e["ip"], port, e["label"], e["roles"], e.get("tcp", False))
                try:
                    await ep.start()
                except OSError as ex:
                    print(f"[ua] cannot bind {e['ip']}:{port}: {ex}", flush=True)
                    continue
                self.endpoints.append(ep)
                self.by_ip.setdefault(e["ip"], ep)

    def ep(self, ip):
        return self.by_ip[ip]

    def resolve(self, host):
        if re.match(r"^[0-9.]+$", host) or ":" in host:
            return host
        h = self.names.get(host.lower())
        return h or socket.gethostbyname(host)

    def new_scenario(self, name):
        self.prefix = f"hs-{name}"
        self.counter = 0
        self.attempts = {}
        self.rtp = 0
        self.policy = UASPolicy()

    def nid(self, kind):
        self.counter += 1
        return f"{self.prefix}-{kind}{self.counter}"

    def rtp_port(self):
        self.rtp += 1
        return 30000 + 2 * self.rtp

    def via(self, ep, transport="udp"):
        return f"SIP/2.0/{transport.upper()} {ep.ip}:{ep.port};branch=z9hG4bK-{self.nid('b')};rport"

    def contact(self, ep, transport="udp"):
        t = ";transport=tcp" if transport == "tcp" else ""
        return f"<sip:harness@{ep.ip}:{ep.port}{t}>"

    def client_txn(self, msg, dest=None, transport="udp", writer=None):
        t = ClientTxn(self, msg)
        t.dest, t.transport, t.writer = dest, transport, writer
        self.txns[(t.branch, t.method)] = t
        return t

    def trace(self, *a):
        if self.trace_cb:
            self.trace_cb(*a)

    # ---------------------------------------------------------------- rx
    def on_data(self, ep, data, src, transport, writer):
        try:
            msg = Msg.parse(data.decode("utf-8", "replace"))
            if not msg.get("Call-ID"):
                return
        except Exception:
            return
        asyncio.ensure_future(self._safe(self.handle(ep, msg, src, transport, writer)))

    async def _safe(self, coro):
        try:
            await coro
        except Exception:
            import traceback
            traceback.print_exc()

    async def handle(self, ep, msg, src, transport, writer):
        if not msg.is_request:
            br = param(msg.getall("Via")[0], "branch") if msg.getall("Via") else None
            t = self.txns.get((br, msg.cseq[1]))
            if t:
                t.responses.append(msg)
                await t.q.put(msg)
                if msg.cseq[1] == "INVITE" and msg.code >= 300:
                    await self.ack_non2xx(ep, t, msg)
            return
        m = msg.method
        cid = msg.get("Call-ID")
        totag = msg.tag("To")
        branch = param(msg.getall("Via")[0], "branch") if msg.getall("Via") else ""
        if m == "ACK":
            inc = self.incoming.get((cid, branch))
            if inc:
                inc.ack_src = src
                inc.acked.set()
            d = self.dialogs.get((cid, totag))
            if d:
                d.ack_src = src
                await d.events.put(msg)
            return
        if m == "CANCEL":
            inc = self.incoming.get((cid, branch))
            await self.reply_to(ep, msg, src, transport, writer, 200 if inc else 481)
            if inc and not inc.final_sent:
                inc.cancelled = True
                await inc.reply(487)
            return
        if totag:
            d = self.dialogs.get((cid, totag))
            if d is None:
                await self.reply_to(ep, msg, src, transport, writer, 481)
                return
            d.remote_cseq = msg.cseq[0]
            if m == "INVITE":
                body = sdp(ep.ip, self.rtp_port(), 3000, 2)
                await self.reply_to(ep, msg, src, transport, writer, 200, body, d)
            else:
                await self.reply_to(ep, msg, src, transport, writer, 200, "", d)
            if m == "BYE":
                d.ended = True
                d.bye_src = src
            await d.events.put(msg)
            return
        if m == "INVITE":
            key = (cid, branch)
            if key in self.incoming:
                inc = self.incoming[key]
                if inc.final_sent:
                    await ep.send(inc.final_sent, inc.reply_dest(), inc.transport, inc.writer)
                return
            role_key = (cid, tuple(ep.roles))
            n = self.attempts.get(role_key, 0)
            self.attempts[role_key] = n + 1
            beh = self.policy.pick(ep, n)
            tag = f"{self.prefix}-uas{n + 1}-{ep.ip.replace('.', '_')}"
            inc = IncomingCall(self, ep, msg, src, transport, writer, tag, beh, n)
            self.incoming[key] = inc
            await self.new_calls.put(inc)
            await inc.run()
            return
        if m == "REGISTER":
            hdr = [["Contact", msg.get("Contact", "")], ["Expires", "3600"]] if msg.get("Contact") else []
            await self.reply_to(ep, msg, src, transport, writer, 200, "", None, hdr)
            return
        # OPTIONS, NOTIFY, INFO, ... out of dialog
        await self.reply_to(ep, msg, src, transport, writer, 200)

    async def reply_to(self, ep, req, src, transport, writer, code, body="", dialog=None, extra=()):
        hdrs = [[k, v] for k, v in req.headers if k.lower() in ("via", "from", "call-id", "cseq")]
        to = req.get("To", "")
        if code > 100 and "tag=" not in to:
            to += f";tag={self.prefix}-ood"
        hdrs.insert(len(req.getall("Via")), ["To", to])
        if dialog is not None and req.method == "INVITE":
            hdrs.append(["Contact", self.contact(ep, transport)])
        hdrs.append(["Server", "sip-harness"])
        hdrs += [list(x) for x in extra]
        if body:
            hdrs.append(["Content-Type", "application/sdp"])
        r = Msg(f"SIP/2.0 {code} {REASONS.get(code, 'Response')}", hdrs, body)
        if transport == "tcp":
            dest = src
        else:
            via = req.getall("Via")[0]
            mm = re.match(r"SIP/2.0/\w+\s+([^;:\s]+)(?::(\d+))?", via)
            rport = param(via, "rport")
            dest = (param(via, "received") or self.resolve(mm.group(1)),
                    int(rport) if rport and rport.isdigit() else int(mm.group(2) or 5060))
        await ep.send(r, dest, transport, writer)

    async def ack_non2xx(self, ep, txn, resp):
        inv = txn.msg
        hdrs = [["Via", inv.getall("Via")[0]], ["Max-Forwards", "70"]]
        for r in inv.getall("Route"):
            hdrs.append(["Route", r])
        hdrs += [["From", inv.get("From")], ["To", resp.get("To")], ["Call-ID", inv.get("Call-ID")],
                 ["CSeq", f"{inv.cseq[0]} ACK"]]
        ack = Msg(f"ACK {inv.ruri} SIP/2.0", hdrs)
        await ep.send(ack, txn.dest, txn.transport, txn.writer)

    # ---------------------------------------------------------------- UAC
    async def invite(self, src_ip, ruri, from_user, to_user=None, headers=(), body=None, dest=None,
                     from_host=None, to_host=None, display="Harness"):
        ep = self.ep(src_ip)
        cid = f"{self.nid('c')}@harness"
        to_user = to_user or re.match(r"sips?:([^@]+)@", ruri).group(1)
        from_uri = f"sip:{from_user}@{from_host or src_ip}"
        to_uri = f"sip:{to_user}@{to_host or uri_hostport(ruri)[0]}"
        # real PBXs and carriers send a display name; an absent one makes the
        # LCR config write From: <null> <sip:...> (see README, known findings)
        d = Dialog(self, ep, cid, self.nid("t"), from_uri, to_uri, cseq=1, display=display)
        d.remote_target = ruri
        call = OutgoingCall(self, d, dest or (self.kam_ip, 5060))
        if body is None:
            body = sdp(src_ip, self.rtp_port(), 1000 + self.counter)
        await call.send_invite(body, headers)
        return call

    async def options(self, src_ip, ruri, dest=None, timeout=4):
        ep = self.ep(src_ip)
        cid = f"{self.nid('o')}@harness"
        d = Dialog(self, ep, cid, self.nid("t"), f"sip:ping@{src_ip}", ruri.split(";")[0])
        d.remote_target = ruri
        msg, _, transport = d.request("OPTIONS", cseq=1)
        dest = dest or (self.kam_ip, 5060)
        txn = self.client_txn(msg, dest)
        await ep.send(msg, dest, "udp")
        return await txn.final(timeout)


class OutgoingCall:
    def __init__(self, ua, dialog, dest):
        self.ua, self.d, self.dest = ua, dialog, dest
        self.invite_msg = None
        self.txn = None
        self.responses = []
        self.final_resp = None

    async def send_invite(self, body, headers=()):
        msg, _, _ = self.d.request("INVITE", body, list(headers), cseq=1)
        self.invite_msg = msg
        self.txn = self.ua.client_txn(msg, self.dest)
        await self.d.ep.send(msg, self.dest, "udp")

    async def wait(self, codes=None, timeout=30):
        """next response (any, or the first whose code is in codes)"""
        end = time.monotonic() + timeout
        while True:
            r = await self.txn.next(max(0.01, end - time.monotonic()))
            if r is None:
                return None
            self.responses.append(r)
            if r.code >= 200:
                self.final_resp = r
                self.on_final(r)
            if codes is None or r.code in codes or r.code >= 200:
                return r

    async def final(self, timeout=60):
        if self.final_resp:
            return self.final_resp
        end = time.monotonic() + timeout
        while self.final_resp is None:
            r = await self.wait(None, max(0.01, end - time.monotonic()))
            if r is None:
                return None
        return self.final_resp

    def on_final(self, r):
        if 200 <= r.code < 300:
            d = self.d
            d.remote_tag = r.tag("To")
            d.remote_target = uri_of(r.get("Contact", f"<{d.remote_target}>"))
            d.route_set = list(reversed(r.getall("Record-Route")))
            self.ua.dialogs[(d.call_id, d.local_tag)] = d

    async def ack(self):
        msg, dest, transport = self.d.request("ACK", cseq=1)
        await self.d.ep.send(msg, dest, transport)

    async def cancel(self):
        inv = self.invite_msg
        hdrs = [["Via", inv.getall("Via")[0]], ["Max-Forwards", "70"], ["From", inv.get("From")],
                ["To", inv.get("To")], ["Call-ID", inv.get("Call-ID")], ["CSeq", f"{inv.cseq[0]} CANCEL"]]
        msg = Msg(f"CANCEL {inv.ruri} SIP/2.0", hdrs)
        txn = self.ua.client_txn(msg, self.dest)
        await self.d.ep.send(msg, self.dest, "udp")
        return await txn.final(5)

    async def reinvite(self, direction="sendonly", timeout=10):
        body = sdp(self.d.ep.ip, self.ua.rtp_port(), 1000, 2, direction)
        msg, dest, transport = self.d.request("INVITE", body)
        txn = self.ua.client_txn(msg, dest, transport)
        await self.d.ep.send(msg, dest, transport)
        r = await txn.final(timeout)
        if r is not None and r.code < 300:
            ack, dest, transport = self.d.request("ACK", cseq=msg.cseq[0])
            await self.d.ep.send(ack, dest, transport)
        return r

    async def bye(self, timeout=10):
        return await self.d.send_request("BYE", timeout=timeout)
