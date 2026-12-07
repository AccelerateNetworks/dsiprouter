"""Deterministic stand-ins for everything external the configs talk to
(except SIP peers, which are py/sipua.py). Runs inside the harness namespace.

    stubs.py --topology T.json --out OUTDIR --rtpe-ip IP

  DNS      udp 127.0.0.1:53. A records from the topology (peer hostnames ->
           their synthetic peer IPs); any other name -> the stub IP
           (198.18.255.1) so HTTPS/HEP traffic for any name lands here.
           AAAA/SRV/NAPTR/other -> NOERROR with no answer; PTR -> NXDOMAIN.
  HTTP(S)  stub_ip:443 (TLS, per-SNI cert minted from the lab CA), stub_ip:80,
           127.0.0.1:5000 (TLS; dSIPRouter API notifications).
             GET ...?did=<n>...   LNP dip; reply from ctl/lnp.json (see below)
             GET *.pem|*.crt|*.cer  the lab STI certificate (any x5u URL)
             anything else        200 {"status":"ok"}
           Query parameter values named id/key/token/apikey are redacted in logs.
  rtpengine  ng protocol on udp 127.0.0.1:7722 and [::1]:7722. Logs every
           command with its flags; offer/answer rewrite c=/m= to --rtpe-ip and
           a port derived from (call-id, tag, media index); query returns a
           tags/medias/streams JSON whose endpoints are the addresses each party
           advertised (i.e. clean symmetric RTP).
  HEP      udp stub_ip:9060, logs the first line + Call-ID of each captured message.
  didrep   http 127.0.0.1:5071, stands in for gui/didrep_service.py (no CallerAPI):
           GET /v1/reputation/<tn> -> {"verdict","name","allowlisted","from_cache"}
           from ctl/didrep.json; each request's tn is appended to ctl/didrep_hits.

Per-scenario control (written by the scenario runner before each scenario):
  /run/sipharness/ctl/lnp.json   {"default": {...}, "<did>": {"lrn":..,"ocn":..,
                                  "spid":..,"lata":..,"status":200,"delay_ms":0}}
  /run/sipharness/ctl/didrep.json {"default": {"verdict": "clean", ...}, "<tn>": {"verdict":
                                  "dno", "allowlisted": 0, "name": "", "status": 200, "delay_ms": 0}}
Logs: OUTDIR/stubs/{dns,http,rtpengine,hep}.jsonl, one JSON object per line
with a "ts" field (used to attribute non-SIP events to scenarios by time).
"""
import argparse
import asyncio
import datetime
import hashlib
import json
import os
import re
import ssl
import struct
import sys
import tempfile
import time
from urllib.parse import parse_qsl, urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

CTL = "/run/sipharness/ctl"
PKI = "/var/lib/sipharness/pki"
SECRET_PARAMS = {"id", "key", "apikey", "api_key", "token", "secret", "password"}


class Logs:
    def __init__(self, outdir):
        self.dir = os.path.join(outdir, "stubs")
        os.makedirs(self.dir, exist_ok=True)
        self.files = {}

    def w(self, _stream, **rec):
        f = self.files.get(_stream)
        if f is None:
            f = self.files[_stream] = open(os.path.join(self.dir, _stream + ".jsonl"), "a", buffering=1)
        rec = {"ts": round(time.time(), 6), **rec}
        f.write(json.dumps(rec, sort_keys=True) + "\n")


# --------------------------------------------------------------------- DNS
class DNS(asyncio.DatagramProtocol):
    def __init__(self, names, default_ip, log):
        self.names, self.default_ip, self.log = names, default_ip, log

    def connection_made(self, transport):
        self.t = transport

    def datagram_received(self, data, addr):
        try:
            tid, flags, qd = struct.unpack("!HHH", data[:6])
            i, labels = 12, []
            while data[i]:
                n = data[i]
                labels.append(data[i + 1:i + 1 + n].decode("ascii", "replace"))
                i += n + 1
            qname = ".".join(labels)
            qtype, qclass = struct.unpack("!HH", data[i + 1:i + 5])
            question = data[12:i + 5]
        except Exception:
            return
        name = qname.lower().rstrip(".")
        rcode, answers = 0, b""
        if qtype == 1:
            ip = self.names.get(name, self.default_ip)
            answers = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + bytes(int(x) for x in ip.split("."))
            ancount = 1
        elif qtype == 12:
            rcode, ancount = 3, 0
        else:
            ancount = 0
        self.log.w("dns", q=name, type=qtype, rcode=rcode, a=self.names.get(name, self.default_ip) if qtype == 1 else None)
        hdr = struct.pack("!HHHHHH", tid, 0x8180 | rcode, 1, ancount, 0, 0)
        self.t.sendto(hdr + question + answers, addr)


# --------------------------------------------------------------------- PKI
class CertMint:
    """Mint a leaf cert for any SNI name from the lab CA (cached)."""

    def __init__(self):
        with open(f"{PKI}/ca.key", "rb") as f:
            self.ca_key = serialization.load_pem_private_key(f.read(), None)
        with open(f"{PKI}/ca.pem", "rb") as f:
            self.ca = x509.load_pem_x509_certificate(f.read())
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.tmp = tempfile.mkdtemp(prefix="stubcerts-")
        self.ctx = {}

    def context(self, name):
        name = (name or "harness-stub").lower()
        if name in self.ctx:
            return self.ctx[name]
        import ipaddress
        try:
            san = [x509.IPAddress(ipaddress.ip_address(name))]
        except ValueError:
            san = [x509.DNSName(name)]
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (x509.CertificateBuilder()
                .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
                .issuer_name(self.ca.subject).public_key(self.key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(days=1))
                .not_valid_after(now + datetime.timedelta(days=30))
                .add_extension(x509.SubjectAlternativeName(san), critical=False)
                .sign(self.ca_key, hashes.SHA256()))
        p = os.path.join(self.tmp, hashlib.sha1(name.encode()).hexdigest())
        with open(p + ".pem", "wb") as f:
            f.write(cert.public_bytes(serialization.Encoding.PEM))
        with open(p + ".key", "wb") as f:
            f.write(self.key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        c.load_cert_chain(p + ".pem", p + ".key")
        self.ctx[name] = c
        return c

    def server_context(self, default_name):
        base = self.context(default_name)
        base.sni_callback = lambda sock, name, _ctx: setattr(sock, "context", self.context(name or default_name))
        return base


# --------------------------------------------------------------------- HTTP
def load_ctl(name, default=None):
    try:
        with open(os.path.join(CTL, name)) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


class HTTP:
    def __init__(self, log):
        self.log = log
        with open(f"{PKI}/sti.pem", "rb") as f:
            self.sti = f.read()

    async def handle(self, reader, writer, scheme, listen):
        # HTTP/1.1 keep-alive like a real API server (closing right after the
        # response sends Kamailio's http_async_client into an event loop spin)
        try:
            while await self.one(reader, writer, scheme, listen):
                pass
        finally:
            try:
                writer.close()
            except Exception:
                pass

    async def one(self, reader, writer, scheme, listen):
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 60)
        except Exception:
            return False
        lines = head.decode("latin-1").split("\r\n")
        try:
            method, target, _ = lines[0].split(" ", 2)
        except ValueError:
            return False
        hdrs = {}
        for l in lines[1:]:
            if ":" in l:
                k, v = l.split(":", 1)
                hdrs[k.strip().lower()] = v.strip()
        body = b""
        if hdrs.get("content-length"):
            body = await reader.readexactly(int(hdrs["content-length"]))
        u = urlsplit(target)
        q = parse_qsl(u.query, keep_blank_values=True)
        safe_q = [(k, "<redacted>" if k.lower() in SECRET_PARAMS else v) for k, v in q]
        host = hdrs.get("host", "")
        status, ctype, payload, kind = 200, "application/json", b'{"status":"ok"}', "other"
        qd = dict(q)
        if "did" in qd:
            kind = "lnp"
            lnp = load_ctl("lnp.json", {}) or {}
            did = qd["did"]
            spec = dict(lnp.get("default", {}))
            spec.update(lnp.get(did, {}))
            delay = spec.pop("delay_ms", 0)
            status = spec.pop("status", 200)
            if delay:
                await asyncio.sleep(delay / 1000)
            rec = {"lrn": did, "ocn": "", "spid": "", "lata": ""}
            rec.update(spec)
            for k in ("lrn",):
                rec[k] = rec[k].replace("{did}", did) if isinstance(rec[k], str) else rec[k]
            payload = json.dumps(rec, sort_keys=True).encode() if status < 500 else b""
        elif re.search(r"\.(pem|crt|cer)$", u.path):
            kind, ctype, payload = "x5u", "application/x-pem-file", self.sti
        self.log.w("http", scheme=scheme, listen=listen, method=method, host=host, path=u.path,
                   query=safe_q, kind=kind, status=status, body_len=len(body))
        reason = {200: "OK", 404: "Not Found", 500: "Internal Server Error", 503: "Service Unavailable"}.get(status, "X")
        close = hdrs.get("connection", "").lower() == "close"
        writer.write(f"HTTP/1.1 {status} {reason}\r\nContent-Type: {ctype}\r\nContent-Length: {len(payload)}\r\n"
                     f"Connection: {'close' if close else 'keep-alive'}\r\n\r\n".encode() + payload)
        await writer.drain()
        return not close


# ------------------------------------------------------------ didrep
async def didrep_handle(reader, writer, log):
    try:
        while True:
            try:
                head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 60)
            except Exception:
                return
            line = head.decode("latin-1").split("\r\n")[0]
            path = line.split(" ")[1] if line.count(" ") >= 2 else ""
            m = re.match(r"^/v1/reputation/(\d{11})$", path)
            status, payload = 404, b'{"error":"not found"}'
            if m:
                tn = m.group(1)
                with open(os.path.join(CTL, "didrep_hits"), "a") as f:
                    f.write(tn + "\n")
                spec = load_ctl("didrep.json", {}) or {}
                rec = {"verdict": "clean", "name": "", "allowlisted": 0, "from_cache": 0}
                rec.update(spec.get("default", {}))
                rec.update(spec.get(tn, {}))
                delay = rec.pop("delay_ms", 0)
                status = rec.pop("status", 200)
                if delay:
                    await asyncio.sleep(delay / 1000)
                payload = json.dumps(rec, sort_keys=True).encode()
                log.w("http", scheme="http", listen="didrep:5071", method="GET", host="127.0.0.1",
                      path=path, query=[], kind="didrep", status=status, body_len=0)
            writer.write(f"HTTP/1.1 {status} X\r\nContent-Type: application/json\r\n"
                         f"Content-Length: {len(payload)}\r\nConnection: keep-alive\r\n\r\n".encode() + payload)
            await writer.drain()
    except Exception:
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass


# --------------------------------------------------------------- bencode
def bdecode(b, i=0):
    c = b[i:i + 1]
    if c == b"i":
        j = b.index(b"e", i)
        return int(b[i + 1:j]), j + 1
    if c == b"l":
        i, out = i + 1, []
        while b[i:i + 1] != b"e":
            v, i = bdecode(b, i)
            out.append(v)
        return out, i + 1
    if c == b"d":
        i, out = i + 1, {}
        while b[i:i + 1] != b"e":
            k, i = bdecode(b, i)
            v, i = bdecode(b, i)
            out[k.decode("latin-1") if isinstance(k, bytes) else k] = v
        return out, i + 1
    j = b.index(b":", i)
    n = int(b[i:j])
    return b[j + 1:j + 1 + n], j + 1 + n


def bencode(v):
    if isinstance(v, int):
        return b"i%de" % v
    if isinstance(v, str):
        v = v.encode("latin-1")
    if isinstance(v, bytes):
        return b"%d:%s" % (len(v), v)
    if isinstance(v, list):
        return b"l" + b"".join(bencode(x) for x in v) + b"e"
    if isinstance(v, dict):
        return b"d" + b"".join(bencode(k) + bencode(v[k]) for k in sorted(v)) + b"e"
    raise TypeError(type(v))


def s(v):
    return v.decode("latin-1") if isinstance(v, bytes) else v


def plain(v):
    """bencode value -> JSON-able (bytes to str, recursively)"""
    if isinstance(v, bytes):
        return v.decode("latin-1")
    if isinstance(v, list):
        return [plain(x) for x in v]
    if isinstance(v, dict):
        return {plain(k): plain(x) for k, x in v.items()}
    return v


def sdp_summary(sdp):
    return [l for l in sdp.replace("\r\n", "\n").split("\n")
            if l[:2] in ("c=", "m=") or l.startswith(("a=sendonly", "a=recvonly", "a=inactive", "a=sendrecv",
                                                       "a=rtcp-mux", "a=crypto", "a=ice-", "a=candidate"))]


class RTPE(asyncio.DatagramProtocol):
    def __init__(self, ip, log, calls):
        # one instance per socket (replies must leave from the socket the
        # command came in on); the call state is shared
        self.ip, self.log, self.calls = ip, log, calls

    def connection_made(self, transport):
        self.t = transport

    def port(self, *key):
        h = int(hashlib.sha1("|".join(key).encode()).hexdigest(), 16)
        return 20000 + (h % 5000) * 2

    def rewrite(self, sdp, callid, tag, req):
        addr = s(req.get("media-address") or b"") or self.ip
        proto = s(req.get("transport-protocol") or b"")
        flags = [s(x) for x in req.get("flags", [])]
        replace = [s(x) for x in req.get("replace", [])]
        out, media, idx = [], [], -1
        party = {"c": None, "medias": []}
        for line in sdp.replace("\r\n", "\n").rstrip("\n").split("\n"):
            if line.startswith("c="):
                ip = line.split()[-1]
                if idx < 0:
                    party["c"] = ip
                elif party["medias"]:
                    party["medias"][-1]["c"] = ip
                out.append(f"c=IN IP{'6' if ':' in addr else '4'} {addr}")
                continue
            if line.startswith("m="):
                idx += 1
                parts = line.split()
                party["medias"].append({"type": parts[0][2:], "port": int(parts[1]), "c": None})
                parts[1] = str(self.port(callid, tag, str(idx)))
                if proto:
                    parts[2] = proto
                out.append(" ".join(parts))
                continue
            if line.startswith("o=") and ("origin" in replace or "replace-origin" in flags):
                p = line.split()
                p[-1] = addr
                out.append(" ".join(p))
                continue
            if line.startswith(("a=ice-", "a=candidate")) and s(req.get("ICE") or b"") == "remove":
                continue
            if line.startswith("a=rtcp:"):
                continue
            out.append(line)
        return "\r\n".join(out) + "\r\n", party

    def datagram_received(self, data, addr):
        try:
            cookie, rest = data.split(b" ", 1)
            req, _ = bdecode(rest)
        except Exception:
            return
        cmd = s(req.get("command", b""))
        callid = s(req.get("call-id", b""))
        ftag, ttag = s(req.get("from-tag", b"")), s(req.get("to-tag", b""))
        rec = {"cmd": cmd, "call_id": callid, "from_tag": ftag, "to_tag": ttag}
        opts = {}
        for k, v in req.items():
            if k in ("command", "call-id", "from-tag", "to-tag", "sdp"):
                continue
            v = plain(v)
            if isinstance(v, list):
                opts[k] = sorted(json.dumps(x, sort_keys=True) if not isinstance(x, str) else x for x in v)
            else:
                opts[k] = v
        rec["opts"] = opts
        resp = {"result": "ok"}
        if cmd == "ping":
            resp = {"result": "pong"}
        elif cmd in ("offer", "answer"):
            sdp = s(req.get("sdp", b""))
            tag = ftag if cmd == "offer" else (ttag or ftag)
            new, party = self.rewrite(sdp, callid, tag, req)
            call = self.calls.setdefault(callid, {})
            call[tag] = party
            rec["sdp_in"], rec["sdp_out"] = sdp_summary(sdp), sdp_summary(new)
            resp = {"result": "ok", "sdp": new}
        elif cmd == "query":
            call = self.calls.get(callid)
            if call is None:
                resp = {"result": "error", "error-reason": "Unknown call-id"}
            else:
                tags = {}
                for tag, party in sorted(call.items()):
                    medias = []
                    for i, m in enumerate(party["medias"]):
                        ip = m["c"] or party["c"] or "0.0.0.0"
                        ep = {"family": "IPv6" if ":" in ip else "IPv4", "address": ip, "port": m["port"]}
                        medias.append({"index": i + 1, "type": m["type"], "protocol": "RTP/AVP",
                                       "streams": [{"local port": self.port(callid, tag, str(i)), "endpoint": ep,
                                                    "advertised endpoint": ep, "last packet": 0,
                                                    "stats": {"packets": 0, "bytes": 0, "errors": 0}}]})
                    tags[tag] = {"tag": tag, "created": 0, "medias": medias}
                resp = {"result": "ok", "created": 0, "last signal": 0, "tags": tags,
                        "totals": {"RTP": {"packets": 0, "bytes": 0, "errors": 0},
                                   "RTCP": {"packets": 0, "bytes": 0, "errors": 0}}}
        elif cmd == "delete":
            if ftag and ttag == "" and "to-tag" not in req and callid in self.calls:
                pass
            had = self.calls.pop(callid, None)
            resp = {"result": "ok", "created": 0, "last signal": 0, "tags": {},
                    "totals": {"RTP": {"packets": 0, "bytes": 0, "errors": 0},
                               "RTCP": {"packets": 0, "bytes": 0, "errors": 0}}}
            # a call that had both sides gets RTCP-based quality figures, as rtpengine
            # reports them (MOS x10, jitter ms, loss %, round trip in microseconds)
            if had and len(had) >= 2:
                def mos(v):
                    return {"MOS": v, "round-trip time": 45400, "round-trip time leg": 20000, "jitter": 3,
                            "packet loss": 1, "samples": 12, "reported at": 0}
                resp["SSRC"] = {"1111": {"average MOS": mos(43), "lowest MOS": mos(41), "highest MOS": mos(44)},
                                "2222": {"average MOS": mos(41), "lowest MOS": mos(39), "highest MOS": mos(44)}}
        rec["result"] = resp["result"]
        self.t.sendto(cookie + b" " + bencode(resp), addr)   # reply first, log second
        try:
            self.log.w("rtpengine", **rec)
        except Exception as e:  # noqa: BLE001
            self.log.w("rtpengine", cmd=cmd, call_id=callid, from_tag=ftag, to_tag=ttag, opts={}, result="log-error " + str(e))


# --------------------------------------------------------------------- HEP
class HEP(asyncio.DatagramProtocol):
    def __init__(self, log):
        self.log = log

    def connection_made(self, transport):
        self.t = transport

    def datagram_received(self, data, addr):
        payload = b""
        if data[:4] == b"HEP3":
            i = 6
            while i + 6 <= len(data):
                _vendor, ctype, clen = struct.unpack("!HHH", data[i:i + 6])
                if clen < 6:
                    break
                if ctype == 0x000f:
                    payload = data[i + 6:i + clen]
                i += clen
        text = payload.decode("latin-1", "replace")
        m = re.search(r"^(?:Call-ID|i)\s*:\s*(\S+)", text, re.M | re.I)
        self.log.w("hep", first=text.split("\r\n", 1)[0][:120], call_id=m.group(1) if m else "")


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--topology", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--rtpe-ip", required=True)
    a = ap.parse_args()
    topo = json.load(open(a.topology))
    log = Logs(a.out)
    loop = asyncio.get_running_loop()
    stub = topo["stub_ip"]
    names = dict(topo["dns"])
    hh = topo["kamailio"].get("homer_host")
    if hh and not re.match(r"^[0-9.]+$", hh):
        names[hh.lower()] = stub

    await loop.create_datagram_endpoint(lambda: DNS(names, stub, log), local_addr=("127.0.0.1", 53))
    calls = {}
    await loop.create_datagram_endpoint(lambda: RTPE(a.rtpe_ip, log, calls), local_addr=("127.0.0.1", 7722))
    try:
        await loop.create_datagram_endpoint(lambda: RTPE(a.rtpe_ip, log, calls), local_addr=("::1", 7722))
    except OSError:
        pass
    await loop.create_datagram_endpoint(lambda: HEP(log), local_addr=(stub, 9060))
    if hh == "127.0.0.1":
        await loop.create_datagram_endpoint(lambda: HEP(log), local_addr=("127.0.0.1", 9060))

    mint = CertMint()
    http = HTTP(log)
    servers = [
        await asyncio.start_server(lambda r, w: http.handle(r, w, "https", "stub:443"), stub, 443,
                                   ssl=mint.server_context("harness-stub")),
        await asyncio.start_server(lambda r, w: http.handle(r, w, "http", "stub:80"), stub, 80),
        await asyncio.start_server(lambda r, w: http.handle(r, w, "https", "api:5000"), "127.0.0.1", 5000,
                                   ssl=mint.server_context("127.0.0.1")),
        await asyncio.start_server(lambda r, w: didrep_handle(r, w, log), "127.0.0.1", 5071),
    ]
    print("stubs ready", flush=True)
    await asyncio.gather(*(srv.serve_forever() for srv in servers))


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        sys.exit(0)
