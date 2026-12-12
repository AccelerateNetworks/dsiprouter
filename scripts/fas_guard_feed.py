#!/usr/bin/env python3
"""FAS guard feed: tells Kamailio, as they happen, what route[FAS_GUARD_*] decides on.

1. Cert fetches (when STIRSHAKEN_NGINX_LOG is set): follows the cert host's nginx
   access log. A fetch of a token path (/<10 hex>) by an IP whose dsip_asn_overrides
   label is named by an enabled verifier rule in dsip_lcr_fas_guard (view
   dsip_lcr_fas_guard_labels) is pushed to Kamailio, labels named by their code:
       htable fasf:    token -> ",code,code," of the labels that fetched it so far
       htable fastrig: token -> 1, once a rule's trigger label fetched it
   Every other fetch (scanners, fetchers no rule names) is ignored.

2. Media actually received (when RTPENGINE_NG is set, default 127.0.0.1:7722): twice
   a second, asks rtpengine (ng protocol "query") about each outbound call Kamailio
   has in setup (htable faspend). When a stream's endpoint -- the address rtpengine
   receives the media from, which often appears nowhere in the SDP -- carries a
   media-rule label (view dsip_lcr_fas_guard_mip):
       htable fasrtp:  callid -> "tag|ip|label"

3. Fake ringback (when RTPENGINE_NG is set): for each answered call Kamailio's gate
   puts in htable fastone ("carrier tag|reason|rule id|rule kind"), subscribes to the
   carrier leg's audio (ng "subscribe request/answer", G.711 to a local UDP port) for
   at most TONE_WINDOW_S, and listens for the North American ringback tone (440 + 480
   Hz) versus voice or silence; then unsubscribes and reports to Kamailio:
       htable fastres: callid -> "ringback|ms after answer" | "voice|ms" | "silence|0"
                       | "error|reason"

Rules and labels are re-read every minute. Runs as a service (dsip-fas-guard-feed);
the once-a-minute ingest (stirshaken_verification_ingest.py) still records every
fetch in the database.

Environment: STIRSHAKEN_NGINX_LOG, RTPENGINE_NG ("" turns that part off), KAMCMD.
"""
import os
import ipaddress
import re
import socket
import subprocess
import sys
import threading
import time

NGINX_LOG = os.environ.get("STIRSHAKEN_NGINX_LOG", "")
RTPENGINE_NG = os.environ.get("RTPENGINE_NG", "127.0.0.1:7722")
KAMCMD = os.environ.get("KAMCMD", "kamcmd")
MEDIA_SQL = "SELECT ip_key, label FROM dsip_lcr_fas_guard_mip"
POLL_S = 0.5
TONE_WINDOW_S = float(os.environ.get("FAS_TONE_WINDOW_S", "12"))
RTPENGINE_CONF = "/etc/rtpengine/rtpengine.conf"
LINE_RE = re.compile(r'^(?P<ip>\S+) \S+ \S+ \[[^\]]+\] "GET /(?P<token>[a-f0-9]{10}) [^"]*" (?P<status>\d{3}) ')
LABELS_SQL = ("SELECT o.ip_addr, l.code, l.trig FROM dsip_asn_overrides o "
              "JOIN dsip_lcr_fas_guard_labels l ON l.label = o.override")
RELOAD_S = 60
FORGET_S = 300


def load_labels():
    """IP -> [(label code, is a trigger)] for the labels enabled rules name."""
    out = subprocess.run(["mysql", "-N", "-B", "kamailio", "-e", LABELS_SQL],
                         capture_output=True, text=True, timeout=30)
    if out.returncode:
        raise RuntimeError(out.stderr.strip()[:200])
    return labels_from_rows(out.stdout)


class Labels(dict):
    """IP -> [(label code, is a trigger)]. Keys are exact IPs; dsip_asn_overrides
    rows that are CIDRs match too, exact first, then the longest prefix (the same
    rule the route monitor and the LCR page use)."""

    def __init__(self):
        super().__init__()
        self.cidrs = []

    def get(self, ip, default=None):
        hit = super().get(ip)
        if hit is not None or not self.cidrs:
            return hit if hit is not None else default
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return default
        for net, codes in self.cidrs:
            if addr.version == net.version and addr in net:
                return codes
        return default


def labels_from_rows(text):
    labels = Labels()
    nets = {}
    for line in text.splitlines():
        f = line.split("\t")
        if len(f) == 3 and f[1].isdigit():
            key, code = f[0].strip(), (f[1], f[2].strip() == "1")
            if "/" in key:
                try:
                    net = ipaddress.ip_network(key, strict=False)
                except ValueError:
                    continue
                nets.setdefault(net, []).append(code)
            else:
                labels.setdefault(key, []).append(code)
    labels.cidrs = sorted(nets.items(), key=lambda item: item[0].prefixlen, reverse=True)
    return labels


def parse(line, labels):
    """(token, [(code, trigger)]) for a fetch worth telling Kamailio about, else None."""
    m = LINE_RE.match(line)
    if not m or not m.group("status").startswith(("2", "3")):
        return None
    hit = labels.get(m.group("ip"))
    return (m.group("token"), hit) if hit else None


def push(token, codes, triggered):
    # "s:" keeps an all-digit token or value a string for kamcmd
    cmds = [[KAMCMD, "htable.sets", "fasf", "s:" + token, "s:," + ",".join(sorted(codes)) + ","]]
    if triggered:
        cmds.append([KAMCMD, "htable.sets", "fastrig", "s:" + token, "s:1"])
    for c in cmds:
        r = subprocess.run(c, capture_output=True, text=True, timeout=5)
        if r.returncode or "error" in r.stdout.lower():
            print(f"fas_guard_feed: {' '.join(c[1:3])} {token}: {(r.stdout + r.stderr).strip()[:200]}",
                  file=sys.stderr, flush=True)


def follow(path):
    """Yield lines appended to path from now on; survives rotation and truncation."""
    f, ino = None, None
    while True:
        if f is None:
            try:
                f = open(path, "r", errors="replace")
                ino = os.fstat(f.fileno()).st_ino
                f.seek(0, os.SEEK_END)
            except FileNotFoundError:
                time.sleep(1)
                continue
        line = f.readline()
        if line:
            yield line
            continue
        try:
            st = os.stat(path)
            if st.st_ino != ino or st.st_size < f.tell():
                # rotated or truncated: read what the old file still has, then switch
                for l in f.read().splitlines(True):
                    yield l
                f.close()
                f = open(path, "r", errors="replace")
                ino = os.fstat(f.fileno()).st_ino
                continue
        except FileNotFoundError:
            pass
        time.sleep(0.05)


def mysql_rows(sql):
    out = subprocess.run(["mysql", "-N", "-B", "kamailio", "-e", sql], capture_output=True, text=True, timeout=30)
    if out.returncode:
        raise RuntimeError(out.stderr.strip()[:200])
    return [l.split("\t") for l in out.stdout.splitlines() if l]


# ------------------------------------------------------------------ rtpengine (ng)
def bencode(v):
    if isinstance(v, int):
        return b"i%de" % v
    if isinstance(v, str):
        v = v.encode()
    if isinstance(v, bytes):
        return b"%d:%s" % (len(v), v)
    if isinstance(v, list):
        return b"l" + b"".join(bencode(x) for x in v) + b"e"
    if isinstance(v, dict):
        return b"d" + b"".join(bencode(k) + bencode(v[k]) for k in sorted(v)) + b"e"
    raise TypeError(type(v))


def bdecode(b, i=0):
    """(value, next index); byte strings come back as str."""
    c = b[i:i + 1]
    if c == b"i":
        j = b.index(b"e", i)
        return int(b[i + 1:j]), j + 1
    if c == b"l":
        out, i = [], i + 1
        while b[i:i + 1] != b"e":
            v, i = bdecode(b, i)
            out.append(v)
        return out, i + 1
    if c == b"d":
        out, i = {}, i + 1
        while b[i:i + 1] != b"e":
            k, i = bdecode(b, i)
            out[k], i = bdecode(b, i)
        return out, i + 1
    j = b.index(b":", i)
    n = int(b[i:j])
    return b[j + 1:j + 1 + n].decode(errors="replace"), j + 1 + n


class Ng:
    def __init__(self, addr):
        host, port = addr.rsplit(":", 1)
        self.addr = (host, int(port))
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.settimeout(1.0)
        self.n = 0
        # rtpengine answers a repeated cookie from its cache: unique per client and request
        self.id = os.urandom(4).hex().encode()

    def query_cmd(self, cmd):
        self.n += 1
        cookie = b"fg%s-%d" % (self.id, self.n)
        self.sock.sendto(cookie + b" " + bencode(cmd), self.addr)
        while True:
            data = self.sock.recv(1 << 20)
            c, _, body = data.partition(b" ")
            if c == cookie:
                return bdecode(body)[0]

    def query(self, call_id):
        return self.query_cmd({"command": "query", "call-id": call_id})


def media_label(ip, media):
    """media-rule label of an IPv4 address: exact, then its /24, then its /16."""
    if ip in media:
        return media[ip]
    parts = ip.split(".")
    if len(parts) != 4:
        return None
    return media.get(".".join(parts[:3]) + ".") or media.get(".".join(parts[:2]) + ".")


def labelled_endpoints(resp, media):
    """[(tag, ip, label)] for the streams of a query response whose endpoint is labelled."""
    out = []
    for tag, t in (resp.get("tags") or {}).items():
        for m in t.get("medias") or []:
            for st in m.get("streams") or []:
                ip = (st.get("endpoint") or {}).get("address") or ""
                lab = media_label(ip, media)
                if lab:
                    out.append((tag, ip, lab))
    return out


def pending_calls():
    r = subprocess.run([KAMCMD, "htable.dump", "faspend"], capture_output=True, text=True, timeout=5)
    return re.findall(r"^\s*name:\s*(.+?)\s*$", r.stdout, re.M)


def rtp_loop():
    ng, media, loaded, told = Ng(RTPENGINE_NG), {}, 0.0, {}
    while True:
        now = time.monotonic()
        if now - loaded > RELOAD_S:
            try:
                media = {k: v for k, v in mysql_rows(MEDIA_SQL)}
            except Exception as e:
                print(f"fas_guard_feed: media labels not reloaded: {e}", file=sys.stderr, flush=True)
            loaded = now
            told = {k: t for k, t in told.items() if now - t < FORGET_S}
        if media:
            try:
                calls = pending_calls()
            except Exception as e:
                print(f"fas_guard_feed: faspend: {e}", file=sys.stderr, flush=True)
                calls = []
            for cid in calls:
                try:
                    resp = ng.query(cid)
                except (OSError, ValueError, IndexError):
                    continue
                if not isinstance(resp, dict) or resp.get("result") != "ok":
                    continue
                for tag, ip, lab in labelled_endpoints(resp, media):
                    if (cid, tag, ip) in told:
                        continue
                    told[(cid, tag, ip)] = now
                    r = subprocess.run([KAMCMD, "htable.sets", "fasrtp", "s:" + cid, f"s:{tag}|{ip}|{lab}"],
                                       capture_output=True, text=True, timeout=5)
                    if r.returncode or "error" in r.stdout.lower():
                        print(f"fas_guard_feed: fasrtp {cid}: {(r.stdout + r.stderr).strip()[:200]}",
                              file=sys.stderr, flush=True)
        time.sleep(POLL_S)


# ------------------------------------------------------------------ fake ringback
def _ulaw_table():
    t = []
    for b in range(256):
        u = ~b & 0xFF
        sign, exp, man = u & 0x80, (u >> 4) & 7, u & 0x0F
        v = ((man << 3) + 0x84) << exp
        v -= 0x84
        t.append(-v if sign else v)
    return t


def _alaw_table():
    t = []
    for b in range(256):
        a = b ^ 0x55
        sign, exp, man = a & 0x80, (a >> 4) & 7, a & 0x0F
        v = (man << 4) + 8 if exp == 0 else ((man << 4) + 0x108) << (exp - 1)
        t.append(v if sign else -v)
    return t


ULAW, ALAW = _ulaw_table(), _alaw_table()


def goertzel(x, f, rate=8000):
    """power of frequency f in samples x"""
    import math
    w = 2 * math.pi * f / rate
    c = 2 * math.cos(w)
    s1 = s2 = 0.0
    for v in x:
        s0 = v + c * s1 - s2
        s2, s1 = s1, s0
    return s1 * s1 + s2 * s2 - c * s1 * s2


class ToneDetector:
    """50 ms blocks of 8 kHz audio: 'ringback' after RING_S of 440+480 Hz tone (short
    gaps allowed), 'voice' after VOICE_S of non-tone sound, else 'silence'."""
    BLOCK = 400                  # 50 ms
    MIN_RMS = 150.0              # quieter than this is silence (16-bit scale)
    RING_S, VOICE_S, GAP = 1.5, 1.5, 2

    def __init__(self):
        self.buf, self.blocks = [], 0
        self.ring_run = self.gap = 0
        self.voice = 0
        self.result = None

    def feed(self, samples):
        self.buf.extend(samples)
        while self.result is None and len(self.buf) >= self.BLOCK:
            blk, self.buf = self.buf[:self.BLOCK], self.buf[self.BLOCK:]
            self.blocks += 1
            self._block(blk)
        return self.result

    def _block(self, x):
        n = len(x)
        e = sum(v * v for v in x)
        if e / n < self.MIN_RMS ** 2:
            kind = "quiet"
        else:
            p1, p2 = goertzel(x, 440), goertzel(x, 480)
            frac = 2 * (p1 + p2) / (n * e)        # share of the energy in the two tones
            both = min(p1, p2) > 0.15 * max(p1, p2)
            kind = "tone" if frac > 0.7 and both else "sound" if frac < 0.4 else "mixed"
        if kind == "tone":
            self.ring_run += 1 + self.gap
            self.gap = 0
        elif self.ring_run and self.gap < self.GAP:
            self.gap += 1
        else:
            self.ring_run = self.gap = 0
        if kind == "sound":
            self.voice += 1
        if self.ring_run * 0.05 >= self.RING_S:
            self.result = "ringback"
        elif self.voice * 0.05 >= self.VOICE_S:
            self.result = "voice"

    def ms(self):
        return int(self.blocks * 50)


def rtp_payload(pkt):
    """(payload type, payload) of an RTP packet, or None"""
    if len(pkt) < 12 or pkt[0] >> 6 != 2:
        return None
    cc, ext, pt = pkt[0] & 0x0F, pkt[0] & 0x10, pkt[1] & 0x7F
    off = 12 + 4 * cc
    if ext and len(pkt) >= off + 4:
        off += 4 + 4 * int.from_bytes(pkt[off + 2:off + 4], "big")
    if pkt[0] & 0x20 and len(pkt) > off:
        pkt = pkt[:len(pkt) - pkt[-1]]
    return pt, pkt[off:]


def local_media_ip():
    ip = os.environ.get("FAS_TONE_IP", "")
    if ip:
        return ip
    try:
        for line in open(RTPENGINE_CONF):
            m = re.match(r"\s*interface\s*=\s*(?:[^/\s]+/)?(\d+\.\d+\.\d+\.\d+)", line)
            if m:
                return m.group(1)
    except OSError:
        pass
    return "127.0.0.1"


def listen_sdp(ip, port, offer=None):
    """our answer to rtpengine's subscription offer: it only accepts an answer that keeps
    the offered codecs it would send (G.711 and telephone-event/CN as offered), so mirror
    those; None when the offer has no G.711 (re-subscribe asking for PCMU)"""
    keep = [("0", "PCMU/8000"), ("8", "PCMA/8000")]
    if offer:
        maps = dict(re.findall(r"a=rtpmap:(\d+) ([^\r\n]+)", offer))
        m = re.search(r"m=audio \d+ [A-Z/]+ ([\d ]+)", offer)
        pts = m.group(1).split() if m else []
        keep = [(pt, maps.get(pt, {"0": "PCMU/8000", "8": "PCMA/8000"}.get(pt, ""))) for pt in pts]
        keep = [(pt, c) for pt, c in keep if c.split("/")[0].upper() in ("PCMU", "PCMA", "TELEPHONE-EVENT", "CN")]
        if not any(c.split("/")[0].upper() in ("PCMU", "PCMA") for _, c in keep):
            return None
    return ("v=0\r\no=fasguard 1 1 IN IP4 %s\r\ns=fasguard\r\nc=IN IP4 %s\r\nt=0 0\r\n"
            "m=audio %d RTP/AVP %s\r\n%sa=recvonly\r\n"
            % (ip, ip, port, " ".join(pt for pt, _ in keep), "".join(f"a=rtpmap:{pt} {c}\r\n" for pt, c in keep)))


def listen_for_ringback(ng_addr, call_id, tag, window=None, ip=None):
    """subscribe to the carrier leg's audio, listen, unsubscribe; returns 'kind|ms'"""
    window = TONE_WINDOW_S if window is None else window
    ip = ip or local_media_ip()
    ng = Ng(ng_addr)
    rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    rx.bind((ip, 0))
    rx.settimeout(0.5)
    sub = None
    try:
        # Kamailio opens the gate on the 200 before it hands the answer to rtpengine:
        # the carrier's tag can be a moment away (2026-12-03: "no such tag exists")
        for attempt in range(6):
            r = ng.query_cmd({"command": "subscribe request", "call-id": call_id, "from-tag": tag})
            if r.get("result") == "ok" or "tag" not in str(r.get("error-reason", "")):
                break
            time.sleep(0.25)
        if r.get("result") != "ok":
            return "error|subscribe request: " + str(r.get("error-reason", r.get("result")))[:60]
        sub = r.get("to-tag")
        if not sub:
            return "error|subscribe request: no to-tag (" + ",".join(sorted(r))[:50] + ")"
        answer = listen_sdp(ip, rx.getsockname()[1], r.get("sdp", ""))
        if answer is None:
            # no G.711 offered: ask rtpengine to transcode this subscription to PCMU
            ng.query_cmd({"command": "unsubscribe", "call-id": call_id, "to-tag": sub})
            r = ng.query_cmd({"command": "subscribe request", "call-id": call_id, "from-tag": tag,
                              "codec": {"transcode": ["PCMU"]}})
            sub = r.get("to-tag")
            answer = listen_sdp(ip, rx.getsockname()[1], r.get("sdp", "")) if sub else None
            if answer is None:
                return "error|subscribe: no G.711 offered"
        r = ng.query_cmd({"command": "subscribe answer", "call-id": call_id, "to-tag": sub, "sdp": answer})
        if r.get("result") != "ok":
            return "error|subscribe answer: " + str(r.get("error-reason", r.get("result")))[:60]
        det, end = ToneDetector(), time.monotonic() + window
        while time.monotonic() < end:
            try:
                pkt = rx.recv(2048)
            except socket.timeout:
                continue
            got = rtp_payload(pkt)
            if not got or got[0] not in (0, 8):
                continue
            table = ULAW if got[0] == 0 else ALAW
            if det.feed([table[b] for b in got[1]]):
                return f"{det.result}|{det.ms()}"
        return "silence|0" if det.blocks == 0 or det.result is None else f"{det.result}|{det.ms()}"
    except (OSError, ValueError) as e:
        return "error|" + str(e)[:60]
    finally:
        if sub:
            try:
                ng.query_cmd({"command": "unsubscribe", "call-id": call_id, "to-tag": sub})
            except (OSError, ValueError):
                pass
        rx.close()


def tone_session(call_id, tag):
    res = listen_for_ringback(RTPENGINE_NG, call_id, tag)
    r = subprocess.run([KAMCMD, "htable.sets", "fastres", "s:" + call_id, "s:" + res],
                       capture_output=True, text=True, timeout=5)
    print(f"fas_guard_feed: tone {call_id[:12]}: {res}"
          + ("" if r.returncode == 0 else f" (kamcmd: {(r.stdout + r.stderr).strip()[:100]})"), flush=True)


def tone_loop():
    started = {}
    while True:
        now = time.monotonic()
        try:
            r = subprocess.run([KAMCMD, "htable.dump", "fastone"], capture_output=True, text=True, timeout=5)
            for name, value in re.findall(r"name:\s*(.+?)\s*\n\s*value:\s*(.+?)\s*\n", r.stdout):
                if name in started:
                    continue
                started[name] = now
                tag = value.split("|", 1)[0]
                threading.Thread(target=tone_session, args=(name, tag), daemon=True).start()
        except Exception as e:
            print(f"fas_guard_feed: fastone: {e}", file=sys.stderr, flush=True)
        started = {k: t for k, t in started.items() if now - t < FORGET_S}
        time.sleep(POLL_S)


# ------------------------------------------------------------------ cert fetches
def fetch_loop():
    labels, loaded = load_labels(), time.monotonic()
    seen = {}   # token -> (codes, triggered, first seen)
    print(f"fas_guard_feed: following {NGINX_LOG}, {len(labels)} labelled fetcher IPs", flush=True)
    for line in follow(NGINX_LOG):
        now = time.monotonic()
        if now - loaded > RELOAD_S:
            try:
                labels = load_labels()
            except Exception as e:    # keep the last labels; the DB may be restarting
                print(f"fas_guard_feed: labels not reloaded: {e}", file=sys.stderr, flush=True)
            loaded = now
            seen = {t: v for t, v in seen.items() if now - v[2] < FORGET_S}
        hit = parse(line, labels)
        if not hit:
            continue
        token, found = hit
        codes, triggered, first = seen.get(token, (frozenset(), False, now))
        new_codes = codes | {c for c, _ in found}
        new_trig = triggered or any(t for _, t in found)
        if new_codes == codes and new_trig == triggered:
            continue
        seen[token] = (new_codes, new_trig, first)
        push(token, new_codes, new_trig)


def main():
    loops = []
    if RTPENGINE_NG:
        loops.append(threading.Thread(target=rtp_loop, daemon=True, name="rtp"))
        loops.append(threading.Thread(target=tone_loop, daemon=True, name="tone"))
        print(f"fas_guard_feed: polling rtpengine at {RTPENGINE_NG}", flush=True)
    if NGINX_LOG:
        loops.append(threading.Thread(target=fetch_loop, daemon=True, name="fetch"))
    if not loops:
        sys.exit("fas_guard_feed: nothing to do (STIRSHAKEN_NGINX_LOG and RTPENGINE_NG unset)")
    for t in loops:
        t.start()
    while all(t.is_alive() for t in loops):
        time.sleep(1)
    sys.exit("fas_guard_feed: a loop stopped")   # systemd restarts the service


if __name__ == "__main__":
    main()
