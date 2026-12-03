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

Rules and labels are re-read every minute. Runs as a service (dsip-fas-guard-feed);
the once-a-minute ingest (stirshaken_verification_ingest.py) still records every
fetch in the database.

Environment: STIRSHAKEN_NGINX_LOG, RTPENGINE_NG ("" turns that part off), KAMCMD.
"""
import os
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


def labels_from_rows(text):
    labels = {}
    for line in text.splitlines():
        f = line.split("\t")
        if len(f) == 3 and f[1].isdigit():
            labels.setdefault(f[0].strip(), []).append((f[1], f[2].strip() == "1"))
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

    def query(self, call_id):
        self.n += 1
        cookie = b"fg%d" % self.n
        self.sock.sendto(cookie + b" " + bencode({"command": "query", "call-id": call_id}), self.addr)
        while True:
            data = self.sock.recv(1 << 20)
            c, _, body = data.partition(b" ")
            if c == cookie:
                return bdecode(body)[0]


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
