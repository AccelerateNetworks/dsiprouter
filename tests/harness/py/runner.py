"""Scenario runner: binds the stub peers (py/sipua.py), runs scenarios in a
fixed order, snapshots the lab DB after each one.

    runner.py --topology T.json --cfg kamailio.cfg --env local.env --out OUTDIR [--only REGEX]

Writes OUTDIR/scenarios.json (name, window, checks, notes) and
OUTDIR/db/<scenario>.json (rows added/changed/removed in the tables the config
writes to). Must run inside the harness namespace.
"""
import argparse
import asyncio
import base64
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sipua  # noqa: E402

CTL = "/run/sipharness/ctl"
SOCK = "/run/sipharness/mysqld/mysqld.sock"
HERE = os.path.dirname(os.path.abspath(__file__))
ALWAYS_WATCH = ["acc", "missed_calls", "cdrs", "location", "row_changes"]
# in-memory dialog state mirrored to the DB (dialog db_mode): rows come and go
# with timers, not call outcomes - never compared
NEVER_WATCH = {"dialog", "dialog_vars"}


# ------------------------------------------------------------------ DB
def sql(q):
    r = subprocess.run(["mariadb", f"--socket={SOCK}", "-uroot", "-B", "kamailio", "-e", q],
                       capture_output=True, text=True)
    if r.returncode:
        return None
    lines = r.stdout.split("\n")
    if not lines or not lines[0]:
        return []
    cols = lines[0].split("\t")
    return [dict(zip(cols, l.split("\t"))) for l in lines[1:] if l]


def watched_tables(cfg_text):
    names = set(ALWAYS_WATCH)
    for m in re.finditer(r"(?i)\b(?:insert\s+(?:ignore\s+)?into|replace\s+into|update|delete\s+(?:\w+\s+)?from)\s+`?([a-z_][a-z0-9_]*)",
                         cfg_text):
        names.add(m.group(1).lower())
    rows = sql("SELECT table_name AS t FROM information_schema.tables WHERE table_schema='kamailio' "
               "AND table_type='BASE TABLE'") or []
    existing = {r["t"].lower() for r in rows}
    return sorted(n for n in names if n in existing and n not in NEVER_WATCH)


class DBSnap:
    def __init__(self, tables):
        self.tables = tables
        self.meta = {}
        for t in tables:
            cols = sql(f"SELECT column_name AS c, column_key AS k, extra AS e FROM information_schema.columns "
                       f"WHERE table_schema='kamailio' AND table_name='{t}' ORDER BY ordinal_position") or []
            pk = [c["c"] for c in cols if c["k"] == "PRI"]
            auto = [c["c"] for c in cols if "auto_increment" in c["e"]]
            self.meta[t] = (pk, auto)
        self.state = {t: self.read(t) for t in tables}

    def read(self, t):
        pk, _ = self.meta[t]
        rows = sql(f"SELECT * FROM `{t}`") or []
        out = {}
        for r in rows:
            key = tuple(r[c] for c in pk) if pk else tuple(sorted(r.items()))
            out[key] = r
        return out

    def diff(self):
        changes = []
        for t in self.tables:
            new = self.read(t)
            old = self.state[t]
            _, auto = self.meta[t]
            strip = lambda r: {k: v for k, v in r.items() if k not in auto}
            for k, r in new.items():
                if k not in old:
                    changes.append({"table": t, "op": "+", "row": strip(r)})
                elif old[k] != r:
                    ch = {c: [old[k].get(c), v] for c, v in r.items() if old[k].get(c) != v and c not in auto}
                    changes.append({"table": t, "op": "~", "row": strip(r), "changed": ch})
            for k, r in old.items():
                if k not in new:
                    changes.append({"table": t, "op": "-", "row": strip(r)})
            self.state[t] = new
        return changes


# ------------------------------------------------------------------ STIR/SHAKEN
class Passport:
    def __init__(self):
        from cryptography.hazmat.primitives import serialization
        with open("/var/lib/sipharness/pki/sti.key", "rb") as f:
            self.key = serialization.load_pem_private_key(f.read(), None)

    def identity(self, attest, orig, dest, x5u, origid=None):
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
        b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
        origid = origid or "-".join(("0" * 8, "0" * 4, "4000", "8000", "0" * 11 + "1"))  # fixed, deterministic
        hdr = {"alg": "ES256", "ppt": "shaken", "typ": "passport", "x5u": x5u}
        pl = {"attest": attest, "dest": {"tn": [dest.lstrip("+")]}, "iat": int(time.time()),
              "orig": {"tn": orig.lstrip("+")}, "origid": origid}
        si = b64(json.dumps(hdr, separators=(",", ":")).encode()) + "." + b64(json.dumps(pl, separators=(",", ":")).encode())
        der = self.key.sign(si.encode(), ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der)
        sig = b64(r.to_bytes(32, "big") + s.to_bytes(32, "big"))
        return f"{si}.{sig};info=<{x5u}>;alg=ES256;ppt=shaken"


# ------------------------------------------------------------------ context
class Ctx:
    """What a scenario function gets."""

    def __init__(self, ua, env, topo, name, kam_ip, passport):
        self.ua, self.env, self.topo, self.name, self.kam = ua, env, topo, name, kam_ip
        self.passport = passport
        self.checks, self.notes = [], []

    cfg_text = ""
    out_dir = ""

    def kamlog(self, needle):
        """lines of this run's Kamailio log that contain needle"""
        try:
            with open(os.path.join(self.out_dir, "kamailio.log"), errors="replace") as f:
                return [l for l in f if needle in l]
        except OSError:
            return []

    def cfg_has(self, define):
        """is this #!define active (not commented out) in the config under test?"""
        return re.search(r"^#!define\s+%s\b" % re.escape(define), self.cfg_text, re.M) is not None

    # control of stubs ------------------------------------------------
    def lnp(self, default=None, **per_did):
        spec = {"default": default or {}}
        spec.update(per_did)
        with open(os.path.join(CTL, "lnp.json"), "w") as f:
            json.dump(spec, f)

    def didrep(self, default=None, **per_tn):
        """answers of the stand-in reputation service (py/stubs.py didrep)"""
        spec = {"default": default or {}}
        spec.update(per_tn)
        with open(os.path.join(CTL, "didrep.json"), "w") as f:
            json.dump(spec, f)

    def didrep_hits(self, tn=None):
        try:
            with open(os.path.join(CTL, "didrep_hits")) as f:
                hits = f.read().split()
        except OSError:
            hits = []
        return hits if tn is None else hits.count(tn)

    def exec_reply(self, script, reply, arg="default"):
        d = os.path.join(CTL, "exec", script)
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, arg), "w") as f:
            f.write(reply)

    def uas(self, role, behaviours):
        self.ua.policy.set(role, behaviours)

    def rpc(self, *args):
        r = subprocess.run([os.path.join(HERE, "..", "lib", "kam.sh"), "rpc", *args],
                           capture_output=True, text=True, timeout=10)
        return r.stdout.strip()

    # helpers ----------------------------------------------------------
    def need(self, *keys):
        missing = [k for k in keys if not self.env.get(k)]
        if missing:
            raise Skip("missing in local env: " + ",".join(missing))
        return [self.env[k] for k in keys]

    def uri(self, user, host=None):
        return f"sip:{user}@{host or self.kam}:5060"

    def identity(self, attest, orig, dest, x5u):
        return ("Identity", self.passport.identity(attest, orig, dest, x5u))

    def check(self, ok, what):
        self.checks.append({"ok": bool(ok), "what": what})
        return ok

    def note(self, text):
        self.notes.append(text)

    async def sleep(self, s):
        await asyncio.sleep(s)

    async def next_incoming(self, timeout=15):
        try:
            return await asyncio.wait_for(self.ua.new_calls.get(), timeout)
        except asyncio.TimeoutError:
            return None

    def drain_incoming(self):
        out = []
        while not self.ua.new_calls.empty():
            out.append(self.ua.new_calls.get_nowait())
        return out

    async def call(self, src, to, frm, headers=(), answer_hold=2.25, bye_from="caller", final_timeout=60,
                   reinvite=False, to_user=None):
        """Place a call; if answered: ACK, (re-INVITE), hold, BYE. Returns (call, final)."""
        c = await self.ua.invite(src, self.uri(to), frm, headers=headers, to_user=to_user)
        r = await c.final(final_timeout)
        if r is not None and 200 <= r.code < 300:
            await c.ack()
            if reinvite:
                rr = await c.reinvite("sendonly")
                self.note(f"re-INVITE -> {rr.code if rr else 'timeout'}")
            await asyncio.sleep(answer_hold)
            if bye_from == "caller":
                b = await c.bye()
                self.note(f"BYE(caller) -> {b.code if b else 'timeout'}")
            else:
                answered = [i for i in self.ua.incoming.values()
                            if i.invite.get("Call-ID") == c.d.call_id and i.dialog is not None]
                if answered:
                    b = await answered[-1].dialog.send_request("BYE")
                    self.note(f"BYE(callee) -> {b.code if b else 'timeout'}")
        return c, r


class Skip(Exception):
    pass


def carriers_tried(ua, call_id):
    """[(endpoint label, behaviour, final code sent)] for INVITEs the UA received on this call"""
    out = []
    for inc in ua.incoming.values():
        if inc.invite.get("Call-ID") == call_id:
            out.append((inc.ep.label, inc.behaviour, inc.final_sent.code if inc.final_sent else None))
    return out


def load_env(path):
    env = {}
    if path and os.path.exists(path):
        for line in open(path):
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                env[k.strip()] = v.strip().strip('"')
    return env


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--topology", required=True)
    ap.add_argument("--cfg", required=True)
    ap.add_argument("--env", default="")
    ap.add_argument("--out", required=True)
    ap.add_argument("--scenarios", default=os.path.join(HERE, "..", "scenarios", "scenarios.py"))
    ap.add_argument("--only", default="")
    a = ap.parse_args()

    topo = json.load(open(a.topology))
    env = load_env(a.env)
    kam_ip = topo["kamailio"]["internal_ip"] or topo["kamailio"]["ipv4"][0]
    spec = importlib.util.spec_from_file_location("scenarios", a.scenarios)
    scen = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(scen)

    ua = sipua.UA(topo, kam_ip)
    await ua.start(extra=scen.extra_endpoints(topo))
    os.makedirs(os.path.join(a.out, "db"), exist_ok=True)
    cfg_text = open(a.cfg, errors="replace").read()
    for f in os.listdir(os.path.dirname(os.path.abspath(a.cfg))):
        if f.endswith(".cfg") and f != os.path.basename(a.cfg):
            cfg_text += open(os.path.join(os.path.dirname(os.path.abspath(a.cfg)), f), errors="replace").read()
    Ctx.cfg_text = cfg_text
    Ctx.out_dir = a.out
    tables = watched_tables(cfg_text)
    snap = DBSnap(tables)
    passport = Passport()
    results = []
    print(f"[runner] {len(ua.endpoints)} peer sockets, watching {len(tables)} tables", flush=True)
    await asyncio.sleep(2)  # let start-up chatter (dispatcher pings, DMQ) pass
    for name, fn, meta in scen.SCENARIOS:
        if a.only and not re.search(a.only, name):
            continue
        ua.new_scenario(name)
        shutil.rmtree(os.path.join(CTL, "exec"), ignore_errors=True)
        os.makedirs(os.path.join(CTL, "exec"), exist_ok=True)
        ctx = Ctx(ua, env, topo, name, kam_ip, passport)
        ctx.lnp()
        ctx.didrep()
        try:
            os.remove(os.path.join(CTL, "didrep_hits"))
        except OSError:
            pass
        start = time.time()
        status = "done"
        try:
            await asyncio.wait_for(fn(ctx), meta.get("timeout", 120))
        except Skip as e:
            status = f"skipped: {e}"
        except asyncio.TimeoutError:
            status = "error: scenario timeout"
        except Exception as e:  # noqa: BLE001
            import traceback
            traceback.print_exc()
            status = f"error: {type(e).__name__}: {e}"
        await asyncio.sleep(meta.get("settle", 2.0))
        end = time.time()
        changes = snap.diff()
        with open(os.path.join(a.out, "db", name + ".json"), "w") as f:
            json.dump(changes, f, indent=1, sort_keys=True)
        ok = all(c["ok"] for c in ctx.checks) if ctx.checks else None
        results.append({"name": name, "role": meta.get("role", "both"), "start": start, "end": end,
                        "status": status, "checks": ctx.checks, "notes": ctx.notes,
                        "pass": ok if status == "done" else None, "prefix": ua.prefix})
        print(f"[runner] {name:40s} {status:10s} checks={'PASS' if ok else ('FAIL' if ok is False else '-')} "
              f"{'; '.join(ctx.notes)[:150]}", flush=True)
        with open(os.path.join(a.out, "scenarios.json"), "w") as f:
            json.dump(results, f, indent=1)


if __name__ == "__main__":
    asyncio.run(main())
