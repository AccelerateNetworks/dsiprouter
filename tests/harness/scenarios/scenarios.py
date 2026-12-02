"""SIP regression scenarios. Run in this order, every run, every config.

Numbers: placeholders in the reserved 555-01xx block wherever the scenario
does not depend on a real number. Real numbers (a DID that routes to a PBX,
the Rule 67 protected number, x5u URLs present in dsip_ocn_cert_map) and the
PBX source address come from the root-only local env file
(/root/harness/local/<db>.env, see py/discover.py) and are never in this file.

Carrier addresses below are carriers' public signalling IPs (allowed here).

Each scenario has a "role": lcr (outbound PSTN), sbc (inbound from carriers)
or both. Checks encode TODAY's behaviour of that role's config; on the other
role's config the checks are expected to fail and are reported as such.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "py"))
from runner import carriers_tried, sql  # noqa: E402
import time  # noqa: E402

SINCH_SEA = "206.146.103.11"     # Sinch Seattle (STTLWAWBAC2_1903), tandem-signed traffic
SINCH_LAX = "206.146.97.27"      # Sinch Los Angeles
SINCH_TRUNK = "206.146.103.9"    # Sinch Seattle trunk (also an LCR carrier)
BULKVS = "76.8.29.198"           # BulkVS Dallas
CARRIERX = "104.166.97.190"      # CarrierX Los Angeles
UNKNOWN = "198.51.100.77"        # TEST-NET-2, in no address table

OUT_CLI = "+12065550150"         # placeholder PBX caller ID
OUT_DST = "+1206555{:04d}"       # placeholder PSTN destinations 555-01xx
IN_CLI = "+1425555{:04d}"        # placeholder inbound caller IDs
RULE67_UNASSIGNED = "+12065550199"  # placeholder DID with no rule -> catch-all (Rule 67)


def extra_endpoints(topo):
    have = {e["ip"] for e in topo["endpoints"]}
    out = []
    for ip, role in ((SINCH_SEA, "carrier"), (SINCH_LAX, "carrier"), (SINCH_TRUNK, "carrier"),
                     (BULKVS, "carrier"), (CARRIERX, "carrier"), (UNKNOWN, "unknown")):
        if ip not in have:
            out.append({"ip": ip, "ports": [5060], "roles": [role], "tcp": False, "label": f"{role}:{ip}"})
    return out


def pbx(S):
    return S.need("PBX_IP")[0]


def dst(n):
    return OUT_DST.format(100 + n)


def cli(n):
    return IN_CLI.format(100 + n)


# ------------------------------------------------------------------ outbound (LCR role)
async def o01_answer_bye(S):
    S.uas("carrier", ["answer"])
    c, r = await S.call(pbx(S), dst(1), OUT_CLI, answer_hold=21.5)  # past the 20 s short_call mark
    S.check(r and r.code == 200, "answered 200")
    S.note(f"tried={carriers_tried(S.ua, c.d.call_id)}")


async def o02_first_503_failover(S):
    S.uas("carrier", ["503", "answer"])
    c, r = await S.call(pbx(S), dst(2), OUT_CLI)
    tried = carriers_tried(S.ua, c.d.call_id)
    S.check(r and r.code == 200, "answered 200 after failover")
    S.check(len(tried) >= 2 and tried[0][2] == 503, "first carrier 503, then another carrier")
    S.note(f"tried={tried}")


async def o03_first_noanswer_failover(S):
    S.uas("carrier", ["noanswer", "answer"])
    c, r = await S.call(pbx(S), dst(3), OUT_CLI, final_timeout=90)
    tried = carriers_tried(S.ua, c.d.call_id)
    S.check(r and r.code == 200, "answered 200 after timeout failover")
    S.check(len(tried) >= 2, "a second carrier was tried")
    S.note(f"tried={tried}")


async def o04_cancel_before_answer(S):
    S.uas("carrier", ["ring"])
    c = await S.ua.invite(pbx(S), S.uri(dst(4)), OUT_CLI)
    r = await c.wait({180, 183}, 30)
    S.check(r and r.code in (180, 183), "ringing")
    await S.sleep(0.5)
    cr = await c.cancel()
    f = await c.final(10)
    S.check(cr and cr.code == 200, "CANCEL 200")
    S.check(f and f.code == 487, "INVITE 487")
    S.note(f"cancel={cr.code if cr else None} final={f.code if f else None}")


async def o05_reinvite_callee_bye(S):
    S.uas("carrier", ["answer183"])
    c, r = await S.call(pbx(S), dst(5), OUT_CLI, reinvite=True, bye_from="callee")
    S.check(r and r.code == 200, "answered 200")
    S.check(any(n.startswith("re-INVITE -> 200") for n in S.notes), "re-INVITE 200")
    S.check(any(n.startswith("BYE(callee) -> 200") for n in S.notes), "callee BYE 200")


async def o06_trunk_full_skip(S):
    # probe which carrier the destination goes to first, cap that carrier's
    # trunk at 1 (in memory, via RPC), hold one call on it, then a second call
    # must skip it. The trunk_limit htable is reloaded from the DB afterwards.
    S.uas("carrier", ["answer"])
    c0, r0 = await S.call(pbx(S), dst(6), OUT_CLI, answer_hold=0.5)
    tried = carriers_tried(S.ua, c0.d.call_id)
    if not tried:
        S.check(False, "probe call reached a carrier")
        return
    first_ip = [e.ip for e in S.ua.endpoints if e.label == tried[-1][0]][0]
    S.rpc("htable.sets", "trunk_limit", first_ip, "harness_trunk,1")
    try:
        a = await S.ua.invite(pbx(S), S.uri(dst(7)), OUT_CLI)
        ra = await a.final(60)
        if ra and ra.code == 200:
            await a.ack()
        b, rb = await S.call(pbx(S), dst(8), OUT_CLI, answer_hold=0.5, final_timeout=60)
        tb = carriers_tried(S.ua, b.d.call_id)
        S.check(ra and ra.code == 200, "held call answered")
        S.check(rb is not None and all(t[0] != tried[-1][0] for t in tb), "second call skipped the full trunk")
        S.note(f"full={tried[-1][0]} second={tb} final={rb.code if rb else None}")
        if ra and ra.code == 200:
            await a.bye()
    finally:
        S.rpc("htable.reload", "trunk_limit")


async def o07_all_carriers_fail(S):
    S.uas("carrier", ["503"])
    c, r = await S.call(pbx(S), dst(9), OUT_CLI, final_timeout=90)
    S.check(r is not None and r.code >= 400, "call failed back to PBX")
    S.note(f"final={r.code if r else None} tried={len(carriers_tried(S.ua, c.d.call_id))}")


async def o08_short_number(S):
    c, r = await S.call(pbx(S), "+12065", OUT_CLI, final_timeout=15)
    S.check(r is not None and r.code == 404, "404 for a 4-9 digit number")
    S.note(f"final={r.code if r else None}")


async def o09_unknown_source(S):
    c = await S.ua.invite(UNKNOWN, S.uri(dst(10)), OUT_CLI)
    r = await c.final(8)
    S.check(r is None or r.code in (403, 407), "unknown source refused")
    S.note(f"final={r.code if r else None}")


async def _first_carrier(S, n):
    S.uas("carrier", ["answer"])
    c0, r0 = await S.call(pbx(S), n, OUT_CLI, answer_hold=0.3)
    tried = carriers_tried(S.ua, c0.d.call_id)
    return tried[-1][0] if tried else None


def _gwgroup_of(S, label):
    ip = [e.ip for e in S.ua.endpoints if e.label == label][0]
    rows = sql(f"SELECT l.id FROM dr_gateways g JOIN dr_gw_lists l ON FIND_IN_SET(g.gwid, l.gwlist) "
               f"WHERE g.address LIKE '{ip}%' AND l.description NOT LIKE 'lcr_sync%' ORDER BY l.id LIMIT 1") or []
    return rows[0]["id"] if rows else ""


def _guard(S, gwg, ms):
    # a real dsip_lcr_ring_guard row, through the view (gwgroup -> its gateways) into the htable
    sql(f"INSERT INTO dsip_lcr_ring_guard (gwgroupid, network, timeout_ms, description) "
        f"VALUES ({int(gwg)}, 'ANY', {int(ms)}, 'harness')")
    S.rpc("htable.reload", "ringguard")
    S.note("ringguard: " + " ".join(S.rpc("htable.dump", "ringguard").split())[:160])


def _unguard(S):
    sql("DELETE FROM dsip_lcr_ring_guard WHERE description='harness'")
    S.rpc("htable.reload", "ringguard")


async def o11_ring_guard_advance(S):
    # the first carrier answers 100 Trying and never rings: with a 3 s ring guard
    # on its gwgroup the call must move to the next carrier within seconds, not
    # after the 30 s fr_timer / 66 s fr_inv_timer
    first = await _first_carrier(S, dst(12))
    if not first:
        S.check(False, "probe call reached a carrier")
        return
    gwg = _gwgroup_of(S, first)
    _guard(S, gwg, 3000)
    try:
        S.uas("carrier", {first: ["trying"], "*": ["answer"]})
        t0 = time.monotonic()
        c, r = await S.call(pbx(S), dst(13), OUT_CLI, answer_hold=0.5, final_timeout=40)
        took = time.monotonic() - t0
        tried = carriers_tried(S.ua, c.d.call_id)
        S.check(r is not None and r.code == 200, "answered by the next carrier")
        S.check(len(tried) >= 2 and tried[0][0] == first and tried[-1][0] != first, "first carrier skipped after the guard")
        S.check(took < 12, "advanced within the guard time, not the 30 s timer")
        S.note(f"gwgroup={gwg} tried={tried} took={took:.1f}s")
    finally:
        _unguard(S)


async def o12_ring_guard_rings_in_time(S):
    # the guarded carrier rings at once and answers after 5 s (> the 3 s guard):
    # the 180 disarms the guard, the call stays on that carrier
    first = await _first_carrier(S, dst(14))
    if not first:
        S.check(False, "probe call reached a carrier")
        return
    gwg = _gwgroup_of(S, first)
    _guard(S, gwg, 3000)
    try:
        S.uas("carrier", {first: ["slowanswer"], "*": ["answer"]})
        c, r = await S.call(pbx(S), dst(15), OUT_CLI, answer_hold=0.5, final_timeout=40)
        tried = carriers_tried(S.ua, c.d.call_id)
        S.check(r is not None and r.code == 200, "answered")
        S.check(len(tried) == 1 and tried[0][0] == first, "stayed on the guarded carrier that rang")
        S.note(f"gwgroup={gwg} tried={tried}")
    finally:
        _unguard(S)


async def o13_ring_guard_all_silent_503(S):
    # every carrier answers 100 Trying and never rings, every carrier group is
    # guarded (1 s): each is skipped in turn and the PBX gets 503 (not TM's 408
    # after a minute), so it can try another node
    sql("INSERT INTO dsip_lcr_ring_guard (gwgroupid, network, timeout_ms, description) "
        "SELECT id, 'ANY', 1000, 'harness' FROM dr_gw_lists WHERE description LIKE '%type:8%' "
        "AND description NOT LIKE 'lcr_sync%'")
    S.rpc("htable.reload", "ringguard")
    try:
        S.uas("carrier", ["trying"])
        t0 = time.monotonic()
        c = await S.ua.invite(pbx(S), S.uri(dst(16)), OUT_CLI)
        r = await c.final(60)
        took = time.monotonic() - t0
        tried = carriers_tried(S.ua, c.d.call_id)
        S.check(r is not None and r.code == 503, "503 to the PBX")
        S.check(took < 20, "within a few guard periods, not the 66 s fr_inv_timer")
        S.note(f"final={r.code if r else None} tried={len(tried)} took={took:.1f}s")
    finally:
        _unguard(S)


async def o10_no_route_503(S):
    # an LCR match pointing at a dr group with no rules (as at startup, before
    # drouting has its data): the PBX gets 503 so it can fail over, and the
    # call still gets one acc row (written by the config, not the acc module).
    # Every LRN key length the lookup tries points at the empty group; the
    # tofromprefix htable is reloaded from the DB afterwards.
    n = dst(11)
    keys = ["-" + n[:8], "-" + n[:5], "-" + n[:2]]
    for k in keys:
        # kamcmd types bare numbers as ints; htable.sets takes strings ("s:")
        out = S.rpc("htable.sets", "tofromprefix", "s:" + k, "s:19998")
        if "error" in out.lower():
            S.check(False, f"htable.sets {k}: {out}")
            return
    S.note("lookup: " + S.rpc("htable.get", "tofromprefix", "s:" + keys[0]).replace("\n", " "))
    try:
        c, r = await S.call(pbx(S), n, OUT_CLI, final_timeout=20)
        S.check(r is not None and r.code == 503, "503 for a number with no route")
        S.note(f"final={r.code if r else None}")
    finally:
        S.rpc("htable.reload", "tofromprefix")


# ------------------------------------------------------------------ inbound (SBC role)
async def i01_sinch_did_answer_bye(S):
    did, x5u = S.need("IN_DID", "X5U_OTHER")
    S.uas("pbx", ["answer"])
    c, r = await S.call(SINCH_SEA, did, cli(1), headers=[S.identity("A", cli(1), did, x5u)], bye_from="caller")
    S.check(r and r.code == 200, "answered by PBX")


async def i02_sinch_did_cancel(S):
    did, x5u = S.need("IN_DID", "X5U_OTHER")
    S.uas("pbx", ["ring"])
    c = await S.ua.invite(SINCH_LAX, S.uri(did), cli(2), headers=[S.identity("B", cli(2), did, x5u)])
    r = await c.wait({180, 183}, 30)
    S.check(r and r.code in (180, 183), "ringing")
    await S.sleep(0.5)
    cr = await c.cancel()
    f = await c.final(10)
    S.check(cr and cr.code == 200, "CANCEL 200")
    S.check(f and f.code == 487, "INVITE 487")


async def i03_sinch_did_reinvite_pbx_bye(S):
    did, x5u = S.need("IN_DID", "X5U_OTHER")
    S.uas("pbx", ["answer"])
    c, r = await S.call(SINCH_SEA, did, cli(3), headers=[S.identity("A", cli(3), did, x5u)],
                        reinvite=True, bye_from="callee")
    S.check(r and r.code == 200, "answered by PBX")
    S.check(any(n.startswith("BYE(callee) -> 200") for n in S.notes), "PBX BYE 200")


async def i04_bulkvs_no_identity(S):
    did, = S.need("IN_DID")
    S.uas("pbx", ["answer"])
    c, r = await S.call(BULKVS, did, cli(4))
    S.check(r and r.code == 200, "answered by PBX")


async def i05_carrierx_1nxx(S):
    did, = S.need("IN_DID")
    S.uas("pbx", ["answer"])
    c, r = await S.call(CARRIERX, did.lstrip("+"), cli(5))
    S.check(r and r.code == 200, "1NXX dialed number normalized and answered")


async def i06_rule67_tandem_c_route_advance(S):
    # Sinch, signed C by the tandem (x5u maps to the tandem OCN), to a number with
    # no rule (catch-all Rule 67, hard-forwarded to the protected number):
    # attempts 1 and 2 get 503 Route Advance; attempt 3 passes that gate and
    # meets the Rule 67 Onvoy-mismatch check (LRN dip stub returns nothing).
    x5u, = S.need("X5U_TANDEM")
    S.uas("pbx", ["answer"])
    codes = []
    for i in range(3):
        c = await S.ua.invite(SINCH_SEA, S.uri(RULE67_UNASSIGNED), cli(6),
                              headers=[S.identity("C", cli(6), RULE67_UNASSIGNED, x5u)])
        r = await c.final(30)
        codes.append(r.code if r else None)
        if r and r.code == 200:
            await c.ack()
            await S.sleep(0.5)
            await c.bye()
        await S.sleep(0.3)
    S.check(codes[:2] == [503, 503], "attempts 1-2: 503 route advance")
    S.note(f"codes={codes}")


async def i07_rule67_downgrade_reject(S):
    # caller proven at A on a real DID, then the same caller arrives C on the
    # protected Rule 67 destination: 503 downgrade reject (ATTEST_DOWNGRADE_CHECK rule B)
    did, x5u = S.need("IN_DID", "X5U_OTHER")
    S.uas("pbx", ["answer"])
    c1, r1 = await S.call(BULKVS, did, cli(7), headers=[S.identity("A", cli(7), did, x5u)], answer_hold=0.5)
    c2 = await S.ua.invite(BULKVS, S.uri(RULE67_UNASSIGNED), cli(7),
                           headers=[S.identity("C", cli(7), RULE67_UNASSIGNED, x5u)])
    r2 = await c2.final(30)
    S.check(r1 and r1.code == 200, "A-attested call answered")
    S.check(r2 and r2.code == 503, "C on protected number: 503 downgrade reject")
    S.note(f"first={r1.code if r1 else None} second={r2.code if r2 else None} "
           f"reason={r2.first if r2 else None}")


async def i08_rule67_tandem_hosted_allowed(S):
    # tandem C from a non-Sinch carrier to Rule 67; the live LRN dip (exec stub)
    # says the caller ID is tandem-hosted (Onvoy SPID): permitted to the PBX
    x5u, = S.need("X5U_TANDEM")
    S.exec_reply("lrn-lookup.sh", "505B|224C|WIRELESS")
    S.uas("pbx", ["answer"])
    c, r = await S.call(BULKVS, RULE67_UNASSIGNED, cli(8),
                        headers=[S.identity("C", cli(8), RULE67_UNASSIGNED, x5u)], answer_hold=0.5)
    S.check(r and r.code == 200, "permitted and answered")
    S.note(f"final={r.code if r else None}")


async def i09_lrn_ipes_reject(S):
    did, x5u = S.need("IN_DID", "X5U_TANDEM")
    S.exec_reply("lrn-lookup.sh", "|073H|IPES")
    S.uas("pbx", ["answer"])
    c, r = await S.call(BULKVS, did, cli(9), headers=[S.identity("C", cli(9), did, x5u)], answer_hold=0.5)
    S.check(r and r.code == 503, "IPES caller ID signed C by the tandem: 503")
    S.note(f"final={r.code if r else None} reason={r.first if r else None}")


async def i10_unknown_did(S):
    # no Identity, BulkVS, number with no rule -> catch-all
    S.uas("pbx", ["answer"])
    c, r = await S.call(BULKVS, RULE67_UNASSIGNED, cli(10), answer_hold=0.5)
    S.note(f"final={r.code if r else None}")


async def k01_options_keepalives(S):
    out = []
    for ip in (SINCH_SEA, SINCH_LAX, BULKVS, CARRIERX, S.env.get("PBX_IP"), UNKNOWN):
        if not ip:
            continue
        r = await S.ua.options(ip, f"sip:{S.kam}:5060", timeout=3)
        out.append((S.ua.by_ip[ip].label, r.code if r else None))
    S.check(all(code == 200 for label, code in out if not label.startswith("unknown")), "known peers get 200")
    S.note(f"{out}")


SCENARIOS = [
    ("o01_answer_bye", o01_answer_bye, {"role": "lcr"}),
    ("o02_first_503_failover", o02_first_503_failover, {"role": "lcr"}),
    ("o03_first_noanswer_failover", o03_first_noanswer_failover, {"role": "lcr", "timeout": 150}),
    ("o04_cancel_before_answer", o04_cancel_before_answer, {"role": "lcr"}),
    ("o05_reinvite_callee_bye", o05_reinvite_callee_bye, {"role": "lcr"}),
    ("o06_trunk_full_skip", o06_trunk_full_skip, {"role": "lcr", "timeout": 180}),
    ("o07_all_carriers_fail", o07_all_carriers_fail, {"role": "lcr", "timeout": 150}),
    ("o08_short_number", o08_short_number, {"role": "lcr"}),
    ("o09_unknown_source", o09_unknown_source, {"role": "both"}),
    ("o10_no_route_503", o10_no_route_503, {"role": "lcr", "timeout": 120}),
    ("o11_ring_guard_advance", o11_ring_guard_advance, {"role": "lcr", "timeout": 120}),
    ("o12_ring_guard_rings_in_time", o12_ring_guard_rings_in_time, {"role": "lcr", "timeout": 120}),
    ("o13_ring_guard_all_silent_503", o13_ring_guard_all_silent_503, {"role": "lcr", "timeout": 120}),
    ("i01_sinch_did_answer_bye", i01_sinch_did_answer_bye, {"role": "sbc"}),
    ("i02_sinch_did_cancel", i02_sinch_did_cancel, {"role": "sbc"}),
    ("i03_sinch_did_reinvite_pbx_bye", i03_sinch_did_reinvite_pbx_bye, {"role": "sbc"}),
    ("i04_bulkvs_no_identity", i04_bulkvs_no_identity, {"role": "sbc"}),
    ("i05_carrierx_1nxx", i05_carrierx_1nxx, {"role": "sbc"}),
    ("i06_rule67_tandem_c_route_advance", i06_rule67_tandem_c_route_advance, {"role": "sbc"}),
    ("i07_rule67_downgrade_reject", i07_rule67_downgrade_reject, {"role": "sbc"}),
    ("i08_rule67_tandem_hosted_allowed", i08_rule67_tandem_hosted_allowed, {"role": "sbc"}),
    ("i09_lrn_ipes_reject", i09_lrn_ipes_reject, {"role": "sbc"}),
    ("i10_unknown_did", i10_unknown_did, {"role": "sbc"}),
    ("k01_options_keepalives", k01_options_keepalives, {"role": "both"}),
]
