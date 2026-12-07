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
import re  # noqa: E402
import asyncio  # noqa: E402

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
CALLQ_COLS = ("ALTER TABLE carrier_call_media ADD COLUMN IF NOT EXISTS mos TINYINT UNSIGNED DEFAULT NULL, "
              "ADD COLUMN IF NOT EXISTS mos_min TINYINT UNSIGNED DEFAULT NULL, "
              "ADD COLUMN IF NOT EXISTS jitter_ms SMALLINT UNSIGNED DEFAULT NULL, "
              "ADD COLUMN IF NOT EXISTS loss_pct TINYINT UNSIGNED DEFAULT NULL, "
              "ADD COLUMN IF NOT EXISTS rtt_us INT UNSIGNED DEFAULT NULL, "
              "ADD COLUMN IF NOT EXISTS mos_samples INT UNSIGNED DEFAULT NULL")


async def o01_answer_bye(S):
    sql(CALLQ_COLS)                     # per-call quality columns (the GUI adds them on a real host)
    S.uas("carrier", ["answer"])
    rpid = f'"Lab" <sip:{OUT_CLI}@{pbx(S)}>;party=calling;screen=yes;privacy=off'
    c, r = await S.call(pbx(S), dst(1), OUT_CLI, answer_hold=21.5,   # past the 20 s short_call mark
                        headers=[("Remote-Party-ID", rpid)])
    S.check(r and r.code == 200, "answered 200")
    if S.cfg_has("WITH_TOPOLOGY_HIDING") and 'subst_hf("Remote-Party-ID", "/(<' in S.cfg_text:
        got = [i.invite.get("Remote-Party-ID") or "" for i in S.ua.incoming.values()
               if i.invite.get("Call-ID") == c.d.call_id]
        S.check(got and all(OUT_CLI in g and pbx(S) not in g and "party=calling" in g for g in got),
                f"Remote-Party-ID reaches the carrier without the PBX host ({got[:1]})")
    # a signed request carries exactly one Date header, close to now (RFC 8224 sec 4.1)
    leg = [i for i in S.ua.incoming.values() if i.invite.get("Call-ID") == c.d.call_id]
    if leg and leg[0].invite.get("Identity"):
        import email.utils
        dates = [v for k, v in leg[0].invite.headers if k.lower() == "date"]
        age = abs(time.time() - email.utils.parsedate_to_datetime(dates[0]).timestamp()) if len(dates) == 1 else 1e9
        S.check(len(dates) == 1 and age < 90, f"signed INVITE has one fresh Date header ({dates[:2]})")
    await asyncio.sleep(1.0)
    q = sql(f"SELECT mos, mos_min, jitter_ms, loss_pct, rtt_us, mos_samples, media_ip FROM carrier_call_media "
            f"WHERE call_uuid='{c.d.call_id}'") or []
    if S.cfg_has("WITH_CALL_QUALITY"):
        # the stand-in rtpengine reports two streams (MOS 4.3 and 4.1, lowest 3.9)
        S.check(len(q) == 1 and (q[0]["mos"], q[0]["mos_min"], q[0]["jitter_ms"], q[0]["loss_pct"], q[0]["rtt_us"])
                == ("42", "39", "3", "1", "45400"), f"call quality stored with the call's media row ({q})")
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


def _guard_rows(call_id):
    # the acc rows the ring guard writes, one per abandoned carrier attempt
    return sql("SELECT sip_code, sip_reason, to_tag, lcr_carrier, dst_domain, invite_ts FROM acc "
               f"WHERE callid = '{call_id}' AND sip_reason LIKE 'Ring Guard%' ORDER BY id") or []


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
        g = _guard_rows(c.d.call_id)
        S.check(len(g) == 1 and g[0]["sip_code"] == "408" and g[0]["to_tag"] == ""
                and g[0]["dst_domain"] != "" and g[0]["invite_ts"] not in ("", "0"),
                "one acc row for the abandoned attempt (408, no to-tag, gateway address)")
        S.note(f"gwgroup={gwg} tried={tried} took={took:.1f}s guard_rows={g}")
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
        S.check(_guard_rows(c.d.call_id) == [], "no ring guard row when the carrier rang")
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
        g = _guard_rows(c.d.call_id)
        S.check(len(g) == len(tried) and len(g) > 0, "one ring guard acc row per abandoned carrier")
        S.note(f"final={r.code if r else None} tried={len(tried)} took={took:.1f}s guard_rows={len(g)}")
    finally:
        _unguard(S)


TRIG, REQ, MEDIA = "Harness Trigger", "Harness Verifier", "Harness Media"


def _fas_rule(rule, trigger, require="", wait=1000, mx=1, gwgroupid=0, network="ANY", action="retry_same",
              answered_action="label", answered_wait=0, tone=0, redial=0):
    sql("INSERT INTO dsip_lcr_fas_guard (rule, gwgroupid, network, trigger_label, require_label, wait_ms, "
        "max_retries, action, answered_action, answered_wait_ms, tone_check, redial, description) VALUES "
        f"('{rule}', {gwgroupid}, '{network}', '{trigger}', '{require}', {wait}, {mx}, '{action}', "
        f"'{answered_action}', {answered_wait}, {tone}, {redial}, 'harness')")


def _htable_value(S, table, key):
    m = re.search(r"value:\s*(.+?)\s*$", S.rpc("htable.get", table, "s:" + key), re.M)
    return m.group(1) if m else ""


def _callee_dialog(S, call_id):
    answered = [i for i in S.ua.incoming.values() if i.invite.get("Call-ID") == call_id and i.dialog is not None]
    return answered[-1].dialog if answered else None


def _fas_bye_rows(call_id):
    return sql(f"SELECT sip_reason FROM acc WHERE callid = '{call_id}' AND method = 'BYE' "
               "AND sip_reason = 'FAS Guard hangup'") or []


def _fas_reload(S):
    for t in ("fasgv", "fasgr", "fasgl", "fasgm", "fasgmip", "fasgb"):
        S.rpc("htable.reload", t)


def _fas_clean(S):
    sql("DELETE FROM dsip_lcr_fas_guard WHERE description = 'harness'")
    sql("DELETE FROM dsip_media_ip_labels WHERE ip_addr = '203.0.113.77'")
    _fas_reload(S)


def _fas_code(label):
    rows = sql(f"SELECT code FROM dsip_lcr_fas_guard_labels WHERE label = '{label}'") or []
    return rows[0]["code"] if rows else ""


def _fas_log(call_id):
    return sql("SELECT rule, action, attempt, detail FROM dsip_lcr_fas_guard_log "
               f"WHERE call_id = '{call_id}' ORDER BY id") or []


def _fas_acc(call_id):
    return sql("SELECT sip_code, sip_reason FROM acc "
               f"WHERE callid = '{call_id}' AND sip_reason LIKE 'FAS Guard%' ORDER BY id") or []


async def _fas_token(S, call_id):
    for _ in range(40):
        m = re.search(r"value:\s*([0-9a-f]{10})", S.rpc("htable.get", "fascall", "s:" + call_id + "::cur"))
        if m:
            return m.group(1)
        await asyncio.sleep(0.1)
    return ""


async def _fas_fetched(S, call_id, labels):
    # what scripts/fas_guard_feed.py pushes when these labels fetch the attempt's cert
    tok = await _fas_token(S, call_id)
    S.rpc("htable.sets", "fasf", "s:" + tok, "s:," + ",".join(_fas_code(l) for l in labels) + ",")
    S.rpc("htable.sets", "fastrig", "s:" + tok, "s:1")
    return tok


async def o14_fas_verifier_retry_same_gateway(S):
    # a rule on the first carrier's group: its trigger fetched the first attempt's
    # cert and its required fetcher did not within 1 s -> the attempt is cancelled
    # and sent again to the same gateway, which answers; one log row, one acc row
    first = await _first_carrier(S, dst(17))
    if not first:
        S.check(False, "probe call reached a carrier")
        return
    _fas_rule("verifier", TRIG, REQ, gwgroupid=_gwgroup_of(S, first))
    _fas_reload(S)
    try:
        S.uas("carrier", {first: ["ring", "answer"], "*": ["answer"]})
        c = await S.ua.invite(pbx(S), S.uri(dst(18)), OUT_CLI)
        tok = await _fas_fetched(S, c.d.call_id, [TRIG])
        S.check(bool(tok), "attempt tracked after signing")
        r = await c.final(30)
        tried = carriers_tried(S.ua, c.d.call_id)
        S.check(r is not None and r.code == 200, "answered")
        S.check([t[0] for t in tried] == [first, first] and tried[0][2] == 487,
                "cancelled, then sent again to the same gateway")
        if r is not None and r.code == 200:
            await c.ack()
            await c.bye()
        log, acc = _fas_log(c.d.call_id), _fas_acc(c.d.call_id)
        S.check(len(log) == 1 and log[0]["action"] == "retried" and log[0]["rule"] == "verifier"
                and log[0]["detail"].startswith(f"{TRIG} without {REQ} in "), "one 'retried' decision, labelled")
        S.check(len(acc) == 1 and acc[0]["sip_code"] == "487", "one acc row for the abandoned attempt")
        S.check(tok not in S.rpc("htable.get", "fascall", "s:" + c.d.call_id + "::cur"),
                "the retry has its own cert-URL token")
        S.note(f"tried={tried} log={log} acc={acc}")
    finally:
        _fas_clean(S)


async def o15_fas_verified_no_action(S):
    # the trigger fetched, but so did the required fetcher: nothing happens
    first = await _first_carrier(S, dst(19))
    if not first:
        S.check(False, "probe call reached a carrier")
        return
    _fas_rule("verifier", TRIG, REQ)
    _fas_reload(S)
    try:
        S.uas("carrier", {first: ["slowanswer"], "*": ["answer"]})
        c = await S.ua.invite(pbx(S), S.uri(dst(20)), OUT_CLI)
        await _fas_fetched(S, c.d.call_id, [TRIG, REQ])
        r = await c.final(30)
        tried = carriers_tried(S.ua, c.d.call_id)
        if r is not None and r.code == 200:
            await c.ack()
            await c.bye()
        S.check(r is not None and r.code == 200 and len(tried) == 1, "answered on the first attempt")
        S.check(_fas_log(c.d.call_id) == [], "no decision")
        S.note(f"tried={tried}")
    finally:
        _fas_clean(S)


async def o16_fas_media_label_retry_then_limit(S):
    # the carrier's early media comes from a labelled IP on both attempts: the first
    # 183 is not relayed and the attempt is retried on the same gateway; the second is
    # past max_retries (1), so it is only labelled and the call connects
    first = await _first_carrier(S, dst(21))
    if not first:
        S.check(False, "probe call reached a carrier")
        return
    sql(f"INSERT IGNORE INTO dsip_media_ip_labels (ip_addr, label) VALUES ('203.0.113.77', '{MEDIA}?')")
    _fas_rule("media", MEDIA)
    _fas_reload(S)
    try:
        S.uas("carrier", {first: ["ring183@203.0.113.77", "answer183@203.0.113.77"], "*": ["answer"]})
        c, r = await S.call(pbx(S), dst(22), OUT_CLI, answer_hold=0.5, final_timeout=30)
        tried = carriers_tried(S.ua, c.d.call_id)
        log, acc = _fas_log(c.d.call_id), _fas_acc(c.d.call_id)
        S.check(r is not None and r.code == 200, "answered")
        S.check([t[0] for t in tried] == [first, first], "retried on the same gateway once")
        S.check([l["action"] for l in log] == ["retried", "limit"] and all(l["rule"] == "media" for l in log),
                "retried, then labelled at the limit")
        S.check(len(acc) == 1, "one acc row for the abandoned attempt")
        S.note(f"tried={tried} log={log}")
    finally:
        _fas_clean(S)


async def o17_fas_rule_for_another_carrier(S):
    # the same verifier pattern, but the rule is scoped to a different carrier group:
    # nothing happens on this one
    first = await _first_carrier(S, dst(23))
    if not first:
        S.check(False, "probe call reached a carrier")
        return
    gwg = _gwgroup_of(S, first)
    ip = [e.ip for e in S.ua.endpoints if e.label == first][0]
    # a group without this carrier's gateway (a gateway can sit in several groups)
    other = sql("SELECT l.id FROM dr_gw_lists l WHERE l.description LIKE '%type:8%' "
                f"AND l.description NOT LIKE 'lcr_sync%' AND l.id <> {gwg} AND l.gwlist <> '' AND NOT EXISTS "
                "(SELECT 1 FROM dr_gateways g WHERE FIND_IN_SET(g.gwid, l.gwlist) "
                f"AND g.address LIKE '{ip}%') ORDER BY l.id LIMIT 1") or []
    if not other:
        S.check(False, "a second carrier group")
        return
    _fas_rule("verifier", TRIG, REQ, gwgroupid=other[0]["id"])
    _fas_reload(S)
    try:
        S.uas("carrier", {first: ["slowanswer"], "*": ["answer"]})
        c = await S.ua.invite(pbx(S), S.uri(dst(24)), OUT_CLI)
        await _fas_fetched(S, c.d.call_id, [TRIG])
        r = await c.final(30)
        tried = carriers_tried(S.ua, c.d.call_id)
        if r is not None and r.code == 200:
            await c.ack()
            await c.bye()
        S.check(r is not None and r.code == 200 and len(tried) == 1, "answered on the first attempt")
        S.check(_fas_log(c.d.call_id) == [], "no decision")
        S.note(f"tried={tried} rule on gwgroup {other[0]['id']}, call on {gwg}")
    finally:
        _fas_clean(S)


async def o18_fas_rtp_from_label_while_ringing(S):
    # the carrier's SDP names its own address, but rtpengine receives the early media
    # from a labelled IP (what scripts/fas_guard_feed.py reports): retried on the same
    # gateway before answer
    first = await _first_carrier(S, dst(25))
    if not first:
        S.check(False, "probe call reached a carrier")
        return
    sql(f"INSERT IGNORE INTO dsip_media_ip_labels (ip_addr, label) VALUES ('203.0.113.77', '{MEDIA}?')")
    _fas_rule("media", MEDIA)
    _fas_reload(S)
    try:
        S.uas("carrier", {first: ["ring183", "answer"], "*": ["answer"]})
        c = await S.ua.invite(pbx(S), S.uri(dst(26)), OUT_CLI)
        tok = await _fas_token(S, c.d.call_id)
        pend = S.rpc("htable.get", "faspend", "s:" + c.d.call_id)
        S.check("value" in pend, "listed for the feed's rtpengine poll")
        await asyncio.sleep(0.3)
        S.rpc("htable.sets", "fasrtp", "s:" + c.d.call_id, f"s:carrier-tag|203.0.113.77|{MEDIA}")
        r = await c.final(30)
        tried = carriers_tried(S.ua, c.d.call_id)
        if r is not None and r.code == 200:
            await c.ack()
            await c.bye()
        log, acc = _fas_log(c.d.call_id), _fas_acc(c.d.call_id)
        S.check(r is not None and r.code == 200, "answered")
        S.check([t[0] for t in tried] == [first, first] and tried[0][2] == 487, "cancelled, then sent again to the same gateway")
        S.check(len(log) == 1 and log[0]["action"] == "retried" and log[0]["detail"] == f"rtp from 203.0.113.77 {MEDIA}",
                "one 'retried' decision, labelled")
        S.check(len(acc) == 1, "one acc row for the abandoned attempt")
        S.note(f"tok={tok} tried={tried} log={log}")
    finally:
        _fas_clean(S)


async def o19_fas_rtp_from_label_after_answer(S):
    # the labelled media starts only after answer: the call stays up, labelled
    first = await _first_carrier(S, dst(27))
    if not first:
        S.check(False, "probe call reached a carrier")
        return
    sql(f"INSERT IGNORE INTO dsip_media_ip_labels (ip_addr, label) VALUES ('203.0.113.77', '{MEDIA}?')")
    _fas_rule("media", MEDIA)
    _fas_reload(S)
    try:
        S.uas("carrier", {first: ["answer"], "*": ["answer"]})
        c = await S.ua.invite(pbx(S), S.uri(dst(28)), OUT_CLI)
        r = await c.final(30)
        if r is not None and r.code == 200:
            await c.ack()
        S.rpc("htable.sets", "fasrtp", "s:" + c.d.call_id, f"s:carrier-tag|203.0.113.77|{MEDIA}")
        await asyncio.sleep(1.0)
        log = _fas_log(c.d.call_id)
        if r is not None and r.code == 200:
            b = await c.bye()
            S.check(b is not None and b.code == 200, "call still up, BYE 200")
        tried = carriers_tried(S.ua, c.d.call_id)
        S.check(len(tried) == 1, "not retried")
        S.check([l["action"] for l in log] == ["answered"], "labelled 'answered'")
        S.note(f"tried={tried} log={log}")
    finally:
        _fas_clean(S)


async def o20_fas_retry_timed_from_its_own_signing(S):
    # the trigger fetches each attempt at once and the required fetcher never does:
    # every attempt, the retry included, gets the full 2 s wait from its own signing
    first = await _first_carrier(S, dst(29))
    if not first:
        S.check(False, "probe call reached a carrier")
        return
    _fas_rule("verifier", TRIG, REQ, wait=2000, mx=1)
    _fas_reload(S)
    try:
        # the retry rings and answers after 5 s, so it is judged (at 2 s) while ringing
        S.uas("carrier", {first: ["ring", "slowanswer"], "*": ["answer"]})
        c = await S.ua.invite(pbx(S), S.uri(dst(30)), OUT_CLI)
        t1 = await _fas_fetched(S, c.d.call_id, [TRIG])
        t0 = time.monotonic()
        t2 = ""
        for _ in range(80):
            t2 = await _fas_token(S, c.d.call_id)
            if t2 and t2 != t1:
                break
            await asyncio.sleep(0.05)
        retry_seen = time.monotonic() - t0
        S.rpc("htable.sets", "fasf", "s:" + t2, "s:," + _fas_code(TRIG) + ",")
        S.rpc("htable.sets", "fastrig", "s:" + t2, "s:1")
        r = await c.final(30)
        if r is not None and r.code == 200:
            await c.ack()
            await c.bye()
        log = sql("SELECT action, attempt, detail, created_at FROM dsip_lcr_fas_guard_log "
                  f"WHERE call_id = '{c.d.call_id}' ORDER BY id") or []
        S.check([l["action"] for l in log] == ["retried", "limit"], "retried once, then labelled at the limit")
        ms = [int(re.search(r" in (\d+)ms$", l["detail"]).group(1)) for l in log] if len(log) == 2 else []
        S.check(len(ms) == 2 and all(2000 <= m < 2600 for m in ms), "each attempt judged 2 s after its own signing")
        S.check(1.8 <= retry_seen <= 2.6, "first attempt held for the full wait")
        S.note(f"retry after {retry_seen:.2f}s, decisions at {ms} ms, log={log}")
    finally:
        _fas_clean(S)


async def o21_fas_attempt_ended_not_judged(S):
    # the attempt ends with a final reply (404) inside the wait: no decision at all
    first = await _first_carrier(S, dst(31))
    if not first:
        S.check(False, "probe call reached a carrier")
        return
    _fas_rule("verifier", TRIG, REQ, wait=1500, mx=2)
    _fas_reload(S)
    try:
        S.uas("carrier", {first: ["404"], "*": ["404"]})
        c = await S.ua.invite(pbx(S), S.uri(dst(32)), OUT_CLI)
        await _fas_fetched(S, c.d.call_id, [TRIG])
        r = await c.final(10)
        await asyncio.sleep(2.5)
        S.check(r is not None and r.code == 404, "404 to the PBX")
        S.check(_fas_log(c.d.call_id) == [] and _fas_acc(c.d.call_id) == [], "no decision, no guard row")
        S.note(f"final={r.code if r else None}")
    finally:
        _fas_clean(S)


async def o22_fas_next_carrier(S):
    # action next_carrier: the abandoned attempt is not sent again to its gateway; the
    # call fails over to the next carrier, which answers
    first = await _first_carrier(S, dst(33))
    if not first:
        S.check(False, "probe call reached a carrier")
        return
    _fas_rule("verifier", TRIG, REQ, wait=1000, mx=1, gwgroupid=_gwgroup_of(S, first), action="next_carrier")
    _fas_reload(S)
    try:
        S.uas("carrier", {first: ["ring"], "*": ["answer"]})
        c = await S.ua.invite(pbx(S), S.uri(dst(34)), OUT_CLI)
        await _fas_fetched(S, c.d.call_id, [TRIG])
        r = await c.final(30)
        tried = carriers_tried(S.ua, c.d.call_id)
        if r is not None and r.code == 200:
            await c.ack()
            await c.bye()
        log, acc = _fas_log(c.d.call_id), _fas_acc(c.d.call_id)
        S.check(r is not None and r.code == 200, "answered")
        S.check(len(tried) == 2 and tried[0][0] == first and tried[0][2] == 487 and tried[1][0] != first,
                "abandoned, then the next carrier")
        S.check(len(log) == 1 and log[0]["action"] == "retried", "one decision")
        S.check(len(acc) == 1 and acc[0]["sip_code"] == "487", "one acc row for the abandoned attempt")
        S.note(f"tried={tried} log={log}")
    finally:
        _fas_clean(S)


async def o23_fas_next_carrier_none_left_503(S):
    # every carrier rings and every attempt is abandoned (next_carrier): the PBX gets
    # 503 once no carrier is left, not the last attempt's 487
    _fas_rule("verifier", TRIG, REQ, wait=500, mx=9, action="next_carrier")
    _fas_reload(S)
    try:
        S.uas("carrier", ["ring"])
        c = await S.ua.invite(pbx(S), S.uri(dst(35)), OUT_CLI)
        seen, r = set(), None
        t0 = time.monotonic()
        while r is None and time.monotonic() - t0 < 40:
            m = re.search(r"value:\s*([0-9a-f]{10})", S.rpc("htable.get", "fascall", "s:" + c.d.call_id + "::cur"))
            if m and m.group(1) not in seen:
                seen.add(m.group(1))
                S.rpc("htable.sets", "fasf", "s:" + m.group(1), "s:," + _fas_code(TRIG) + ",")
                S.rpc("htable.sets", "fastrig", "s:" + m.group(1), "s:1")
            r = await c.final(0.2)
        tried = carriers_tried(S.ua, c.d.call_id)
        acc = _fas_acc(c.d.call_id)
        S.check(r is not None and r.code == 503, "503 to the PBX")
        S.check(len(tried) >= 2 and len(acc) == len(tried), "every carrier tried once, each abandoned attempt recorded")
        S.note(f"final={r.code if r else None} tried={len(tried)} guard_rows={len(acc)} took={time.monotonic() - t0:.1f}s")
    finally:
        _fas_clean(S)


async def o24_fas_answered_hangup(S):
    # answered at once; the trigger looked it up and the required fetcher never did:
    # with answered_action hangup the call is ended after the answered wait (1.5 s),
    # both legs get a BYE, and the BYE acc row is written for the CDR
    first = await _first_carrier(S, dst(36))
    if not first:
        S.check(False, "probe call reached a carrier")
        return
    _fas_rule("verifier", TRIG, REQ, wait=1000, mx=0, gwgroupid=_gwgroup_of(S, first),
              answered_action="hangup", answered_wait=1500)
    _fas_reload(S)
    try:
        S.uas("carrier", {first: ["answer"], "*": ["answer"]})
        c = await S.ua.invite(pbx(S), S.uri(dst(37)), OUT_CLI)
        await _fas_fetched(S, c.d.call_id, [TRIG])
        r = await c.final(10)
        if r is not None and r.code == 200:
            await c.ack()
        await asyncio.sleep(3.0)
        cd = _callee_dialog(S, c.d.call_id)
        log = _fas_log(c.d.call_id)
        S.check(r is not None and r.code == 200, "answered")
        S.check(c.d.ended and cd is not None and cd.ended, "both legs got a BYE")
        S.check(len(log) == 1 and log[0]["action"] == "answered" and log[0]["detail"].endswith("; hung up"),
                "one decision: answered, hung up")
        S.check(len(_fas_bye_rows(c.d.call_id)) == 1, "the BYE acc row")
        S.note(f"log={log}")
    finally:
        _fas_clean(S)


async def o25_fas_labelled_then_answered_hangup(S):
    # still ringing at the wait (labelled 'limit', no retries left), answered 5 s in:
    # the answered wait has passed, so it is hung up as soon as it is answered
    first = await _first_carrier(S, dst(38))
    if not first:
        S.check(False, "probe call reached a carrier")
        return
    _fas_rule("verifier", TRIG, REQ, wait=1000, mx=0, gwgroupid=_gwgroup_of(S, first),
              answered_action="hangup", answered_wait=1500)
    _fas_reload(S)
    try:
        S.uas("carrier", {first: ["slowanswer"], "*": ["answer"]})
        c = await S.ua.invite(pbx(S), S.uri(dst(39)), OUT_CLI)
        await _fas_fetched(S, c.d.call_id, [TRIG])
        r = await c.final(15)
        if r is not None and r.code == 200:
            await c.ack()
        await asyncio.sleep(2.0)
        cd = _callee_dialog(S, c.d.call_id)
        log = _fas_log(c.d.call_id)
        S.check(r is not None and r.code == 200, "answered")
        S.check([l["action"] for l in log] == ["limit", "answered"], "labelled while ringing, then decided at answer")
        S.check(c.d.ended and cd is not None and cd.ended, "both legs got a BYE")
        S.note(f"log={log}")
    finally:
        _fas_clean(S)


async def o26_fas_answered_verified_stays_up(S):
    # the required fetcher looked it up too: the answered call is left alone
    first = await _first_carrier(S, dst(40))
    if not first:
        S.check(False, "probe call reached a carrier")
        return
    _fas_rule("verifier", TRIG, REQ, wait=1000, mx=0, gwgroupid=_gwgroup_of(S, first),
              answered_action="hangup", answered_wait=1500)
    _fas_reload(S)
    try:
        S.uas("carrier", {first: ["answer"], "*": ["answer"]})
        c = await S.ua.invite(pbx(S), S.uri(dst(41)), OUT_CLI)
        await _fas_fetched(S, c.d.call_id, [TRIG, REQ])
        r = await c.final(10)
        if r is not None and r.code == 200:
            await c.ack()
        await asyncio.sleep(3.0)
        cd = _callee_dialog(S, c.d.call_id)
        S.check(not c.d.ended and cd is not None and not cd.ended, "still up after the answered wait")
        S.check(_fas_log(c.d.call_id) == [], "no decision")
        if r is not None and r.code == 200:
            b = await c.bye()
            S.check(b is not None and b.code == 200, "caller's BYE 200")
    finally:
        _fas_clean(S)


async def o27_fas_tone_gate_late_lookup_ringback_label(S):
    # answered at once; the trigger (tone_check rule) looks it up only after the 200:
    # the gate still opens (fastone: carrier tag), and a "ringback" verdict from the
    # listener is labelled as fake ringback
    first = await _first_carrier(S, dst(42))
    if not first:
        S.check(False, "probe call reached a carrier")
        return
    _fas_rule("verifier", TRIG, REQ, wait=30000, mx=0, gwgroupid=_gwgroup_of(S, first), tone=1)
    _fas_reload(S)
    try:
        S.uas("carrier", {first: ["answer"], "*": ["answer"]})
        c = await S.ua.invite(pbx(S), S.uri(dst(43)), OUT_CLI)
        r = await c.final(10)
        if r is not None and r.code == 200:
            await c.ack()
        S.check(_htable_value(S, "fastone", c.d.call_id) == "", "no gate before the trigger looked it up")
        await _fas_fetched(S, c.d.call_id, [TRIG])
        await asyncio.sleep(0.8)
        gate = _htable_value(S, "fastone", c.d.call_id)
        cd = _callee_dialog(S, c.d.call_id)
        S.check(gate.startswith((cd.local_tag if cd and hasattr(cd, "local_tag") else "") + "|") and f"|{TRIG} looked up|" in gate,
                "gate open with the carrier's tag")
        S.rpc("htable.sets", "fastres", "s:" + c.d.call_id, "s:ringback|1500")
        await asyncio.sleep(0.8)
        log = _fas_log(c.d.call_id)
        S.check(len(log) == 1 and log[0]["detail"].startswith(f"fake ringback after answer ({TRIG} looked up)"),
                "labelled fake ringback")
        if r is not None and r.code == 200:
            await c.bye()
        S.note(f"gate={gate} log={log}")
    finally:
        _fas_clean(S)


async def o28_fas_tone_gate_media_listen_only(S):
    # a listen-only media rule (tone_check, max_retries 0): rtpengine reports the
    # carrier's media from that label after answer -> the gate opens, no decision row;
    # a "voice" verdict is not labelled
    first = await _first_carrier(S, dst(44))
    if not first:
        S.check(False, "probe call reached a carrier")
        return
    sql(f"INSERT IGNORE INTO dsip_media_ip_labels (ip_addr, label) VALUES ('203.0.113.77', '{MEDIA}?')")
    _fas_rule("media", MEDIA, mx=0, tone=1)
    _fas_reload(S)
    try:
        S.uas("carrier", {first: ["answer"], "*": ["answer"]})
        c = await S.ua.invite(pbx(S), S.uri(dst(45)), OUT_CLI)
        r = await c.final(10)
        if r is not None and r.code == 200:
            await c.ack()
        S.rpc("htable.sets", "fasrtp", "s:" + c.d.call_id, f"s:carrier-tag|203.0.113.77|{MEDIA}")
        await asyncio.sleep(0.8)
        gate = _htable_value(S, "fastone", c.d.call_id)
        S.check(f"|media {MEDIA}|" in gate, "gate open on the media label")
        S.rpc("htable.sets", "fastres", "s:" + c.d.call_id, "s:voice|1500")
        await asyncio.sleep(0.8)
        tried = carriers_tried(S.ua, c.d.call_id)
        S.check(_fas_log(c.d.call_id) == [] and len(tried) == 1, "no decision, no retry")
        if r is not None and r.code == 200:
            b = await c.bye()
            S.check(b is not None and b.code == 200, "call still up")
        S.note(f"gate={gate}")
    finally:
        _fas_clean(S)


async def _b2bua_alive(S):
    for _ in range(40):
        if _htable_value(S, "fasb2b", "alive"):
            return True
        await asyncio.sleep(0.25)
    return False


def _acc_callids(prefix):
    rows = sql(f"SELECT callid, method, sip_code, sip_reason FROM acc WHERE callid LIKE '{prefix}%' ORDER BY id") or []
    return rows


def _b2bua_ctl(msg):
    """a datagram to the B2BUA's control port; its reply"""
    import socket
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as so:
        so.settimeout(2)
        so.sendto(msg.encode(), ("127.0.0.1", 5091))
        try:
            return so.recvfrom(500)[0].decode()
        except OSError:
            return ""


def _b2bua_stat(name):
    m = re.search(rf"\b{name}=(\d+)", _b2bua_ctl("stats"))
    return int(m.group(1)) if m else -1


async def _reinvites(c, want, timeout=10):
    """the re-INVITEs the PBX's dialog gets (up to `want`)"""
    got, end = [], time.monotonic() + timeout
    while time.monotonic() < end and len(got) < want:
        try:
            m = await asyncio.wait_for(c.d.events.get(), 0.5)
            if getattr(m, "method", "") == "INVITE":
                got.append(m)
        except asyncio.TimeoutError:
            pass
    return got


async def _redial_flow(S, first, n, trigger_redial):
    """a hairpinned call, answered by the first carrier; trigger_redial(cid) makes the
    guard redial it; checks the PBX's call survives on the next carrier"""
    S.check(await _b2bua_alive(S), "B2BUA heartbeat")
    gwg = _gwgroup_of(S, first)
    S.uas("carrier", {first: ["answer"], "*": ["answer"]})
    c = await S.ua.invite(pbx(S), S.uri(dst(n + 1)), OUT_CLI)
    cid = c.d.call_id
    r = await c.final(15)
    if r is not None and r.code == 200:
        await c.ack()
    t1 = carriers_tried(S.ua, cid + "-fas1")
    S.check(r is not None and r.code == 200 and len(t1) == 1 and t1[0][0] == first,
            "hairpinned: the B2BUA's leg reached the first carrier and the PBX got its answer")
    # the carrier must see the B-leg from Kamailio's own address, not 127.0.0.1 (which
    # only reaches the carriers here because the lab's carriers are local addresses)
    srcs = {inc.src[0] for inc in S.ua.incoming.values() if inc.invite.get("Call-ID", "").startswith(cid + "-fas")}
    S.check(srcs and "127.0.0.1" not in srcs, f"B-legs leave from Kamailio's address ({sorted(srcs)})")
    rb0 = _b2bua_stat("ringbacks")
    await trigger_redial(cid + "-fas1")
    # two re-INVITEs: onto the ringback tone while the new leg is set up, then onto that leg
    re_inv = await _reinvites(c, 2)
    t2 = carriers_tried(S.ua, cid + "-fas2")
    old = _callee_dialog(S, cid + "-fas1")
    S.check(len(re_inv) == 2, f"the PBX was re-INVITEd onto ringback and then onto the new leg ({len(re_inv)})")
    ports = [re.search(r"m=audio (\d+)", m.body or "") for m in re_inv]
    S.check(len(ports) == 2 and all(ports) and ports[0].group(1) != ports[1].group(1),
            "ringback and the new leg are different media sessions")
    S.check(rb0 >= 0 and _b2bua_stat("ringbacks") == rb0 + 1, "rtpengine was told to play the ringback")
    S.check(len(t2) >= 1 and t2[-1][0] != first and t2[-1][2] == 200, "redialed to another carrier, which answered")
    S.check(old is not None and old.ended, "the first carrier's leg was ended")
    # ACKs and BYEs the B2BUA sends reach the carriers from Kamailio's address too. With
    # several SIP workers the new leg's ACK can still be on its way when the PBX already
    # has its re-INVITE, so give it a moment.
    def _acks():
        return {getattr(inc.dialog, "ack_src", ("none",))[0] for inc in S.ua.incoming.values()
                if inc.invite.get("Call-ID", "").startswith(cid + "-fas") and inc.dialog is not None}
    for _ in range(20):
        if "none" not in _acks():
            break
        await asyncio.sleep(0.1)
    acks = _acks()
    S.check(acks and "127.0.0.1" not in acks and "none" not in acks, f"carriers got their ACKs from Kamailio ({sorted(acks)})")
    S.check(old is not None and getattr(old, "bye_src", ("127.0.0.1",))[0] != "127.0.0.1",
            f"the first carrier got its BYE from Kamailio ({getattr(old, 'bye_src', None)})")
    S.check(not c.d.ended, "the PBX's call is still up")
    acc = _acc_callids(cid)
    S.check(not any(a["callid"] == cid for a in acc), "no acc rows for the hairpinned leg itself")
    S.check(any(a["callid"] == cid + "-fas2" and a["method"] == "INVITE" and a["sip_code"] == "200" for a in acc),
            "the new carrier leg has its acc row")
    b = await c.bye()
    await asyncio.sleep(1.0)
    new = _callee_dialog(S, cid + "-fas2")
    S.check(b is not None and b.code == 200 and new is not None and new.ended, "the PBX's BYE ends the new leg")
    S.note(f"first={first} gwg={gwg} t1={t1} t2={t2} log={_fas_log(cid + '-fas1')}")


async def o29_fas_b2bua_redial_answered(S):
    # a redial rule on the first carrier's group: the call goes through the B2BUA; once
    # answered, the trigger looked it up and the required fetcher did not within the
    # answered wait -> the B2BUA ends that leg and dials the next carrier; the PBX stays
    first = await _first_carrier(S, dst(46))
    if not first:
        S.check(False, "probe call reached a carrier")
        return
    _fas_rule("verifier", TRIG, REQ, wait=30000, mx=0, gwgroupid=_gwgroup_of(S, first), answered_wait=1500, redial=1)
    _fas_reload(S)
    try:
        async def trig(bcid):
            await _fas_fetched(S, bcid, [TRIG])
        await _redial_flow(S, first, 47, trig)
        log = sql("SELECT action, detail FROM dsip_lcr_fas_guard_log WHERE call_id LIKE '%-fas1' ORDER BY id DESC LIMIT 1") or []
        S.check(log and log[0]["detail"].endswith("; redialed"), "decision labelled 'redialed'")
    finally:
        _fas_clean(S)


async def o30_fas_b2bua_redial_on_fake_ringback(S):
    # tone_check + redial: the listener's "ringback" verdict on the answered leg redials
    first = await _first_carrier(S, dst(49))
    if not first:
        S.check(False, "probe call reached a carrier")
        return
    _fas_rule("verifier", TRIG, REQ, wait=30000, mx=0, gwgroupid=_gwgroup_of(S, first), answered_wait=60000,
              tone=1, redial=1)
    _fas_reload(S)
    try:
        async def trig(bcid):
            await _fas_fetched(S, bcid, [TRIG])
            for _ in range(20):
                if _htable_value(S, "fastone", bcid):
                    break
                await asyncio.sleep(0.2)
            S.check(bool(_htable_value(S, "fastone", bcid)), "listening gate open on the B2BUA's leg")
            S.rpc("htable.sets", "fastres", "s:" + bcid, "s:ringback|1500")
        await _redial_flow(S, first, 50, trig)
        log = sql("SELECT detail FROM dsip_lcr_fas_guard_log WHERE detail LIKE 'fake ringback%' ORDER BY id DESC LIMIT 1") or []
        S.check(log and log[0]["detail"].endswith("; redialed"), "fake ringback labelled and redialed")
    finally:
        _fas_clean(S)


async def o34_fas_b2bua_second_redial_skips_both(S):
    # a call redialed twice must not come back to the first carrier: the B2BUA tells
    # Kamailio every carrier that already answered, not only the latest
    first = await _first_carrier(S, dst(55))
    if not first:
        S.check(False, "probe call reached a carrier")
        return
    _fas_rule("verifier", TRIG, REQ, wait=30000, mx=0, gwgroupid=_gwgroup_of(S, first), answered_wait=60000, redial=1)
    _fas_reload(S)
    try:
        S.check(await _b2bua_alive(S), "B2BUA heartbeat")
        S.uas("carrier", {"*": ["answer"]})
        c = await S.ua.invite(pbx(S), S.uri(dst(56)), OUT_CLI)
        cid = c.d.call_id
        r = await c.final(15)
        if r is not None and r.code == 200:
            await c.ack()
        t1 = carriers_tried(S.ua, cid + "-fas1")
        S.check(r is not None and r.code == 200 and len(t1) == 1 and t1[0][0] == first, "answered by the first carrier")
        S.check(_b2bua_ctl("redial " + cid) == "ok", "first redial accepted")
        await _reinvites(c, 2)
        t2 = carriers_tried(S.ua, cid + "-fas2")
        S.check(len(t2) >= 1 and t2[-1][2] == 200 and t2[-1][0] != first, f"second leg on another carrier ({t2})")
        await asyncio.sleep(0.5)
        S.check(_b2bua_ctl("redial " + cid) == "ok", "second redial accepted")
        await _reinvites(c, 2)
        t3 = carriers_tried(S.ua, cid + "-fas3")
        used = {first} | {t[0] for t in t2}
        S.check(len(t3) >= 1 and t3[-1][2] == 200, f"third leg answered ({t3})")
        S.check(t3 and not ({t[0] for t in t3} & used), f"third leg tried neither earlier carrier ({sorted(used)} -> {t3})")
        S.check(not c.d.ended, "the PBX's call is still up")
        await c.bye()
        await asyncio.sleep(1.0)
        S.check(_b2bua_ctl("redial " + cid) != "", "B2BUA still answering")
    finally:
        _fas_clean(S)


async def o35_burst_of_concurrent_calls(S):
    # load: waves of simultaneous calls, half of them failing over from a first 503.
    # With several SIP workers this is where shared state would cross between calls:
    # every call must be answered, reach carriers only with its own destination, fail
    # over the way its own first reply says, and leave exactly one answered acc row.
    WAVES, PER_WAVE = 3, 40
    bad, total, t0 = [], 0, time.monotonic()
    for w in range(WAVES):
        S.uas("carrier", ["503", "answer"] if w % 2 else ["answer"])

        async def one(i):
            n = dst(1000 + w * 100 + i)
            c, r = await S.call(pbx(S), n, OUT_CLI, answer_hold=1.0 + (i % 5) * 0.2, final_timeout=45)
            return n, c, r
        res = await asyncio.gather(*[one(i) for i in range(PER_WAVE)], return_exceptions=True)
        for x in res:
            total += 1
            if isinstance(x, Exception):
                bad.append(f"exception {x!r}")
                continue
            n, c, r = x
            cid = c.d.call_id
            legs = [inc for inc in S.ua.incoming.values() if inc.invite.get("Call-ID") == cid]
            tried = carriers_tried(S.ua, cid)
            if r is None or r.code != 200:
                bad.append(f"{n}: final {r.code if r else 'timeout'}")
            elif any(n.lstrip("+") not in inc.invite.first for inc in legs):
                bad.append(f"{n}: a carrier got another call's destination")
            elif w % 2 and not (len(tried) >= 2 and tried[0][2] == 503 and tried[-1][2] == 200):
                bad.append(f"{n}: expected 503 then answer, got {tried}")
            elif not w % 2 and not (len(tried) == 1 and tried[0][2] == 200):
                bad.append(f"{n}: expected one answered carrier, got {tried}")
        await asyncio.sleep(1.0)
    S.check(not bad, f"{total} calls in {WAVES} waves of {PER_WAVE}: {len(bad)} wrong {bad[:5]}")
    await asyncio.sleep(2.0)
    rows = sql("SELECT callid, COUNT(*) AS n FROM acc WHERE method='INVITE' AND sip_code='200' AND dst_user LIKE "
               "'%2065551%' GROUP BY callid") or []
    S.check(len(rows) == total and all(int(r["n"]) == 1 for r in rows),
            f"one answered acc row per call ({len(rows)} calls with rows, {sum(int(r['n']) for r in rows)} rows)")
    S.note(f"{total} calls, {time.monotonic() - t0:.1f}s")


async def o36_trunk_watch_logs_and_never_blocks(S):
    # per-trunk outbound limits are log only: an international destination and a burst
    # over calls_per_minute each leave one TRUNKWATCH line, and every call goes on as before
    if not S.cfg_has("WITH_TRUNK_WATCH"):
        S.note("config has no WITH_TRUNK_WATCH")
        return
    S.uas("carrier", ["answer"])
    intl = "011" + "4420" + "79460000"           # built here: not a real number
    c = await S.ua.invite(pbx(S), S.uri(intl), OUT_CLI)
    r = await c.final(20)
    if r is not None and r.code == 200:
        await c.ack()
        await c.bye()
    await asyncio.sleep(0.5)
    hits = [l for l in S.kamlog("TRUNKWATCH") if c.d.call_id in l]
    if "route[TRUNK_WATCH_RATE]" in S.cfg_text:
        # judged by what the carrier charges: the deck prices no international destination
        want = '"kind":"rate_suspect"' if "rate_suspect" in S.cfg_text else '"kind":"unrated"'
        S.check(len(hits) == 1 and want in hits[0] and '"class":"international"' in hits[0]
                and '"action":"log"' in hits[0],
                f"international destination logged once, {want} ({len(hits)}; final {r.code if r else 'timeout'})")
    else:
        S.check(len(hits) == 1 and '"kind":"international"' in hits[0] and '"action":"log"' in hits[0],
                f"international destination logged once ({len(hits)}; final {r.code if r else 'timeout'})")
    before = len([l for l in S.kamlog("TRUNKWATCH") if '"kind":"calls_per_minute"' in l])
    S.rpc("cfg.seti", "trunk_watch", "calls_per_minute", "3")
    try:
        await asyncio.sleep(1.0)
        # a fresh clock minute: the five calls share one counter that nothing else touched
        while int(time.time()) % 60 > 2:
            await asyncio.sleep(0.5)
        res = []
        for i in range(5):
            res.append(await S.call(pbx(S), dst(1200 + i), OUT_CLI, answer_hold=0.3))
        await asyncio.sleep(0.5)
        S.check(all(r is not None and r.code == 200 for _, r in res), "all five calls answered: nothing is refused")
        rate = [l for l in S.kamlog("TRUNKWATCH") if '"kind":"calls_per_minute"' in l]
        S.check(len(rate) - before == 1 and '"limit":3' in rate[-1],
                f"one calls_per_minute line, on the call that crossed the limit ({len(rate) - before})")
        dom = [l for l in S.kamlog("TRUNKWATCH") if any(cc.d.call_id in l for cc, _ in res)
               and '"kind":"calls_per_minute"' not in l]
        S.check(not dom, "domestic destinations are not classed")
    finally:
        S.rpc("cfg.seti", "trunk_watch", "calls_per_minute", "60")


async def o37_trunk_outbound_switched_off(S):
    # scripts/trunk_outbound.py off <trunk>: new outbound calls from that trunk get 403
    # (with a call record) and reach no carrier; switched on again they complete
    if not S.cfg_has("WITH_TRUNK_WATCH") or "TRUNK_OUTBOUND_GATE" not in S.cfg_text:
        S.note("config has no trunk outbound switch")
        return
    S.uas("carrier", ["answer"])
    c0, r0 = await S.call(pbx(S), dst(1300), OUT_CLI, answer_hold=0.3)
    S.check(r0 is not None and r0.code == 200, "before: the trunk can call out")
    trunk = (sql(f"SELECT src_gwgroupid AS g FROM acc WHERE callid='{c0.d.call_id}' AND method='INVITE'") or [{}])[0].get("g")
    S.check(bool(trunk), f"source trunk of the PBX ({trunk})")
    S.rpc("htable.sets", "trkoff", "s:" + str(trunk), "s:harness test")
    try:
        c = await S.ua.invite(pbx(S), S.uri(dst(1301)), OUT_CLI)
        r = await c.final(10)
        S.check(r is not None and r.code == 403, f"switched off: 403 ({r.code if r else 'timeout'})")
        S.check(carriers_tried(S.ua, c.d.call_id) == [], "no carrier saw the call")
        await asyncio.sleep(0.5)
        acc = sql(f"SELECT sip_code, sip_reason FROM acc WHERE callid='{c.d.call_id}'") or []
        S.check(len(acc) == 1 and acc[0]["sip_code"] == "403" and acc[0]["sip_reason"] == "Outbound Calling Disabled",
                f"one call record for the refusal ({acc})")
    finally:
        S.rpc("htable.delete", "trkoff", "s:" + str(trunk))
    c2, r2 = await S.call(pbx(S), dst(1302), OUT_CLI, answer_hold=0.3)
    S.check(r2 is not None and r2.code == 200, "switched on again: calls complete")


async def o38_identity_reject_is_logged(S):
    # a carrier that refuses the call over its Identity header: one IDENTITYREJECT line,
    # and the call fails over to the next carrier as any refusal does
    if "route[IDENTITY_REJECT]" not in S.cfg_text:
        S.note("config has no IDENTITY_REJECT")
        return
    S.uas("carrier", ["438:Invalid Identity Header", "answer"])
    c, r = await S.call(pbx(S), dst(1400), OUT_CLI, answer_hold=0.3)
    tried = carriers_tried(S.ua, c.d.call_id)
    S.check(r is not None and r.code == 200 and len(tried) == 2 and tried[0][2] == 438 and tried[0][0] != tried[1][0],
            f"refused by the first carrier, answered by the next ({tried})")
    await asyncio.sleep(0.5)
    lines = [l for l in S.kamlog("IDENTITYREJECT {") if c.d.call_id in l]
    S.check(len(lines) == 1 and '"code":438' in lines[0] and '"reason":"Invalid Identity Header"' in lines[0]
            and '"identity_headers":1' in lines[0] and '"action":"log"' in lines[0], f"logged once ({lines[:1]})")
    # an ordinary refusal is not one
    S.uas("carrier", ["503", "answer"])
    c2, r2 = await S.call(pbx(S), dst(1401), OUT_CLI, answer_hold=0.3)
    await asyncio.sleep(0.3)
    S.check(not [l for l in S.kamlog("IDENTITYREJECT {") if c2.d.call_id in l], "a 503 is not logged as an Identity refusal")


def _div_mark(secret, jwt, pbx_ip, ts):
    import hashlib
    h = lambda x: hashlib.sha256(x.encode()).hexdigest()
    return f"1;{ts};{pbx_ip};" + h(f"{secret}|1|{h(jwt)}|{pbx_ip}|{ts}|{secret}")


async def o39_forwarded_call_div_and_single_identity_retry(S):
    # a call we delivered to the PBX comes back as a forward with the caller's Identity and
    # our delivery mark: the carrier gets the original PASSporT plus a div. If the carrier
    # refuses two Identity headers, the same gateway is tried again with one fresh signature.
    m = re.search(r'^#!substdef "!STIR_DIV_SECRET!([^!]+)!g"', S.cfg_text, re.M)
    if not (S.cfg_has("WITH_STIRSHAKEN_DIV") and m):
        S.note("forwarded-call signing is not enabled in this config")
        return
    secret, caller, called = m.group(1), "12065550160", "12065550161"
    src_ip = pbx(S)

    def forward_headers():
        ident = S.passport.identity("A", caller, called, "https://certs.example.net/orig.pem")
        jwt = ident.split(";", 1)[0].strip()
        return [["Identity", ident], ["X-Div-Prov", _div_mark(secret, jwt, src_ip, int(time.time()))],
                ["Diversion", f"<sip:+{called}@{src_ip}>;reason=unconditional"]]

    def idents(inc):
        return [v for k, v in inc.invite.headers if k.lower() == "identity"]

    S.uas("carrier", ["answer"])
    c = await S.ua.invite(pbx(S), S.uri(dst(1410)), "+" + caller, headers=forward_headers())
    r = await c.final(20)
    if r is not None and r.code == 200:
        await c.ack()
        await c.bye()
    legs = [i for i in S.ua.incoming.values() if i.invite.get("Call-ID") == c.d.call_id]
    ids = idents(legs[0]) if legs else []
    S.check(r is not None and r.code == 200 and len(ids) == 2 and sum('ppt="div"' in v or "ppt=div" in v for v in ids) == 1,
            f"forward: the carrier got the original PASSporT and a div ({len(ids)} Identity headers)")
    S.check(legs and not legs[0].invite.get("X-Div-Prov"), "the delivery mark is not sent to the carrier")

    S.uas("carrier", ["400:Multiple Identity headers", "answer"])
    c = await S.ua.invite(pbx(S), S.uri(dst(1411)), "+" + caller, headers=forward_headers())
    r = await c.final(25)
    if r is not None and r.code == 200:
        await c.ack()
        await c.bye()
    legs = [i for i in S.ua.incoming.values() if i.invite.get("Call-ID") == c.d.call_id]
    n = [len(idents(i)) for i in legs]
    S.check(r is not None and r.code == 200 and n == [2, 1], f"refused with two Identity headers, answered with one ({n})")
    S.check(len(legs) == 2 and legs[0].ep.label == legs[1].ep.label, "the retry went to the same gateway")
    S.check(len(legs) == 2 and "ppt" not in idents(legs[1])[0].replace('ppt="shaken"', "").replace("ppt=shaken", ""),
            "the retry carries a plain shaken signature, no div")
    await asyncio.sleep(0.5)
    lines = [l for l in S.kamlog("IDENTITYREJECT {") if c.d.call_id in l]
    S.check(len(lines) == 1 and '"code":400' in lines[0] and '"identity_headers":2' in lines[0]
            and '"action":"retry_single"' in lines[0], f"logged with the retry ({lines[:1]})")


async def o31_fas_b2bua_down_routes_direct(S):
    # no heartbeat (B2BUA paused, its 'alive' entry gone): the call is routed directly
    first = await _first_carrier(S, dst(52))
    if not first:
        S.check(False, "probe call reached a carrier")
        return
    _fas_rule("verifier", TRIG, REQ, wait=30000, mx=0, gwgroupid=_gwgroup_of(S, first), answered_wait=1500, redial=1)
    _fas_reload(S)
    pid = int(open("/run/sipharness/b2bua.pid").read().strip())
    os.kill(pid, 19)                    # SIGSTOP
    try:
        S.rpc("htable.delete", "fasb2b", "alive")
        S.uas("carrier", {first: ["answer"], "*": ["answer"]})
        c, r = await S.call(pbx(S), dst(53), OUT_CLI, answer_hold=0.5, final_timeout=15)
        S.check(r is not None and r.code == 200, "answered")
        S.check(len(carriers_tried(S.ua, c.d.call_id)) == 1 and carriers_tried(S.ua, c.d.call_id + "-fas1") == [],
                "routed directly, not through the B2BUA")
    finally:
        os.kill(pid, 18)                # SIGCONT
        _fas_clean(S)


async def _voice_case(S, n, fetched):
    first = await _first_carrier(S, dst(n))
    if not first:
        S.check(False, "probe call reached a carrier")
        return None
    _fas_rule("verifier", TRIG, REQ, wait=30000, mx=0, gwgroupid=_gwgroup_of(S, first), answered_wait=60000, tone=1)
    _fas_reload(S)
    S.uas("carrier", {first: ["answer"], "*": ["answer"]})
    c = await S.ua.invite(pbx(S), S.uri(dst(n + 1)), OUT_CLI)
    r = await c.final(10)
    if r is not None and r.code == 200:
        await c.ack()
    await _fas_fetched(S, c.d.call_id, fetched)
    for _ in range(20):
        if _htable_value(S, "fastone", c.d.call_id):
            break
        await asyncio.sleep(0.2)
    S.check(bool(_htable_value(S, "fastone", c.d.call_id)), "listening gate open")
    S.rpc("htable.sets", "fastres", "s:" + c.d.call_id, "s:voice|1500")
    await asyncio.sleep(0.8)
    log = _fas_log(c.d.call_id)
    if r is not None and r.code == 200:
        await c.bye()
    return log


async def o32_fas_voice_without_verifier_is_fake_voicemail(S):
    # voice heard at once after answer, the trigger looked it up and the required
    # fetcher never did: labelled suspected fake voicemail
    try:
        log = await _voice_case(S, 54, [TRIG])
        S.check(log is not None and len(log) == 1 and log[0]["detail"].startswith(
            f"suspected fake voicemail after answer ({TRIG} looked up, {REQ} had not looked it up)"), "labelled")
        S.note(f"log={log}")
    finally:
        _fas_clean(S)


async def o33_fas_voice_with_verifier_is_not_labelled(S):
    # the required fetcher looked it up too: voice is the callee, no label
    try:
        log = await _voice_case(S, 56, [TRIG, REQ])
        S.check(log == [], "no label")
    finally:
        _fas_clean(S)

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
    # protected Rule 67 destination: 603 downgrade decline (ATTEST_DOWNGRADE_CHECK rule B;
    # a 503 made the upstream hunt every route with the same downgraded call)
    did, x5u = S.need("IN_DID", "X5U_OTHER")
    S.uas("pbx", ["answer"])
    c1, r1 = await S.call(BULKVS, did, cli(7), headers=[S.identity("A", cli(7), did, x5u)], answer_hold=0.5)
    c2 = await S.ua.invite(BULKVS, S.uri(RULE67_UNASSIGNED), cli(7),
                           headers=[S.identity("C", cli(7), RULE67_UNASSIGNED, x5u)])
    r2 = await c2.final(30)
    S.check(r1 and r1.code == 200, "A-attested call answered")
    S.check(r2 and r2.code == 603, "C on protected number: 603 downgrade decline")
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


# ---------------------------------------------- real-time caller reputation
REDRESS = "https://redress.example.invalid/blocked"


def _rep_key(n):
    return cli(n).lstrip("+")


async def i11_didrep_new_caller_looked_up_allowed(S):
    # a never-seen caller is looked up once (call suspended meanwhile), found
    # clean and connected; the next call from it is not looked up again
    did, = S.need("IN_DID")
    S.uas("pbx", ["answer"])
    c, r = await S.call(BULKVS, did, cli(61), answer_hold=0.3)
    S.check(r and r.code == 200, "first call answered by PBX")
    S.check(S.didrep_hits(_rep_key(61)) == 1, "looked up once")
    S.check(_htable_value(S, "didrepseen", _rep_key(61)) != "", "remembered as clean")
    c, r = await S.call(BULKVS, did, cli(61), answer_hold=0.3)
    S.check(r and r.code == 200, "second call answered")
    S.check(S.didrep_hits(_rep_key(61)) == 1, "second call not looked up again")


async def i12_didrep_dno_blocked_603(S):
    # Do-Not-Originate caller ID: 603 Network Blocked with the redress contact
    did, = S.need("IN_DID")
    S.didrep(**{_rep_key(62): {"verdict": "dno"}})
    S.uas("pbx", ["answer"])
    S.rpc("cfg.sets", "did_reputation", "redress_url", REDRESS)
    try:
        c, r = await S.call(BULKVS, did, cli(62), final_timeout=10)
        S.check(r is not None and r.code == 603, "603 to the carrier")
        reason = (r.get("Reason") or "") if r is not None else ""
        S.check(REDRESS in reason, "Reason carries the redress URL")
        S.check(not any(i.invite.get("Call-ID") == c.d.call_id for i in S.ua.incoming.values()),
                "the PBX never saw it")
        S.note(f"final={r.code if r else None} reason={reason}")
    finally:
        S.rpc("cfg.sets", "did_reputation", "redress_url", "")


async def i16_didrep_spam_blocks_real_subscribers_only(S):
    # spam_action 2: a spam caller ID is declined (603+, redress URL) on a call to a
    # real subscriber, but a call to a number on unassigned_numbers (the Rule 67
    # canary) goes through and is only logged
    did, = S.need("IN_DID")
    key = did.lstrip("+")
    S.didrep(**{_rep_key(66): {"verdict": "spam"}, _rep_key(67): {"verdict": "spam"}})
    S.uas("pbx", ["answer"])
    S.rpc("cfg.sets", "did_reputation", "redress_url", REDRESS)
    S.rpc("cfg.seti", "did_reputation", "spam_action", "2")
    try:
        c, r = await S.call(BULKVS, did, cli(66), final_timeout=10)
        S.check(r is not None and r.code == 603, "spam caller to a real subscriber: 603")
        reason = (r.get("Reason") or "") if r is not None else ""
        S.check(REDRESS in reason, "Reason carries the redress URL")
        sql(f"INSERT IGNORE INTO unassigned_numbers (e164, notes) VALUES ('{key}', 'harness i16')")
        S.rpc("htable.reload", "unassigned_numbers")
        c2, r2 = await S.call(BULKVS, did, cli(67), final_timeout=10, answer_hold=0.5)
        S.check(r2 is not None and r2.code == 200, "spam caller to an unassigned number: answered")
        S.note(f"subscriber={r.code if r else None} unassigned={r2.code if r2 else None}")
    finally:
        sql(f"DELETE FROM unassigned_numbers WHERE e164 = '{key}' AND notes = 'harness i16'")
        S.rpc("htable.reload", "unassigned_numbers")
        S.rpc("cfg.seti", "did_reputation", "spam_action", "1")
        S.rpc("cfg.sets", "did_reputation", "redress_url", "")


async def i17_caller_id_that_cannot_exist(S):
    # 64.1200(o): a caller ID with an impossible format or an area code not in
    # service ("invalid"), or in an exchange NANPA has not assigned ("unallocated"),
    # is declined with the 603+; an assigned exchange and an area code without
    # exchange data (Canada) go through. The lab table has NANPA's real data.
    did, = S.need("IN_DID")
    S.uas("pbx", ["answer"])
    S.rpc("cfg.sets", "did_reputation", "redress_url", REDRESS)
    S.rpc("cfg.seti", "did_reputation", "invalid_action", "2")
    S.rpc("cfg.seti", "did_reputation", "unallocated_action", "2")
    got = {}
    # 555 is not assigned anywhere; mark it assigned in 425 for the "assigned" case
    # (position 356 of the map = exchange 555) so only placeholder numbers are dialed
    sql("UPDATE dsip_nanp_npa SET nxxmap = INSERT(nxxmap, 356, 1, '1') WHERE npa = '425'")
    S.rpc("htable.reload", "nanp")
    try:
        for what, tn in (("format", "+10125550170"), ("npa_not_in_service", "+12005550171"),
                         ("exchange_unassigned", "+12065550172"), ("assigned", "+14255550173"),
                         ("canada", "+14165550174")):
            c, r = await S.call(BULKVS, did, tn, final_timeout=10, answer_hold=0.4)
            got[what] = r.code if r else None
        S.check(got["format"] == 603, "impossible format: 603")
        S.check(got["npa_not_in_service"] == 603, "area code not in service: 603")
        S.check(got["exchange_unassigned"] == 603, "exchange not assigned: 603")
        S.check(got["assigned"] == 200, "assigned exchange: answered")
        S.check(got["canada"] == 200, "area code without exchange data: answered")
        S.note(f"codes={got}")
    finally:
        sql("UPDATE dsip_nanp_npa SET nxxmap = INSERT(nxxmap, 356, 1, '0') WHERE npa = '425'")
        S.rpc("htable.reload", "nanp")
        S.rpc("cfg.seti", "did_reputation", "invalid_action", "1")
        S.rpc("cfg.seti", "did_reputation", "unallocated_action", "1")
        S.rpc("cfg.sets", "did_reputation", "redress_url", "")


async def i18_bad_signing_certificate(S):
    # a call signed with a certificate the status job marked bad (revoked) gets
    # 437 before anything else; "untrusted" (a foreign root) is never refused
    did, x5u = S.need("IN_DID", "X5U_OTHER")
    S.uas("pbx", ["answer"])
    S.rpc("cfg.seti", "stir_shaken", "bad_cert_action", "2")
    try:
        sql(f"REPLACE INTO dsip_stir_cert_status (x5u, state) VALUES ('{x5u}', 'bad:revoked')")
        S.rpc("htable.reload", "stircert")
        c = await S.ua.invite(SINCH_SEA, S.uri(did), cli(75), headers=[S.identity("A", cli(75), did, x5u)])
        r = await c.final(10)
        S.check(r is not None and r.code == 437, "revoked certificate: 437")
        S.check(not any(i.invite.get("Call-ID") == c.d.call_id for i in S.ua.incoming.values()), "the PBX never saw it")
        sql(f"REPLACE INTO dsip_stir_cert_status (x5u, state) VALUES ('{x5u}', 'untrusted')")
        S.rpc("htable.reload", "stircert")
        c2 = await S.ua.invite(SINCH_SEA, S.uri(did), cli(76), headers=[S.identity("A", cli(76), did, x5u)])
        r2 = await c2.final(15)
        S.check(r2 is not None and r2.code != 437, "untrusted certificate: not refused")
        if r2 is not None and r2.code == 200:
            await c2.ack()
            await S.sleep(0.4)
            await c2.bye()
        S.note(f"revoked={r.code if r else None} untrusted={r2.code if r2 else None}")
    finally:
        sql(f"DELETE FROM dsip_stir_cert_status WHERE x5u = '{x5u}'")
        S.rpc("htable.reload", "stircert")
        S.rpc("cfg.seti", "stir_shaken", "bad_cert_action", "1")


async def i13_didrep_lookup_timeout_fails_open(S):
    # the lookup service is slower than lookup_timeout_ms: the call goes through
    did, = S.need("IN_DID")
    S.didrep(**{_rep_key(63): {"verdict": "dno", "delay_ms": 6000}})
    S.uas("pbx", ["answer"])
    S.rpc("cfg.sets", "did_reputation", "redress_url", REDRESS)
    try:
        t0 = time.monotonic()
        c, r = await S.call(BULKVS, did, cli(63), answer_hold=0.3, final_timeout=15)
        S.check(r and r.code == 200, "answered by PBX despite the timeout")
        S.check(_htable_value(S, "didrepretry", _rep_key(63)) != "", "retry later, not cached as a verdict")
        S.note(f"setup took {time.monotonic() - t0:.1f}s")
    finally:
        S.rpc("cfg.sets", "did_reputation", "redress_url", "")


async def i14_didrep_allowlisted_never_blocked(S):
    # an operator-allowlisted number is never acted on, whatever the verdict
    did, = S.need("IN_DID")
    S.didrep(**{_rep_key(64): {"verdict": "dno", "allowlisted": 1}})
    S.uas("pbx", ["answer"])
    S.rpc("cfg.sets", "did_reputation", "redress_url", REDRESS)
    try:
        c, r = await S.call(BULKVS, did, cli(64), answer_hold=0.3, final_timeout=10)
        S.check(r and r.code == 200, "answered by PBX")
    finally:
        S.rpc("cfg.sets", "did_reputation", "redress_url", "")


async def i15_didrep_cancel_during_lookup(S):
    # the caller gives up while the call waits for the lookup: 487, and the
    # call still gets its missed_calls row (acc cannot write it: no dialog yet)
    did, = S.need("IN_DID")
    S.didrep(**{_rep_key(65): {"verdict": "clean", "delay_ms": 2500}})
    S.uas("pbx", ["answer"])
    c = await S.ua.invite(BULKVS, S.uri(did), cli(65))
    await S.sleep(1.0)
    cr = await c.cancel()
    f = await c.final(10)
    S.check(cr and cr.code == 200, "CANCEL 200")
    S.check(f and f.code == 487, "INVITE 487")
    await S.sleep(3.0)
    rows = sql(f"SELECT sip_code, invite_ts > 0 AS ts_ok FROM missed_calls WHERE callid = '{c.d.call_id}'") or []
    S.check(len(rows) == 1 and rows[0]["sip_code"] == "487" and rows[0]["ts_ok"] == "1", f"one missed_calls row ({rows})")
    S.check(not any(i.invite.get("Call-ID") == c.d.call_id for i in S.ua.incoming.values()), "the PBX never saw it")


async def i19_tunnel_peer_did_hidden_from_carrier(S):
    # A number routed to a WireGuard tunnel peer (192.168.249.3): the double
    # r2=on Record-Route and the peer's Contact must not show the tunnel
    # addresses to the carrier, and the carrier's ACK, re-INVITE and the peer's
    # BYE must still route.
    x5u, = S.need("X5U_OTHER")
    gw = sql("SELECT l.id AS gwid FROM dr_gw_lists l JOIN dr_gateways g ON FIND_IN_SET(g.gwid, l.gwlist) "
             "WHERE g.address LIKE '192.168.249.3%' LIMIT 1")
    if not gw:
        S.note("no tunnel peer gateway in this DB: nothing to test")
        return
    # an existing rule for that peer (a number block); the test number is the
    # block padded with zeros, taken from the DB so no real number is written here
    rule = sql("SELECT prefix FROM dr_rules WHERE groupid='9000' AND gwlist='#%s' "
               "AND prefix LIKE '+1%%' ORDER BY ruleid LIMIT 1" % gw[0]["gwid"])
    if not rule:
        S.note("no inbound rule for the tunnel peer in this DB: nothing to test")
        return
    did = rule[0]["prefix"] + "0" * (12 - len(rule[0]["prefix"]))
    S.uas("pbx", ["answer"])
    c, r = await S.call(SINCH_SEA, did, cli(19), headers=[S.identity("A", cli(19), did, x5u)],
                        reinvite=True, bye_from="callee")
    S.check(r and r.code == 200, "answered")
    tried = [t[0] for t in carriers_tried(S.ua, c.d.call_id)]
    S.note("delivered to: " + ",".join(tried))
    S.check(any("192.168.249.3" in t for t in tried), "delivered to the tunnel peer")
    if r and r.code == 200:
        seen = " ".join(r.getall("Record-Route") + r.getall("Contact"))
        S.note("200 to carrier: " + seen)
        S.check("192.168.249." not in seen, "no tunnel address in the 200 sent to the carrier")
        S.check("tph=" in (r.get("Contact") or ""), "Contact is masked")
    S.check(any(n.startswith("re-INVITE -> 200") for n in S.notes), "carrier re-INVITE 200")
    S.check(any(n.startswith("BYE(callee) -> 200") for n in S.notes), "peer BYE 200")


async def i20_tunnel_peer_calls_out_hidden_from_carrier(S):
    # The other direction: a tunnel peer calls the PSTN through this router. The
    # INVITE to the carrier carries the r2=on pair with the tunnel half second;
    # nothing of 192.168.249.x may reach the carrier and the carrier's BYE must
    # find its way back.
    gw = sql("SELECT l.id AS gwid FROM dr_gw_lists l JOIN dr_gateways g ON FIND_IN_SET(g.gwid, l.gwlist) "
             "WHERE g.address LIKE '192.168.249.3%' LIMIT 1")
    rule = gw and sql("SELECT prefix FROM dr_rules WHERE groupid='9000' AND gwlist='#%s' "
                      "AND prefix LIKE '+1%%' ORDER BY ruleid LIMIT 1" % gw[0]["gwid"])
    if not rule:
        S.note("no tunnel peer with an inbound rule in this DB: nothing to test")
        return
    caller = rule[0]["prefix"] + "0" * (12 - len(rule[0]["prefix"]))
    S.uas("carrier", ["answer"])
    c, r = await S.call("192.168.249.3", dst(20), caller, reinvite=True, bye_from="callee")
    S.check(r and r.code == 200, "answered by a carrier")
    legs = [i for i in S.ua.incoming.values() if i.invite.get("Call-ID") == c.d.call_id]
    S.check(bool(legs), "INVITE reached a carrier")
    for leg in legs:
        seen = " ".join(v for k, v in leg.invite.headers if k.lower() in ("via", "record-route", "contact", "route"))
        S.check("192.168.249." not in seen and "127.0.0." not in seen,
                "no tunnel or loopback address in the INVITE sent to the carrier")
    S.check(any(n.startswith("re-INVITE -> 200") for n in S.notes), "peer re-INVITE 200")
    S.check(any(n.startswith("BYE(callee) -> 200") for n in S.notes), "carrier BYE 200")


async def k01_options_keepalives(S):
    out = []
    for ip in (SINCH_SEA, SINCH_LAX, BULKVS, CARRIERX, S.env.get("PBX_IP"), UNKNOWN):
        if not ip:
            continue
        r = await S.ua.options(ip, f"sip:{S.kam}:5060", timeout=3)
        out.append((S.ua.by_ip[ip].label, r.code if r else None))
    S.check(all(code == 200 for label, code in out if not label.startswith("unknown")), "known peers get 200")
    S.note(f"{out}")


# ------------------------------------------------ outbound caller ID that cannot exist
# route[OUTBOUND_CID_CHECK] (kamailio.cfg, #!define WITH_OUTBOUND_CID): a customer
# call presenting a caller ID that cannot exist is logged (outbound_cid.action 1)
# or refused with 603 + Reason (2) before any carrier sees it. Unknown numbers,
# international caller IDs, allow-listed numbers and calls to 911 always pass.
def _ocid_lines(S, call_id):
    return [l for l in S.kamlog("OUTBOUNDCID") if call_id in l]


async def o40_outbound_caller_id_that_cannot_exist(S):
    if not S.cfg_has("WITH_OUTBOUND_CID"):
        S.note("WITH_OUTBOUND_CID not defined: nothing to test")
        return
    S.uas("carrier", ["answer"])
    got, seen = {}, {}
    # 555 is not assigned anywhere; mark it assigned in 425 (position 356 of the
    # map = exchange 555) so +1425555xxxx passes the exchange check and only the
    # per-number data decides
    sql("UPDATE dsip_nanp_npa SET nxxmap = INSERT(nxxmap, 356, 1, '1') WHERE npa = '425'")
    S.rpc("htable.reload", "nanp")
    try:
        # log only: the call goes through, one OUTBOUNDCID line with action log
        S.rpc("cfg.seti", "outbound_cid", "action", "1")
        c, r = await S.call(pbx(S), dst(40), "5550140", answer_hold=0.4, final_timeout=30)
        S.check(r is not None and r.code == 200, "log only: short caller ID answered")
        lines = _ocid_lines(S, c.d.call_id)
        S.check(len(lines) == 1 and '"action":"log"' in lines[0] and '"reason":"length"' in lines[0],
                f"log only: one OUTBOUNDCID line, action log ({lines[:1]})")
        S.rpc("cfg.seti", "outbound_cid", "action", "2")
        for what, tn in (("short", "5550141"), ("fictional", "+12065550142"), ("zeros", "0000000000"),
                         ("npa_not_in_service", "+12005550000"), ("exchange_unassigned", "+12065550000"),
                         ("unknown", "+14255550000"), ("international", "+447700900143"),
                         ("international_10_digits", "+65" + "55500143")):
            c, r = await S.call(pbx(S), dst(41), tn, answer_hold=0.3, final_timeout=30)
            got[what] = r.code if r else None
            seen[what] = any(i.invite.get("Call-ID") == c.d.call_id for i in S.ua.incoming.values())
            if what == "fictional":
                reason = (r.get("Reason") or "") if r is not None else ""
                S.check("cause=603" in reason and "555 fictional" in reason, f"Reason header names the cause ({reason})")
        for what in ("short", "fictional", "zeros", "npa_not_in_service", "exchange_unassigned"):
            S.check(got[what] == 603 and not seen[what], f"{what}: 603, no carrier contacted")
        S.check(got["unknown"] == 200, "number with no verdict: answered")
        S.check(got["international"] == 200, "international caller ID: answered")
        S.check(got["international_10_digits"] == 200, "international caller ID with 10 digits after +: answered")
        # per-number verdict from dsip_cid_routing (htable ocidblk), then the allow list wins
        sql("REPLACE INTO dsip_cid_routing (tn, status, verdict, reason, source) "
            "VALUES ('14255550000', 'Not active', 'invalid', 'no routing record for the exchange', 'harness')")
        S.rpc("htable.reload", "ocidblk")
        c, r = await S.call(pbx(S), dst(42), "+14255550000", answer_hold=0.3, final_timeout=30)
        got["cache_invalid"] = r.code if r else None
        reason = (r.get("Reason") or "") if r is not None else ""
        S.check(got["cache_invalid"] == 603 and "no routing record" in reason, f"invalid in the cache: 603 ({reason})")
        sql("REPLACE INTO dsip_outbound_cid_allow (tn, reason) VALUES ('14255550000', 'harness o40')")
        S.rpc("htable.reload", "ocidblk")
        S.rpc("htable.reload", "ocidallow")
        c, r = await S.call(pbx(S), dst(43), "+14255550000", answer_hold=0.3, final_timeout=30)
        got["allowlisted"] = r.code if r else None
        lines = _ocid_lines(S, c.d.call_id)
        S.check(got["allowlisted"] == 200, "allow-listed number: answered although the cache says invalid")
        # an emergency call is never judged
        c, r = await S.call(pbx(S), "911", "5550144", answer_hold=0.3, final_timeout=30)
        got["911"] = r.code if r else None
        S.check(got["911"] != 603 and not _ocid_lines(S, c.d.call_id), "call to 911: not judged")
        S.note(f"codes={got}")
    finally:
        sql("DELETE FROM dsip_cid_routing WHERE source = 'harness'")
        sql("DELETE FROM dsip_outbound_cid_allow WHERE reason = 'harness o40'")
        sql("UPDATE dsip_nanp_npa SET nxxmap = INSERT(nxxmap, 356, 1, '0') WHERE npa = '425'")
        S.rpc("htable.reload", "nanp")
        S.rpc("htable.reload", "ocidblk")
        S.rpc("htable.reload", "ocidallow")
        S.rpc("cfg.seti", "outbound_cid", "action", "1")


# ------------------------------------------------ trunk watch: what the call costs
# route[TRUNK_WATCH_RATE] (kamailio.cfg): once LCR has chosen the carrier, its
# per-minute rate for the destination (dsip_lcr_ratedeck, the same lookup as
# P-Charge-Info) decides: above trunk_watch.max_rate -> high_rate, no rate -> unrated,
# again on a failover to another carrier. Log only. Destinations below are
# placeholders (555-01xx, 976-01xx); the deck rows for 1425555 are the scenario's own.
TW_PREFIX = "1425555"
TW_DST = "+1425555{:04d}"


def _tw_lines(S, call_id):
    import json
    out = []
    for l in S.kamlog("TRUNKWATCH"):
        if call_id in l:
            m = re.search(r"TRUNKWATCH (\{.*\})", l)
            try:
                out.append(json.loads(m.group(1)))
            except (AttributeError, ValueError):
                out.append({"unparsed": l.strip()})
    return out


def _tw_deck(rates, prefix=TW_PREFIX):
    """deck rows for prefix: {carrier_id: rate}; carriers left out get `rates[None]`"""
    sql(f"DELETE FROM dsip_lcr_ratedeck WHERE dest_code='{prefix}'")
    for row in sql("SELECT id FROM dsip_lcr_carriers") or []:
        cid = int(row["id"])
        r = rates.get(cid, rates.get(None))
        if r is not None:
            sql(f"INSERT INTO dsip_lcr_ratedeck (carrier_id, dest_code, inter_rate, intra_rate, enabled) "
                f"VALUES ({cid}, '{prefix}', {r}, {r}, 1)")


def _tw_carrier_of(S, label):
    ip = [e.ip for e in S.ua.endpoints if e.label == label][0]
    rows = sql(f"SELECT c.id, c.name FROM dsip_lcr_carriers c JOIN dr_gw_lists gl ON gl.id=c.gwgroupid "
               f"WHERE FIND_IN_SET((SELECT gwid FROM dr_gateways WHERE address LIKE '{ip}%' LIMIT 1),gl.gwlist)>0 "
               f"LIMIT 1") or []
    return (int(rows[0]["id"]), rows[0]["name"]) if rows else (None, None)


def _tw_has_rate(S):
    if "route[TRUNK_WATCH_RATE]" not in S.cfg_text:
        S.note("config has no route[TRUNK_WATCH_RATE]")
        return False
    return True


async def o41_trunk_watch_tollfree_976_not_flagged(S):
    # incident 2026-12-05: a call to toll-free 866-976-xxxx was logged as "premium"
    # (any 976 exchange matched). The deck's toll-free rate is negative or zero.
    if not _tw_has_rate(S):
        return
    S.uas("carrier", ["answer"])
    tf976 = "+1866" + "976" + "0155"                 # built here: a placeholder toll-free number
    c, r = await S.call(pbx(S), tf976, OUT_CLI, answer_hold=0.3)
    await asyncio.sleep(0.5)
    tw = _tw_lines(S, c.d.call_id)
    pci = [l for l in S.kamlog("P-Charge-Info: carrier=") if c.d.call_id in l]
    S.check(r is not None and r.code == 200, "toll-free call answered")
    S.check(not tw, f"no TRUNKWATCH line for toll-free 866-976 ({tw})")
    S.check(len(pci) == 1 and re.search(r"rate=(-0\.|0\.0+ )", pci[0]) is not None,
            f"the deck rate is zero or negative ({pci[0].split('P-Charge-Info: ')[1].strip() if pci else None})")
    # the same number as a caller ID is not "premium" (route[OUTBOUND_CID_CHECK])
    c2, r2 = await S.call(pbx(S), dst(1500), tf976, answer_hold=0.3)
    oc = [l for l in S.kamlog("OUTBOUNDCID") if c2.d.call_id in l]
    S.check(not any('"reason":"premium"' in l for l in oc), f"toll-free 976 caller ID not premium ({oc[:1]})")
    S.note(f"final={r.code if r else None} cid_final={r2.code if r2 else None}")


async def o42_trunk_watch_cheap_us_call(S):
    if not _tw_has_rate(S):
        return
    S.uas("carrier", ["answer"])
    _tw_deck({None: "0.004000"})
    try:
        c, r = await S.call(pbx(S), TW_DST.format(142), OUT_CLI, answer_hold=0.3)
        await asyncio.sleep(0.5)
        tw = _tw_lines(S, c.d.call_id)
        pci = [l for l in S.kamlog("P-Charge-Info: carrier=") if c.d.call_id in l]
        S.check(r is not None and r.code == 200, "answered")
        S.check(len(pci) == 1 and "rate=0.004000" in pci[0], "the carrier's deck rate was found (0.004000)")
        S.check(not tw, f"no TRUNKWATCH line for a 0.004/min call ({tw})")
    finally:
        sql(f"DELETE FROM dsip_lcr_ratedeck WHERE dest_code='{TW_PREFIX}'")


async def o43_trunk_watch_high_rate(S):
    if not _tw_has_rate(S):
        return
    S.uas("carrier", ["answer"])
    _tw_deck({None: "0.250000"})
    try:
        S.rpc("cfg.seti", "trunk_watch", "max_rate", "60000")
        c, r = await S.call(pbx(S), TW_DST.format(143), OUT_CLI, answer_hold=0.3)
        await asyncio.sleep(0.5)
        tw = _tw_lines(S, c.d.call_id)
        tried = carriers_tried(S.ua, c.d.call_id)
        cid, name = _tw_carrier_of(S, tried[-1][0]) if tried else (None, None)
        S.check(r is not None and r.code == 200, "answered: nothing is refused")
        S.check(len(tw) == 1 and tw[0].get("kind") == "high_rate" and tw[0].get("rate") == 0.25
                and tw[0].get("rate_micro") == 250000 and tw[0].get("limit") == 60000
                and tw[0].get("stage") == "route" and tw[0].get("carrier") == name and tw[0].get("action") == "log"
                and tw[0].get("trunk") not in (None, "", "none"),
                f"one high_rate line with the carrier's rate ({tw})")
        # the threshold is a runtime setting: above the rate, nothing is logged
        S.rpc("cfg.seti", "trunk_watch", "max_rate", "300000")
        c2, r2 = await S.call(pbx(S), TW_DST.format(144), OUT_CLI, answer_hold=0.3)
        await asyncio.sleep(0.5)
        S.check(not _tw_lines(S, c2.d.call_id), "max_rate 0.30/min: a 0.25/min call is not logged")
    finally:
        S.rpc("cfg.seti", "trunk_watch", "max_rate", "60000")
        sql(f"DELETE FROM dsip_lcr_ratedeck WHERE dest_code='{TW_PREFIX}'")


async def o44_trunk_watch_unpriced_international(S):
    if not _tw_has_rate(S):
        return
    S.uas("carrier", ["answer"])
    intl = "011" + "4420" + "79460144"           # built here: not a real number
    c, r = await S.call(pbx(S), intl, OUT_CLI, answer_hold=0.3)
    await asyncio.sleep(0.5)
    tw = _tw_lines(S, c.d.call_id)
    # no deck rate: unrated, and as an international number rate_suspect (one line)
    want = "rate_suspect" if "rate_suspect" in S.cfg_text else "unrated"
    S.check(r is not None and r.code == 200, "answered: nothing is refused")
    S.check(len(tw) == 1 and tw[0].get("kind") == want and tw[0].get("rate") is None
            and tw[0].get("class") == "international" and tw[0].get("stage") == "route",
            f"one {want} line, rate null ({tw})")
    # 911 and other short numbers are never judged
    c2, r2 = await S.call(pbx(S), "911", "5550144", answer_hold=0.3, final_timeout=30)
    S.check(not [l for l in _tw_lines(S, c2.d.call_id) if l.get("kind") in ("unrated", "high_rate")],
            "call to 911: not judged")
    S.note(f"final={r.code if r else None} 911={r2.code if r2 else None}")


async def o45_trunk_watch_failover_to_pricier_carrier(S):
    if not _tw_has_rate(S):
        return
    S.uas("carrier", ["answer"])
    c0, r0 = await S.call(pbx(S), TW_DST.format(145), OUT_CLI, answer_hold=0.3)
    tried = carriers_tried(S.ua, c0.d.call_id)
    first, fname = _tw_carrier_of(S, tried[-1][0]) if tried else (None, None)
    S.check(first is not None, f"first carrier for {TW_PREFIX} ({fname})")
    _tw_deck({first: "0.004000", None: "0.250000"})
    try:
        S.uas("carrier", ["503", "answer"])
        c, r = await S.call(pbx(S), TW_DST.format(146), OUT_CLI, answer_hold=0.3)
        await asyncio.sleep(0.5)
        t = carriers_tried(S.ua, c.d.call_id)
        tw = _tw_lines(S, c.d.call_id)
        second = _tw_carrier_of(S, t[-1][0])[1] if t else None
        S.check(r is not None and r.code == 200 and len(t) >= 2 and t[0][2] == 503, f"503 then answered ({t})")
        S.check(len(tw) == 1 and tw[0].get("kind") == "high_rate" and tw[0].get("stage") == "failover"
                and tw[0].get("carrier") == second and tw[0].get("carrier") != fname,
                f"cheap first carrier not logged; one high_rate line on the failover carrier ({tw})")
        S.note(f"first={fname} second={second}")
    finally:
        sql(f"DELETE FROM dsip_lcr_ratedeck WHERE dest_code='{TW_PREFIX}'")



async def o47_trunk_watch_caribbean_via_catch_all(S):
    # the deck's catch-all "1" row prices +1 876 like a domestic call (0.002): rate_suspect;
    # priced above max_rate it is high_rate, one line, not two
    if not _tw_has_rate(S) or "rate_suspect" not in S.cfg_text:
        S.note("config has no rate_suspect")
        return
    S.uas("carrier", ["answer"])
    n = "+1876" + "555" + "0147"                 # built here: a placeholder
    c, r = await S.call(pbx(S), n, OUT_CLI, answer_hold=0.3)
    await asyncio.sleep(0.5)
    tw = _tw_lines(S, c.d.call_id)
    pci = [l for l in S.kamlog("P-Charge-Info: carrier=") if c.d.call_id in l]
    S.check(r is not None and r.code == 200, "answered: nothing is refused")
    S.check(len(pci) == 1 and "rate=0.002000" in pci[0], "priced by the catch-all at 0.002")
    S.check(len(tw) == 1 and tw[0].get("kind") == "rate_suspect" and tw[0].get("class") == "caribbean"
            and tw[0].get("rate") == 0.002 and tw[0].get("stage") == "route" and tw[0].get("carrier"),
            f"one rate_suspect line, class caribbean, rate 0.002 ({tw})")
    _tw_deck({None: "0.250000"}, prefix="1876555")
    try:
        c2, r2 = await S.call(pbx(S), "+1876" + "555" + "0148", OUT_CLI, answer_hold=0.3)
        await asyncio.sleep(0.5)
        tw2 = _tw_lines(S, c2.d.call_id)
        S.check(len(tw2) == 1 and tw2[0].get("kind") == "high_rate" and tw2[0].get("class") == "caribbean",
                f"priced 0.25: one high_rate line ({tw2})")
    finally:
        sql("DELETE FROM dsip_lcr_ratedeck WHERE dest_code='1876555'")


async def o48_trunk_watch_premium_900_and_976(S):
    if not _tw_has_rate(S) or "rate_suspect" not in S.cfg_text:
        S.note("config has no rate_suspect")
        return
    S.uas("carrier", ["answer"])
    got = {}
    for what, n in (("900", "+1900" + "555" + "0148"), ("976", "+1206" + "976" + "0148"),
                    ("tollfree_976", "+1866" + "976" + "0148")):
        c, r = await S.call(pbx(S), n, OUT_CLI, answer_hold=0.3)
        await asyncio.sleep(0.5)
        got[what] = (r.code if r else None, _tw_lines(S, c.d.call_id))
    for what in ("900", "976"):
        code, tw = got[what]
        S.check(code == 200 and len(tw) == 1 and tw[0].get("kind") == "rate_suspect"
                and tw[0].get("class") == "premium", f"{what}: one rate_suspect line, class premium ({tw})")
    code, tw = got["tollfree_976"]
    S.check(code == 200 and not tw, f"toll-free 866-976: nothing logged ({tw})")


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
    ("o14_fas_verifier_retry_same_gateway", o14_fas_verifier_retry_same_gateway, {"role": "lcr"}),
    ("o15_fas_verified_no_action", o15_fas_verified_no_action, {"role": "lcr"}),
    ("o16_fas_media_label_retry_then_limit", o16_fas_media_label_retry_then_limit, {"role": "lcr"}),
    ("o17_fas_rule_for_another_carrier", o17_fas_rule_for_another_carrier, {"role": "lcr"}),
    ("o18_fas_rtp_from_label_while_ringing", o18_fas_rtp_from_label_while_ringing, {"role": "lcr"}),
    ("o19_fas_rtp_from_label_after_answer", o19_fas_rtp_from_label_after_answer, {"role": "lcr"}),
    ("o20_fas_retry_timed_from_its_own_signing", o20_fas_retry_timed_from_its_own_signing, {"role": "lcr"}),
    ("o21_fas_attempt_ended_not_judged", o21_fas_attempt_ended_not_judged, {"role": "lcr"}),
    ("o22_fas_next_carrier", o22_fas_next_carrier, {"role": "lcr"}),
    ("o23_fas_next_carrier_none_left_503", o23_fas_next_carrier_none_left_503, {"role": "lcr", "timeout": 90}),
    ("o24_fas_answered_hangup", o24_fas_answered_hangup, {"role": "lcr"}),
    ("o25_fas_labelled_then_answered_hangup", o25_fas_labelled_then_answered_hangup, {"role": "lcr"}),
    ("o26_fas_answered_verified_stays_up", o26_fas_answered_verified_stays_up, {"role": "lcr"}),
    ("o27_fas_tone_gate_late_lookup_ringback_label", o27_fas_tone_gate_late_lookup_ringback_label, {"role": "lcr"}),
    ("o28_fas_tone_gate_media_listen_only", o28_fas_tone_gate_media_listen_only, {"role": "lcr"}),
    ("o29_fas_b2bua_redial_answered", o29_fas_b2bua_redial_answered, {"role": "lcr"}),
    ("o30_fas_b2bua_redial_on_fake_ringback", o30_fas_b2bua_redial_on_fake_ringback, {"role": "lcr"}),
    ("o31_fas_b2bua_down_routes_direct", o31_fas_b2bua_down_routes_direct, {"role": "lcr"}),
    ("o34_fas_b2bua_second_redial_skips_both", o34_fas_b2bua_second_redial_skips_both, {"role": "lcr"}),
    ("o35_burst_of_concurrent_calls", o35_burst_of_concurrent_calls, {"role": "lcr"}),
    ("o36_trunk_watch_logs_and_never_blocks", o36_trunk_watch_logs_and_never_blocks, {"role": "lcr"}),
    ("o37_trunk_outbound_switched_off", o37_trunk_outbound_switched_off, {"role": "lcr"}),
    ("o38_identity_reject_is_logged", o38_identity_reject_is_logged, {"role": "lcr"}),
    ("o39_forwarded_call_div_and_single_identity_retry", o39_forwarded_call_div_and_single_identity_retry, {"role": "lcr"}),
    ("o32_fas_voice_without_verifier_is_fake_voicemail", o32_fas_voice_without_verifier_is_fake_voicemail, {"role": "lcr"}),
    ("o33_fas_voice_with_verifier_is_not_labelled", o33_fas_voice_with_verifier_is_not_labelled, {"role": "lcr"}),
    ("o40_outbound_caller_id_that_cannot_exist", o40_outbound_caller_id_that_cannot_exist, {"role": "lcr", "timeout": 150}),
    ("o41_trunk_watch_tollfree_976_not_flagged", o41_trunk_watch_tollfree_976_not_flagged, {"role": "lcr"}),
    ("o42_trunk_watch_cheap_us_call", o42_trunk_watch_cheap_us_call, {"role": "lcr"}),
    ("o43_trunk_watch_high_rate", o43_trunk_watch_high_rate, {"role": "lcr"}),
    ("o44_trunk_watch_unpriced_international", o44_trunk_watch_unpriced_international, {"role": "lcr"}),
    ("o45_trunk_watch_failover_to_pricier_carrier", o45_trunk_watch_failover_to_pricier_carrier, {"role": "lcr", "timeout": 120}),
    ("o47_trunk_watch_caribbean_via_catch_all", o47_trunk_watch_caribbean_via_catch_all, {"role": "lcr"}),
    ("o48_trunk_watch_premium_900_and_976", o48_trunk_watch_premium_900_and_976, {"role": "lcr"}),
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
    ("i11_didrep_new_caller_looked_up_allowed", i11_didrep_new_caller_looked_up_allowed, {"role": "sbc"}),
    ("i12_didrep_dno_blocked_603", i12_didrep_dno_blocked_603, {"role": "sbc"}),
    ("i13_didrep_lookup_timeout_fails_open", i13_didrep_lookup_timeout_fails_open, {"role": "sbc"}),
    ("i14_didrep_allowlisted_never_blocked", i14_didrep_allowlisted_never_blocked, {"role": "sbc"}),
    ("i15_didrep_cancel_during_lookup", i15_didrep_cancel_during_lookup, {"role": "sbc"}),
    ("i16_didrep_spam_blocks_real_subscribers_only", i16_didrep_spam_blocks_real_subscribers_only, {"role": "sbc"}),
    ("i17_caller_id_that_cannot_exist", i17_caller_id_that_cannot_exist, {"role": "sbc"}),
    ("i18_bad_signing_certificate", i18_bad_signing_certificate, {"role": "sbc"}),
    ("i19_tunnel_peer_did_hidden_from_carrier", i19_tunnel_peer_did_hidden_from_carrier, {"role": "sbc"}),
    ("i20_tunnel_peer_calls_out_hidden_from_carrier", i20_tunnel_peer_calls_out_hidden_from_carrier, {"role": "sbc"}),
    ("k01_options_keepalives", k01_options_keepalives, {"role": "both"}),
]
