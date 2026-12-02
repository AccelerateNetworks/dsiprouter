"""
What happened to each AI-screened call AFTER the GPU orchestrator's verdict --
the part gpu.example.net can't see. Backs /ai-screening/outcomes.

Per ai_screening_result row (+ ai_screening_call_details when the orchestrator
has written one), this finds:

  * the bridge-back leg -- the new INVITE the orchestrator sends back to this
    SBC for a "legit" call. Matched exactly on acc.x_ai_call_id (the
    X-AI-Call-Id header, captured since 2026-10-18), else by caller number +
    within BRIDGE_MATCH_SECS of the verdict + sent from the GPU host's IP.
    Its accounting tells where Kamailio routed it (a real route, or Rule 67's
    hard-forward line), whether it was answered and for how long
    (ocn_dedup_cdrs_full), or the SIP failure (missed_calls). A leg rejected
    statelessly by one of this SBC's own rules leaves no accounting row, so it
    shows as "no bridge-back seen", same as one that never arrived.
  * the original inbound leg -- the carrier call that was diverted to
    screening (same caller, shortly before the verdict, from anywhere but the
    GPU host): gives the dialed number and its STIR/SHAKEN signer/attestation.

ai_screening_result.e164 is the CALLER's number (AI_TRIAGE sends
e164=<caller> in X-AI-Target), not the callee's.
"""
import re
import socket
from datetime import timedelta

from .db import connection

BRIDGE_MATCH_SECS = 30
ORIGINAL_LEG_MAX_SECS = 300
DEFAULT_LIMIT = 500

RESULTS_SQL = """
    SELECT r.id, r.call_id, r.e164, r.gwid, r.stage1_classification, r.stage2_classification,
           r.transcript, r.compliance_flags, r.consent_invalid_override, r.created_at,
           d.caller_number, d.caller_name, d.duration_s AS screening_duration_s,
           d.diverted_to_sbc, d.real_target
    FROM ai_screening_result r
    LEFT JOIN ai_screening_call_details d ON d.call_id = r.call_id
    {where}
    ORDER BY r.created_at DESC
    LIMIT %(limit)s
"""

RULE67_SQL = "SELECT did FROM dsip_hardfwd WHERE dr_ruleid = 67 LIMIT 1"
GPU_HOST_SQL = "SELECT setting_value FROM ai_screening_settings WHERE setting_key = 'gpu_target_host'"


def _digits10(tn):
    d = re.sub(r'\D', '', str(tn or ''))
    return d[1:] if len(d) == 11 and d.startswith('1') else d


def _gpu_ip(cur):
    cur.execute(GPU_HOST_SQL)
    row = cur.fetchone()
    host = (row or {}).get('setting_value') or ''
    try:
        return socket.gethostbyname(host) if host else None
    except OSError:
        return None


def _in_clause(values):
    return ','.join(['%s'] * len(values))


def list_outcomes(limit=DEFAULT_LIMIT, verdict=None):
    where, params = '', {'limit': limit}
    if verdict:
        where, params['verdict'] = 'WHERE r.stage2_classification = %(verdict)s', verdict

    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(RESULTS_SQL.format(where=where), params)
            results = cur.fetchall()
            if not results:
                return [], _summary([])

            cur.execute(RULE67_SQL)
            rule67 = _digits10((cur.fetchone() or {}).get('did'))
            gpu_ip = _gpu_ip(cur)

            since = min(r['created_at'] for r in results) - timedelta(seconds=ORIGINAL_LEG_MAX_SECS)
            callers = sorted({_digits10(r['e164']) for r in results if r['e164']})
            caller_forms = [f for c in callers for f in (c, '1' + c, '+1' + c)]
            call_ids = [r['call_id'] for r in results]

            # one pass over acc: every INVITE from one of these callers since the
            # oldest verdict, plus anything carrying one of these X-AI-Call-Ids.
            # Ring guard rows (one per carrier attempt abandoned for not ringing)
            # are not legs: the call's own row follows them.
            cur.execute(f"""
                SELECT id, callid, time, sip_code, src_ip, src_user, dst_ouser, dst_user, calltype, x_ai_call_id
                FROM acc
                WHERE method = 'INVITE' AND time >= %s AND sip_reason NOT LIKE 'Ring Guard%%'
                  AND (src_user IN ({_in_clause(caller_forms) or "''"})
                       OR x_ai_call_id IN ({_in_clause(call_ids)}))
                ORDER BY id
            """, [since] + caller_forms + call_ids)
            invites = cur.fetchall()

            # first INVITE per Call-ID only (later ones are in-dialog re-INVITEs)
            first_invite = {}
            for a in invites:
                first_invite.setdefault(a['callid'], a)
            legs = list(first_invite.values())

            leg_callids = [a['callid'] for a in legs]
            outcome_by_callid, missed_by_callid, shaken_by_callid = {}, {}, {}
            if leg_callids:
                ph = _in_clause(leg_callids)
                cur.execute(f"SELECT sip_call_id, duration, dst_username, is_missed FROM ocn_dedup_cdrs_full "
                            f"WHERE sip_call_id IN ({ph})", leg_callids)
                for o in cur.fetchall():
                    outcome_by_callid.setdefault(o['sip_call_id'], o)
                cur.execute(f"SELECT callid, sip_code, sip_reason, time FROM missed_calls WHERE callid IN ({ph}) "
                            f"ORDER BY id", leg_callids)
                for m in cur.fetchall():
                    missed_by_callid[m['callid']] = m
                cur.execute(f"SELECT callid, attest, ocn_code FROM dsip_shaken_log WHERE callid IN ({ph})", leg_callids)
                for s in cur.fetchall():
                    shaken_by_callid[s['callid']] = s

    by_xai = {a['x_ai_call_id']: a for a in legs if a.get('x_ai_call_id')}
    used = set()
    rows = []
    # oldest first so each acc leg is claimed by the verdict it's closest to in sequence
    for r in sorted(results, key=lambda r: r['created_at']):
        caller = _digits10(r['e164'])
        t = r['created_at']

        bridge, match = by_xai.get(r['call_id']), 'exact'
        if bridge is None and gpu_ip:
            match = 'fuzzy'
            cands = [a for a in legs if a['src_ip'] == gpu_ip and a['callid'] not in used
                     and _digits10(a['src_user']) == caller
                     and abs((a['time'] - t).total_seconds()) <= BRIDGE_MATCH_SECS]
            bridge = min(cands, key=lambda a: abs((a['time'] - t).total_seconds())) if cands else None
        if bridge:
            used.add(bridge['callid'])

        orig_cands = [a for a in legs if a['src_ip'] != gpu_ip and a['callid'] not in used
                      and _digits10(a['src_user']) == caller
                      and timedelta(seconds=-ORIGINAL_LEG_MAX_SECS) <= a['time'] - t <= timedelta(seconds=5)]
        original = max(orig_cands, key=lambda a: a['time']) if orig_cands else None
        if original:
            used.add(original['callid'])

        row = dict(r)
        row['caller'] = caller
        row['dialed'] = _digits10((bridge or original or {}).get('dst_ouser'))
        row['match'] = match if bridge else None
        row['original'] = original
        row['original_shaken'] = shaken_by_callid.get(original['callid']) if original else None
        # time from the carrier call reaching us to the verdict being written
        row['screen_secs'] = int((t - original['time']).total_seconds()) if original else None
        row['bridge'] = bridge
        if bridge:
            routed = _digits10(bridge['dst_user'])
            outcome = outcome_by_callid.get(bridge['callid'])
            missed = missed_by_callid.get(bridge['callid'])
            row['routed_to'] = routed
            row['routed_rule67'] = bool(rule67) and routed == rule67
            row['answered'] = bridge['sip_code'] == '200' and not missed
            row['talk_duration'] = int(outcome['duration']) if outcome and outcome['is_missed'] == 0 else None
            row['failure'] = f"{missed['sip_code']} {missed['sip_reason']}" if missed else None
        rows.append(row)

    # Who ended the ORIGINAL leg, and when: a caller who hangs up while still
    # being screened leaves nothing to bridge back -- the common reason a
    # "legit" verdict has no bridge-back leg.
    orig_callids = [r['original']['callid'] for r in rows if r['original']]
    if orig_callids:
        with connection() as conn:
            with conn.cursor() as cur:
                cur.execute(f"SELECT callid, time, src_ip FROM acc WHERE method = 'BYE' AND callid IN "
                            f"({_in_clause(orig_callids)}) ORDER BY id", orig_callids)
                first_bye = {}
                for b in cur.fetchall():
                    first_bye.setdefault(b['callid'], b)
        for r in rows:
            bye = first_bye.get(r['original']['callid']) if r['original'] else None
            r['original_ended_at'] = bye['time'] if bye else None
            r['original_ended_by'] = (('screening' if bye['src_ip'] == gpu_ip else 'caller') if bye else None)
            r['abandoned'] = (not r['bridge'] and bye is not None and r['original_ended_by'] == 'caller'
                              and bye['time'] <= r['created_at'] + timedelta(seconds=5))


    rows.sort(key=lambda r: r['created_at'], reverse=True)
    return rows, _summary(rows)


def _summary(rows):
    legit = [r for r in rows if r['stage2_classification'] == 'legit']
    bridged = [r for r in legit if r.get('bridge')]
    verdicts = {}
    for r in rows:
        key = r['stage2_classification'] or '(none)'
        verdicts[key] = verdicts.get(key, 0) + 1
    return {
        'total': len(rows),
        'verdicts': sorted(verdicts.items(), key=lambda kv: -kv[1]),
        'legit': len(legit),
        'legit_bridged': len(bridged),
        'legit_bridged_exact': sum(1 for r in bridged if r['match'] == 'exact'),
        'legit_rule67': sum(1 for r in bridged if r['routed_rule67']),
        'legit_real_route': sum(1 for r in bridged if not r['routed_rule67']),
        'legit_answered': sum(1 for r in bridged if r['answered']),
        'legit_failed': sum(1 for r in bridged if r['failure']),
        'legit_no_bridge': len(legit) - len(bridged),
        'legit_abandoned': sum(1 for r in legit if r.get('abandoned')),
    }
