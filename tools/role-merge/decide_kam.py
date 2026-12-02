#!/usr/bin/env python3
"""decide_kam.py <kamailio.cfg> > merged.cfg : the unified-role decisions for kamailio.cfg."""
import re
import sys
sys.path.insert(0, __import__('os').path.dirname(__file__))
from merge_roles import parse, resolve, indent, lit, DIR_IN, DIR_IN_DLG

src = open(sys.argv[1]).read().split('\n')
regs = parse(src)                      # INDEX order (by #!endif)
start = {n: r[0] for n, r in enumerate(regs, 1)}      # region number (INDEX order) -> start line
assert len(regs) == 87, len(regs)


def gwg(lines):
    """sbc's hardcoded gateway groups -> substdef names (values in kamailio_local.cfg)."""
    out = []
    for x in lines:
        x = x.replace('$dlg_var(dst_gwgroupid) == "12"', '$dlg_var(dst_gwgroupid) == "GWG_AMRWB_GW"')
        x = x.replace('$dlg_var(dst_gwgroupid) == "30"', '$dlg_var(dst_gwgroupid) == "GWG_CARRIERX"')
        x = x.replace('$dlg_var(src_gwgroupid) == "30"', '$dlg_var(src_gwgroupid) == "GWG_CARRIERX"')
        x = x.replace('gwgroup 30', 'gwgroup GWG_CARRIERX').replace('gwgroupid 12', 'gwgroupid GWG_AMRWB_GW')
        out.append(x)
    return out


def children(l, s):
    return s[:-1] + ['# A host can override: #!define KAM_CHILDREN <n> in kamailio_local.cfg.',
                     '#!trydef KAM_CHILDREN 5', 'children = KAM_CHILDREN']


def acc_extra(l, s):
    # union of both roles' columns. dst_user: the dialed number before any carrier
    # prefix on outbound (acc_dst_user, set in RELAY), the routed R-URI user inbound.
    return ['\t"src_user=$fU;src_domain=$fd;src_ip=$si;dst_ouser=$tU;dst_user=$avp(acc_dst_user);dst_domain=$rd;"',
            '\t"calltype=$avp(calltype);src_gwgroupid=$dlg_var(src_gwgroupid);dst_gwgroupid=$dlg_var(dst_gwgroupid);"',
            '\t"media_ip=$dlg_var(media_ip);"',
            '\t"lrn=$dlg_var(lcr_lrn);lata=$dlg_var(lcr_lata);lcr_carrier=$dlg_var(lcr_trk);lcr_ocn=$dlg_var(lcr_ocn);"',
            '\t"invite_ts=$dlg_var(invite_ts);ring_ts=$dlg_var(ring_ts);"',
            '\t"x_ai_call_id=$hdr(X-AI-Call-Id)")']


def siptrace(l, s):
    return s[:-1] + ['# lcr ran with tracing on: #!define SIPTRACE_ON 1 in its kamailio_local.cfg.',
                     '#!trydef SIPTRACE_ON 0', 'modparam("siptrace", "trace_on", SIPTRACE_ON)']


def relay_acc(l, s):
    # l: setflag(FLT_ACCFAILED) + invite_ts/ring_ts defaults; s: the ACCMISSED note + flag
    ts = [x for x in l if 'FLT_ACCFAILED' not in x]
    note = [x for x in s if x.strip().startswith('#')]
    return (ts + ['\t\t# set the acc_dst_user the db_extra lists log as dst_user',
                  '\t\tif ($avp(calltype) == "outbound" && $dlg_var(orig_dst_user) != $null) {',
                  '\t\t\t$avp(acc_dst_user) = $dlg_var(orig_dst_user);',
                  '\t\t}',
                  '\t\telse {',
                  '\t\t\t$avp(acc_dst_user) = $rU;',
                  '\t\t}',
                  f'\t\tif ({DIR_IN}) {{'] + indent(note) +
            ['\t\t\tsetflag(FLT_ACCMISSED);', '\t\t}', '\t\telse {', '\t\t\tsetflag(FLT_ACCFAILED);', '\t\t}'])


def wg_call(l, s):
    return ['#!ifdef WITH_WG_TUNNEL'] + s + ['#!endif']


def disp_next(l, s):
    note = [x for x in s if x.strip().startswith('#')]
    return (['\t# inbound (from a carrier, i.e. to a PBX dispatcher set): only gateway-level',
             '\t# failures fail over; outbound keeps the lcr role\'s wider list'] + note +
            ['\tif (($avp(calltype) == "inbound" && (t_check_status("408|5[0-9][0-9]") || (t_branch_timeout() && !t_branch_replied())))',
             '\t\t\t|| ($avp(calltype) != "inbound" && (t_check_status("4[0-9][2-6,8-9]|5[0-9][0-9]") || (t_branch_timeout() && !t_branch_replied())))) {'])


def dst_media(l, s):
    return ([f'\tif ({DIR_IN_DLG}) {{'] + indent(s) + ['\t}', '\telse {'] + indent(l) + ['\t}'])


def natmanage(l, s):
    return ['\t\tif (is_first_hop() && (((isbflagset(FLB_SRC_CARRIER) || $dlg_var(calltype) == "inbound") && nat_uac_test("17"))',
            '\t\t\t\t|| (!isbflagset(FLB_SRC_CARRIER) && $dlg_var(calltype) != "inbound" && nat_uac_test("1")))) {']


def split_chain(sbc_chain, first_marker, lcr):
    """sbc codec if/else-if chain -> CarrierX-outbound rule first, then the sbc chain
    for inbound and the lcr flags for everything else outbound."""
    i = next(k for k, x in enumerate(sbc_chain) if first_marker in x and x.strip().startswith('else if'))
    head, rest = sbc_chain[:i], sbc_chain[i:]
    rest[0] = rest[0].replace('else if', 'if', 1)
    return (head + [f'\t\telse if ({DIR_IN_DLG}) {{', '\t\t\t# inbound: the sbc role\'s codec handling'] +
            indent(rest) + ['\t\t}', '\t\telse {', '\t\t\t# outbound: the lcr role\'s codec policy'] +
            indent(lcr) + ['\t\t}'])


def rtpe_offer(l, s):
    k = s.index('\t}')                      # closes the SIP-to-SIP else in the sbc rendering
    chain, tail = gwg(s[:k]), s[k:]
    merged = split_chain(chain, '$dlg_var(has_amrwb) == "1" && $dlg_var(src_gwgroupid) == "GWG_CARRIERX"', l)
    t = next(j for j, x in enumerate(tail) if 'is_in_subnet($var(rtpe_dst_host)' in x)
    tail[t] = tail[t].replace('if (is_in_subnet(', 'if (WG_TUNNEL_ON == 1 && is_in_subnet(')
    return merged + tail


def rtpe_answer(l, s):
    return split_chain(gwg(s), '$dlg_var(has_amrwb) == "1" && $dlg_var(src_gwgroupid) == "GWG_CARRIERX"', l)


def failure_cond(l, s):
    note = [x for x in s if x.strip().startswith('#')]
    return (['\t# inbound (from a carrier) keeps the sbc role\'s failover rule, everything else',
             '\t# the lcr role\'s (any final reply fails over to the next carrier)'] + note +
            ['\tif (($avp(calltype) == "inbound" && (t_check_status("408|5[0-9][0-9]") || !t_any_replied()))',
             '\t\t\t|| ($avp(calltype) != "inbound" && (t_check_status("[0-6][0-9][0-9]") || !t_any_replied()))) {',
             '\t\tif ($avp(calltype) != "inbound") {'] + indent(l[1:]) + ['\t\t}'])


def outbound_only(l, s):
    return ['\t\t\tif ($avp(calltype) != "inbound") {'] + indent(l) + ['\t\t\t}']


def fail_next(l, s):
    return (['\t\t\tif ($avp(calltype) != "inbound") {'] + indent(l) + ['\t\t\t}', '\t\t\telse {'] +
            indent(s) + ['\t\t\t}'])


D = {
    1: lit(''), 2: 'S', 3: 'S', 4: children, 5: wg_call,
    6: lit('# sbc is multi-homed (WireGuard): #!define KAM_MHOMED 1 in its kamailio_local.cfg', '#!trydef KAM_MHOMED 0', 'mhomed=KAM_MHOMED'),
    7: 'S', 8: 'U', 9: 'U', 10: 'U', 11: 'U', 12: 'L', 13: 'S', 14: acc_extra, 15: 'U', 16: 'S', 17: acc_extra,
    18: 'L', 19: 'L', 20: 'U', 21: 'U', 22: 'U', 23: siptrace, 24: lambda l, s: gwg(s),
    25: 'U', 26: 'U', 27: 'U', 28: 'U', 29: 'U', 30: 'L', 31: 'L', 32: 'L', 33: 'U', 34: 'U', 35: 'U', 36: 'U',
    37: 'L', 38: 'U', 39: 'U', 40: 'L', 41: 'L', 42: 'S', 43: relay_acc, 44: wg_call, 45: 'U', 46: 'U', 47: 'U',
    48: 'L', 49: 'U', 50: 'U', 51: 'U', 52: disp_next, 53: 'S', 54: 'L', 55: 'L', 56: 'L', 57: 'U', 58: 'U',
    59: 'U', 60: dst_media, 61: natmanage, 62: 'U', 63: 'S', 64: rtpe_offer, 65: 'S', 66: 'S', 67: rtpe_answer,
    68: 'U', 69: 'L', 70: 'U', 71: 'U', 72: 'U', 73: 'L', 74: 'L', 75: 'L', 76: 'L', 77: 'U', 78: 'U', 79: 'U',
    80: 'S', 81: failure_cond, 82: outbound_only, 83: fail_next, 84: 'S', 85: 'U', 86: 'U', 87: 'U',
}
assert sorted(D) == list(range(1, 88))
out = resolve(src, {start[n]: d for n, d in D.items()}, regs=regs)
print('\n'.join(out), end='')
