#!/usr/bin/env python3
"""merge_roles.py <cfg> <decisions-key> > merged: resolve every WITH_ROLE_LCR /
WITH_ROLE_SBC region of a combined kamailio config into one config.

Decisions are keyed by the region's start line in the input file:
  'L' keep the LCR side, 'S' keep the SBC side, 'U' keep both (LCR then SBC),
  callable(lcr_lines, sbc_lines) -> replacement lines.
Nested role regions inside a kept side are resolved with their own decision."""
import re
import sys

DIR_IN = '$avp(calltype) == "inbound"'
DIR_IN_DLG = '($avp(calltype) == "inbound" || $dlg_var(calltype) == "inbound")'


def indent(lines, n=1):
    return [('\t' * n + l) if l.strip() and not l.startswith('#!') else l for l in lines]


def parse(lines):
    """[(start, else, end, directive)] for every WITH_ROLE region (1-based)."""
    stack, regs = [], []
    for i, l in enumerate(lines, 1):
        s = l.strip()
        if s.startswith(('#!ifdef', '#!ifndef')):
            stack.append([s, i, None])
        elif s == '#!else' and stack:
            stack[-1][2] = i
        elif s == '#!endif' and stack:
            d, st, el = stack.pop()
            if 'WITH_ROLE' in d:
                regs.append((st, el, i, d))
    return regs


def resolve(lines, decisions, lo=1, hi=None, regs=None):
    """Resolve lines[lo..hi] (1-based inclusive)."""
    hi = len(lines) if hi is None else hi
    out, i = [], lo
    top = sorted(r for r in regs if lo <= r[0] <= hi)
    # only regions not nested in another region within this span
    outer = []
    for r in top:
        if not any(o[0] < r[0] and r[2] < o[2] for o in top):
            outer.append(r)
    for st, el, en, d in outer:
        out += lines[i - 1:st - 1]
        first = (st + 1, (el or en) - 1)
        second = (el + 1, en - 1) if el else None
        lcr_first = ('LCR' in d) == d.startswith('#!ifdef')
        lcr_span, sbc_span = (first, second) if lcr_first else (second, first)
        side = lambda span: resolve(lines, decisions, span[0], span[1], regs) if span and span[0] <= span[1] else []
        if st not in decisions:
            raise SystemExit(f'no decision for role region at line {st}: {lines[st-1].strip()}')
        dec = decisions[st]
        if dec == 'L':
            out += side(lcr_span)
        elif dec == 'S':
            out += side(sbc_span)
        elif dec == 'U':
            out += side(lcr_span) + side(sbc_span)
        else:
            out += dec(side(lcr_span), side(sbc_span))
        i = en + 1
    out += lines[i - 1:hi]
    return out


def lit(*text):
    return lambda l, s: [x for t in text for x in t.split('\n')]
