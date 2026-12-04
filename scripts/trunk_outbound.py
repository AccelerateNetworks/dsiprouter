#!/usr/bin/env python3
"""
Switch outbound calling off (or back on) for one trunk, without touching its
inbound calls or calls already up. For a toll-fraud alert: one command stops
new outbound calls from that PBX trunk on this router.

  trunk_outbound.py list                     trunks and which are off
  trunk_outbound.py off TRUNK [reason...]    refuse new outbound calls from TRUNK (403)
  trunk_outbound.py on TRUNK                 allow them again

TRUNK is the gateway group id (as in the alert) or its name (e.g. sfo.callpipe.com).
Takes effect at once (Kamailio's trkoff htable) and survives a restart (table
dsip_trunk_outbound_off). Per router: run it on every router the PBX can send to.
Run as root.
"""
import getpass
import re
import subprocess
import sys

TABLE = 'dsip_trunk_outbound_off'


def mysql(sql):
    res = subprocess.run(['mysql', '-N', '-B', 'kamailio'], input=sql, text=True, capture_output=True)
    if res.returncode != 0:
        raise RuntimeError('mysql: ' + res.stderr.strip()[:300])
    return [l.split('\t') for l in res.stdout.splitlines() if l]


def esc(s):
    return s.replace('\\', '\\\\').replace("'", "\\'")


def trunk_name(description):
    m = re.search(r'(?:^|,)name:([^,]*)', description or '')
    return m.group(1) if m else ''


def trunks():
    """{id: name} of every gateway group"""
    return {r[0]: trunk_name(r[1] if len(r) > 1 else '') for r in mysql('SELECT id, description FROM dr_gw_lists;')}


def resolve(arg, all_trunks):
    """gateway group id for an id or an exact (case-insensitive) name; None if unknown or ambiguous"""
    if arg in all_trunks:
        return arg
    hits = [i for i, n in all_trunks.items() if n and n.lower() == arg.lower()]
    return hits[0] if len(hits) == 1 else None


def clean_reason(words):
    reason = re.sub(r'[^A-Za-z0-9 _.,:/@#()+-]', '', ' '.join(words)).strip()[:128]
    return reason or 'off'


def kamcmd(*args):
    return subprocess.run(['kamcmd'] + list(args), capture_output=True, text=True)


def main(argv):
    if len(argv) < 2 or argv[1] not in ('list', 'off', 'on') or (argv[1] != 'list' and len(argv) < 3):
        print(__doc__)
        return 2
    all_trunks = trunks()
    off = {r[0]: r[1:] for r in mysql(f'SELECT gwgroupid, reason, set_by, set_at FROM {TABLE};')}
    if argv[1] == 'list':
        for gid, (reason, by, at) in sorted(off.items()):
            print(f'OFF  {gid:>6}  {all_trunks.get(gid, "?"):30s} {reason}  (by {by}, {at})')
        if not off:
            print('No trunk has outbound calling switched off.')
        return 0
    gid = resolve(argv[2], all_trunks)
    if gid is None:
        print(f'Unknown or ambiguous trunk "{argv[2]}". Use the gateway group id.', file=sys.stderr)
        return 1
    name = all_trunks.get(gid) or gid
    if argv[1] == 'off':
        reason = clean_reason(argv[3:])
        mysql(f"REPLACE INTO {TABLE} (gwgroupid, reason, set_by) VALUES ('{esc(gid)}', '{esc(reason)}', "
              f"'{esc(getpass.getuser())}');")
        res = kamcmd('htable.sets', 'trkoff', 's:' + gid, 's:' + reason)
        state = 'refused from now on' if res.returncode == 0 else \
            'SAVED, BUT KAMAILIO WAS NOT UPDATED (takes effect at its next restart): ' + res.stderr.strip()[:120]
        print(f'Outbound calling OFF for trunk {gid} ({name}): new outbound calls are {state}.')
        print('Inbound calls and calls in progress are not affected. Undo: trunk_outbound.py on ' + gid)
        return 0 if res.returncode == 0 else 1
    mysql(f"DELETE FROM {TABLE} WHERE gwgroupid = '{esc(gid)}';")
    res = kamcmd('htable.delete', 'trkoff', 's:' + gid)
    print(f'Outbound calling ON for trunk {gid} ({name}).'
          + ('' if res.returncode == 0 or gid not in off else ' Kamailio was not updated: ' + res.stderr.strip()[:120]))
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main(sys.argv))
    except RuntimeError as ex:
        print(f'trunk_outbound: {ex}', file=sys.stderr)
        sys.exit(1)
