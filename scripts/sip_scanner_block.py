#!/usr/bin/env python3
"""
Firewall-level block list for SIP scanners, with a label per address.

Flood defense already drops requests from sources outside the address table,
but Kamailio still has to read and classify every packet. Addresses an
operator has identified as scanners go into dsip_sip_scanner_block (with a
label saying what they are) and into the firewalld ipset "sipscanners", whose
members land in the drop zone: their packets never reach Kamailio.

An address in the address table (a carrier or PBX), one of the host's own
addresses, or a private address is refused, and removed from the ipset if it
ever got there.

Usage (root):
  sip_scanner_block.py add <ip> <label> [--reason TEXT]
  sip_scanner_block.py remove <ip>
  sip_scanner_block.py list
  sip_scanner_block.py sync        # make the ipset match the table (cron)
"""
import argparse
import ipaddress
import subprocess
import sys

IPSET = 'sipscanners'
ZONE = 'drop'

CREATE = """
CREATE TABLE IF NOT EXISTS dsip_sip_scanner_block (
  ip_addr    VARCHAR(45)  NOT NULL PRIMARY KEY,
  label      VARCHAR(128) NOT NULL,
  reason     VARCHAR(255) NOT NULL DEFAULT '',
  added_at   DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
COMMENT='SIP scanner addresses dropped by the firewall (scripts/sip_scanner_block.py)'
"""


def sql_str(v):
    return "'" + v.replace('\\', '\\\\').replace("'", "\\'") + "'"


def mysql(sql):
    res = subprocess.run(['mysql', '-N', '-B', 'kamailio'], input=sql, text=True, capture_output=True)
    if res.returncode != 0:
        sys.exit('mysql: ' + res.stderr.strip())
    return [l.split('\t') for l in res.stdout.splitlines() if l]


def fw(*args, check=True):
    res = subprocess.run(['firewall-cmd'] + list(args), text=True, capture_output=True)
    if check and res.returncode != 0:
        sys.exit('firewall-cmd %s: %s' % (' '.join(args), res.stderr.strip()))
    return res.stdout.strip()


def own_addresses():
    res = subprocess.run(['hostname', '-I'], text=True, capture_output=True)
    return set(res.stdout.split()) | {'127.0.0.1'}


def protected(ip):
    """Why ip must never be blocked, or ''."""
    if ip in own_addresses():
        return 'it is one of this host\'s own addresses'
    if in_address_table(ip):
        return 'it is in the address table (a carrier or PBX)'
    try:
        a = ipaddress.IPv4Address(ip)
        if a.is_private or a.is_loopback or a.is_link_local:
            return 'it is a private or loopback address'
    except ValueError:
        return 'not an IPv4 address'
    return ''


def in_address_table(ip):
    rows = mysql("SELECT COUNT(*) FROM address WHERE (INET_ATON(%s) & (0xFFFFFFFF << (32 - mask)) & 0xFFFFFFFF) "
                 "= (INET_ATON(ip_addr) & (0xFFFFFFFF << (32 - mask)) & 0xFFFFFFFF);" % sql_str(ip))
    return rows and rows[0][0] != '0'


def restore_iptables_users():
    """A firewalld reload (FlushAllOnReload=yes) flushes the iptables tables:
    rtpengine's kernel-forwarding jump and the nginx 404 ban rule go with it.
    Put them back (2026-12-03: a reload here left media in userspace)."""
    subprocess.run(['/usr/sbin/ngcp-rtpengine-iptables-setup', 'start'], capture_output=True)
    if subprocess.run(['systemctl', 'is-enabled', '--quiet', 'nginx-404-ban']).returncode == 0:
        subprocess.run(['systemctl', 'restart', 'nginx-404-ban'], capture_output=True)


def ensure_ipset():
    """Creating a permanent ipset needs one reload; everything else is applied
    to the runtime and permanent configs directly, never by reloading."""
    if IPSET not in fw('--permanent', '--get-ipsets').split():
        fw('--permanent', '--new-ipset=' + IPSET, '--type=hash:ip')
        fw('--reload')
        restore_iptables_users()
    for scope in (['--permanent'], []):
        if 'ipset:' + IPSET not in fw(*scope, '--zone=' + ZONE, '--list-sources').split():
            fw(*scope, '--zone=' + ZONE, '--add-source=ipset:' + IPSET)


def sync():
    mysql(CREATE)
    ensure_ipset()
    want = set()
    for ip, label in mysql("SELECT ip_addr, label FROM dsip_sip_scanner_block;"):
        why = protected(ip)
        if why:
            print('refusing %s (%s): %s' % (ip, label, why))
            continue
        want.add(ip)
    added = removed = 0
    for scope in (['--permanent'], []):
        have = set(fw(*scope, '--ipset=' + IPSET, '--get-entries').split())
        for ip in sorted(want - have):
            fw(*scope, '--ipset=' + IPSET, '--add-entry=' + ip)
        for ip in sorted(have - want):
            fw(*scope, '--ipset=' + IPSET, '--remove-entry=' + ip)
        if not scope:
            added, removed = len(want - have), len(have - want)
    print('sipscanners: %d blocked (+%d -%d)' % (len(want), added, removed))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest='cmd', required=True)
    a = sub.add_parser('add')
    a.add_argument('ip')
    a.add_argument('label')
    a.add_argument('--reason', default='')
    r = sub.add_parser('remove')
    r.add_argument('ip')
    sub.add_parser('list')
    sub.add_parser('sync')
    args = ap.parse_args()

    mysql(CREATE)
    if args.cmd in ('add', 'remove'):
        try:
            ip = str(ipaddress.IPv4Address(args.ip))
        except ValueError:
            sys.exit('not an IPv4 address: %s' % args.ip)
        if args.cmd == 'add':
            why = protected(ip)
            if why:
                sys.exit('not blocking %s: %s' % (ip, why))
            mysql("INSERT INTO dsip_sip_scanner_block (ip_addr, label, reason) VALUES (%s, %s, %s) "
                  "ON DUPLICATE KEY UPDATE label = VALUES(label), reason = VALUES(reason);"
                  % (sql_str(ip), sql_str(args.label[:128]), sql_str(args.reason[:255])))
        else:
            mysql("DELETE FROM dsip_sip_scanner_block WHERE ip_addr = %s;" % sql_str(ip))
        sync()
    elif args.cmd == 'list':
        for row in mysql("SELECT ip_addr, label, reason, added_at FROM dsip_sip_scanner_block ORDER BY added_at;"):
            print('\t'.join(row))
    else:
        sync()


if __name__ == '__main__':
    main()
