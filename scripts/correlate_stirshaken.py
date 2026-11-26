#!/usr/bin/env python3
"""
Join per-call STIR/SHAKEN cert-URL tokens (signed in kamailio) against nginx
access-log fetches of those tokens, to see which calls actually got their
cert verified, by whom (IP/UA), and how long it took.

Requires the paired changes in stir-shaken.cfg.new / certs.example.net.conf.new to be
deployed first -- this script is a no-op against the old static x5u, since
there's nothing to join on.

Data sources (both read-only):
  - kamailio.log lines tagged [STIRSHAKEN_SIGN] (one per signed branch)
  - nginx certs.example.net access.log GET /<token> lines (one per cert fetch)
  - optionally: kamailio's acc + dsip_lcr_carriers tables, to resolve the
    carrier's friendly name instead of just the gateway IP

Usage:
  ./correlate_stirshaken.py \
      --kamailio-log /var/log/kamailio.log \
      --nginx-log /var/log/nginx/certs.example.net/access.log \
      --resolve-carriers
"""
import argparse
import re
import subprocess
import sys
from collections import defaultdict
from datetime import datetime, timezone
from statistics import mean, median

SIGN_RE = re.compile(
    r"\[STIRSHAKEN_SIGN\]\s+callid=(?P<callid>\S+)\s+token=(?P<token>[a-f0-9]+)\s+"
    r"gw=(?P<gw>\S+)\s+dest=(?P<dest>\S+)\s+from=(?P<from>\S+)\s+x5u=(?P<x5u>\S+)\s+ts=(?P<ts>\d+)"
)

# default nginx "main" combined-style format:
# $remote_addr - $remote_user [$time_local] "$request" $status $bytes "$referer" "$ua"
ACCESS_RE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] '
    r'"(?P<method>\S+) /(?P<path>\S*) \S+" (?P<status>\d+) \d+ '
    r'"(?P<referer>[^"]*)" "(?P<ua>[^"]*)"'
)
TOKEN_RE = re.compile(r"^[a-f0-9]{10}$")

# heuristic labels only -- for triage, not a security verdict
KNOWN_SCANNER_UA = re.compile(
    r"l9explore|censys|shodan|masscan|zgrab|nuclei|nmap", re.IGNORECASE
)


def parse_nginx_time(s):
    # e.g. 04/Sep/2026:18:33:04 -0700
    dt = datetime.strptime(s, "%d/%b/%Y:%H:%M:%S %z")
    return dt.timestamp()


def load_signs(path):
    signs = {}  # token -> record
    with open(path, errors="replace") as f:
        for line in f:
            m = SIGN_RE.search(line)
            if not m:
                continue
            d = m.groupdict()
            d["ts"] = int(d["ts"])
            signs[d["token"]] = d
    return signs


def load_fetches(path):
    fetches = defaultdict(list)  # token -> [ {ip, ts, ua, status}, ... ]
    with open(path, errors="replace") as f:
        for line in f:
            m = ACCESS_RE.match(line)
            if not m:
                continue
            d = m.groupdict()
            path_ = d["path"]
            if not TOKEN_RE.match(path_):
                continue
            try:
                ts = parse_nginx_time(d["time"])
            except ValueError:
                continue
            fetches[path_].append(
                {"ip": d["ip"], "ts": ts, "ua": d["ua"], "status": d["status"]}
            )
    return fetches


def resolve_carriers(gws):
    """Best-effort: destination gateway IP -> carrier name, via dr_gateways/dsip_lcr_carriers.

    Resolves through the gateway's OWN static gwgroup (parsed out of
    dr_gateways.description), not acc.dst_gwgroupid. dSIPRouter's LCR engine
    stores an ephemeral "winner" list id in acc.dst_gwgroupid for any call
    that went through a live LCR dip (dr_gw_lists.description like
    "lcr_sync:winner_N"), which is NOT the carrier's real gwgroup -- joining
    on it silently fragments a single carrier's calls across a resolved-by-name
    row and an unresolved gw:<ip> row (confirmed: gw:198.51.100.43, 198.51.100.198,
    and 206.146.103.9 all turned out to be Endstream/BulkVS/Sinch respectively,
    already-named carriers, once resolved this way instead).
    Uses the `mysql` CLI (assumes local root auth, same as the rest of this box).
    """
    if not gws:
        return {}
    in_list = ",".join("'%s:5060'" % g.replace("'", "") for g in gws)
    query = (
        "SELECT dg.address, lc.name FROM kamailio.dr_gateways dg "
        "LEFT JOIN kamailio.dsip_lcr_carriers lc "
        "  ON lc.gwgroupid = SUBSTRING_INDEX(SUBSTRING_INDEX(dg.description,'gwgroup:',-1),',',1) "
        f"WHERE dg.address IN ({in_list})"
    )
    try:
        out = subprocess.run(
            ["mysql", "-N", "-e", query], capture_output=True, text=True, timeout=20
        )
    except (OSError, subprocess.TimeoutExpired):
        return {}
    if out.returncode != 0:
        return {}
    result = {}
    for line in out.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) == 2:
            address, name = parts
            gw = address.rsplit(":", 1)[0]
            result[gw] = name if name != "NULL" else None
    return result


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--kamailio-log", default="/var/log/kamailio.log")
    ap.add_argument("--nginx-log", default="/var/log/nginx/certs.example.net/access.log")
    ap.add_argument("--resolve-carriers", action="store_true")
    ap.add_argument("--show-unfetched", type=int, default=5,
                     help="print up to N never-fetched call-ids per carrier group")
    args = ap.parse_args()

    signs = load_signs(args.kamailio_log)
    fetches = load_fetches(args.nginx_log)

    if not signs:
        print("No [STIRSHAKEN_SIGN] lines found -- is the rotated-token cfg deployed "
              "and has it signed any calls yet?", file=sys.stderr)
        sys.exit(1)

    carrier_by_gw = {}
    if args.resolve_carriers:
        carrier_by_gw = resolve_carriers({s["gw"] for s in signs.values()})

    # group signed branches by resolved key: carrier name if known, else gw IP
    groups = defaultdict(list)
    for token, s in signs.items():
        key = carrier_by_gw.get(s["gw"]) or f"gw:{s['gw']}"
        groups[key].append((token, s))

    print(f"{len(signs)} signed branches, {sum(len(v) for v in fetches.values())} "
          f"cert fetches against rotated tokens, window: "
          f"{datetime.fromtimestamp(min(s['ts'] for s in signs.values()), tz=timezone.utc)} - "
          f"{datetime.fromtimestamp(max(s['ts'] for s in signs.values()), tz=timezone.utc)}\n")

    header = (f"{'carrier/gw':<28}{'signed':>7}{'fetched':>8}{'fetch%':>8}"
              f"{'avg_delay_s':>12}{'p50_delay_s':>12}{'uniq_ips':>9}{'scanner_hits':>13}")
    print(header)
    print("-" * len(header))

    unfetched_report = {}
    for key, items in sorted(groups.items(), key=lambda kv: -len(kv[1])):
        delays = []
        ips = set()
        scanner_hits = 0
        fetched_count = 0
        unfetched = []
        for token, s in items:
            hits = fetches.get(token, [])
            if hits:
                fetched_count += 1
                first = min(hits, key=lambda h: h["ts"])
                delays.append(first["ts"] - s["ts"])
                for h in hits:
                    ips.add(h["ip"])
                    if KNOWN_SCANNER_UA.search(h["ua"]):
                        scanner_hits += 1
            else:
                unfetched.append(s["callid"])

        pct = 100.0 * fetched_count / len(items) if items else 0.0
        avg_d = f"{mean(delays):.2f}" if delays else "-"
        p50_d = f"{median(delays):.2f}" if delays else "-"
        print(f"{key:<28}{len(items):>7}{fetched_count:>8}{pct:>7.1f}%"
              f"{avg_d:>12}{p50_d:>12}{len(ips):>9}{scanner_hits:>13}")
        if unfetched:
            unfetched_report[key] = unfetched

    if args.show_unfetched:
        print("\nSample never-fetched call-ids (cert never retrieved -- carrier is "
              "likely rubber-stamping attestation without verifying, or fetching "
              "over an out-of-band/cached channel we're not seeing):")
        for key, callids in unfetched_report.items():
            sample = callids[: args.show_unfetched]
            print(f"  {key}: {sample}"
                  f"{' ...' if len(callids) > len(sample) else ''} "
                  f"({len(callids)} total)")


if __name__ == "__main__":
    main()
