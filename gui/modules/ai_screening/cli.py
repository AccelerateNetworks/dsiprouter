#!/usr/bin/env python3
"""
AI call screening config CLI -- satisfies the "per-tenant config UI/CLI"
requirement for Phase 1 without building a full GUI dashboard page yet (that
stays out of scope for this first build, same as the compliance-record
dashboard/report).

Usage examples:
    python3 /opt/dsiprouter/gui/ai_screening_cli.py list-config
    python3 /opt/dsiprouter/gui/ai_screening_cli.py set-filter-mode 58 all_unknown --notes "pbx.example.net opted in"
    python3 /opt/dsiprouter/gui/ai_screening_cli.py set-filter-mode 58 none
    python3 /opt/dsiprouter/gui/ai_screening_cli.py list-caller-list 58
    python3 /opt/dsiprouter/gui/ai_screening_cli.py add-caller-list-entry 58 12065550100 allow
    python3 /opt/dsiprouter/gui/ai_screening_cli.py remove-caller-list-entry 58 12065550100
    python3 /opt/dsiprouter/gui/ai_screening_cli.py list-unassigned-numbers
    python3 /opt/dsiprouter/gui/ai_screening_cli.py add-unassigned-number 12065550199 --notes "Rule 67 canary"
"""
import argparse
import sys

if sys.path[0] != '/etc/dsiprouter/gui':
    sys.path.insert(0, '/etc/dsiprouter/gui')

from . import config
def _print_rows(rows):
    if not rows:
        print("(no rows)")
        return
    cols = list(rows[0].keys())
    widths = {c: max(len(c), max(len(str(r[c])) for r in rows)) for c in cols}
    print("  ".join(c.ljust(widths[c]) for c in cols))
    for r in rows:
        print("  ".join(str(r[c]).ljust(widths[c]) for c in cols))


def main():
    parser = argparse.ArgumentParser(description="AI call screening config CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("list-config", help="list all route_filter_config rows")

    p = sub.add_parser("set-filter-mode", help="set the screening mode for a gateway (route)")
    p.add_argument("gwid", help="dr_gateways.gwid (see dsiprouter's Outbound Routing / dr_gateways table)")
    p.add_argument("filter_mode", choices=sorted(config.VALID_FILTER_MODES))
    p.add_argument("--notes", default="")

    p = sub.add_parser("list-caller-list", help="list allow/deny entries for a gwid")
    p.add_argument("gwid")

    p = sub.add_parser("add-caller-list-entry", help="add/update an allow or deny entry")
    p.add_argument("gwid")
    p.add_argument("e164_pattern", help="exact caller E.164, bare digits (e.g. 12065550100)")
    p.add_argument("list_type", choices=sorted(config.VALID_LIST_TYPES))

    p = sub.add_parser("remove-caller-list-entry", help="remove an allow/deny entry")
    p.add_argument("gwid")
    p.add_argument("e164_pattern")

    sub.add_parser("list-unassigned-numbers", help="list numbers flagged consent-invalid-by-definition")

    p = sub.add_parser("add-unassigned-number", help="flag a DID as unassigned to any real subscriber")
    p.add_argument("e164", help="bare digits, e.g. 12065550199")
    p.add_argument("--notes", default="")

    p = sub.add_parser("remove-unassigned-number", help="un-flag a DID")
    p.add_argument("e164")

    sub.add_parser("list-settings", help="list ai_screening_settings rows")

    p = sub.add_parser("set-setting", help="set an arbitrary ai_screening_settings key")
    p.add_argument("key")
    p.add_argument("value")

    p = sub.add_parser("set-gpu-slots-url", help="set the GPU orchestrator's GET /slots URL")
    p.add_argument("url")

    p = sub.add_parser("set-escalation-enabled", help="global master switch for Stage 2 GPU escalation (all routes)")
    p.add_argument("value", choices=["0", "1"])

    p = sub.add_parser("set-route-escalation", help="per-gwid escalation gate (also needs the global switch on)")
    p.add_argument("gwid")
    p.add_argument("value", choices=["0", "1"])

    args = parser.parse_args()

    if args.command == "list-config":
        _print_rows(config.list_filter_config())
    elif args.command == "set-filter-mode":
        config.set_filter_mode(args.gwid, args.filter_mode, args.notes)
        print(f"OK: gwid {args.gwid} filter_mode={args.filter_mode}")
    elif args.command == "list-caller-list":
        _print_rows(config.list_caller_list(args.gwid))
    elif args.command == "add-caller-list-entry":
        config.add_caller_list_entry(args.gwid, args.e164_pattern, args.list_type)
        print(f"OK: gwid {args.gwid} {args.e164_pattern} -> {args.list_type}")
    elif args.command == "remove-caller-list-entry":
        config.remove_caller_list_entry(args.gwid, args.e164_pattern)
        print(f"OK: removed gwid {args.gwid} {args.e164_pattern}")
    elif args.command == "list-unassigned-numbers":
        _print_rows(config.list_unassigned_numbers())
    elif args.command == "add-unassigned-number":
        config.add_unassigned_number(args.e164, args.notes)
        print(f"OK: {args.e164} flagged unassigned")
    elif args.command == "remove-unassigned-number":
        config.remove_unassigned_number(args.e164)
        print(f"OK: removed {args.e164}")
    elif args.command == "list-settings":
        _print_rows(config.list_settings())
    elif args.command == "set-setting":
        config.set_setting(args.key, args.value)
        print(f"OK: {args.key}={args.value}")
    elif args.command == "set-gpu-slots-url":
        config.set_setting('gpu_slots_url', args.url)
        print(f"OK: gpu_slots_url={args.url}")
    elif args.command == "set-escalation-enabled":
        config.set_setting('escalation_enabled', args.value)
        print(f"OK: escalation_enabled={args.value}")
    elif args.command == "set-route-escalation":
        config.set_route_escalation(args.gwid, args.value == "1")
        print(f"OK: gwid {args.gwid} escalation_enabled={args.value}")


if __name__ == "__main__":
    main()
