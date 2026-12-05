"""Command line entry point: netops audit | vlans | interfaces | backup."""
from __future__ import annotations

import argparse
import glob
import sys
from pathlib import Path

from . import __version__
from .audit import SEVERITIES, audit, load_rules
from .backup import backup_device, load_inventory
from .config import Config
from .inventory import interface_rows
from .report import audit_json, audit_markdown, audit_text, rows_text, vlan_text
from .vlans import vlan_report

DEFAULT_RULES = Path(__file__).resolve().parent / "rules" / "baseline.yaml"


def _configs(patterns: list[str]) -> list[Config]:
    paths = sorted({p for pat in patterns for p in (glob.glob(pat) or [pat])})
    missing = [p for p in paths if not Path(p).is_file()]
    if missing:
        raise SystemExit(f"Not found: {', '.join(missing)}")
    return [Config.load(p) for p in paths]


def cmd_audit(args) -> int:
    findings = audit(_configs(args.configs), load_rules(args.rules))
    render = {"text": lambda f: audit_text(f, args.show_passed), "markdown": audit_markdown, "json": audit_json}
    output = render[args.format](findings)
    if args.output:
        Path(args.output).write_text(output, encoding="utf-8")
    else:
        sys.stdout.write(output if output.endswith("\n") else output + "\n")
    threshold = SEVERITIES.index(args.fail_on) if args.fail_on != "never" else -1
    return int(any(not f.passed and SEVERITIES.index(f.severity) <= threshold for f in findings))


def cmd_vlans(args) -> int:
    reports = [vlan_report(c) for c in _configs(args.configs)]
    sys.stdout.write("\n".join(vlan_text(r) for r in reports))
    return int(args.strict and any(r.problems for r in reports))


def cmd_interfaces(args) -> int:
    for cfg in _configs(args.configs):
        sys.stdout.write(f"{cfg.hostname}\n{rows_text(interface_rows(cfg))}\n")
    return 0


def cmd_backup(args) -> int:
    out = Path(args.out)
    for device in load_inventory(args.inventory):
        result = backup_device(device, out)
        if result.changed:
            print(f"{device.name}: saved {result.path}")
            if result.diff and args.diff:
                sys.stdout.write(result.diff)
        else:
            print(f"{device.name}: no changes")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="netops", description="Audit and back up Cisco IOS configurations.")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    a = sub.add_parser("audit", help="check configs against compliance rules")
    a.add_argument("configs", nargs="+", help="config files or glob patterns")
    a.add_argument("--rules", default=str(DEFAULT_RULES), help="YAML rules file (default: built-in baseline)")
    a.add_argument("--format", choices=["text", "markdown", "json"], default="text")
    a.add_argument("--output", "-o", help="write the report to a file")
    a.add_argument("--show-passed", action="store_true", help="list passing checks too (text format)")
    a.add_argument("--fail-on", choices=SEVERITIES + ["never"], default="high",
                   help="exit with 1 if a check of this severity or worse fails (default: high)")
    a.set_defaults(func=cmd_audit)

    v = sub.add_parser("vlans", help="compare VLAN definitions with port usage")
    v.add_argument("configs", nargs="+")
    v.add_argument("--strict", action="store_true", help="exit with 1 if any problem is found")
    v.set_defaults(func=cmd_vlans)

    i = sub.add_parser("interfaces", help="list interfaces with mode, VLAN and status")
    i.add_argument("configs", nargs="+")
    i.set_defaults(func=cmd_interfaces)

    b = sub.add_parser("backup", help="pull running configs over SSH and save dated copies")
    b.add_argument("--inventory", required=True, help="YAML inventory of devices")
    b.add_argument("--out", default="backups", help="output folder (default: backups)")
    b.add_argument("--diff", action="store_true", help="print what changed since the last backup")
    b.set_defaults(func=cmd_backup)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
