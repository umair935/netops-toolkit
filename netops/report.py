"""Render audit and VLAN results as text tables, Markdown or JSON."""
from __future__ import annotations

import json
from dataclasses import asdict

from .audit import SEVERITIES, Finding, score
from .vlans import VlanReport


def _table(headers: list[str], rows: list[list[str]]) -> str:
    if rows:
        widths = [max(len(str(x)) for x in col) for col in zip(headers, *rows, strict=True)]
    else:
        widths = [len(h) for h in headers]
    fmt = "  ".join(f"{{:<{w}}}" for w in widths)
    out = [fmt.format(*headers).rstrip(), fmt.format(*["-" * w for w in widths])]
    out += [fmt.format(*[str(x) for x in r]).rstrip() for r in rows]
    return "\n".join(out)


def _sorted(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (f.device, f.passed, SEVERITIES.index(f.severity), f.rule_id))


def audit_text(findings: list[Finding], show_passed: bool = False) -> str:
    devices = sorted({f.device for f in findings})
    parts = []
    for d in devices:
        mine = [f for f in _sorted(findings) if f.device == d]
        failed = [f for f in mine if not f.passed]
        parts.append(f"{d}: score {score(mine)}%, {len(failed)} of {len(mine)} checks failed")
        rows = []
        for f in mine:
            if f.passed and not show_passed:
                continue
            rows.append(["PASS" if f.passed else "FAIL", f.severity, f.rule_id, f.title])
            rows += [["", "", "", f"  - {d}"] for d in f.details]
        if rows:
            parts.append(_table(["Result", "Severity", "Rule", "Check"], rows))
        parts.append("")
    return "\n".join(parts).rstrip() + "\n"


def audit_markdown(findings: list[Finding]) -> str:
    out = ["# Configuration audit", ""]
    for d in sorted({f.device for f in findings}):
        mine = [f for f in _sorted(findings) if f.device == d]
        failed = [f for f in mine if not f.passed]
        out += [f"## {d}", "", f"Score **{score(mine)}%**, {len(failed)} of {len(mine)} checks failed.", ""]
        if failed:
            out += ["| Severity | Rule | Check | Details |", "|---|---|---|---|"]
            for f in failed:
                out.append(f"| {f.severity} | {f.rule_id} | {f.title} | {'<br>'.join(f.details)} |")
            out.append("")
    return "\n".join(out)


def audit_json(findings: list[Finding]) -> str:
    return json.dumps([asdict(f) for f in _sorted(findings)], indent=2)


def vlan_text(r: VlanReport) -> str:
    ids = sorted(set(r.defined) | set(r.access_ports) | {v for vs in r.trunk_vlans.values() if vs for v in vs})
    rows = []
    for vid in ids:
        trunks = [t for t, vs in r.trunk_vlans.items() if vs is None or vid in vs]
        name = r.defined.get(vid) or ("default" if vid == 1 else "(not defined)")
        rows.append([vid, name, len(r.access_ports.get(vid, [])),
                     len(trunks), "yes" if vid in r.svis else ""])
    out = [f"{r.device}: {len(r.defined)} VLANs defined, {r.problems} problem(s)", "",
           _table(["VLAN", "Name", "Access ports", "Trunks", "SVI"], rows), ""]
    if r.used_not_defined:
        out.append(f"Used on ports but not defined: {', '.join(map(str, r.used_not_defined))}")
    if r.defined_not_used:
        unused = ", ".join(map(str, r.defined_not_used))
        out.append(f"Defined but not assigned to any port or listed on a trunk: {unused}")
    if r.trunks_allowing_all:
        out.append(f"Trunks allowing all VLANs: {', '.join(r.trunks_allowing_all)}")
    if r.svi_without_vlan:
        out.append(f"SVIs without a VLAN: {', '.join(map(str, r.svi_without_vlan))}")
    return "\n".join(out).rstrip() + "\n"


def rows_text(rows: list[dict]) -> str:
    if not rows:
        return "No interfaces found.\n"
    headers = list(rows[0])
    return _table([h.capitalize() for h in headers], [[r[h] for h in headers] for r in rows]) + "\n"
