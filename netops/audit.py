"""Compliance checks driven by a YAML rules file."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .config import Config, Interface

SEVERITIES = ["critical", "high", "medium", "low"]


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    device: str
    passed: bool
    details: list[str] = field(default_factory=list)


@dataclass
class Rule:
    id: str
    title: str
    severity: str
    require: str | None = None
    forbid: str | None = None
    block: str | None = None
    require_child: str | None = None
    forbid_child: str | None = None
    interfaces: str | None = None  # access, trunk or physical
    check: str | None = None       # name of a built-in check
    fix: str = ""

    def __post_init__(self):
        if self.severity not in SEVERITIES:
            raise ValueError(f"{self.id}: severity must be one of {', '.join(SEVERITIES)}")
        kinds = [self.require, self.forbid, self.block or self.interfaces, self.check]
        if sum(k is not None for k in kinds) != 1:
            raise ValueError(f"{self.id}: use exactly one of require, forbid, block/interfaces or check")
        if (self.block or self.interfaces) and not (self.require_child or self.forbid_child):
            raise ValueError(f"{self.id}: block and interfaces rules need require_child or forbid_child")
        if self.check and self.check not in CHECKS:
            raise ValueError(f"{self.id}: unknown check {self.check!r}")


def load_rules(path: str | Path) -> list[Rule]:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    rules = [Rule(**r) for r in data.get("rules", [])]
    ids = [r.id for r in rules]
    dupes = {i for i in ids if ids.count(i) > 1}
    if dupes:
        raise ValueError(f"duplicate rule ids: {', '.join(sorted(dupes))}")
    return rules


def _select_interfaces(cfg: Config, kind: str) -> list[Interface]:
    up = [i for i in cfg.interfaces() if not i.shutdown]
    if kind == "physical":
        return [i for i in up if i.is_physical]
    return [i for i in up if i.mode == kind]


def _check_children(blocks, rule: Rule) -> list[str]:
    problems = []
    for name, line in blocks:
        if rule.require_child and not line.has_child(rule.require_child):
            problems.append(f"{name} (line {line.number}) is missing '{rule.require_child.strip('^$')}'")
        if rule.forbid_child:
            bad = line.child(rule.forbid_child)
            if bad:
                problems.append(f"{name} (line {bad.number}) has '{bad.text}'")
    return problems


# --- built-in checks that need more than a regex ----------------------------

def _unused_ports_shut(cfg: Config) -> list[str]:
    """Physical access ports left in VLAN 1 with no description are treated as unused."""
    return [
        f"{i.name} (line {i.line.number}) is up in VLAN 1 with no description"
        for i in cfg.interfaces()
        if i.is_physical and not i.shutdown and i.mode in ("access", "unknown")
        and (i.access_vlan in (None, 1)) and not i.description
    ]


def _trunks_restrict_vlans(cfg: Config) -> list[str]:
    return [
        f"{i.name} (line {i.line.number}) allows all VLANs"
        for i in cfg.interfaces()
        if i.mode == "trunk" and not i.shutdown and (i.allowed_vlans is None or i.allowed_vlans.lower() == "all")
    ]


def _no_access_ports_in_vlan1(cfg: Config) -> list[str]:
    return [
        f"{i.name} (line {i.line.number}) is an access port in VLAN 1"
        for i in cfg.interfaces()
        if i.mode == "access" and not i.shutdown and i.access_vlan == 1 and i.description
    ]


def _enable_secret_type(cfg: Config) -> list[str]:
    """enable secret 5 (MD5) is crackable; type 8 or 9 should be used."""
    out = []
    for ln in cfg.find(r"^enable secret "):
        m = re.match(r"^enable secret (\d+) ", ln.text)
        if m and m.group(1) in ("0", "5"):
            out.append(f"line {ln.number} uses type {m.group(1)}")
    return out


CHECKS = {
    "unused_ports_shut": _unused_ports_shut,
    "trunks_restrict_vlans": _trunks_restrict_vlans,
    "no_access_ports_in_vlan1": _no_access_ports_in_vlan1,
    "enable_secret_type": _enable_secret_type,
}


def evaluate(rule: Rule, cfg: Config) -> Finding:
    if rule.require:
        problems = [] if cfg.has(rule.require) else [f"missing '{rule.require.strip('^$')}'"]
    elif rule.forbid:
        problems = [f"line {ln.number}: '{ln.text}'" for ln in cfg.find(rule.forbid)]
    elif rule.block:
        problems = _check_children([(ln.text, ln) for ln in cfg.find(rule.block)], rule)
    elif rule.interfaces:
        problems = _check_children([(i.name, i.line) for i in _select_interfaces(cfg, rule.interfaces)], rule)
    else:
        problems = CHECKS[rule.check](cfg)
    return Finding(rule.id, rule.title, rule.severity, cfg.hostname, not problems, problems)


def audit(configs: list[Config], rules: list[Rule]) -> list[Finding]:
    return [evaluate(rule, cfg) for cfg in configs for rule in rules]


def score(findings: list[Finding]) -> int:
    """Percentage of checks passed, weighted by severity."""
    weights = {"critical": 8, "high": 4, "medium": 2, "low": 1}
    total = sum(weights[f.severity] for f in findings)
    passed = sum(weights[f.severity] for f in findings if f.passed)
    return round(passed / total * 100) if total else 100
