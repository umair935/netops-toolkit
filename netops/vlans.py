"""Cross-check VLAN definitions against how ports actually use them."""
from __future__ import annotations

from dataclasses import dataclass, field

from .config import Config, expand_vlan_list


@dataclass
class VlanReport:
    device: str
    defined: dict[int, str]                     # id -> name
    access_ports: dict[int, list[str]]          # id -> ports
    trunk_vlans: dict[str, set[int] | None]     # trunk -> allowed (None = all)
    svis: set[int]
    used_not_defined: list[int] = field(default_factory=list)
    defined_not_used: list[int] = field(default_factory=list)
    trunks_allowing_all: list[str] = field(default_factory=list)
    svi_without_vlan: list[int] = field(default_factory=list)

    @property
    def problems(self) -> int:
        return len(self.used_not_defined) + len(self.defined_not_used) + len(self.trunks_allowing_all) \
            + len(self.svi_without_vlan)


def vlan_report(cfg: Config) -> VlanReport:
    defined: dict[int, str] = {}
    for ln in cfg.find(r"^vlan \d+(,\d+|-\d+)*$"):
        ids = expand_vlan_list(ln.text.split(None, 1)[1])
        name = ln.child_value(r"^name (.+)") or ""
        for vid in ids:
            defined[vid] = name if len(ids) == 1 else ""

    access: dict[int, list[str]] = {}
    trunks: dict[str, set[int] | None] = {}
    svis: set[int] = set()
    for i in cfg.interfaces():
        if i.name.lower().startswith("vlan") and i.name[4:].isdigit():
            svis.add(int(i.name[4:]))
        if i.shutdown:
            continue
        if i.mode == "access" and i.access_vlan is not None:
            access.setdefault(i.access_vlan, []).append(i.name)
        elif i.mode == "trunk":
            allowed = i.allowed_vlans
            trunks[i.name] = None if allowed is None or allowed.lower() == "all" else (
                set() if allowed.lower() == "none" else expand_vlan_list(allowed))

    used = set(access) | {v for vs in trunks.values() if vs for v in vs}
    report = VlanReport(cfg.hostname, defined, access, trunks, svis)
    report.used_not_defined = sorted(v for v in used if v not in defined and v != 1)
    report.defined_not_used = sorted(v for v in defined if v not in used and v not in svis and v != 1)
    report.trunks_allowing_all = sorted(t for t, vs in trunks.items() if vs is None)
    report.svi_without_vlan = sorted(v for v in svis if v not in defined and v != 1)
    return report
