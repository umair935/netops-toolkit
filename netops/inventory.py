"""Interface summary for one device."""
from __future__ import annotations

from .config import Config


def interface_rows(cfg: Config) -> list[dict]:
    rows = []
    for i in cfg.interfaces():
        if i.mode == "access":
            detail = f"VLAN {i.access_vlan}"
        elif i.mode == "trunk":
            detail = f"allowed {i.allowed_vlans or 'all'}"
        else:
            detail = i.ip_address or ""
        rows.append({
            "interface": i.name,
            "status": "shutdown" if i.shutdown else "up",
            "mode": i.mode,
            "detail": detail,
            "description": i.description,
        })
    return rows
