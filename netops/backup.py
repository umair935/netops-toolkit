"""Pull running configs over SSH, store dated copies and show what changed."""
from __future__ import annotations

import difflib
import os
import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import yaml

# Lines that change on every pull and would make every backup look different
VOLATILE = [
    re.compile(r"^Building configuration"),
    re.compile(r"^Current configuration\s*:"),
    re.compile(r"^! (Last configuration change|NVRAM config last updated)"),
    re.compile(r"^ntp clock-period"),
]


@dataclass
class Device:
    name: str
    host: str
    device_type: str = "cisco_ios"
    port: int = 22
    username_env: str = "NETOPS_USERNAME"
    password_env: str = "NETOPS_PASSWORD"
    secret_env: str | None = None


def load_inventory(path: str | Path) -> list[Device]:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    return [Device(**d) for d in data.get("devices", [])]


def clean(config: str) -> str:
    lines = [ln.rstrip() for ln in config.splitlines() if not any(rx.match(ln) for rx in VOLATILE)]
    return "\n".join(lines).strip() + "\n"


def netmiko_fetch(device: Device) -> str:  # pragma: no cover - needs real devices
    try:
        from netmiko import ConnectHandler
    except ImportError:
        raise SystemExit("Backups need netmiko: pip install 'netops-toolkit[ssh]'") from None
    try:
        username = os.environ[device.username_env]
        password = os.environ[device.password_env]
    except KeyError as e:
        raise SystemExit(f"Set the {e.args[0]} environment variable for {device.name}") from None
    params = dict(device_type=device.device_type, host=device.host, port=device.port,
                  username=username, password=password)
    if device.secret_env:
        params["secret"] = os.environ.get(device.secret_env, "")
    with ConnectHandler(**params) as conn:
        if device.secret_env:
            conn.enable()
        return conn.send_command("show running-config", read_timeout=60)


@dataclass
class BackupResult:
    device: str
    path: Path
    changed: bool
    diff: str


def backup_device(device: Device, out_dir: Path, fetch: Callable[[Device], str] = netmiko_fetch,
                  now: datetime | None = None) -> BackupResult:
    now = now or datetime.now(timezone.utc)
    folder = out_dir / device.name
    folder.mkdir(parents=True, exist_ok=True)
    latest = folder / "latest.cfg"
    new = clean(fetch(device))
    old = latest.read_text(encoding="utf-8") if latest.exists() else ""
    diff = "".join(difflib.unified_diff(old.splitlines(keepends=True), new.splitlines(keepends=True),
                                        fromfile=f"{device.name} (previous)", tofile=f"{device.name} (now)"))
    path = latest
    if new != old:
        path = folder / f"{now:%Y%m%d-%H%M%S}.cfg"
        path.write_text(new, encoding="utf-8")
        latest.write_text(new, encoding="utf-8")
    return BackupResult(device.name, path, new != old, diff)
